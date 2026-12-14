//! The desktop GUI.
//!
//! Opens directly on the controls. Nothing here blocks — everything that touches the system
//! goes to the `ops` worker and comes back as status snapshots and log lines.

mod icon;
mod main_view;
mod scale;
pub(crate) mod renderer;
pub(crate) mod report;
pub(crate) mod status;
mod theme;
mod widgets;

use eframe::egui;
use std::sync::mpsc::{channel, Receiver};

use crate::gate;
use crate::ops::{self, Cmd, Event, Level, Status, Worker};
use crate::settings::Settings;
use crate::update;

const WIN_W: f32 = 940.0;
const WIN_H: f32 = 650.0;
const WIN_MIN_H: f32 = 570.0;
const WIN_MAX_H: f32 = 4000.0;

/// How many log lines are kept. The window can stay open for days; an unbounded
/// Vec of every line a re-patch loop produced is a slow leak.
const LOG_LIMIT: usize = 1000;

enum Screen {
    Main,
    Deactivated,
}

pub struct App {
    screen: Screen,
    worker: Worker,
    events: Receiver<Event>,
    status: Option<Status>,

    /// What the gate watcher last found: the client's own region-400s, and the
    /// relay's record of what it did about them.
    gate: gate::View,
    /// When that arrived. The watcher sends an age measured at its own tick and
    /// then stays quiet while nothing changes (waking the UI three times a
    /// minute to redraw the same line is not worth it), so the window ages its
    /// copy itself from here.
    gate_at: std::time::Instant,
    gate_rx: Receiver<gate::Signal>,
    /// What the window did and what the service wrote, in order of arrival.
    log: Vec<(Level, String)>,
    service_rx: Receiver<Vec<(Level, String)>>,
    /// Ctrl+A over the journal. Our own, because egui's label selection is per
    /// galley and the journal is one label per line.
    log_all_selected: bool,
    busy: Option<String>,
    main_view: main_view::ViewState,

    own_proxy_input: String,
    custom_dns_input: String,
    /// The provider list as the window is drawing it right now.
    ///
    /// Kept beside the worker's snapshot so a drag can reorder it on the spot.
    /// Waiting for the round trip — save, re-read, push a new status — makes the
    /// row snap back under the pointer and the drag feel broken, which is
    /// exactly what it looked like.
    providers_local: Vec<crate::ops::ProviderRow>,
    /// True between picking a row up and the worker acknowledging the new order.
    providers_reordering: bool,
    /// When «Добавить анлокер в исключения VPN» last copied the path: the
    /// button says so for a few seconds.
    path_dialog: Option<String>,
    path_dialog_error: Option<String>,
    /// The report file the button last wrote, and when — for as long as the
    /// card keeps telling the user where it is. Longer than a toast on purpose:
    /// this is an instruction to go and attach a file, not an acknowledgement.
    report_saved: Option<(std::time::Instant, std::path::PathBuf)>,
    /// Set instead when there was nowhere to write it and the text went to the
    /// clipboard alone.
    report_clipboard_at: Option<std::time::Instant>,
    /// Frames drawn so far, up to the few it takes to call the renderer proven
    /// (`renderer::confirm`).
    frames: u8,
    theme: crate::settings::ThemeMode,
    /// The monitor scale, to put the size limits back after a move (`scale`).
    scale: scale::ScaleWatch,
    /// A newer release, once GitHub has been asked, and its install.
    updater: update::Updater,
}

impl App {
    /// Re-applies the window's limits in points after it moved to a monitor of
    /// another scale, and gives it back the height it had (see `scale`).
    fn keep_size_across_monitors(&mut self, ctx: &egui::Context) {
        let (ppp, height) = ctx.input(|i| {
            let vp = i.viewport();
            (vp.native_pixels_per_point, vp.inner_rect.map(|r| r.height()))
        });
        let Some(ppp) = ppp else { return };
        let Some(changed) = self.scale.observe(ppp, height) else { return };
        ctx.send_viewport_cmd(egui::ViewportCommand::MinInnerSize(egui::vec2(WIN_W, WIN_MIN_H)));
        ctx.send_viewport_cmd(egui::ViewportCommand::MaxInnerSize(egui::vec2(WIN_W, WIN_MAX_H)));
        let h = changed.height.unwrap_or(WIN_H).clamp(WIN_MIN_H, WIN_MAX_H);
        ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(WIN_W, h)));
    }

    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::apply(&cc.egui_ctx);
        if let Some(rs) = cc.wgpu_render_state.as_ref() {
            renderer::watch_device(&rs.device);
        }

        // The worker wakes the UI itself: egui sleeps until something asks it to
        // repaint, so an event that only lands in a channel is an event the user
        // never sees.
        let (ev_tx, events) = channel();
        let ctx = cc.egui_ctx.clone();
        let worker = ops::spawn(ev_tx, Box::new(move || ctx.request_repaint()));

        // Its own thread and its own channel rather than a command on the
        // worker's queue: the worker can be minutes deep in a patch run, and
        // "is Antigravity hitting the gate right now" is exactly the question
        // that must still answer while it is.
        let (gate_tx, gate_rx) = channel();
        let gate_ctx = cc.egui_ctx.clone();
        gate::spawn_watch(gate_tx, Box::new(move || gate_ctx.request_repaint()));

        let (service_tx, service_rx) = channel();
        let service_ctx = cc.egui_ctx.clone();
        crate::service_log::spawn(service_tx, Box::new(move || service_ctx.request_repaint()));

        // Read once, only to pre-fill the two fields. The worker owns the file
        // from here on — two writers each saving the whole thing meant whichever
        // saved last silently reverted the other.
        let settings = Settings::load();
        theme::set_preference(&cc.egui_ctx, settings.theme);
        let screen = Screen::Main;
        worker.send(Cmd::Started);
        if std::env::args().any(|a| a == update::AFTER_UPDATE_FLAG) {
            worker.send(Cmd::AfterUpdate(update::previous_copy()));
        }
        let addon_worker = worker.clone();
        crate::addons::watch(move |addon| addon_worker.send(Cmd::UpdateAddon(addon)));
        let update_ctx = cc.egui_ctx.clone();
        let updater = update::Updater::start(Box::new(move || update_ctx.request_repaint()));
        Self {
            screen,
            worker,
            events,
            status: None,
            gate: gate::View::default(),
            gate_at: std::time::Instant::now(),
            gate_rx,
            log: Vec::new(),
            service_rx,
            log_all_selected: false,
            busy: None,
            main_view: main_view::ViewState::reopened_for_deactivation(),
            own_proxy_input: settings.own_proxy.clone(),
            custom_dns_input: settings.custom_dns.clone(),
            providers_local: Vec::new(),
            providers_reordering: false,
            path_dialog: None,
            path_dialog_error: None,
            report_saved: None,
            report_clipboard_at: None,
            frames: 0,
            scale: scale::ScaleWatch::default(),
            theme: settings.theme,
            updater,
        }
    }

    fn is_busy(&self) -> bool {
        self.busy.is_some()
    }

    /// Re-launches this exe elevated and closes the current window.
    ///
    /// The privileged half cannot be acquired in place — elevation is per
    /// process on Windows and eframe owns the message loop — so the only honest
    /// button is one that starts again. If the user dismisses the UAC prompt
    /// nothing happens and the window stays as it was.
    fn request_elevation(&self) {
        #[cfg(target_os = "windows")]
        {
            if crate::utils::relaunch_elevated() {
                std::process::exit(0);
            }
        }
    }

    fn push_log(&mut self, level: Level, line: String) {
        if self.log.len() >= LOG_LIMIT {
            self.log.remove(0);
        }
        self.log.push((level, line));
    }

    fn drain_events(&mut self) {
        while let Ok(lines) = self.service_rx.try_recv() {
            let own = crate::upstream::configured().map(|u| u.display());
            for (level, line) in lines {
                let line = report::mask_addresses(&line, own.as_deref());
                self.push_log(level, line);
            }
        }
        while let Ok(signal) = self.gate_rx.try_recv() {
            match signal {
                gate::Signal::Gate(view) => {
                    self.gate = view;
                    self.gate_at = std::time::Instant::now();
                }
                // The watcher decides *when* it is worth re-measuring; the
                // worker is the only thing that may take the measurement, so the
                // request passes through here rather than going around it.
                gate::Signal::MeasureVpn => self.worker.send(Cmd::RemeasureVpn),
            }
        }
        while let Ok(ev) = self.events.try_recv() {
            match ev {
                Event::Log(level, line) => {
                    let at = crate::utils::local_clock().map_or_else(String::new, |c| c.hms());
                    self.push_log(level, format!("{at} {line}").trim().to_string());
                }
                Event::Status(status) => {
                    // The field is only refilled when the user is not mid-typing,
                    // otherwise a status push landing between keystrokes would
                    // overwrite what they are entering.
                    if self.custom_dns_input.is_empty() && !status.custom_dns_text.is_empty() {
                        self.custom_dns_input = status.custom_dns_text.clone();
                    }
                    // A snapshot that arrives mid-drag must not overwrite the
                    // order under the pointer; the worker's copy is adopted
                    // again as soon as the drag is over.
                    if !self.providers_reordering {
                        self.providers_local = status.providers.clone();
                    }
                    self.status = Some(*status);
                }
                Event::Busy(what) => self.busy = what,
                Event::ProxySaved(cap, result) => self.main_view.proxy_saved(cap, result),
                Event::Deactivated => {
                    self.busy = None;
                    self.screen = Screen::Deactivated;
                }
            }
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.keep_size_across_monitors(ui.ctx());
        // The updated copy is starting: this one gives way.
        if self.updater.phase() == update::Phase::Done {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
        // By the third pass two frames have been presented, which is where a
        // renderer that was going to fail at the swap chain has failed. egui
        // would otherwise sleep after the first one, so it is asked for more.
        if self.frames < 3 {
            if self.frames == 1 {
                renderer::dev_break_frame();
            }
            self.frames += 1;
            ui.ctx().request_repaint();
        } else if self.frames == 3 {
            self.frames += 1;
            renderer::confirm();
        }
        self.drain_events();

        match self.screen {
            Screen::Main => {
                main_view::view(self, ui);
                main_view::path_dialog(self, &ui.ctx().clone());
            }
            Screen::Deactivated => {
                egui::CentralPanel::default().show(ui, |ui| {
                    ui.heading("Анлокер полностью деактивирован");
                    ui.label("Патчи, обход ошибки 400 и фоновые службы удалены.");
                    if ui.button("Закрыть").clicked() {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            }
        }
    }
}

/// Opens the window. Returns only when the user closes it.
///
/// Renderers are tried down `renderer::CHAIN` — on Windows DirectX 12, then
/// DirectX 12 on the software rasteriser, then OpenGL — starting from whatever
/// the last start on this machine learned (`renderer::first`). An error moves
/// to the next one in this process; a panic or a crash inside a driver moves to
/// it on the next start (see `renderer`). Falling back costs nothing at runtime
/// and is the difference between "it starts on other PCs" and a support thread.
pub fn run() -> Result<(), String> {
    fn options(kind: renderer::Kind) -> eframe::NativeOptions {
        eframe::NativeOptions {
            viewport: {
                let mut vp = egui::ViewportBuilder::default()
                    .with_inner_size([WIN_W, WIN_H])
                    // Width is fixed: the layout is built for one width, and
                    // only the height is the user's to change.
                    .with_min_inner_size([WIN_W, WIN_MIN_H])
                    .with_max_inner_size([WIN_W, WIN_MAX_H])
                    .with_maximize_button(false)
                    .with_title(title());
                // The exe resource covers Explorer and the taskbar; this is what
                // puts the same picture in the title bar and Alt-Tab.
                // On macOS the bundle's AppIcon.icns is the Dock icon. Leaving
                // the icon unset is not enough: eframe then substitutes egui's
                // own logo at runtime. An empty IconData is the one value it
                // treats as "set nothing".
                #[cfg(target_os = "macos")]
                {
                    vp = vp.with_icon(egui::IconData::default());
                }
                #[cfg(not(target_os = "macos"))]
                if let Some(ico) = icon::window_icon() {
                    vp = vp.with_icon(ico);
                }
                vp
            },
            renderer: kind.renderer(),
            wgpu_options: kind.wgpu_options(),
            ..Default::default()
        }
    }

    renderer::install();
    let mut failures: Vec<String> = Vec::new();
    let mut kind = Some(renderer::first());
    while let Some(k) = kind {
        renderer::attempting(k);
        match eframe::run_native(
            &title(),
            options(k),
            Box::new(|cc| Ok(Box::new(App::new(cc)))),
        ) {
            Ok(()) => return Ok(()),
            // No display to open a window on at all: no X server or Wayland
            // compositor, or one this user may not use (`sudo` — "Authorization
            // required"). Not a renderer's failure, so the next one would fail
            // the same way, and winit would refuse it anyway: an event loop
            // cannot be created twice in one process ("EventLoop can't be
            // recreated", which is all the second attempt used to report).
            Err(e @ eframe::Error::WinitEventLoop(_)) => {
                renderer::forget();
                return Err(format!(
                    "нет доступа к графическому дисплею: {}",
                    without_source_location(&e.to_string())
                ));
            }
            Err(e) => failures.push(format!("{}: {e}", k.label())),
        }
        kind = k.next();
    }
    // Nothing opened, and every renderer said why rather than crashing: that
    // says more about this start (a session with no desktop) than about the
    // machine, so the next start gets the whole chain again.
    renderer::forget();
    Err(format!("не удалось открыть окно ({})", failures.join("; ")))
}

/// winit's `os error at <file>.rs:<line>: <what>` is for its own developers;
/// the user gets `<what>`.
fn without_source_location(msg: &str) -> &str {
    msg.find(".rs:")
        .and_then(|i| msg[i..].find(": ").map(|j| &msg[i + j + 2..]))
        .unwrap_or(msg)
}

/// The window's name. The version is shown at the bottom of the navigation
/// instead (owner, 2026-12-05), where the update offer appears beside it.
fn title() -> String {
    "Antigravity Personal".to_string()
}

#[cfg(test)]
mod tests {
    use super::without_source_location;

    #[test]
    fn a_winit_error_loses_the_build_machine_path_and_keeps_what_happened() {
        assert_eq!(
            without_source_location(
                "os error at /cargo/registry/src/index.crates.io-1949cf8c6b5b557f/winit-0.30.13/src/platform_impl/linux/mod.rs:788: Failed to open connection to X server"
            ),
            "Failed to open connection to X server"
        );
        assert_eq!(without_source_location("no display"), "no display");
    }
}
