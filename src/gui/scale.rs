//! Keeps the window its own size when it moves to a monitor of another scale.
//!
//! egui-winit turns the viewport's min/max size into **physical** pixels once,
//! right after the window is created, with the scale of the monitor it opened
//! on (egui-winit 0.36, `apply_viewport_builder_to_window`), and never again.
//! This window pins its width (min = max = `WIN_W`), so on a monitor of another
//! scale the pin is the old monitor's pixels: 940 px wide at 150 % is a window
//! two thirds as wide as its layout, and Windows' own DPI resize fights the pin
//! on top. Field report 2026-12-05: dragging the window between screens
//! resized it "inadequately".
//!
//! So whenever the scale changes, the limits are sent again (egui converts a
//! command with the scale of the moment) together with the size the window had
//! before the move, in points.

/// The scale has just changed: send the limits again, and the height when it
/// is known.
#[derive(Debug, PartialEq)]
pub struct Rescaled {
    pub height: Option<f32>,
}

/// What the window last looked like at a settled scale.
#[derive(Default)]
pub struct ScaleWatch {
    ppp: Option<f32>,
    height: Option<f32>,
}

impl ScaleWatch {
    /// One frame's reading: the monitor's scale and the window's inner height
    /// in points. `Some` when the scale has just changed, `None` otherwise.
    pub fn observe(&mut self, ppp: f32, height: Option<f32>) -> Option<Rescaled> {
        match self.ppp {
            Some(old) if (old - ppp).abs() > 0.001 => {
                self.ppp = Some(ppp);
                // Not this frame's height: by now it is whatever the move made
                // of the window. The one from before the move is the user's.
                Some(Rescaled { height: self.height })
            }
            _ => {
                self.ppp = Some(ppp);
                if let Some(h) = height.filter(|h| h.is_finite() && *h > 0.0) {
                    self.height = Some(h);
                }
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_steady_scale_asks_for_nothing() {
        let mut w = ScaleWatch::default();
        assert_eq!(w.observe(1.0, Some(650.0)), None);
        assert_eq!(w.observe(1.0, Some(700.0)), None);
    }

    #[test]
    fn a_new_scale_restores_the_height_from_before_the_move() {
        let mut w = ScaleWatch::default();
        w.observe(1.0, Some(720.0));
        // The move already squashed it to 480 points; 720 is what comes back.
        assert_eq!(w.observe(1.5, Some(480.0)), Some(Rescaled { height: Some(720.0) }));
        // Settled at the new scale: quiet again, and the height is tracked anew.
        assert_eq!(w.observe(1.5, Some(720.0)), None);
        assert_eq!(w.observe(1.0, Some(300.0)), Some(Rescaled { height: Some(720.0) }));
    }

    #[test]
    fn a_scale_change_before_any_height_still_resets_the_limits() {
        let mut w = ScaleWatch::default();
        w.observe(1.0, None);
        assert_eq!(w.observe(2.0, None), Some(Rescaled { height: None }));
    }
}
