extern crate winres;

use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=icon.ico");
    println!("cargo:rerun-if-env-changed=AG_FULL_VERSION");

    let version = env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let display_ver = env::var("AG_FULL_VERSION")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| version.strip_suffix(".0").map(str::to_string));
    if let Some(full_ver) = display_ver {
        println!("cargo:rustc-env=AG_FULL_VERSION={}", full_ver);
    }

    // Private author-operated routes are never compiled in this build.
    println!("cargo::rustc-check-cfg=cfg(relay)");
    println!("cargo::rustc-check-cfg=cfg(exits)");

    if env::var("CARGO_CFG_TARGET_OS").unwrap() == "windows" {
        let mut res = winres::WindowsResource::new();
        // Cross-building from a Mac or Linux host: winres would call a bare
        // `windres`/`ar`, which only exist on Windows. mingw-w64 ships them
        // under its target prefix (Homebrew: `brew install mingw-w64`).
        if env::var("HOST").map_or(false, |h| !h.contains("windows"))
            && env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu")
        {
            let prefix = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
                Ok("x86") => "i686-w64-mingw32",
                _ => "x86_64-w64-mingw32",
            };
            res.set_windres_path(&format!("{prefix}-windres"));
            res.set_ar_path(&format!("{prefix}-ar"));
        }
        res.set_icon("icon.ico");
        res.set("FileDescription", "Antigravity Personal");
        res.set("ProductName", "Antigravity Personal");
        res.set("LegalCopyright", "Sw1tchtaks");
        res.set(
            "LegalTrademarks",
            "Antigravity Personal (c) 2026 Sw1tchtaks - github.com/shiniru02/AntigravityPersonal",
        );
        res.set(
            "Comments",
            "Antigravity Personal (c) 2026 Sw1tchtaks. \
             Repo: github.com/shiniru02/AntigravityPersonal.",
        );
        res.set("FileVersion", &version);
        res.set("ProductVersion", &version);
        res.compile().unwrap();
        // winres links the resources as a static library. Nothing refers to a
        // symbol in it, so the MinGW linker drops it whole, and the exe comes
        // out with no icon, name or version. The object itself is always kept.
        if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu") {
            println!(
                "cargo:rustc-link-arg-bins={}/resource.o",
                env::var("OUT_DIR").unwrap()
            );
        }
    }
}
