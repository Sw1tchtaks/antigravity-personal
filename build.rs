extern crate winres;

use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=AG_FULL_VERSION");

    if let Ok(full_ver) = env::var("AG_FULL_VERSION") {
        let trimmed = full_ver.trim();
        if !trimmed.is_empty() {
            println!("cargo:rustc-env=AG_FULL_VERSION={}", trimmed);
        }
    }

    let version = env::var("CARGO_PKG_VERSION").unwrap_or_default();

    // Private author-operated routes are never compiled in this build.
    println!("cargo::rustc-check-cfg=cfg(relay)");
    println!("cargo::rustc-check-cfg=cfg(exits)");

    if env::var("CARGO_CFG_TARGET_OS").unwrap() == "windows" {
        let mut res = winres::WindowsResource::new();
        res.set_icon("icon.ico");
        res.set("FileDescription", "Antigravity Personal");
        res.set("ProductName", "Antigravity Personal");
        res.set("LegalCopyright", "Sw1tchtaks");
        res.set(
            "LegalTrademarks",
            "Antigravity Personal (c) 2026 Sw1tchtaks - github.com/Sw1tchtaks/antigravity-personal",
        );
        res.set(
            "Comments",
            "Antigravity Personal (c) 2026 Sw1tchtaks. \
             Repo: github.com/Sw1tchtaks/antigravity-personal. \
             Non-Commercial & Restricted Use License.",
        );
        res.set("FileVersion", &version);
        res.set("ProductVersion", &version);
        res.compile().unwrap();
    }
}
