#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;

use std::{fs::File, io::Read};

use beryllium::{
    analyzer, compiler, decompiler, deobfuscator, firewall, highlighter, kernel_sandbox, sandbox,
    theme,
};
use eframe::egui;
use sha2::{Digest, Sha256};

use crate::{app::BerylliumApp, theme::generate_be_window_icon};

fn compute_self_sha256_short() -> String {
    let Ok(exe_path) = std::env::current_exe() else {
        return "dev-build".to_owned();
    };
    let Ok(mut file) = File::open(exe_path) else {
        return "dev-build".to_owned();
    };
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 64 * 1024];
    while let Ok(n) = file.read(&mut buf) {
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3]
    )
}

fn install_panic_logger() {
    std::panic::set_hook(Box::new(|info| {
        let msg = format!("Beryllium fatal panic: {info}\n");
        let _ = std::fs::write("beryllium-crash.log", msg.as_bytes());
    }));
}

fn main() -> eframe::Result<()> {
    install_panic_logger();
    let self_hash_short = compute_self_sha256_short();
    let app_icon = generate_be_window_icon();

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1300.0, 800.0])
            .with_min_inner_size([960.0, 600.0])
            .with_decorations(false)
            .with_transparent(true)
            .with_icon(app_icon),
        ..Default::default()
    };

    eframe::run_native(
        "Beryllium Workstation",
        native_options,
        Box::new(move |cc| {
            #[cfg(target_os = "windows")]
            {
                let _ = window_vibrancy::apply_mica(cc, Some(true))
                    .or_else(|_| window_vibrancy::apply_blur(cc, Some((9, 10, 12, 195))));
            }
            #[cfg(target_os = "macos")]
            {
                let _ = window_vibrancy::apply_vibrancy(
                    cc,
                    window_vibrancy::NSVisualEffectMaterial::HudWindow,
                    None,
                    None,
                );
            }
            Ok(Box::new(BerylliumApp::new(cc, self_hash_short)))
        }),
    )
}