//! Integração com Desktop Linux (XDG `.desktop` + indicador de barra Waybar/Polybar/XFCE).
//!
//! - `ghost desktop install`: instala atalhos no menu de aplicativos (`Ghost Browser`,
//!   `Ghost Panel`, `Ghost Panic!`) em `~/.local/share/applications/`.
//! - `ghost desktop remove`: remove os atalhos instalados.
//! - `ghost desktop bar [--json]`: imprime status compacto em 1 linha para Waybar,
//!   Polybar, i3bar ou XFCE Generic Monitor (`🟢 Tor`, `🛡 VPN+Tor`, `🔴 OFF`).

use std::fs;
use std::path::PathBuf;

use crate::config::Config;
use crate::error::{GhostError, Result};
use crate::tor::daemon::{self, Profile};
use crate::{firewall, vpn};

fn applications_dir() -> Result<PathBuf> {
    let base = dirs::data_local_dir()
        .ok_or_else(|| GhostError::Config("XDG_DATA_HOME/HOME não encontrado".into()))?;
    Ok(base.join("applications"))
}

fn ghost_bin_path() -> String {
    std::env::current_exe()
        .ok()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "/usr/local/bin/ghost".to_string())
}

pub fn install_shortcuts() -> Result<()> {
    let dir = applications_dir()?;
    fs::create_dir_all(&dir).map_err(GhostError::Io)?;
    let bin = ghost_bin_path();

    let entries = [
        (
            "ghost-browser.desktop",
            format!(
                "[Desktop Entry]\n\
                 Type=Application\n\
                 Name=Ghost Browser (Tor Sandbox)\n\
                 Comment=Navegador isolado em namespace + Landlock + Seccomp sobre Tor\n\
                 Exec={bin} browser firefox --clean-exit\n\
                 Icon=security-high\n\
                 Terminal=false\n\
                 Categories=Network;WebBrowser;Security;\n"
            ),
        ),
        (
            "ghost-panel.desktop",
            format!(
                "[Desktop Entry]\n\
                 Type=Application\n\
                 Name=Ghost Panel (TUI)\n\
                 Comment=Painel ao vivo de anonimato, tráfego, VPN e personas\n\
                 Exec={bin} panel\n\
                 Icon=utilities-terminal\n\
                 Terminal=true\n\
                 Categories=Network;System;Security;\n"
            ),
        ),
        (
            "ghost-panic.desktop",
            format!(
                "[Desktop Entry]\n\
                 Type=Application\n\
                 Name=Ghost PANIC! (Lockdown)\n\
                 Comment=Trava 100% da rede, mata sandboxes e limpa caches imediatamente\n\
                 Exec=pkexec {bin} panic\n\
                 Icon=dialog-warning\n\
                 Terminal=true\n\
                 Categories=System;Security;\n"
            ),
        ),
    ];

    for (name, body) in entries {
        let p = dir.join(name);
        fs::write(&p, body).map_err(GhostError::Io)?;
        println!("[+] atalho instalado: {}", p.display());
    }
    println!();
    println!("Dica para Waybar / Polybar / XFCE Panel:");
    println!("  adicione um módulo executando: `ghost desktop bar --json` (ou `ghost desktop bar`)");
    println!("Dica de atalho de teclado global para emergência:");
    println!("  vincule `Ctrl+Alt+Shift+P` → `pkexec {bin} panic` nas configurações do desktop.");
    Ok(())
}

pub fn remove_shortcuts() -> Result<()> {
    let dir = applications_dir()?;
    for name in ["ghost-browser.desktop", "ghost-panel.desktop", "ghost-panic.desktop"] {
        let p = dir.join(name);
        if p.exists() {
            let _ = fs::remove_file(&p);
            println!("[-] removido: {}", p.display());
        }
    }
    Ok(())
}

/// Imprime indicador compacto para barras de status (Waybar JSON ou texto simples).
pub fn print_bar(cfg: &Config, json: bool) -> Result<()> {
    let profile = Profile::current_default(cfg)?;
    let tor_up = daemon::is_running(&profile);
    let vpn_iface = vpn::load_state()
        .filter(|st| std::path::Path::new(&format!("/sys/class/net/{}", st.iface)).exists())
        .map(|st| st.iface);
    let vpn_up = vpn_iface.is_some();
    let fw = firewall::state();
    let bridges = cfg.bridges.enabled;
    let chaff = cfg.chaff.enabled;

    let (icon, label, class) = if fw.known && fw.panic {
        ("🚨", "PANIC", "critical")
    } else if tor_up && vpn_up {
        ("🛡", "VPN+Tor", "protected")
    } else if tor_up {
        ("🟢", "Tor", "protected")
    } else if vpn_up {
        ("🔵", "VPN", "vpn")
    } else {
        ("🔴", "OFF", "disconnected")
    };

    let mut details = Vec::new();
    details.push(format!("Tor: {}", if tor_up { "ativo" } else { "parado" }));
    if let Some(ref iface) = vpn_iface {
        details.push(format!("VPN: {iface}"));
    }
    if bridges {
        details.push(if cfg.bridges.snowflake {
            "Bridges: Snowflake".into()
        } else {
            format!("Bridges: {} obfs4/webtunnel", cfg.bridges.lines.len())
        });
    }
    if chaff {
        details.push("Chaff DAITA: ON".into());
    }
    if fw.known {
        details.push(format!(
            "Firewall ({}): KS={} Trans={}",
            firewall::backend_label(cfg),
            if fw.killswitch { "ON" } else { "OFF" },
            if fw.transparent { "ON" } else { "OFF" }
        ));
    }

    if json {
        let obj = serde_json::json!({
            "text": format!("{icon} {label}"),
            "tooltip": details.join("\n"),
            "class": class,
        });
        println!("{obj}");
    } else {
        println!("{icon} {label}");
    }
    Ok(())
}
