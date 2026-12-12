//! Botão de emergência (`sudo ghost panic`).
//!
//! Em situações críticas de OPSEC, executa em sequência:
//! 1. **Lockdown total de rede** (`GHOST_PANIC4`/`GHOST_PANIC6`): bloqueia TODO
//!    tráfego IPv4 e IPv6 (INPUT, OUTPUT e FORWARD), exceto loopback — nada entra
//!    nem sai da máquina (nem mesmo pelo Tor) até `sudo ghost off`.
//! 2. Encerra sandboxes (`ghost run` / `ghost firefox`), VPN WireGuard/AmneziaWG,
//!    watchdog e todas as instâncias Tor/personas.
//! 3. Apaga diretórios temporários `/tmp/ghost-run-*`, limpa clipboards X11/Wayland
//!    (best-effort) e libera caches de página/dentries do kernel (`drop_caches`).
//! 4. Rotaciona o endereço MAC da interface padrão (best-effort).

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::config::Config;
use crate::error::{GhostError, Result};
use crate::tor::daemon::{self, Profile};
use crate::{firewall, mac, sandbox, vpn, watchdog};

pub fn execute(cfg: &Config) -> Result<()> {
    if !daemon::is_root() {
        return Err(GhostError::Privilege("panic".into()));
    }
    println!("[!] MODO PANIC ACIONADO — bloqueando toda a rede e limpando sessão...");

    // 1) Lockdown total ANTES de derrubar túneis (fail-closed absoluto)
    firewall::panic_lockdown_on()?;
    println!("[+] LOCKDOWN de rede ativo (100% de IPv4/IPv6 bloqueado fora de lo)");

    // 2) Desarma watchdog, derruba VPN, mata sandboxes e para todas as instâncias Tor
    let _ = watchdog::arm(false);
    let _ = watchdog::stop();
    if vpn::load_state().is_some() {
        let _ = vpn::down();
    }
    let _ = firewall::transparent_off();
    let _ = firewall::killswitch_off();
    let _ = firewall::vpn_killswitch_off();

    kill_active_sandboxes();
    let _ = sandbox::stop_priv_relay();

    for p in [Profile::default_privileged(cfg), Profile::default_user(cfg)] {
        if let Ok(pr) = p {
            if daemon::is_running(&pr) {
                let _ = daemon::stop(cfg, &pr);
            }
        }
    }
    for name in Profile::list_personas() {
        if let Ok(pr) = Profile::persona(&name) {
            if daemon::is_running(&pr) {
                let _ = daemon::stop(cfg, &pr);
            }
        }
    }
    println!("[+] sandboxes, VPN e instâncias Tor encerrados");

    // 3) Limpa temporários, clipboard e pagecache do kernel
    wipe_temp_sandboxes();
    clear_clipboards();
    unsafe {
        libc::sync();
    }
    let _ = fs::write("/proc/sys/vm/drop_caches", b"3\n");
    println!("[+] temporários do sandbox, clipboard e caches de memória limpos");

    // 4) Rotaciona MAC da interface padrão
    if let Some(iface) = mac::default_iface() {
        match mac::rotate(&iface) {
            Ok(info) => println!("[+] MAC de '{iface}' rotacionado → {}", info.current),
            Err(e) => println!("[i] rotação de MAC em '{iface}' pulada: {e}"),
        }
    }

    println!();
    println!("[LOCKDOWN] A máquina está completamente isolada da rede.");
    println!("           Para restaurar conectividade normal: sudo ghost off");
    println!("           Para voltar direto pelo túnel Tor:   sudo ghost off && sudo ghost on");
    Ok(())
}

fn kill_active_sandboxes() {
    let my_pid = std::process::id() as i32;
    let Ok(rd) = fs::read_dir("/proc") else { return };
    for e in rd.flatten() {
        let pid = e.file_name().to_string_lossy().parse::<i32>().unwrap_or(-1);
        if pid <= 1 || pid == my_pid {
            continue;
        }
        let Ok(cmd) = fs::read_to_string(e.path().join("cmdline")) else {
            continue;
        };
        let args: Vec<&str> = cmd.split('\0').collect();
        let is_ghost_sandbox = args
            .first()
            .and_then(|a| Path::new(a).file_name())
            .and_then(|n| n.to_str())
            .map(|n| n == "ghost")
            .unwrap_or(false)
            && args.iter().any(|a| matches!(*a, "run" | "firefox"));
        let is_ff_ephemeral = args.iter().any(|a| a.contains("ghost-run-") && a.contains("ff-prof"));
        if is_ghost_sandbox || is_ff_ephemeral {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }
}

fn wipe_temp_sandboxes() {
    let base = std::env::temp_dir();
    let Ok(rd) = fs::read_dir(&base) else { return };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !name.starts_with("ghost-run-") {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(e.path()) {
            if !meta.file_type().is_symlink() && meta.is_dir() {
                let _ = fs::remove_dir_all(e.path());
            }
        }
    }
}

fn clear_clipboards() {
    for (bin, args) in [
        ("/usr/bin/wl-copy", &["--clear"][..]),
        ("/usr/bin/xsel", &["-bc"][..]),
        ("/usr/bin/xsel", &["-pc"][..]),
        ("/usr/bin/xclip", &["-selection", "clipboard", "/dev/null"][..]),
    ] {
        if Path::new(bin).exists() {
            let _ = Command::new(bin)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}
