//! Interface virtual L3 `TUN` (`ghost0`) para roteamento transparente moderno.
//!
//! Alternativa limpa ao `iptables REDIRECT` + `TransPort`: cria uma interface
//! virtual `ghost0` (`10.200.200.1/24`) e acopla um encaminhador `tun2socks`
//! (ou `hev-socks5-tunnel`) apontando para o SOCKS5 do Tor.
//!
//! Vantagens:
//! - Roteamento por interface real (coexiste melhor com Docker e policy routing);
//! - Apps podem fazer bind explícito na interface (`--interface ghost0`);
//! - Sem conflito de `oifname != lo` em firewalls `nftables`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::config::{self, Config};
use crate::error::{GhostError, Result};

pub const TUN_IFACE: &str = "ghost0";
pub const TUN_ADDR: &str = "10.200.200.1/24";
pub const TUN_GW: &str = "10.200.200.2";

#[derive(Debug, Clone)]
pub struct TunStatus {
    pub iface_up: bool,
    pub backend: Option<String>,
    pub pid: Option<u32>,
}

fn ip_bin() -> &'static str {
    for c in ["/usr/sbin/ip", "/sbin/ip", "/bin/ip"] {
        if Path::new(c).exists() {
            return c;
        }
    }
    "/usr/sbin/ip"
}

fn find_tun2socks() -> Option<(String, &'static str)> {
    let candidates = [
        ("tun2socks", "tun2socks"),
        ("badvpn-tun2socks", "badvpn"),
        ("hev-socks5-tunnel", "hev"),
    ];
    let path_env = std::env::var_os("PATH").unwrap_or_default();
    for (bin, kind) in candidates {
        for dir in std::env::split_paths(&path_env) {
            let full = dir.join(bin);
            if full.is_file() {
                return Some((full.display().to_string(), kind));
            }
        }
    }
    None
}

fn pidfile() -> Result<PathBuf> {
    Ok(config::priv_state_dir()?.join("tun.pid"))
}

fn require_root(action: &str) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(GhostError::Other(format!(
            "interface TUN requer privilégios de rede — rode: sudo ghost tun {action}"
        )));
    }
    Ok(())
}

pub fn status() -> TunStatus {
    let iface_up = Path::new(&format!("/sys/class/net/{TUN_IFACE}")).exists();
    let backend = find_tun2socks().map(|(_, k)| k.to_string());
    let pid = pidfile()
        .ok()
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&p| unsafe { libc::kill(p as i32, 0) } == 0);
    TunStatus { iface_up, backend, pid }
}

/// Sobe a interface virtual `ghost0` e conecta ao SOCKS5 do Tor via `tun2socks`.
pub fn up(cfg: &Config) -> Result<()> {
    require_root("up")?;
    if !Path::new("/dev/net/tun").exists() {
        return Err(GhostError::Other(
            "/dev/net/tun ausente — carregue o módulo do kernel: sudo modprobe tun".into(),
        ));
    }
    let Some((bin, kind)) = find_tun2socks() else {
        return Err(GhostError::Other(
            "nenhum backend tun2socks encontrado no PATH (instale `tun2socks` ou `badvpn-tun2socks`)".into(),
        ));
    };

    // Cria interface TUN se ainda não existir
    if !Path::new(&format!("/sys/class/net/{TUN_IFACE}")).exists() {
        let st = Command::new(ip_bin())
            .args(["tuntap", "add", "mode", "tun", "dev", TUN_IFACE])
            .status()
            .map_err(GhostError::Io)?;
        if !st.success() {
            return Err(GhostError::Other(format!("falha ao criar interface TUN {TUN_IFACE}")));
        }
    }
    let _ = Command::new(ip_bin())
        .args(["addr", "replace", TUN_ADDR, "dev", TUN_IFACE])
        .status();
    let st = Command::new(ip_bin())
        .args(["link", "set", "dev", TUN_IFACE, "up", "mtu", "1500"])
        .status()
        .map_err(GhostError::Io)?;
    if !st.success() {
        return Err(GhostError::Other(format!("falha ao ativar link {TUN_IFACE}")));
    }

    let socks = format!("127.0.0.1:{}", cfg.tor.socks_port);
    let mut cmd = Command::new(&bin);
    match kind {
        "tun2socks" => {
            cmd.args(["-device", TUN_IFACE, "-proxy", &format!("socks5://{socks}")]);
        }
        "badvpn" => {
            cmd.args([
                "--tundev",
                TUN_IFACE,
                "--netif-ipaddr",
                TUN_GW,
                "--netif-netmask",
                "255.255.255.0",
                "--socks-server-addr",
                &socks,
            ]);
        }
        _ => {
            return Err(GhostError::Other(format!("backend TUN '{kind}' requer arquivo de configuração")));
        }
    }
    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| GhostError::Other(format!("falha ao iniciar {bin}: {e}")))?;

    let pf = pidfile()?;
    fs::write(&pf, format!("{}\n", child.id())).map_err(GhostError::Io)?;
    println!(
        "[+] interface TUN {TUN_IFACE} ({TUN_ADDR}) ativa via {kind} → socks5://{socks} (pid {})",
        child.id()
    );
    println!("    teste: curl --interface {TUN_IFACE} https://check.torproject.org/api/ip");
    Ok(())
}

/// Derruba o processo `tun2socks` e remove a interface virtual `ghost0`.
pub fn down() -> Result<()> {
    require_root("down")?;
    if let Ok(pf) = pidfile() {
        if let Ok(raw) = fs::read_to_string(&pf) {
            if let Ok(pid) = raw.trim().parse::<i32>() {
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
            }
        }
        let _ = fs::remove_file(&pf);
    }
    if Path::new(&format!("/sys/class/net/{TUN_IFACE}")).exists() {
        let _ = Command::new(ip_bin()).args(["link", "del", TUN_IFACE]).status();
    }
    println!("[+] interface TUN {TUN_IFACE} removida");
    Ok(())
}
