//! Gerenciador WireGuard integrado (`ghost vpn up|down|status`).
//!
//! Permite usar o próprio `ghost` como VPN principal em casa (rápido, com UDP,
//! sem captchas) com o mesmo kill switch não-destrutivo (`GHOST_VPN4`/`GHOST_VPN6`
//! + `GHOST_FWD`) e, ao rodar `ghost run` ou `ghost firefox` por cima, forma
//! automaticamente a cadeia `Você → WireGuard → Tor` (escondendo o uso de Tor do ISP
//! e separando seu IP residencial do Guard node).

use std::fs;
use std::io::Write;
use std::net::{IpAddr, ToSocketAddrs};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::config;
use crate::error::{GhostError, Result};
use crate::firewall;
use crate::mac;
use crate::tor::daemon;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnState {
    pub iface: String,
    pub conf_path: PathBuf,
    pub endpoint_ip: IpAddr,
    pub endpoint_port: u16,
    pub allow_lan: bool,
}

fn wg_quick_bin() -> Result<&'static str> {
    for c in ["/usr/bin/wg-quick", "/usr/sbin/wg-quick", "/sbin/wg-quick"] {
        if Path::new(c).exists() {
            return Ok(c);
        }
    }
    Err(GhostError::Other(
        "wg-quick não encontrado (instale com: sudo apt install wireguard-tools)".into(),
    ))
}

fn state_path() -> Result<PathBuf> {
    Ok(config::priv_state_dir()?.join("vpn.json"))
}

pub fn load_state() -> Option<VpnState> {
    for p in [
        PathBuf::from("/run/ghost/vpn.json"),
        PathBuf::from("/var/lib/ghost/run/vpn.json"),
    ] {
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(st) = serde_json::from_str::<VpnState>(&raw) {
                return Some(st);
            }
        }
    }
    None
}

/// Extrai `Endpoint = host:port` de um arquivo de configuração WireGuard.
fn parse_endpoint(conf_text: &str) -> Result<(String, u16)> {
    for line in conf_text.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        if let Some((k, v)) = clean.split_once('=') {
            if k.trim().eq_ignore_ascii_case("Endpoint") {
                let val = v.trim();
                let (host, port_str) = if val.starts_with('[') {
                    let close = val
                        .find(']')
                        .ok_or_else(|| GhostError::Config("Endpoint IPv6 sem ']'".into()))?;
                    let h = &val[1..close];
                    let p = val[close + 1..]
                        .strip_prefix(':')
                        .ok_or_else(|| GhostError::Config("Endpoint sem :porta".into()))?;
                    (h, p)
                } else {
                    val.rsplit_once(':')
                        .ok_or_else(|| GhostError::Config("Endpoint sem :porta".into()))?
                };
                let port: u16 = port_str
                    .parse()
                    .map_err(|_| GhostError::Config(format!("porta inválida no Endpoint: {port_str}")))?;
                if host.is_empty() || port == 0 {
                    return Err(GhostError::Config("Endpoint vazio ou porta 0".into()));
                }
                return Ok((host.to_string(), port));
            }
        }
    }
    Err(GhostError::Config(
        "nenhum `Endpoint = host:port` encontrado no arquivo WireGuard".into(),
    ))
}

fn resolve_endpoint_ip(host: &str, port: u16) -> Result<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }
    let mut addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| GhostError::Net(format!("falha ao resolver endpoint '{host}': {e}")))?;
    addrs
        .next()
        .map(|s| s.ip())
        .ok_or_else(|| GhostError::Net(format!("nenhum IP retornado para '{host}'")))
}

/// Sobe uma interface WireGuard a partir de `<conf>` e arma o kill switch VPN.
pub fn up(conf_path: &Path, allow_lan: bool) -> Result<VpnState> {
    if !daemon::is_root() {
        return Err(GhostError::Privilege(format!("vpn up {}", conf_path.display())));
    }
    let wg_quick = wg_quick_bin()?;
    let canonical = fs::canonicalize(conf_path).map_err(|e| GhostError::IoContext {
        ctx: format!("abrir config WireGuard {}", conf_path.display()),
        source: e,
    })?;
    let iface = canonical
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| GhostError::Config("nome do arquivo .conf inválido".into()))?
        .to_string();
    if !mac::valid_iface(&iface) {
        return Err(GhostError::Config(format!(
            "nome da interface WireGuard inválido: '{iface}' (renomeie o .conf para até 15 chars [A-Za-z0-9._-])"
        )));
    }

    let raw = fs::read_to_string(&canonical).map_err(|e| GhostError::IoContext {
        ctx: format!("ler {}", canonical.display()),
        source: e,
    })?;
    let (ep_host, ep_port) = parse_endpoint(&raw)?;
    let ep_ip = resolve_endpoint_ip(&ep_host, ep_port)?;

    // Sobe a interface via wg-quick
    let out = Command::new(wg_quick)
        .arg("up")
        .arg(&canonical)
        .output()
        .map_err(GhostError::Io)?;
    if !out.status.success() {
        return Err(GhostError::Other(format!(
            "wg-quick up falhou: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }

    // Arma o kill switch VPN (se falhar, derruba a interface para não ficar sem proteção)
    if let Err(e) = firewall::vpn_killswitch_on(&iface, ep_ip, ep_port, allow_lan) {
        let _ = Command::new(wg_quick).arg("down").arg(&canonical).output();
        return Err(e);
    }

    let st = VpnState {
        iface,
        conf_path: canonical,
        endpoint_ip: ep_ip,
        endpoint_port: ep_port,
        allow_lan,
    };
    let sp = state_path()?;
    let json = serde_json::to_string_pretty(&st)?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&sp)
        .map_err(GhostError::Io)?;
    f.write_all(json.as_bytes()).map_err(GhostError::Io)?;
    Ok(st)
}

/// Derruba a interface WireGuard ativa e remove o kill switch VPN.
pub fn down() -> Result<()> {
    if !daemon::is_root() {
        return Err(GhostError::Privilege("vpn down".into()));
    }
    let _ = firewall::vpn_killswitch_off();
    if let Some(st) = load_state() {
        if let Ok(wg_quick) = wg_quick_bin() {
            let out = Command::new(wg_quick)
                .arg("down")
                .arg(&st.conf_path)
                .output()
                .map_err(GhostError::Io)?;
            if !out.status.success() {
                eprintln!(
                    "[!] wg-quick down aviso: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
        }
        if let Ok(sp) = state_path() {
            let _ = fs::remove_file(sp);
        }
        println!("[+] VPN WireGuard '{}' encerrada · kill switch VPN removido", st.iface);
    } else {
        println!("[i] nenhuma VPN WireGuard gerenciada pelo ghost estava ativa");
    }
    Ok(())
}

/// Status legível da VPN WireGuard.
pub fn status() -> String {
    match load_state() {
        Some(st) => {
            let up = Path::new(&format!("/sys/class/net/{}", st.iface)).exists();
            let fw = firewall::state();
            let ks = if fw.known {
                if fw.vpn { "ATIVO" } else { "INATIVO ⚠" }
            } else {
                "desconhecido (use sudo)"
            };
            format!(
                "VPN WireGuard: {} ({})\n  config:      {}\n  endpoint:    {}:{}\n  allow_lan:   {}\n  kill switch: {ks}\n  dica:        `ghost run` / `ghost firefox` agora rodam Tor SOBRE esta VPN (VPN → Tor)\n",
                if up { "ATIVA" } else { "INTERFACE AUSENTE ⚠" },
                st.iface,
                st.conf_path.display(),
                st.endpoint_ip,
                st.endpoint_port,
                if st.allow_lan { "sim" } else { "não" },
            )
        }
        None => "VPN WireGuard: inativa (para usar: sudo ghost vpn up /caminho/wg0.conf --allow-lan)\n".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wireguard_endpoints_v4_and_v6() {
        let conf4 = "[Interface]\nPrivateKey = x\n[Peer]\nEndpoint = 198.51.100.10:51820 # comment\n";
        assert_eq!(parse_endpoint(conf4).unwrap(), ("198.51.100.10".into(), 51820));

        let conf6 = "[Peer]\nEndpoint = [2001:db8::1]:51820\n";
        assert_eq!(parse_endpoint(conf6).unwrap(), ("2001:db8::1".into(), 51820));

        let conf_host = "[Peer]\nEndpoint = se-got-wg-001.relays.mullvad.net:51820\n";
        assert_eq!(
            parse_endpoint(conf_host).unwrap(),
            ("se-got-wg-001.relays.mullvad.net".into(), 51820)
        );

        assert!(parse_endpoint("[Interface]\nAddress = 10.0.0.2/32\n").is_err());
    }
}
