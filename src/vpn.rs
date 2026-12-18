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
    #[serde(default = "default_driver")]
    pub driver: String,
    /// Segundo salto opcional (Multihop WireGuard: entrada → saída).
    #[serde(default)]
    pub exit_iface: Option<String>,
    #[serde(default)]
    pub exit_conf_path: Option<PathBuf>,
    /// PID opcional do daemon Rosenpass (criptografia pós-quântica ML-KEM/McEliece).
    #[serde(default)]
    pub rosenpass_pid: Option<u32>,
}

pub fn rosenpass_bin() -> Option<&'static str> {
    for c in ["/usr/bin/rosenpass", "/usr/local/bin/rosenpass", "/sbin/rosenpass"] {
        if Path::new(c).exists() {
            return Some(c);
        }
    }
    None
}

pub fn wstunnel_bin() -> Option<&'static str> {
    for c in ["/usr/bin/wstunnel", "/usr/local/bin/wstunnel"] {
        if Path::new(c).exists() {
            return Some(c);
        }
    }
    None
}

fn default_driver() -> String {
    "wireguard".into()
}

/// Detecta se o arquivo `.conf` contém parâmetros de ofuscação do AmneziaWG
/// (`Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1`..`H4`).
fn is_amnezia_conf(conf_text: &str, path: &Path) -> bool {
    if path.extension().and_then(|e| e.to_str()) == Some("awg") {
        return true;
    }
    const AWG_KEYS: [&str; 9] = ["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"];
    for line in conf_text.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        if let Some((k, _)) = clean.split_once('=') {
            if AWG_KEYS.contains(&k.trim().to_ascii_lowercase().as_str()) {
                return true;
            }
        }
    }
    false
}

fn vpn_runner_bin(amnezia: bool) -> Result<(&'static str, &'static str)> {
    if amnezia {
        for c in ["/usr/bin/awg-quick", "/usr/sbin/awg-quick", "/usr/local/bin/awg-quick"] {
            if Path::new(c).exists() {
                return Ok((c, "amneziawg"));
            }
        }
        return Err(GhostError::Other(
            "config AmneziaWG detectada mas `awg-quick` não está instalado (instale AmneziaWG ou use config WireGuard padrão)".into(),
        ));
    }
    for c in ["/usr/bin/wg-quick", "/usr/sbin/wg-quick", "/sbin/wg-quick"] {
        if Path::new(c).exists() {
            return Ok((c, "wireguard"));
        }
    }
    // Se wg-quick não existir mas awg-quick existir, awg-quick é retrocompatível!
    for c in ["/usr/bin/awg-quick", "/usr/sbin/awg-quick", "/usr/local/bin/awg-quick"] {
        if Path::new(c).exists() {
            return Ok((c, "amneziawg"));
        }
    }
    Err(GhostError::Other(
        "wg-quick/awg-quick não encontrado (instale com: sudo apt install wireguard-tools)".into(),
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

/// Sobe uma interface WireGuard ou AmneziaWG a partir de `<conf>`, opcionalmente
/// com 2º salto Multihop (`exit_conf`) e criptografia pós-quântica Rosenpass (`pq_conf`),
/// e arma o kill switch VPN.
pub fn up_advanced(
    conf_path: &Path,
    allow_lan: bool,
    exit_conf: Option<&Path>,
    pq_conf: Option<&Path>,
) -> Result<VpnState> {
    if !daemon::is_root() {
        return Err(GhostError::Privilege(format!("vpn up {}", conf_path.display())));
    }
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
    let amnezia = is_amnezia_conf(&raw, &canonical);
    let (runner, driver_name) = vpn_runner_bin(amnezia)?;
    let (ep_host, ep_port) = parse_endpoint(&raw)?;
    let ep_ip = resolve_endpoint_ip(&ep_host, ep_port)?;

    // Sobe a interface via wg-quick / awg-quick
    let out = Command::new(runner)
        .arg("up")
        .arg(&canonical)
        .output()
        .map_err(GhostError::Io)?;
    if !out.status.success() {
        return Err(GhostError::Other(format!(
            "{runner} up falhou: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }

    // Multihop opcional (2º túnel WireGuard por cima do túnel de entrada)
    let mut exit_iface: Option<String> = None;
    let mut exit_canonical: Option<PathBuf> = None;
    if let Some(ec) = exit_conf {
        let ecanon = fs::canonicalize(ec).map_err(|e| GhostError::IoContext {
            ctx: format!("abrir config WireGuard exit {}", ec.display()),
            source: e,
        })?;
        let eiface = ecanon
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| GhostError::Config("nome do arquivo exit .conf inválido".into()))?
            .to_string();
        if !mac::valid_iface(&eiface) {
            let _ = Command::new(runner).arg("down").arg(&canonical).output();
            return Err(GhostError::Config(format!("interface exit inválida: '{eiface}'")));
        }
        let eraw = fs::read_to_string(&ecanon).map_err(GhostError::Io)?;
        let (erunner, _) = vpn_runner_bin(is_amnezia_conf(&eraw, &ecanon))?;
        let eout = Command::new(erunner)
            .arg("up")
            .arg(&ecanon)
            .output()
            .map_err(GhostError::Io)?;
        if !eout.status.success() {
            let _ = Command::new(runner).arg("down").arg(&canonical).output();
            return Err(GhostError::Other(format!(
                "multihop {erunner} up falhou: {}",
                String::from_utf8_lossy(&eout.stderr).trim()
            )));
        }
        exit_iface = Some(eiface);
        exit_canonical = Some(ecanon);
    }

    // Criptografia Pós-Quântica opcional via Rosenpass (ML-KEM + Classic McEliece PSK)
    let mut rosenpass_pid: Option<u32> = None;
    if let Some(pq) = pq_conf {
        let rp = rosenpass_bin().ok_or_else(|| {
            GhostError::Other(
                "Rosenpass não encontrado (instale `rosenpass` p/ PSK pós-quântico no WireGuard)".into(),
            )
        })?;
        let pq_canon = fs::canonicalize(pq).map_err(|e| GhostError::IoContext {
            ctx: format!("abrir config Rosenpass {}", pq.display()),
            source: e,
        })?;
        let child = Command::new(rp)
            .args(["exchange-config"])
            .arg(&pq_canon)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| GhostError::Other(format!("iniciar rosenpass: {e}")))?;
        rosenpass_pid = Some(child.id());
    }

    // Arma o kill switch VPN (se falhar, derruba interfaces para não ficar sem proteção)
    let ks_iface = exit_iface.as_deref().unwrap_or(&iface);
    if let Err(e) = firewall::vpn_killswitch_on(ks_iface, ep_ip, ep_port, allow_lan) {
        if let Some(pid) = rosenpass_pid {
            unsafe { libc::kill(pid as i32, libc::SIGTERM); }
        }
        if let Some(ref ec) = exit_canonical {
            let _ = Command::new(runner).arg("down").arg(ec).output();
        }
        let _ = Command::new(runner).arg("down").arg(&canonical).output();
        return Err(e);
    }

    let st = VpnState {
        iface,
        conf_path: canonical,
        endpoint_ip: ep_ip,
        endpoint_port: ep_port,
        allow_lan,
        driver: driver_name.to_string(),
        exit_iface,
        exit_conf_path: exit_canonical,
        rosenpass_pid,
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

/// Wrapper simples para compatibilidade (`up(conf, allow_lan)`).
#[allow(dead_code)]
pub fn up(conf_path: &Path, allow_lan: bool) -> Result<VpnState> {
    up_advanced(conf_path, allow_lan, None, None)
}

/// Derruba a interface WireGuard ativa e remove o kill switch VPN.
pub fn down() -> Result<()> {
    if !daemon::is_root() {
        return Err(GhostError::Privilege("vpn down".into()));
    }
    let _ = firewall::vpn_killswitch_off();
    if let Some(st) = load_state() {
        if let Some(pid) = st.rosenpass_pid {
            unsafe { libc::kill(pid as i32, libc::SIGTERM); }
        }
        let want_awg = st.driver == "amneziawg";
        if let Ok((runner, _)) = vpn_runner_bin(want_awg).or_else(|_| vpn_runner_bin(false)) {
            if let Some(ref ec) = st.exit_conf_path {
                let _ = Command::new(runner).arg("down").arg(ec).output();
            }
            let out = Command::new(runner)
                .arg("down")
                .arg(&st.conf_path)
                .output()
                .map_err(GhostError::Io)?;
            if !out.status.success() {
                eprintln!(
                    "[!] {runner} down aviso: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
        }
        if let Ok(sp) = state_path() {
            let _ = fs::remove_file(sp);
        }
        println!("[+] VPN {} '{}' encerrada · kill switch VPN removido", st.driver, st.iface);
    } else {
        println!("[i] nenhuma VPN WireGuard gerenciada pelo ghost estava ativa");
    }
    Ok(())
}

/// Rotaciona a `PrivateKey` de um arquivo `.conf` WireGuard/AmneziaWG usando `wg genkey`
/// e imprime a nova chave pública (`wg pubkey`) para cadastro no servidor/provedor.
pub fn rotate_key(conf_path: &Path) -> Result<()> {
    let wg_bin = ["/usr/bin/wg", "/usr/sbin/wg", "/sbin/wg"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .ok_or_else(|| GhostError::Other("binário `wg` não encontrado (instale wireguard-tools)".into()))?;

    let raw = fs::read_to_string(conf_path).map_err(|e| GhostError::IoContext {
        ctx: format!("ler {}", conf_path.display()),
        source: e,
    })?;
    if !raw.lines().any(|l| l.trim_start().starts_with("PrivateKey")) {
        return Err(GhostError::Config("arquivo .conf não contém linha PrivateKey".into()));
    }

    let gen = Command::new(wg_bin).arg("genkey").output().map_err(GhostError::Io)?;
    if !gen.status.success() {
        return Err(GhostError::Other("`wg genkey` falhou".into()));
    }
    let new_priv = String::from_utf8_lossy(&gen.stdout).trim().to_string();

    let mut pub_child = Command::new(wg_bin)
        .arg("pubkey")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .map_err(GhostError::Io)?;
    if let Some(mut stdin) = pub_child.stdin.take() {
        stdin.write_all(format!("{new_priv}\n").as_bytes()).map_err(GhostError::Io)?;
    }
    let pub_out = pub_child.wait_with_output().map_err(GhostError::Io)?;
    if !pub_out.status.success() {
        return Err(GhostError::Other("`wg pubkey` falhou".into()));
    }
    let new_pub = String::from_utf8_lossy(&pub_out.stdout).trim().to_string();

    let mut updated = String::with_capacity(raw.len() + 64);
    let mut replaced = false;
    for line in raw.lines() {
        if !replaced && line.trim_start().starts_with("PrivateKey") {
            updated.push_str(&format!("PrivateKey = {new_priv}\n"));
            replaced = true;
        } else {
            updated.push_str(line);
            updated.push('\n');
        }
    }

    let mut f = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(conf_path)
        .map_err(GhostError::Io)?;
    f.write_all(updated.as_bytes()).map_err(GhostError::Io)?;

    println!("[+] PrivateKey rotacionada em {} (permissão 0600)", conf_path.display());
    println!("    Nova PublicKey (cadastre no seu servidor/provedor VPN): {new_pub}");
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
            let multihop = st
                .exit_iface
                .as_deref()
                .map(|e| format!(" → {e} (multihop)"))
                .unwrap_or_default();
            let pq = st
                .rosenpass_pid
                .map(|p| format!("ativo (Rosenpass PID {p})"))
                .unwrap_or_else(|| "desligado".into());
            format!(
                "VPN ({}) : {} ({}{multihop})\n  config:      {}\n  endpoint:    {}:{}\n  allow_lan:   {}\n  pós-quântico:{pq}\n  kill switch: {ks}\n  dica:        `ghost run` / `ghost firefox` agora rodam Tor SOBRE esta VPN (VPN → Tor)\n",
                st.driver,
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

        let awg = "[Interface]\nPrivateKey = x\nJc = 4\nJmin = 40\nJmax = 70\n[Peer]\nEndpoint = 1.2.3.4:51820\n";
        assert!(is_amnezia_conf(awg, Path::new("wg0.conf")));
        assert!(!is_amnezia_conf(conf4, Path::new("wg0.conf")));
    }
}
