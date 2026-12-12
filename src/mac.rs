//! Rotação de MAC via macchanger (down → random/permanent → up).
//!
//! Requer root. Segurança: o nome da interface é VALIDADO contra uma lista
//! fechada de caracteres e todos os comandos rodam por argv (nunca shell) —
//! um argumento malicioso não consegue injetar comandos como root.

use std::path::Path;
use std::process::Command;

use crate::error::{GhostError, Result};
use crate::tor::daemon::is_root;

const MACCHANGER: &str = "/usr/bin/macchanger";

fn ip_bin() -> &'static str {
    for c in ["/usr/sbin/ip", "/sbin/ip", "/bin/ip"] {
        if Path::new(c).exists() {
            return c;
        }
    }
    "/usr/sbin/ip"
}

/// Interface válida: 1–15 chars de [A-Za-z0-9._-], começando com letra/dígito.
pub fn valid_iface(s: &str) -> bool {
    let ok_len = !s.is_empty() && s.len() <= 15;
    ok_len
        && s.chars().next().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false)
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn ensure_iface(iface: &str) -> Result<()> {
    if valid_iface(iface) {
        Ok(())
    } else {
        Err(GhostError::Config(format!(
            "nome de interface inválido: '{iface}' (esperado [A-Za-z0-9._-], até 15 chars)"
        )))
    }
}

fn run(bin: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(bin).args(args).output().map_err(GhostError::Io)?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if !out.status.success() {
        return Err(GhostError::Other(format!(
            "`{} {}` falhou: {}",
            bin,
            args.join(" "),
            stderr.trim()
        )));
    }
    Ok(stdout)
}

/// MAC atual e permanente (quando suportado pelo driver) de uma interface.
pub struct MacInfo {
    pub iface: String,
    pub current: String,
    pub permanent: Option<String>,
}

pub fn show(iface: &str) -> Result<MacInfo> {
    ensure_iface(iface)?;
    let out = Command::new(MACCHANGER)
        .arg("-s")
        .arg(iface)
        .output()
        .map_err(GhostError::Io)?;
    if !out.status.success() {
        return Err(GhostError::Other(format!(
            "macchanger -s '{iface}' falhou: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let mut current = String::new();
    let mut permanent: Option<String> = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("Current MAC:") {
            current = v.split_whitespace().next().unwrap_or("").to_string();
        }
        if let Some(v) = line.strip_prefix("Permanent MAC:") {
            let p = v.split_whitespace().next().unwrap_or("");
            if !p.is_empty() && p != "00:00:00:00:00:00" && !p.eq_ignore_ascii_case("not") {
                permanent = Some(p.to_string());
            }
        }
    }
    if current.is_empty() {
        return Err(GhostError::Other(format!(
            "macchanger não retornou MAC para '{iface}'. Interface existe?"
        )));
    }
    Ok(MacInfo { iface: iface.to_string(), current, permanent })
}

/// Interface com a rota default (IPv4, com fallback IPv6).
pub fn default_iface() -> Option<String> {
    let bin = ip_bin();
    for fam in ["-4", "-6"] {
        let Ok(out) = Command::new(bin)
            .args(["-o", fam, "route", "show", "default"])
            .output()
        else {
            continue;
        };
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(dev) = text
            .split_whitespace()
            .skip_while(|t| *t != "dev")
            .nth(1)
        {
            if valid_iface(dev) {
                return Some(dev.to_string());
            }
        }
    }
    None
}

fn warn_if_nm_managed(iface: &str) {
    if !Path::new("/usr/bin/nmcli").exists() {
        return;
    }
    if let Ok(out) = Command::new("/usr/bin/nmcli")
        .args(["-t", "-f", "DEVICE,STATE", "dev"])
        .output()
    {
        let txt = String::from_utf8_lossy(&out.stdout);
        let prefix = format!("{iface}:");
        if let Some(line) = txt.lines().find(|l| l.starts_with(&prefix)) {
            if !line.ends_with("unmanaged") {
                eprintln!(
                    "[!] aviso: NetworkManager gerencia '{iface}' e pode reverter o MAC ao reconectar (configure cloned-mac-address=random no perfil)"
                );
            }
        }
    }
}

fn down_up(iface: &str, f: impl FnOnce() -> Result<String>) -> Result<String> {
    if !is_root() {
        return Err(GhostError::Privilege(format!("mac {iface}")));
    }
    ensure_iface(iface)?;
    warn_if_nm_managed(iface);
    let bin = ip_bin();
    run(bin, &["link", "set", "dev", iface, "down"])?;
    let res = f();
    // Sobe a interface mesmo se o macchanger falhar, mas propaga erro se o link-up falhar
    let up_res = run(bin, &["link", "set", "dev", iface, "up"]);
    match (res, up_res) {
        (Ok(s), Ok(_)) => Ok(s),
        (Err(e), _) => Err(e),
        (Ok(_), Err(up_err)) => Err(up_err),
    }
}

/// MAC aleatório completo (macchanger -r).
pub fn rotate(iface: &str) -> Result<MacInfo> {
    down_up(iface, || run(MACCHANGER, &["-r", iface]))?;
    show(iface)
}

/// MAC aleatório preservando o OUI do fabricante (-e) — menos suspeito em redes gerenciadas.
pub fn rotate_keep_vendor(iface: &str) -> Result<MacInfo> {
    down_up(iface, || run(MACCHANGER, &["-e", iface]))?;
    show(iface)
}

/// Restaura o MAC permanente (-p).
pub fn restore(iface: &str) -> Result<MacInfo> {
    down_up(iface, || run(MACCHANGER, &["-p", iface]))?;
    show(iface)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_injection_in_iface() {
        assert!(!valid_iface("eth0;id"));
        assert!(!valid_iface("$(id)"));
        assert!(!valid_iface("eth0 "));
        assert!(!valid_iface(""));
        assert!(!valid_iface("wlan0\n"));
        assert!(!valid_iface(&"a".repeat(16)));
        assert!(valid_iface("eth0"));
        assert!(valid_iface("wlan0.100"));
        assert!(valid_iface("enp0s3f1u1"));
    }
}
