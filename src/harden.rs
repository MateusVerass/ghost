//! Endurecimento de kernel `sysctl` estilo Whonix/Kicksecure `security-misc`
//! (`sudo ghost harden apply | status | restore`).
//!
//! Salva os valores originais em `/var/lib/ghost/harden-backup.json` antes de
//! aplicar, garantindo reversão 100% fiel com `sudo ghost harden restore`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::{GhostError, Result};
use crate::tor::daemon;

const BACKUP_PATH: &str = "/var/lib/ghost/harden-backup.json";
const SYSCTL_PERSIST_PATH: &str = "/etc/sysctl.d/99-ghost-opsec.conf";
const MODULES_LOAD_PATH: &str = "/etc/modules-load.d/99-ghost-bbr.conf";

/// Parâmetro `sysctl` de hardening OPSEC: `(chave, valor_recomendado, motivo)`.
pub const HARDEN_PARAMS: &[(&str, &str, &str)] = &[
    ("net.ipv4.tcp_timestamps", "0", "impede vazar uptime/clock skew da máquina"),
    ("net.ipv4.icmp_echo_ignore_all", "1", "ignora pings ICMP (stealth na rede)"),
    ("net.ipv4.icmp_echo_ignore_broadcasts", "1", "bloqueia broadcast ICMP (smurf)"),
    ("net.core.default_qdisc", "fq", "Fair Queueing p/ reduzir latência/bufferbloat"),
    ("net.ipv4.tcp_congestion_control", "bbr", "TCP BBR — mais banda e menos engasgo em Tor/VPN"),
    ("net.ipv4.conf.all.rp_filter", "1", "anti-spoofing de rota reversa"),
    ("net.ipv4.conf.default.rp_filter", "1", "anti-spoofing de rota reversa (default)"),
    ("net.ipv4.conf.all.accept_redirects", "0", "bloqueia ICMP redirect MITM (v4)"),
    ("net.ipv6.conf.all.accept_redirects", "0", "bloqueia ICMP redirect MITM (v6)"),
    ("kernel.kptr_restrict", "2", "oculta endereços de símbolos do kernel"),
    ("kernel.dmesg_restrict", "1", "restringe dmesg a root (anti-vazamento hw)"),
    ("kernel.unprivileged_bpf_disabled", "1", "bloqueia eBPF sem privilégio"),
    ("kernel.yama.ptrace_scope", "2", "bloqueia ptrace entre processos do usuário"),
    ("fs.protected_fifos", "2", "protege contra ataques de FIFO em /tmp"),
    ("fs.protected_regular", "2", "protege contra ataques de arquivo em /tmp"),
];

fn sysctl_path(key: &str) -> PathBuf {
    Path::new("/proc/sys").join(key.replace('.', "/"))
}

pub fn read_param(key: &str) -> Option<String> {
    fs::read_to_string(sysctl_path(key))
        .ok()
        .map(|s| s.trim().to_string())
}

fn write_param(key: &str, val: &str) -> Result<()> {
    let p = sysctl_path(key);
    fs::write(&p, format!("{val}\n")).map_err(|e| GhostError::IoContext {
        ctx: format!("sysctl {key}={val}"),
        source: e,
    })
}

/// Conta quantos parâmetros do perfil OPSEC já estão endurecidos no kernel atual.
pub fn hardened_score() -> (usize, usize) {
    let mut ok = 0usize;
    let mut total = 0usize;
    for &(key, want, _) in HARDEN_PARAMS {
        if let Some(cur) = read_param(key) {
            total += 1;
            if cur == want {
                ok += 1;
            }
        }
    }
    (ok, total)
}

fn modprobe_bin() -> &'static str {
    for c in ["/usr/sbin/modprobe", "/sbin/modprobe", "/usr/bin/modprobe"] {
        if Path::new(c).exists() {
            return c;
        }
    }
    "modprobe"
}

fn ensure_bbr_module() {
    let avail = read_param("net.ipv4.tcp_available_congestion_control").unwrap_or_default();
    if avail.split_whitespace().any(|a| a == "bbr") {
        return;
    }
    let _ = Command::new(modprobe_bin())
        .arg("tcp_bbr")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn write_root_file(path: &str, content: &str, mode: u32) {
    if let Ok(mut f) = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        let _ = f.write_all(content.as_bytes());
    }
}

pub fn render_sysctl_conf(entries: &[(&str, &str)]) -> String {
    let mut conf = String::from(
        "# Gerenciado por ghost harden apply (reverta com: sudo ghost harden restore)\n",
    );
    for &(key, want) in entries {
        conf.push_str(&format!("{key} = {want}\n"));
    }
    conf
}

/// Aplica todos os parâmetros `sysctl` OPSEC, guardando backup dos valores anteriores.
pub fn apply() -> Result<()> {
    if !daemon::is_root() {
        return Err(GhostError::Privilege("harden apply".into()));
    }
    ensure_bbr_module();

    let backup_path = Path::new(BACKUP_PATH);
    let mut backup: BTreeMap<String, String> = if backup_path.exists() {
        fs::read_to_string(backup_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    } else {
        BTreeMap::new()
    };

    let mut applied = 0usize;
    let mut skipped = 0usize;
    let mut persisted: Vec<(&str, &str)> = Vec::new();
    let mut bbr_active = false;
    for &(key, want, reason) in HARDEN_PARAMS {
        let Some(cur) = read_param(key) else {
            skipped += 1;
            continue;
        };
        backup.entry(key.to_string()).or_insert_with(|| cur.clone());
        if cur == want {
            applied += 1;
            persisted.push((key, want));
            if key == "net.ipv4.tcp_congestion_control" && want == "bbr" {
                bbr_active = true;
            }
            continue;
        }
        match write_param(key, want) {
            Ok(()) => {
                applied += 1;
                persisted.push((key, want));
                if key == "net.ipv4.tcp_congestion_control" && want == "bbr" {
                    bbr_active = true;
                }
                println!("  ✓ {key:<38} {cur} → {want}  ({reason})");
            }
            Err(e) => {
                skipped += 1;
                eprintln!("  ! {key:<38} ignorado ({e})");
            }
        }
    }

    if let Some(parent) = backup_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(&backup) {
        write_root_file(BACKUP_PATH, &json, 0o600);
    }

    // Persiste em /etc/sysctl.d/99-ghost-opsec.conf APENAS os parâmetros que funcionaram neste kernel
    if Path::new("/etc/sysctl.d").exists() && !persisted.is_empty() {
        let conf = render_sysctl_conf(&persisted);
        write_root_file(SYSCTL_PERSIST_PATH, &conf, 0o644);
    }
    if bbr_active && Path::new("/etc/modules-load.d").exists() {
        write_root_file(
            MODULES_LOAD_PATH,
            "# Carrega TCP BBR no boot (gerenciado por ghost harden apply)\ntcp_bbr\n",
            0o644,
        );
    }

    println!(
        "[+] kernel hardening OPSEC + TCP BBR/FQ aplicado: {applied}/{} ativos ({skipped} indisponíveis)",
        HARDEN_PARAMS.len()
    );
    println!("[i] persistido em {SYSCTL_PERSIST_PATH} · para reverter: sudo ghost harden restore");
    Ok(())
}

/// Restaura os parâmetros `sysctl` a partir do backup salvo em `apply()`.
pub fn restore() -> Result<()> {
    if !daemon::is_root() {
        return Err(GhostError::Privilege("harden restore".into()));
    }
    let backup_path = Path::new(BACKUP_PATH);
    if !backup_path.exists() {
        return Err(GhostError::Other(
            "nenhum backup de hardening encontrado em /var/lib/ghost/harden-backup.json".into(),
        ));
    }
    let raw = fs::read_to_string(backup_path).map_err(GhostError::Io)?;
    let backup: BTreeMap<String, String> = serde_json::from_str(&raw)
        .map_err(|e| GhostError::Config(format!("backup inválido: {e}")))?;

    let mut restored = 0usize;
    for (key, orig) in &backup {
        if write_param(key, orig).is_ok() {
            restored += 1;
            println!("  ↩ {key:<38} restaurado para {orig}");
        }
    }
    let _ = fs::remove_file(backup_path);
    let _ = fs::remove_file(SYSCTL_PERSIST_PATH);
    let _ = fs::remove_file(MODULES_LOAD_PATH);
    println!("[+] {restored} parâmetro(s) sysctl restaurado(s) ✓");
    Ok(())
}

/// Exibe o estado atual de todos os parâmetros `sysctl` OPSEC.
pub fn status() -> String {
    let mut out = String::new();
    let (ok, total) = hardened_score();
    out.push_str(&format!("kernel hardening OPSEC: {ok}/{total} ativos\n"));
    for &(key, want, reason) in HARDEN_PARAMS {
        match read_param(key) {
            Some(cur) if cur == want => {
                out.push_str(&format!("  ✓ {key:<38} = {cur:<3} ({reason})\n"));
            }
            Some(cur) => {
                out.push_str(&format!("  ! {key:<38} = {cur:<3} (recomendado: {want} — {reason})\n"));
            }
            None => {
                out.push_str(&format!("  - {key:<38} indisponível neste kernel\n"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysctl_path_maps_dots_to_slashes() {
        assert_eq!(
            sysctl_path("net.ipv4.tcp_timestamps"),
            PathBuf::from("/proc/sys/net/ipv4/tcp_timestamps")
        );
        assert_eq!(
            sysctl_path("kernel.yama.ptrace_scope"),
            PathBuf::from("/proc/sys/kernel/yama/ptrace_scope")
        );
    }

    #[test]
    fn harden_params_are_unique_and_non_empty() {
        let mut seen = std::collections::HashSet::new();
        for &(k, v, r) in HARDEN_PARAMS {
            assert!(seen.insert(k), "chave duplicada: {k}");
            assert!(!v.is_empty() && !r.is_empty());
        }
    }

    #[test]
    fn render_sysctl_conf_only_includes_passed_entries() {
        let conf = render_sysctl_conf(&[
            ("net.core.default_qdisc", "fq"),
            ("net.ipv4.tcp_congestion_control", "bbr"),
        ]);
        assert!(conf.contains("net.core.default_qdisc = fq\n"));
        assert!(conf.contains("net.ipv4.tcp_congestion_control = bbr\n"));
        assert!(!conf.contains("tcp_timestamps"));
    }
}
