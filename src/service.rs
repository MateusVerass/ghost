//! Serviços systemd de usuário — tor dedicado + watchdog no boot.
//!
//! Unidades em ~/.config/systemd/user/ (sem root). Para subirem no boot sem
//! login interativo: `loginctl enable-linger $USER`. O `ghost-tor.service`
//! substitui o processo via `exec()` pelo `/usr/bin/tor`, para que o systemd
//! gerencie sinais (`SIGTERM`) e `Restart=on-failure` diretamente.

use std::fs;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};

use crate::config;
use crate::error::{GhostError, Result};

const UNIT_TOR: &str = "ghost-tor.service";
const UNIT_WD: &str = "ghost-watchdog.service";
const SYS_UNIT_EARLY: &str = "ghost-early-boot.service";
const SYS_UNIT_MAIN: &str = "ghost.service";
const SYS_UNIT_WD: &str = "ghost-watchdog.service";
const SYS_UNIT_DIR: &str = "/etc/systemd/system";

fn unit_dir() -> Result<PathBuf> {
    let d = dirs::config_dir()
        .ok_or_else(|| GhostError::Config("sem diretório de config".into()))?
        .join("systemd")
        .join("user");
    config::ensure_dir(&d)?;
    Ok(d)
}

fn ghost_bin() -> Result<String> {
    let exe = std::env::current_exe().map_err(GhostError::Io)?;
    Ok(exe.to_string_lossy().to_string())
}

/// Escapa caminho para `ExecStart="..."` segundo a sintaxe do systemd.
fn systemd_quote(s: &str) -> String {
    let escaped = s
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    format!("\"{escaped}\"")
}

fn tor_unit(bin: &str) -> String {
    let qbin = systemd_quote(bin);
    format!(
        "[Unit]\n\
         Description=ghost — tor dedicado sempre ativo (profile default)\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart={qbin} _tor-foreground\n\
         Restart=always\n\
         RestartSec=5\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\
         UMask=0077\n\
         RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n\n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

fn watchdog_unit(bin: &str, chaff: bool) -> String {
    let qbin = systemd_quote(bin);
    let chaff_flag = if chaff { " --chaff" } else { "" };
    format!(
        "[Unit]\n\
         Description=ghost — watchdog (auto-cura de circuitos e DAITA chaff)\n\
         After=ghost-tor.service\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart={qbin} watchdog --interval 10{chaff_flag}\n\
         Restart=always\n\
         RestartSec=5\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\
         UMask=0077\n\n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

fn systemctl_bin() -> &'static str {
    if Path::new("/usr/bin/systemctl").exists() {
        "/usr/bin/systemctl"
    } else if Path::new("/bin/systemctl").exists() {
        "/bin/systemctl"
    } else {
        "systemctl"
    }
}

fn systemctl(args: &[&str]) -> Result<String> {
    let out = std::process::Command::new(systemctl_bin())
        .args(["--user"])
        .args(args)
        .output()
        .map_err(GhostError::Io)?;
    if !out.status.success() {
        return Err(GhostError::Other(format!(
            "systemctl --user {} falhou: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn systemctl_sys(args: &[&str]) -> Result<String> {
    let out = std::process::Command::new(systemctl_bin())
        .args(args)
        .output()
        .map_err(GhostError::Io)?;
    if !out.status.success() {
        return Err(GhostError::Other(format!(
            "systemctl {} falhou: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn system_main_unit(bin: &str, allow_lan: bool, chaff: bool, vpn_conf: Option<&str>) -> Result<String> {
    let qbin = systemd_quote(bin);
    let lan = if allow_lan { " --allow-lan" } else { "" };
    let chaff_flag = if chaff { " --chaff" } else { "" };
    if let Some(conf) = vpn_conf {
        let canon = fs::canonicalize(conf).map_err(|e| GhostError::IoContext {
            ctx: format!("validar arquivo VPN {conf}"),
            source: e,
        })?;
        let qconf = systemd_quote(&canon.to_string_lossy());
        return Ok(format!(
            "[Unit]\n\
             Description=ghost — VPN WireGuard/AmneziaWG + Tor pronto para VPN->Tor no boot\n\
             After=network-online.target\n\
             Wants=network-online.target\n\n\
             [Service]\n\
             Type=oneshot\n\
             RemainAfterExit=yes\n\
             ExecStart={qbin} vpn up {qconf}{lan}\n\
             ExecStartPost={qbin} start\n\
             ExecStop={qbin} off\n\n\
             [Install]\n\
             WantedBy=multi-user.target\n"
        ));
    }
    Ok(format!(
        "[Unit]\n\
         Description=ghost — VPN/túnel Tor transparente + kill switch no boot\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=oneshot\n\
         RemainAfterExit=yes\n\
         KillMode=process\n\
         ExecStart={qbin} on{lan}{chaff_flag}\n\
         ExecStop={qbin} off\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    ))
}

/// Unidade de bloqueio no início do boot (inspirada em `mullvad-early-boot-blocking.service`):
/// arma o bloqueio ANTES de `network-pre.target` para evitar qualquer pacote vazar
/// enquanto as interfaces sobem, até que `ghost.service` assuma o túnel.
fn system_early_boot_unit(bin: &str) -> String {
    let qbin = systemd_quote(bin);
    format!(
        "[Unit]\n\
         Description=ghost — bloqueio de rede pré-boot (zero vazamento antes do túnel)\n\
         DefaultDependencies=no\n\
         Before=network-pre.target {SYS_UNIT_MAIN}\n\
         After=local-fs.target\n\n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart={qbin} _early-boot-block\n\n\
         [Install]\n\
         WantedBy={SYS_UNIT_MAIN}\n"
    )
}

/// Invocado pelo `ghost-early-boot.service` antes da rede subir.
pub fn early_boot_block() -> Result<()> {
    crate::firewall::panic_lockdown_on()?;
    println!("[+] bloqueio pré-boot armado (aguardando ghost.service assumir o túnel)");
    Ok(())
}

fn system_watchdog_unit(bin: &str, chaff: bool, keep_tor: bool) -> String {
    let qbin = systemd_quote(bin);
    let chaff_flag = if chaff { " --chaff" } else { "" };
    let kt_flag = if keep_tor { " --keep-tor" } else { "" };
    format!(
        "[Unit]\n\
         Description=ghost — watchdog de sistema (rearma kill switch, time-sync e DAITA chaff)\n\
         After=ghost.service\n\
         Requires=ghost.service\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart={qbin} watchdog --interval 5{kt_flag}{chaff_flag}\n\
         Restart=always\n\
         RestartSec=3\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

pub fn install(cfg: &crate::config::Config, system: bool, allow_lan: bool, chaff: bool, vpn_conf: Option<&str>) -> Result<()> {
    if system {
        if !crate::tor::daemon::is_root() {
            return Err(GhostError::Privilege("service install --system".into()));
        }
        let _ = crate::watchdog::stop();
        cfg.sync_system_config(allow_lan)?;
        let dir = Path::new(SYS_UNIT_DIR);
        let bin = ghost_bin()?;
        let early_u = system_early_boot_unit(&bin);
        let main_u = system_main_unit(&bin, allow_lan, chaff, vpn_conf)?;
        let wd_u = system_watchdog_unit(&bin, chaff, vpn_conf.is_some());
        fs::write(dir.join(SYS_UNIT_EARLY), early_u).map_err(GhostError::Io)?;
        fs::write(dir.join(SYS_UNIT_MAIN), main_u).map_err(GhostError::Io)?;
        fs::write(dir.join(SYS_UNIT_WD), wd_u).map_err(GhostError::Io)?;
        systemctl_sys(&["daemon-reload"])?;
        systemctl_sys(&["reset-failed"]).ok();
        systemctl_sys(&["enable", SYS_UNIT_EARLY])?;
        systemctl_sys(&["enable", "--now", SYS_UNIT_MAIN])?;
        systemctl_sys(&["enable", "--now", SYS_UNIT_WD])?;
        println!("[+] serviços de SISTEMA instalados e ativos: {SYS_UNIT_EARLY}, {SYS_UNIT_MAIN}, {SYS_UNIT_WD}");
        println!("[i] o túnel + kill switch + watchdog subirão automaticamente em todo boot");
        println!("[i] logs: sudo journalctl -u {SYS_UNIT_MAIN} -u {SYS_UNIT_WD} -f");
        return Ok(());
    }
    // Encerra instâncias manuais anteriores para o systemd assumir sem conflito de socket/porta
    let _ = crate::watchdog::stop();
    if let Ok(user_prof) = crate::tor::daemon::Profile::default_user(cfg) {
        if crate::tor::daemon::is_running(&user_prof) {
            let _ = crate::tor::daemon::stop(cfg, &user_prof);
        }
    }
    let dir = unit_dir()?;
    let bin = ghost_bin()?;
    fs::write(dir.join(UNIT_TOR), tor_unit(&bin)).map_err(GhostError::Io)?;
    fs::write(dir.join(UNIT_WD), watchdog_unit(&bin, chaff)).map_err(GhostError::Io)?;
    systemctl(&["daemon-reload"])?;
    let _ = systemctl(&["reset-failed"]);
    systemctl(&["enable", "--now", UNIT_TOR])?;
    systemctl(&["enable", "--now", UNIT_WD])?;
    println!("[+] serviços de usuário instalados e ativos: {UNIT_TOR}, {UNIT_WD}");
    println!("[i] para subir no boot sem login: loginctl enable-linger $USER");
    println!("[i] logs: journalctl --user -u {UNIT_TOR} -f");
    Ok(())
}

pub fn remove(system: bool) -> Result<()> {
    if system {
        if !crate::tor::daemon::is_root() {
            return Err(GhostError::Privilege("service remove --system".into()));
        }
        let dir = Path::new(SYS_UNIT_DIR);
        let _ = systemctl_sys(&["disable", "--now", SYS_UNIT_WD]);
        let _ = systemctl_sys(&["disable", "--now", SYS_UNIT_MAIN]);
        let _ = systemctl_sys(&["disable", SYS_UNIT_EARLY]);
        let _ = fs::remove_file(dir.join(SYS_UNIT_EARLY));
        let _ = fs::remove_file(dir.join(SYS_UNIT_MAIN));
        let _ = fs::remove_file(dir.join(SYS_UNIT_WD));
        systemctl_sys(&["daemon-reload"])?;
        println!("[+] serviços de sistema removidos");
        return Ok(());
    }
    let dir = unit_dir()?;
    let _ = systemctl(&["disable", "--now", UNIT_WD]);
    let _ = systemctl(&["disable", "--now", UNIT_TOR]);
    let _ = fs::remove_file(dir.join(UNIT_TOR));
    let _ = fs::remove_file(dir.join(UNIT_WD));
    systemctl(&["daemon-reload"])?;
    println!("[+] serviços removidos");
    Ok(())
}

pub fn status(system: bool) -> Result<String> {
    let mut out = String::new();
    if system {
        for u in [SYS_UNIT_EARLY, SYS_UNIT_MAIN, SYS_UNIT_WD] {
            let s = systemctl_sys(&["is-active", u]).unwrap_or_else(|_| "inativo".into());
            let en = systemctl_sys(&["is-enabled", u]).unwrap_or_else(|_| "desabilitado".into());
            out.push_str(&format!("{u:<24} {:<10} {}\n", s.trim(), en.trim()));
        }
        return Ok(out);
    }
    for u in [UNIT_TOR, UNIT_WD] {
        let s = systemctl(&["is-active", u]).unwrap_or_else(|_| "inativo".into());
        let en = systemctl(&["is-enabled", u]).unwrap_or_else(|_| "desabilitado".into());
        out.push_str(&format!("{u:<24} {:<10} {}\n", s.trim(), en.trim()));
    }
    Ok(out)
}

/// `ghost _tor-foreground`: escreve o torrc do profile default e substitui o
/// processo pelo `/usr/bin/tor` via `exec()` (usado pelo systemd).
pub fn tor_foreground(cfg: &crate::config::Config) -> Result<()> {
    use std::io::Write;
    use crate::tor::daemon::{self, Profile};

    let profile = Profile::default_user(cfg)?;
    if daemon::is_running(&profile) {
        return Err(GhostError::Tor(
            "profile default já está rodando (systemd + manual ao mesmo tempo?)".into(),
        ));
    }
    let data_dir = profile.data_dir();
    fs::create_dir_all(&data_dir).map_err(GhostError::Io)?;
    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).map_err(GhostError::Io)?;
    fs::set_permissions(&profile.base_dir, fs::Permissions::from_mode(0o700))
        .map_err(GhostError::Io)?;
    let torrc = daemon::build_torrc(cfg, &profile)?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(profile.torrc_path())
        .map_err(GhostError::Io)?;
    f.write_all(torrc.as_bytes()).map_err(GhostError::Io)?;
    drop(f);

    let state = daemon::State {
        pid: std::process::id(),
        mode: daemon::Mode::User,
        profile: profile.name.clone(),
    };
    if let Ok(state_json) = serde_json::to_string_pretty(&state) {
        if let Ok(mut sf) = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(profile.state_path())
        {
            let _ = sf.write_all(state_json.as_bytes());
        }
    }

    println!("[ghost] tor foreground · torrc {}", profile.torrc_path().display());
    let err = std::process::Command::new("/usr/bin/tor")
        .arg("-f")
        .arg(profile.torrc_path())
        .exec();
    Err(GhostError::Tor(format!("exec /usr/bin/tor falhou: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systemd_quote_escapes_special_chars() {
        assert_eq!(systemd_quote("/usr/local/bin/ghost"), "\"/usr/local/bin/ghost\"");
        assert_eq!(
            systemd_quote("/opt/my \"ghost\" 100%\\bin"),
            "\"/opt/my \\\"ghost\\\" 100%%\\\\bin\""
        );
    }

    #[test]
    fn system_units_contain_expected_directives() {
        let main = system_main_unit("/usr/local/bin/ghost", true, true, None).unwrap();
        assert!(main.contains("KillMode=process"));
        assert!(main.contains("ExecStart=\"/usr/local/bin/ghost\" on --allow-lan --chaff"));
        assert!(main.contains("ExecStop=\"/usr/local/bin/ghost\" off"));

        let early = system_early_boot_unit("/usr/local/bin/ghost");
        assert!(early.contains("Before=network-pre.target ghost.service"));
        assert!(early.contains("ExecStart=\"/usr/local/bin/ghost\" _early-boot-block"));
    }
}
