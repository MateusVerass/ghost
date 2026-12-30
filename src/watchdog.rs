//! Watchdog — mantém o estado de segurança que o usuário armou.
//!
//! "Armado" = kill switch ligado (`ghost killswitch on` grava `armed`). Então:
//!   - se as regras sumirem (NetworkManager reinicia, outra ferramenta dá
//!     flush no iptables), o watchdog REARMA o kill switch;
//!   - se o tor morrer, nada vaza (fail-closed por construção) e o watchdog
//!     o relança;
//!   - bootstrap travado é reportado.
//! Roda em foreground; `--detach` vira daemon com pidfile e log próprios.
//! Estado privilegiado fica em `/run/ghost/` (root-only, `0700`) — nunca no
//! diretório gravável do usuário.

use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::config::{self, Config};
use crate::error::{GhostError, Result};
use crate::firewall;
use crate::tor::daemon::{self, Profile};

const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;

/// Diretório base do estado do watchdog: root-only (`0700`) quando root,
/// `data_dir()` quando usuário comum.
fn state_dir() -> Result<PathBuf> {
    if daemon::is_root() {
        config::priv_state_dir()
    } else {
        let d = config::data_dir()?;
        config::ensure_dir(&d)?;
        Ok(d)
    }
}

pub fn armed_path() -> Result<PathBuf> {
    Ok(state_dir()?.join("armed"))
}

pub fn pid_path() -> Result<PathBuf> {
    Ok(state_dir()?.join("watchdog.pid"))
}

pub fn log_path() -> Result<PathBuf> {
    Ok(state_dir()?.join("watchdog.log"))
}

/// Arma/desarma o watchdog (chamado por killswitch on/off).
pub fn arm(on: bool) -> Result<()> {
    let p = armed_path()?;
    if on {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&p)
            .map_err(|e| GhostError::IoContext {
                ctx: format!("abrir {}", p.display()),
                source: e,
            })?;
        f.write_all(b"armed\n").map_err(GhostError::Io)
    } else {
        let _ = fs::remove_file(&p);
        Ok(())
    }
}

pub fn is_armed() -> bool {
    if daemon::is_root() {
        armed_path().map(|p| p.exists()).unwrap_or(false)
    } else {
        // Sem root, verifica também /run/ghost/armed se acessível, ou user state
        Path::new("/run/ghost/armed").exists()
            || Path::new("/var/lib/ghost/run/armed").exists()
            || armed_path().map(|p| p.exists()).unwrap_or(false)
    }
}

/// HH:MM:SS em UTC a partir do epoch (sem dependências).
fn hhmmss() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (h, m, s) = ((secs / 3600) % 24, (secs / 60) % 60, secs % 60);
    format!("{h:02}:{m:02}:{s:02}")
}

fn log(msg: &str) {
    println!("[{}] {msg}", hhmmss());
}

fn pid_is_watchdog(pid: i32) -> bool {
    if pid <= 1 {
        return false;
    }
    let Ok(cmd) = fs::read_to_string(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    let args: Vec<&str> = cmd.split('\0').collect();
    let is_ghost = args
        .first()
        .and_then(|a| Path::new(a).file_name())
        .and_then(|n| n.to_str())
        .map(|n| n.contains("ghost"))
        .unwrap_or(false);
    // `ghost on` faz fork direto do watchdog em background sem exec, então o cmdline
    // do processo filho continua sendo `ghost on` (além de `ghost watchdog`).
    is_ghost && args.iter().any(|a| matches!(*a, "watchdog" | "on"))
}

pub fn is_running() -> bool {
    let Ok(pid_file) = pid_path() else { return false };
    let Ok(raw) = fs::read_to_string(&pid_file) else { return false };
    raw.trim().parse::<i32>().map(pid_is_watchdog).unwrap_or(false)
}

/// Loop principal. Nunca retorna em modo foreground.
pub fn run(cfg: &Config, interval_secs: u64, keep_tor: bool, chaff: bool) -> Result<()> {
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    let profile = Profile::current_default(cfg)?;
    let interval = Duration::from_secs(interval_secs.max(1));
    let mut warned_no_root = false;
    let mut synced_clock = false;
    let mut last_stale: Option<Instant> = None;
    let mut last_deep_probe: Option<Instant> = None;
    let mut last_cfg_reload = Instant::now();
    let mut bypass_apps = cfg.firewall.bypass_apps.clone();
    let mut consecutive_probe_failures: u32 = 0;
    let mut spawned_tor: Option<Child> = None;
    let use_chaff = chaff || cfg.chaff.enabled;
    let chaff_stop = Arc::new(AtomicBool::new(false));
    let _chaff_handle = if use_chaff {
        Some(crate::chaff::spawn_background(
            profile.socks_sock(),
            cfg.chaff.min_ms,
            cfg.chaff.max_ms,
            chaff_stop.clone(),
        ))
    } else {
        None
    };

    log(&format!(
        "watchdog iniciado · intervalo {}s · root={} · armed={} · daita_chaff={}",
        interval_secs,
        daemon::is_root(),
        is_armed(),
        use_chaff
    ));
    loop {
        // Colhe filho tor anterior se já encerrou (evita zumbis)
        if let Some(ref mut ch) = spawned_tor {
            if let Ok(Some(_)) = ch.try_wait() {
                spawned_tor = None;
            }
        }

        let armed = is_armed();

        // Recarrega `bypass_apps` a cada 15s para refletir mudanças sem reiniciar o serviço
        if last_cfg_reload.elapsed() >= Duration::from_secs(15) {
            last_cfg_reload = Instant::now();
            if let Ok(fresh) = Config::load() {
                bypass_apps = fresh.firewall.bypass_apps;
            }
        }

        // Auto-split-tunnel persistente: mantém apps de `firewall.bypass_apps`
        // (ex.: opencode, agy, antigravity) no cgroup v2 `ghost-bypass` automaticamente!
        if daemon::is_root() && !bypass_apps.is_empty() {
            let n = crate::bypass::sync_bypass_apps(&bypass_apps);
            if n > 0 {
                log(&format!("auto-bypass: {n} processo(s) movido(s) p/ cgroup ghost-bypass"));
            }
        }

        if armed {
            let st = firewall::state();
            if daemon::is_root() {
                // st.killswitch exige AMBOS IPv4 (ks4) e IPv6 (ks6) ativos
                if !st.killswitch && !st.panic {
                    match firewall::target_uid(profile.privileged)
                        .and_then(|u| firewall::killswitch_on(u, cfg.firewall.allow_lan))
                    {
                        Ok(()) => log("kill switch ausente/parcial → REARMADO"),
                        Err(e) => log(&format!("falha ao rearmar kill switch: {e}")),
                    }
                }
            } else if !warned_no_root {
                log("ARMADO mas sem root: não consigo verificar/rearmar iptables (use: sudo ghost watchdog --detach)");
                warned_no_root = true;
            }
        }

        // Se o modo privilegiado de sistema (`sudo ghost on`) estiver ativo, o watchdog
        // de usuário cede o controle para não brigar pelas portas 9150/9040/5400.
        if !daemon::is_root()
            && (Path::new("/run/ghost/tor.sock").exists() || Path::new("/run/ghost/armed").exists())
        {
            std::thread::sleep(interval);
            continue;
        }

        // tor: relança só quando faz sentido (armado ou --keep-tor)
        if !daemon::is_running(&profile) {
            if armed || keep_tor {
                if armed {
                    log("tor morto com kill switch armado — nada vaza (fail-closed); relançando");
                }
                match daemon::start(cfg, &profile) {
                    Ok(h) => {
                        spawned_tor = Some(h.child);
                        log("tor relançado e bootstrapped");
                    }
                    Err(e) => log(&format!("relançamento do tor falhou: {e}")),
                }
            }
        } else {
            // Sincronização automática de relógio via HTTPS/Tor (evita falha de TLS sem NTP UDP)
            if !synced_clock && daemon::is_root() && cfg.tor.socks_port != 0 {
                synced_clock = true;
                if let Ok(rep) = crate::timesync::sync(cfg, false) {
                    if rep.skew_secs.abs() > 30 {
                        match crate::timesync::sync(cfg, true) {
                            Ok(r) => log(&format!(
                                "relógio corrigido via consenso HTTPS/Tor (desvio era {:+}s)",
                                r.skew_secs
                            )),
                            Err(e) => log(&format!("aviso time-sync: {e}")),
                        }
                    }
                }
            }
            if let Ok(mut cc) = daemon::connect_control(cfg, &profile) {
                if let Ok((p, s)) = cc.bootstrap() {
                    let due = last_stale
                        .map(|t| t.elapsed() >= Duration::from_secs(60))
                        .unwrap_or(true);
                    if p < 100 && due {
                        log(&format!("bootstrap travado em {p}% ({s})"));
                        last_stale = Some(Instant::now());
                    }
                }
            }
            // Auto-cura profunda a cada 60s ("sempre ativo"): testa se o circuito realmente
            // carrega tráfego fim-a-fim e mantém o Exit IP atualizado em `/run/ghost-status.json`.
            // Se travar (queda de Wi-Fi/DHCP/bridge), renova o circuito na 1ª falha e reinicia
            // o daemon Tor na 3ª falha seguida.
            let probe_due = last_deep_probe
                .map(|t| t.elapsed() >= Duration::from_secs(60))
                .unwrap_or(false);
            if probe_due {
                last_deep_probe = Some(Instant::now());
                if let Ok(ip) = crate::net::exit_ip_via_unix(&profile.socks_sock()) {
                    consecutive_probe_failures = 0;
                    if daemon::is_root() && !ip.is_empty() {
                        firewall::sync_public_status_auto(Some(&ip));
                    }
                } else {
                    consecutive_probe_failures += 1;
                    log(&format!(
                        "sonda fim-a-fim do túnel falhou ({consecutive_probe_failures}/3)"
                    ));
                    if consecutive_probe_failures == 1 {
                        if let Ok(mut cc) = daemon::connect_control(cfg, &profile) {
                            let _ = cc.signal("NEWNYM");
                            log("enviado SIGNAL NEWNYM para reconstruir circuitos");
                        }
                    } else if consecutive_probe_failures >= 3 {
                        log("túnel sem resposta por 3 sondas — reiniciando Tor automaticamente...");
                        consecutive_probe_failures = 0;
                        // Se rodando sob systemd de usuário, delega o restart ao ghost-tor.service
                        // para evitar duplicar instâncias e criar processos zumbis.
                        if !daemon::is_root() && std::env::var_os("INVOCATION_ID").is_some() {
                            let _ = daemon::stop(cfg, &profile);
                            let _ = std::process::Command::new("systemctl")
                                .args(["--user", "restart", "ghost-tor.service"])
                                .status();
                            log("solicitado restart ao ghost-tor.service ✓");
                        } else {
                            let _ = daemon::stop(cfg, &profile);
                            match daemon::start(cfg, &profile) {
                                Ok(h) => {
                                    spawned_tor = Some(h.child);
                                    log("Tor reiniciado e recuperado automaticamente ✓");
                                }
                                Err(e) => log(&format!("falha ao reiniciar Tor: {e}")),
                            }
                        }
                    }
                }
            } else if last_deep_probe.is_none() {
                last_deep_probe = Some(Instant::now());
            }
        }

        std::thread::sleep(interval);
    }
}

/// Forka para background: adquire flock no pidfile (impede duplicatas),
/// abre log sem seguir symlinks, redireciona saída e chama run().
pub fn detach(cfg: &Config, interval_secs: u64, keep_tor: bool, chaff: bool) -> Result<()> {
    let log_file = log_path()?;
    let pid_file = pid_path()?;

    // Rejeita symlinks pré-existentes antes do fork
    for p in [&log_file, &pid_file] {
        if let Ok(meta) = fs::symlink_metadata(p) {
            if meta.file_type().is_symlink() {
                return Err(GhostError::Config(format!(
                    "recusando abrir symlink no watchdog: {}",
                    p.display()
                )));
            }
        }
    }

    // Checa se já existe outro watchdog ativo
    if let Ok(raw) = fs::read_to_string(&pid_file) {
        if let Ok(existing) = raw.trim().parse::<i32>() {
            if pid_is_watchdog(existing) {
                return Err(GhostError::Other(format!(
                    "watchdog já está rodando (pid {existing}); use `ghost watchdog --stop` antes"
                )));
            }
        }
    }

    // Rotaciona log se exceder 5 MiB
    if let Ok(meta) = fs::metadata(&log_file) {
        if meta.len() > MAX_LOG_BYTES {
            let _ = fs::remove_file(&log_file);
        }
    }

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(GhostError::Io(std::io::Error::last_os_error()));
    }
    if pid > 0 {
        println!(
            "[+] watchdog em background · pid {pid} · log {}",
            log_file.display()
        );
        return Ok(());
    }

    unsafe {
        libc::setsid();
        crate::sandbox::detach_stdio();
        if let Ok(c_log) = CString::new(log_file.as_os_str().as_encoded_bytes()) {
            let fd = libc::open(
                c_log.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            );
            if fd >= 0 {
                libc::dup2(fd, 1);
                libc::dup2(fd, 2);
                if fd > 2 {
                    libc::close(fd);
                }
            }
        }
    }

    let pid_handle = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&pid_file);
    let Ok(mut f) = pid_handle else {
        unsafe { libc::_exit(1) }
    };
    // Lock exclusivo não-bloqueante: garante instância única
    let locked = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 };
    if !locked {
        unsafe { libc::_exit(0) }
    }
    let _ = write!(f, "{}", std::process::id());
    let _ = f.flush();

    if let Err(e) = run(cfg, interval_secs, keep_tor, chaff) {
        log(&format!("watchdog encerrado: {e}"));
    }
    drop(f);
    let _ = fs::remove_file(&pid_file);
    unsafe { libc::_exit(0) }
}

/// Para um watchdog em background (validando pid > 1 e /proc/{pid}/cmdline).
pub fn stop() -> Result<()> {
    let pid_file = pid_path()?;
    let raw = fs::read_to_string(&pid_file)
        .map_err(|_| GhostError::Other("nenhum watchdog em background (sem pidfile)".into()))?;
    let pid: i32 = raw
        .trim()
        .parse()
        .map_err(|_| GhostError::Other("pidfile corrompido".into()))?;
    if !pid_is_watchdog(pid) {
        let _ = fs::remove_file(&pid_file);
        return Err(GhostError::Other(format!(
            "pid {pid} não corresponde a um watchdog do ghost (pidfile obsoleto removido)"
        )));
    }
    let rc = unsafe { libc::kill(pid, libc::SIGTERM) };
    if rc != 0 {
        return Err(GhostError::IoContext {
            ctx: format!("sinalizar watchdog pid {pid}"),
            source: std::io::Error::last_os_error(),
        });
    }
    for _ in 0..20 {
        if !pid_is_watchdog(pid) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = fs::remove_file(&pid_file);
    println!("[+] watchdog (pid {pid}) encerrado");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_format_is_hhmmss() {
        let t = hhmmss();
        assert_eq!(t.len(), 8);
        assert_eq!(&t[2..3], ":");
        assert_eq!(&t[5..6], ":");
    }

    #[test]
    fn rejects_dangerous_pids() {
        assert!(!pid_is_watchdog(-1));
        assert!(!pid_is_watchdog(0));
        assert!(!pid_is_watchdog(1));
    }
}
