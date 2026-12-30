//! `ghost run <cmd>` — sandbox de aplicação FAIL-CLOSED por namespaces.
//!
//! Diferente do anonsurf (liga o tor no sistema inteiro) e do proxychains
//! (LD_PRELOAD, burla fácil), aqui o app roda dentro de:
//!   - netns própria: SÓ loopback. Sem rota pra internet = impossível vazar,
//!     mesmo que o app ignore proxy/env. Garantia do kernel, não de biblioteca.
//!   - userns (sem root): caps limitados ao namespace.
//!   - UTS ns: hostname aleatório por execução.
//!   - mount ns privado: HOME tmpfs efêmero, resolv.conf apontando p/ relay.
//!   - IPC/PID ns próprios.
//! O tor é alcançado por UNIX socket (atravessa netns via filesystem): um
//! relay dentro do sandbox expõe 127.0.0.1:9050 (SOCKS5) e 127.0.0.1:53 (DNS)
//! que só sabem falar com o tor. Ambiente mínimo por allowlist (sem
//! SSH_AUTH_SOCK, sem DBUS...), TZ=UTC, locale neutro.

use std::ffi::CString;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rand::Rng;

use crate::config::Config;
use crate::error::{GhostError, Result};
use crate::tor::daemon::{self, Profile};

pub const SANDBOX_SOCKS: &str = "127.0.0.1:9050";

fn ip_bin() -> &'static str {
    for c in ["/usr/sbin/ip", "/sbin/ip", "/bin/ip"] {
        if Path::new(c).exists() {
            return c;
        }
    }
    "/usr/sbin/ip"
}

fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

fn waitpid_retry(pid: libc::pid_t, status: &mut libc::c_int, flags: libc::c_int) -> libc::pid_t {
    loop {
        let r = unsafe { libc::waitpid(pid, status, flags) };
        if r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return r;
    }
}

/// Navegador isolado suportado pelo `ghost browser` / `ghost firefox`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserKind {
    Firefox,
    LibreWolf,
    Chromium,
    Brave,
}

impl BrowserKind {
    pub fn parse(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "firefox" | "ff" => Ok(Self::Firefox),
            "librewolf" | "lw" => Ok(Self::LibreWolf),
            "chromium" | "chrome" | "google-chrome" => Ok(Self::Chromium),
            "brave" | "brave-browser" => Ok(Self::Brave),
            other => Err(GhostError::Config(format!(
                "navegador desconhecido: '{other}' (use: firefox | librewolf | chromium | brave)"
            ))),
        }
    }

    /// Resolve o binário real instalado no sistema para este navegador.
    pub fn resolve_bin(self) -> Option<&'static str> {
        let candidates: &[&str] = match self {
            Self::Firefox => &["firefox-esr", "firefox"],
            Self::LibreWolf => &["librewolf"],
            Self::Chromium => &["chromium", "chromium-browser", "google-chrome", "google-chrome-stable"],
            Self::Brave => &["brave-browser", "brave"],
        };
        for bin in candidates {
            if find_in_path(bin).is_some() {
                return Some(bin);
            }
        }
        None
    }

    pub fn is_gecko(self) -> bool {
        matches!(self, Self::Firefox | Self::LibreWolf)
    }
}

fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let full = dir.join(bin);
        if full.is_file() {
            return Some(full);
        }
    }
    None
}

/// Procura uBlock Origin instalado no sistema para pré-carregar no perfil efêmero.
fn find_system_ublock_xpi() -> Option<PathBuf> {
    let candidates = [
        "/usr/share/webext/ublock-origin",
        "/usr/share/mozilla/extensions/{ec8030f7-c20a-464f-9b0e-13a3a9e97384}/uBlock0@raymondhill.net.xpi",
        "/usr/share/mozilla/extensions/{ec8030f7-c20a-464f-9b0e-13a3a9e97384}/uBlock0@raymondhill.net",
        "/usr/lib/firefox-esr/distribution/extensions/uBlock0@raymondhill.net.xpi",
    ];
    for c in candidates {
        let p = Path::new(c);
        if p.exists() {
            return Some(p.to_path_buf());
        }
    }
    None
}

pub struct RunOpts {
    pub persona: Option<String>,
    /// Só portas TLS + .onion: HTTP puro vira falha fechada (E2E garantido).
    pub tls_only: bool,
    /// Sem X11/Wayland (máximo isolamento: sem keylog/screenshot via X, sem sockets abstratos).
    pub no_gui: bool,
    /// `ghost firefox` / `ghost browser`: perfil efêmero com proxy do túnel + prefs de anonimato.
    pub browser: Option<BrowserKind>,
    /// Carrega uBlock Origin do sistema no perfil efêmero quando disponível.
    pub ublock: bool,
    /// Nova identidade (NEWNYM) a cada N segundos enquanto o app roda.
    pub rotate: Option<u64>,
    pub hostname: Option<String>,
    /// Usa o HOME real (default: HOME tmpfs efêmero, descartado ao sair).
    pub keep_home: bool,
    /// Encadeia `Tor → Proxy Limpo` automaticamente (evita bloqueios/CAPTCHAs de exit do Tor).
    pub clean_exit: bool,
    /// Proxy de saída limpa explícito (`socks5://...` ou `http://...`).
    pub exit_proxy: Option<crate::chain::Proxy>,
    /// Ativa ruído de cobertura anti-IA (DAITA) durante a sessão do sandbox.
    pub chaff: bool,
    pub cmd: Vec<String>,
}

/// Executa o comando dentro do sandbox; devolve o exit code do app.
pub fn run(cfg: &Config, opts: RunOpts) -> Result<i32> {
    if opts.browser.is_none() && opts.cmd.is_empty() {
        return Err(GhostError::Config("informe o comando: ghost run [--persona X] -- <cmd> [args]".into()));
    }
    if let Some(bk) = opts.browser {
        if bk.resolve_bin().is_none() {
            return Err(GhostError::Config(format!(
                "navegador {:?} não encontrado no PATH — instale-o ou tente outro (firefox | librewolf | chromium | brave)",
                bk
            )));
        }
        for a in &opts.cmd {
            if matches!(
                a.as_str(),
                "--profile" | "-P" | "--profile-manager" | "-profile" | "--user-data-dir"
            ) || a.starts_with("--profile=")
                || a.starts_with("--user-data-dir=")
            {
                return Err(GhostError::Config(
                    "não é permitido sobrescrever o perfil no navegador isolado (o perfil é sempre efêmero)".into(),
                ));
            }
        }
    }
    let mut opts = opts;
    if env_flag_enabled("GHOST_SANDBOX_KEEP_HOME") {
        opts.keep_home = true;
    }
    let profile: Profile = match &opts.persona {
        Some(name) if name != daemon::DEFAULT_PROFILE => daemon::Profile::persona(name)?,
        _ => daemon::Profile::current_default(cfg)?,
    };
    if profile.privileged {
        return Err(GhostError::Other(
            "sandbox como root não faz sentido — rode `ghost run` como usuário normal".into(),
        ));
    }
    // Onde está o tor: instância do usuário; senão a privilegiada (via relay
    // exposto pelo `sudo ghost on`); senão sobe a do usuário.
    let socks_sock: PathBuf = if daemon::is_running(&profile) {
        profile.socks_sock()
    } else if priv_sock_connectable() {
        println!("[i] usando a instância privilegiada (sudo ghost on)");
        priv_sock_path()?
    } else {
        eprintln!("[*] profile '{}' parado — iniciando tor...", profile.name);
        daemon::start(cfg, &profile)?;
        profile.socks_sock()
    };
    if !socks_sock.exists() {
        return Err(GhostError::Tor(format!(
            "SOCKS unix socket ausente em {} (reinicie: ghost stop && ghost start)",
            socks_sock.display()
        )));
    }

    // Resolve pool de saída limpa (`Tor → Proxy Limpo`, com failover automático)
    let exit_pool: Vec<crate::chain::Proxy> = if let Some(ref p) = opts.exit_proxy {
        eprintln!(
            "[+] saída limpa explícita: Tor → {}://{}:{} (.onion continua direto no Tor)",
            p.kind, p.host, p.port
        );
        vec![p.clone()]
    } else if opts.clean_exit || cfg.tor.clean_exit.is_some() {
        let pool = crate::proxy::resolve_clean_exit_pool(cfg)?;
        let first = &pool[0];
        eprintln!(
            "[+] saída limpa ativa ({} nó(s) com auto-failover): Tor → {}://{}:{} (.onion direto no Tor)",
            pool.len(),
            first.kind,
            first.host,
            first.port
        );
        pool
    } else {
        Vec::new()
    };

    // Token único por execução (Whonix-style stream isolation via IsolateSOCKSAuth):
    // dois apps abertos ao mesmo tempo NUNCA compartilham o mesmo circuito/exit Tor.
    let iso_token = format!("ghost-{:016x}", rand::thread_rng().gen::<u64>());

    let tmp = make_sandbox_dir()?;
    let hostname = opts
        .hostname
        .clone()
        .filter(|h| daemon::valid_persona_name(h))
        .unwrap_or_else(|| format!("host-{:06x}", rand::thread_rng().gen::<u32>() & 0xff_ffff));

    // pipe de vida do PAI (O_CLOEXEC: nunca vaza para o app filho)
    let mut plife = [0i32; 2];
    if unsafe { libc::pipe2(plife.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(GhostError::Io(std::io::Error::last_os_error()));
    }

    let dns_filter = crate::dns_filter::DnsFilter::from_config(&cfg.dns);
    if dns_filter.is_active() {
        eprintln!("[+] DNS content blocker ativo ({} regras)", dns_filter.rule_count());
    }

    // fork → filho vira o sandbox
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        unsafe {
            libc::close(plife[0]);
            libc::close(plife[1]);
        }
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(GhostError::Io(std::io::Error::last_os_error()));
    }
    if pid == 0 {
        unsafe { libc::close(plife[1]) };
        let code = match sandbox_child(&opts, &socks_sock, &tmp, &hostname, &iso_token, &exit_pool, dns_filter, plife[0]) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[sandbox] {e}");
                125
            }
        };
        unsafe { libc::_exit(code) };
    }
    unsafe { libc::close(plife[0]) };

    // rotação automática de identidade + ruído anti-IA (DAITA chaff) enquanto o app roda
    let stop = Arc::new(AtomicBool::new(false));
    let chaff_handle = if opts.chaff || cfg.chaff.enabled {
        Some(crate::chaff::spawn_background(
            socks_sock.clone(),
            cfg.chaff.min_ms,
            cfg.chaff.max_ms,
            stop.clone(),
        ))
    } else {
        None
    };
    let rotator = opts.rotate.map(|secs| {
        let stop = stop.clone();
        let cfg = cfg.clone();
        let profile = profile.clone();
        thread::spawn(move || {
            let mut last = Instant::now();
            while !stop.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(300));
                if last.elapsed() >= Duration::from_secs(secs) {
                    last = Instant::now();
                    if let Ok(mut cc) = daemon::connect_control(&cfg, &profile) {
                        if cc.signal("NEWNYM").is_ok() {
                            eprintln!("[rotate] identidade renovada");
                        }
                    }
                }
            }
        })
    });

    let mut status = 0;
    let _ = waitpid_retry(pid, &mut status, 0);
    unsafe { libc::close(plife[1]) };
    stop.store(true, Ordering::Relaxed);
    if let Some(t) = rotator {
        let _ = t.join();
    }
    if let Some(ch) = chaff_handle {
        let _ = ch.join();
    }
    let _ = std::fs::remove_dir_all(&tmp);
    let es = std::process::ExitStatus::from_raw(status);
    Ok(if let Some(sig) = es.signal() { 128 + sig as i32 } else { es.code().unwrap_or(1) })
}

/// Remove diretórios de sandbox órfãos do mesmo usuário (sem seguir symlinks) com mais de 1h.
fn sweep_stale_sandbox_dirs() {
    let base = std::env::temp_dir();
    let my_uid = unsafe { libc::getuid() };
    let Ok(rd) = std::fs::read_dir(&base) else { return };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !name.starts_with("ghost-run-") {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(e.path()) else { continue };
        if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != my_uid {
            continue;
        }
        let stale = meta
            .modified()
            .ok()
            .and_then(|t| t.elapsed().ok())
            .map(|age| age > Duration::from_secs(3600))
            .unwrap_or(false);
        if stale {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

fn make_sandbox_dir() -> Result<PathBuf> {
    sweep_stale_sandbox_dirs();
    let base = std::env::temp_dir();
    for _ in 0..16 {
        let dir = base.join(format!(
            "ghost-run-{}-{:08x}",
            std::process::id(),
            rand::thread_rng().gen::<u32>()
        ));
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                std::fs::DirBuilder::new().mode(0o700).create(dir.join("home"))?;
                std::fs::DirBuilder::new().mode(0o700).create(dir.join("tmp"))?;
                return Ok(dir);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(GhostError::Io(e)),
        }
    }
    Err(GhostError::Other("não foi possível criar diretório temporário exclusivo do sandbox".into()))
}

/// Corpo do processo filho: monta o sandbox, lança o app num filho e devolve
/// o exit code dele (o setup permanece como pai fora do pid ns novo).
fn sandbox_child(
    opts: &RunOpts,
    socks_sock: &Path,
    tmp: &Path,
    hostname: &str,
    iso_token: &str,
    exit_pool: &[crate::chain::Proxy],
    dns_filter: crate::dns_filter::DnsFilter,
    parent_life: i32,
) -> Result<i32> {
    let as_root = unsafe { libc::geteuid() == 0 };
    // uid/gid DEVEM ser capturados antes do unshare: sem mapeamento, getuid()
    // dentro do userns novo devolve o overflow uid 65534 e o mapa sai errado.
    let outer_uid = unsafe { libc::getuid() };
    let outer_gid = unsafe { libc::getgid() };

    // O ghost roda não-dumpável (anti-ptrace), mas a escrita de /proc/self/uid_map
    // exige que o processo seja dumpable (arquivos /proc/self viram do próprio
    // usuário). Restaura só o necessário e re-endurece logo após mapear os ids.
    unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) };

    // 1) namespaces
    let mut flags = libc::CLONE_NEWNET | libc::CLONE_NEWUTS | libc::CLONE_NEWIPC | libc::CLONE_NEWNS | libc::CLONE_NEWPID;
    if !as_root {
        flags |= libc::CLONE_NEWUSER;
    }
    if unsafe { libc::unshare(flags) } != 0 {
        return Err(GhostError::Other(format!(
            "unshare falhou: {} — kernel sem user namespaces? (sysctl kernel.unprivileged_userns_clone)",
            std::io::Error::last_os_error()
        )));
    }
    if !as_root {
        map_ids(outer_uid, outer_gid)?;
    }
    // anti-ptrace de volta: a memória do sandbox (com paths/segredos) não é legível
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(GhostError::Io(std::io::Error::last_os_error()));
    }

    // 2) mounts privados (nada propaga pro host)
    mount(None, "/", None, libc::MS_REC | libc::MS_PRIVATE, None)?;

    // 3) hostname neutro
    let hn = CString::new(hostname).map_err(|_| GhostError::Config("hostname inválido".into()))?;
    if unsafe { libc::sethostname(hn.as_ptr(), hostname.len()) } != 0 {
        return Err(GhostError::Other(format!(
            "sethostname falhou: {}",
            std::io::Error::last_os_error()
        )));
    }

    // 4) relay PRIMEIRO (PID 1 do namespace novo)
    if opts.tls_only {
        eprintln!("[tls-only] só portas TLS (ClientHello) e .onion — HTTP puro será bloqueado");
    }
    let mut life = [0i32; 2];
    if unsafe { libc::pipe2(life.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(GhostError::Io(std::io::Error::last_os_error()));
    }
    let relay_pid = unsafe { libc::fork() };
    if relay_pid == 0 {
        unsafe {
            libc::close(life[1]);
            libc::close(parent_life);
            let rd = life[0];
            thread::spawn(move || {
                let mut b = [0u8; 1];
                loop {
                    let n = libc::read(rd, b.as_mut_ptr() as *mut libc::c_void, 1);
                    if n <= 0 {
                        break; // EOF: o setup morreu
                    }
                }
                libc::_exit(0);
            });
        }
        relay(socks_sock, opts.tls_only, iso_token, exit_pool.to_vec(), dns_filter);
        unsafe { libc::_exit(0) };
    }
    unsafe { libc::close(life[0]) }; // setup fica só com a ponta de escrita
    if relay_pid < 0 {
        unsafe { libc::close(life[1]) };
        return Err(GhostError::Io(std::io::Error::last_os_error()));
    }

    // 5) loopback up (sem rota default — é isso que garante o fail-closed)
    let out = std::process::Command::new(ip_bin()).args(["link", "set", "lo", "up"]).output()?;
    if !out.status.success() {
        return Err(GhostError::Other(format!("lo up falhou: {}", String::from_utf8_lossy(&out.stderr).trim())));
    }

    // 6) HOME tmpfs efêmero (descartado ao sair)
    let home = if opts.keep_home {
        std::env::var("HOME").unwrap_or_else(|_| tmp.display().to_string())
    } else {
        mount_str("tmpfs", tmp.join("home"), "tmpfs", 0, Some("size=256m,mode=0700"))?;
        tmp.join("home").display().to_string()
    };
    mount_str("tmpfs", tmp.join("tmp"), "tmpfs", 0, Some("size=64m,mode=1777"))?;

    // 7) resolv.conf → relay DNS 127.0.0.1:53 (bind mount obrigatório sobre o do host)
    let resolv = tmp.join("resolv.conf");
    std::fs::write(&resolv, "nameserver 127.0.0.1\noptions ndots:0\n")?;
    let etc = Path::new("/etc/resolv.conf");
    if etc.exists() {
        mount(Some(&resolv), "/etc/resolv.conf", None, libc::MS_BIND | libc::MS_RDONLY, None)?;
    }

    // 8) aguarda o relay escutar (fail-closed se não subir)
    let mut relay_ready = false;
    for _ in 0..40 {
        if TcpStream::connect(SANDBOX_SOCKS).is_ok() {
            relay_ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if !relay_ready {
        return Err(GhostError::Other("relay SOCKS5 do sandbox não iniciou em 2s".into()));
    }

    // 9) exec do app NUM FILHO: mount ns própria (host escondido), Landlock e env allowlist.
    let app_pid = unsafe { libc::fork() };
    if app_pid < 0 {
        return Err(GhostError::Io(std::io::Error::last_os_error()));
    }
    if app_pid == 0 {
        unsafe {
            libc::close(life[1]);
            libc::close(parent_life);
        }
        let run_dir = tmp.join("run");
        match conceal_host(&opts, tmp, &run_dir, Path::new(&home), socks_sock, outer_uid) {
            Ok(()) => {}
            Err(e) => {
                eprintln!("[sandbox] esconder host: {e}");
                unsafe { libc::_exit(125) };
            }
        }
        let env = build_env(&home, &tmp.join("tmp").display().to_string(), hostname, &run_dir, opts.no_gui);
        let cmd: Vec<String> = if let Some(bk) = opts.browser {
            match build_browser_cmd(bk, Path::new(&home), opts.ublock, &opts.cmd) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("[sandbox] navegador: {e}");
                    unsafe { libc::_exit(125) };
                }
            }
        } else {
            opts.cmd.clone()
        };
        if env_flag_enabled("GHOST_SANDBOX_NO_LANDLOCK") {
            eprintln!("[sandbox] landlock DESLIGADO por env (só diagnóstico)");
        } else {
            match apply_landlock(Path::new(&home), &tmp.join("tmp"), &run_dir, opts.no_gui) {
                Ok(abi) if abi > 0 => eprintln!("[sandbox] landlock ABI {abi} ativo"),
                Ok(_) => {}
                Err(e) => {
                    eprintln!("[sandbox] ERRO fatal no landlock (fail-closed): {e}");
                    unsafe { libc::_exit(125) };
                }
            }
        }
        if env_flag_enabled("GHOST_SANDBOX_NO_SECCOMP") {
            eprintln!("[sandbox] seccomp-bpf DESLIGADO por env (só diagnóstico)");
        } else {
            match crate::seccomp::apply_sandbox_seccomp() {
                Ok(n) if n > 0 => eprintln!("[sandbox] seccomp-bpf ativo ({n} syscalls bloqueadas)"),
                Ok(_) => {}
                Err(e) => {
                    eprintln!("[sandbox] ERRO fatal no seccomp-bpf (fail-closed): {e}");
                    unsafe { libc::_exit(125) };
                }
            }
        }
        if let Err(e) = exec(&cmd, &env) {
            eprintln!("[sandbox] {e}");
            unsafe { libc::_exit(127) };
        }
    }
    // espera o app, vigiando o pipe de vida do pai (EOF = pai morreu → derruba o ns)
    let mut status = 0;
    loop {
        let r = waitpid_retry(app_pid, &mut status, libc::WNOHANG);
        if r == app_pid || r < 0 {
            break;
        }
        let mut pfd = libc::pollfd { fd: parent_life, events: 0, revents: 0 };
        let n = unsafe { libc::poll(&mut pfd, 1, 200) };
        if n > 0 && (pfd.revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
            unsafe { libc::kill(relay_pid, libc::SIGKILL) };
            let _ = waitpid_retry(app_pid, &mut status, 0);
            break;
        }
    }
    unsafe { libc::close(life[1]) };
    let es = std::process::ExitStatus::from_raw(status);
    Ok(match es.signal() {
        Some(sig) => 128 + sig as i32,
        None => es.code().unwrap_or(1),
    })
}

fn map_ids(uid: u32, gid: u32) -> Result<()> {
    // mapeia o usuário de fora → root DENTRO do userns (como `unshare -r`):
    // só assim as capabilities sobrevivem ao execve (senão o kernel as descarta
    // para uid não-root). Root do userns = seu usuário no host, sem poder extra.
    std::fs::write("/proc/self/setgroups", "deny").map_err(GhostError::Io)?;
    std::fs::write("/proc/self/uid_map", format!("0 {uid} 1\n")).map_err(|e| GhostError::Other(format!("uid_map: {e}")))?;
    std::fs::write("/proc/self/gid_map", format!("0 {gid} 1\n")).map_err(|e| GhostError::Other(format!("gid_map: {e}")))?;
    Ok(())
}

fn mount(src: Option<&Path>, dst: &str, fstype: Option<&str>, flags: libc::c_ulong, data: Option<&str>) -> Result<()> {
    let s = src.map(|p| CString::new(p.to_string_lossy().as_bytes()).map_err(|_| GhostError::Config("caminho inválido".into()))).transpose()?;
    let d = CString::new(dst).map_err(|_| GhostError::Config("caminho inválido".into()))?;
    let f = fstype.map(|x| CString::new(x).unwrap());
    let dat = data.map(|x| CString::new(x).unwrap());
    let rc = unsafe {
        libc::mount(
            s.as_ref().map(|c| c.as_ptr()).unwrap_or(std::ptr::null()),
            d.as_ptr(),
            f.as_ref().map(|c| c.as_ptr()).unwrap_or(std::ptr::null()),
            flags,
            dat.as_ref().map(|c| c.as_ptr()).unwrap_or(std::ptr::null()) as *const libc::c_void,
        )
    };
    if rc != 0 {
        return Err(GhostError::Other(format!("mount '{dst}' falhou: {}", std::io::Error::last_os_error())));
    }
    Ok(())
}

fn mount_str(src: &str, dst: PathBuf, fstype: &str, flags: libc::c_ulong, data: Option<&str>) -> Result<PathBuf> {
    let s = CString::new(src).unwrap();
    let d = CString::new(dst.to_string_lossy().as_bytes()).map_err(|_| GhostError::Config("caminho inválido".into()))?;
    let f = CString::new(fstype).unwrap();
    let dat = data.map(|x| CString::new(x).unwrap());
    let rc = unsafe {
        libc::mount(
            s.as_ptr(),
            d.as_ptr(),
            f.as_ptr(),
            flags,
            dat.as_ref().map(|c| c.as_ptr()).unwrap_or(std::ptr::null()) as *const libc::c_void,
        )
    };
    if rc != 0 {
        return Err(GhostError::Other(format!("mount em {} falhou: {}", dst.display(), std::io::Error::last_os_error())));
    }
    Ok(dst)
}

/// Ambiente por ALLOWLIST — nada do host além do necessário vaza pra dentro.
/// XDG_RUNTIME_DIR aponta pra um diretório do sandbox com SÓ os sockets que
/// bind-mountamos (X11, wayland, pulse) — dbus e o resto ficam inacessíveis.
fn build_env(home: &str, tmp: &str, hostname: &str, run_dir: &Path, no_gui: bool) -> Vec<CString> {
    let keep = ["SHELL", "TERM"];
    let mut env: Vec<(String, String)> = std::env::vars().filter(|(k, _)| keep.contains(&k.as_str())).collect();
    // PATH sem caminhos do HOME real (evita vazar username do host)
    let real_home = std::env::var("HOME").unwrap_or_default();
    let clean_path = std::env::var("PATH")
        .unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into())
        .split(':')
        .filter(|p| !p.is_empty() && (real_home.is_empty() || !p.starts_with(&real_home)))
        .collect::<Vec<_>>()
        .join(":");
    env.push((
        "PATH".to_string(),
        if clean_path.is_empty() { "/usr/local/bin:/usr/bin:/bin".into() } else { clean_path },
    ));
    env.push(("USER".to_string(), "user".to_string()));
    env.push(("LOGNAME".to_string(), "user".to_string()));
    if !no_gui {
        for k in ["DISPLAY", "WAYLAND_DISPLAY"] {
            if let Ok(v) = std::env::var(k) {
                if !v.is_empty() && !v.contains('/') && !v.contains("..") {
                    env.push((k.to_string(), v));
                }
            }
        }
        env.push(("XAUTHORITY".to_string(), format!("{home}/.Xauthority")));
    }
    let overrides = [
        ("HOME", home.to_string()),
        ("TMPDIR", tmp.to_string()),
        ("TMP", tmp.to_string()),
        ("TEMP", tmp.to_string()),
        ("XDG_RUNTIME_DIR", run_dir.display().to_string()),
        ("TZ", "UTC".to_string()),
        ("LANG", "C.UTF-8".to_string()),
        ("LC_ALL", "C.UTF-8".to_string()),
        ("HOSTNAME", hostname.to_string()),
        ("http_proxy", format!("socks5h://{SANDBOX_SOCKS}")),
        ("https_proxy", format!("socks5h://{SANDBOX_SOCKS}")),
        ("all_proxy", format!("socks5h://{SANDBOX_SOCKS}")),
        ("HTTP_PROXY", format!("socks5h://{SANDBOX_SOCKS}")),
        ("HTTPS_PROXY", format!("socks5h://{SANDBOX_SOCKS}")),
        ("ALL_PROXY", format!("socks5h://{SANDBOX_SOCKS}")),
        ("no_proxy", String::new()),
        ("NO_PROXY", String::new()),
    ];
    for (k, v) in overrides {
        env.retain(|(k2, _)| k2 != k);
        env.push((k.to_string(), v));
    }
    env.iter().filter_map(|(k, v)| CString::new(format!("{k}={v}")).ok()).collect()
}

/// Constrói a linha de comando + perfil efêmero endurecido para Firefox, LibreWolf,
/// Chromium ou Brave dentro do sandbox, com suporte opcional a uBlock Origin do sistema.
fn build_browser_cmd(
    bk: BrowserKind,
    home: &Path,
    ublock: bool,
    extra_args: &[String],
) -> Result<Vec<String>> {
    let bin = bk
        .resolve_bin()
        .ok_or_else(|| GhostError::Config(format!("binário do navegador {:?} não encontrado", bk)))?;

    if bk.is_gecko() {
        let profile = home.join("ff-prof");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&profile)
            .map_err(GhostError::Io)?;
        std::fs::write(profile.join("user.js"), firefox_prefs()).map_err(GhostError::Io)?;
        if ublock {
            if let Some(src) = find_system_ublock_xpi() {
                let ext_dir = profile.join("extensions");
                let _ = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&ext_dir);
                if src.is_file() {
                    let _ = std::fs::copy(&src, ext_dir.join("uBlock0@raymondhill.net.xpi"));
                    eprintln!("[browser] uBlock Origin carregado no perfil efêmero");
                }
            }
        }
        let mut c = vec![
            bin.to_string(),
            "--no-remote".to_string(),
            "--profile".to_string(),
            profile.display().to_string(),
        ];
        c.extend(extra_args.iter().cloned());
        Ok(c)
    } else {
        // Chromium / Brave: perfil efêmero + SOCKS5 remoto + bloqueio de DNS leak e WebRTC UDP
        let profile = home.join("chr-prof");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&profile)
            .map_err(GhostError::Io)?;
        let mut c = vec![
            bin.to_string(),
            format!("--user-data-dir={}", profile.display()),
            format!("--proxy-server=socks5://{SANDBOX_SOCKS}"),
            "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".to_string(),
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string(),
            "--disable-sync".to_string(),
            "--no-first-run".to_string(),
            "--no-default-browser-check".to_string(),
            "--disable-background-networking".to_string(),
            "--disable-component-update".to_string(),
            "--incognito".to_string(),
        ];
        if ublock {
            if let Some(src) = find_system_ublock_xpi() {
                if src.is_dir() {
                    c.push(format!("--load-extension={}", src.display()));
                    eprintln!("[browser] uBlock Origin carregado no perfil efêmero");
                }
            }
        }
        c.extend(extra_args.iter().cloned());
        Ok(c)
    }
}

/// Prefs do perfil efêmero do Firefox: proxy SOCKS5 do sandbox com DNS remoto
/// (o Firefox ignora http_proxy do ambiente), WebRTC desligado, anti-fingerprint,
/// sem telemetria/atualização/senhas. Mesmo túnel que o resto do sandbox.
pub fn firefox_prefs() -> String {
    let port = SANDBOX_SOCKS.split(':').nth(1).unwrap_or("9050");
    let prefs: &[(&str, String)] = &[
        ("network.proxy.type", "1".into()),
        ("network.proxy.socks", "\"127.0.0.1\"".into()),
        ("network.proxy.socks_port", port.into()),
        ("network.proxy.socks_version", "5".into()),
        ("network.proxy.socks_remote_dns", "true".into()),
        ("network.proxy.no_proxies_on", "\"\"".into()),
        ("network.dns.disableIPv6", "true".into()),
        ("network.dns.blockDotOnion", "false".into()),
        // Desliga DoH (evita vazamento/fingerprint para Cloudflare/NextDNS na 443)
        ("network.trr.mode", "5".into()),
        // HTTPS-Only combina com --tls-only do sandbox
        ("dom.security.https_only_mode", "true".into()),
        ("network.dns.disablePrefetch", "true".into()),
        ("network.prefetch-next", "false".into()),
        ("network.http.speculative-parallel-limit", "0".into()),
        ("network.captive-portal-service.enabled", "false".into()),
        ("network.connectivity-service.enabled", "false".into()),
        ("geo.enabled", "false".into()),
        ("media.peerconnection.enabled", "false".into()),
        ("media.peerconnection.ice.default_address_only", "true".into()),
        ("media.navigator.enabled", "false".into()),
        ("privacy.resistFingerprinting", "true".into()),
        ("privacy.resistFingerprinting.letterboxing", "true".into()),
        ("webgl.disabled", "true".into()),
        ("network.http.referer.trimmingPolicy", "2".into()),
        ("network.http.referer.XOriginPolicy", "2".into()),
        ("network.cookie.cookieBehavior", "5".into()),
        ("browser.cache.disk.enable", "false".into()),
        ("browser.formfill.enable", "false".into()),
        ("signon.rememberSignons", "false".into()),
        ("browser.sessionstore.resume_from_crash", "false".into()),
        ("toolkit.telemetry.enabled", "false".into()),
        ("toolkit.telemetry.unified", "false".into()),
        ("datareporting.healthreport.uploadEnabled", "false".into()),
        ("browser.safebrowsing.malware.enabled", "false".into()),
        ("browser.safebrowsing.phishing.enabled", "false".into()),
        ("browser.shell.checkDefaultBrowser", "false".into()),
        ("browser.startup.homepage_override.mstone", "\"ignore\"".into()),
        ("browser.aboutwelcome.enabled", "false".into()),
        ("browser.newtabpage.enabled", "false".into()),
        ("browser.tabs.warnOnClose", "false".into()),
        ("privacy.trackingprotection.enabled", "true".into()),
    ];
    let mut p = String::from("// gerado por ghost — perfil efêmero\n");
    for (k, v) in prefs {
        p.push_str(&format!("user_pref(\"{k}\", {v});\n"));
    }
    p
}

#[cfg(test)]
mod firefox_tests {
    #[test]
    fn prefs_point_to_sandbox_proxy_and_disable_webrtc() {
        let p = super::firefox_prefs();
        assert!(p.contains("user_pref(\"network.proxy.socks\", \"127.0.0.1\");"));
        assert!(p.contains(&format!("user_pref(\"network.proxy.socks_port\", {});", super::SANDBOX_SOCKS.split(':').nth(1).unwrap())));
        assert!(p.contains("user_pref(\"network.proxy.socks_remote_dns\", true);"));
        assert!(p.contains("user_pref(\"media.peerconnection.enabled\", false);"));
        assert!(p.contains("user_pref(\"privacy.resistFingerprinting\", true);"));
        for line in p.lines().skip(1) {
            assert!(line.starts_with("user_pref(") && line.ends_with(");"), "linha malformada: {line}");
        }
    }
}

// ------------------------------------------------ esconder o host ------

/// Caminhos do host que o app NÃO deve ver (estado do tor, credenciais).
fn hidden_dirs(keep_home: bool, socks_sock: &Path) -> Vec<PathBuf> {
    let mut v = vec![
        PathBuf::from("/var/lib/ghost"),
        PathBuf::from("/var/lib/tor"),
        PathBuf::from("/run/ghost"),
        PathBuf::from("/run/systemd/resolve"),
    ];
    if let Some(parent) = socks_sock.parent() {
        let p = parent.to_path_buf();
        if !v.contains(&p) {
            v.push(p);
        }
    }
    if keep_home {
        if let Some(h) = std::env::var("HOME").ok().filter(|h| !h.is_empty()) {
            v.push(PathBuf::from(h).join(".local/share/ghost"));
        }
    } else {
        v.push(PathBuf::from("/home"));
        v.push(PathBuf::from("/root"));
    }
    v
}

/// Arquivos que recebem conteúdo neutro no lugar do real (fingerprint do host).
const NEUTRAL_FILES: [&str; 4] = [
    "/etc/machine-id",
    "/var/lib/dbus/machine-id",
    "/etc/hostname",
    "/etc/hosts",
];

fn random_machine_id() -> String {
    use rand::Rng;
    let b: [u8; 16] = rand::thread_rng().gen();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// No filho do app: nova mount ns (o relay continua vendo o tor), /proc e /sys
/// frescos, diretórios sensíveis cobertos por tmpfs vazia, chdir para `home`
/// (impede bypass de /home via cwd aberto), /dev/shm privado, arquivos de
/// identidade neutros e XDG_RUNTIME_DIR só com os sockets de GUI.
fn conceal_host(
    opts: &RunOpts,
    tmp: &Path,
    run_dir: &Path,
    home: &Path,
    socks_sock: &Path,
    outer_uid: u32,
) -> Result<()> {
    unsafe {
        if libc::unshare(libc::CLONE_NEWNS) != 0 {
            return Err(GhostError::Io(std::io::Error::last_os_error()));
        }
    }
    mount(None, "/", None, libc::MS_REC | libc::MS_PRIVATE, None)?;

    // /proc do sandbox (obrigatório) e /sys (se sysfs falhar em userns systemd, cobre com tmpfs vazio)
    mount_str("proc", PathBuf::from("/proc"), "proc", libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV, None)?;
    if mount_str("sysfs", PathBuf::from("/sys"), "sysfs", libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV, None).is_err() {
        let _ = mount_str("tmpfs", PathBuf::from("/sys"), "tmpfs", libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV | libc::MS_RDONLY, Some("size=4k,mode=0555"));
    }

    // /dev/shm privado (não expõe memória compartilhada de apps do host)
    if Path::new("/dev/shm").exists() {
        mount_str("tmpfs", PathBuf::from("/dev/shm"), "tmpfs", libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV, Some("size=64m,mode=1777"))?;
    }

    // X11 precisa do cookie de auth, que mora no HOME real: copia ANTES de esconder
    if !opts.no_gui && !opts.keep_home {
        let xa = std::env::var("XAUTHORITY")
            .ok()
            .filter(|v| !v.is_empty())
            .or_else(|| {
                std::env::var("HOME")
                    .ok()
                    .filter(|h| !h.is_empty())
                    .map(|h| format!("{h}/.Xauthority"))
            });
        if let Some(xa_path) = xa {
            if let Ok(data) = std::fs::read(&xa_path) {
                let _ = std::fs::write(home.join(".Xauthority"), data);
            }
        }
    }

    // Oculta diretórios sensíveis (falha fechada nos obrigatórios)
    for d in hidden_dirs(opts.keep_home, socks_sock) {
        if d.exists() {
            mount_str("tmpfs", d, "tmpfs", libc::MS_NOSUID | libc::MS_NODEV, Some("size=4k,mode=000"))?;
        }
    }

    // CRÍTICO: muda o CWD para o HOME do sandbox APÓS esconder /home, para que
    // o descritor de diretório aberto antes do mount não dê acesso ao /home real.
    std::env::set_current_dir(home).map_err(|e| GhostError::IoContext {
        ctx: format!("chdir para {}", home.display()),
        source: e,
    })?;

    let neutral_dir = tmp.join("neutral");
    std::fs::create_dir_all(&neutral_dir)?;
    let machine_id = random_machine_id();
    let hn = hostname_of(opts);
    for f in NEUTRAL_FILES {
        let p = Path::new(f);
        if !p.exists() {
            continue;
        }
        let content = if f.ends_with("hostname") {
            format!("{hn}\n").into_bytes()
        } else if f.ends_with("hosts") {
            format!("127.0.0.1 localhost {hn}\n::1 localhost\n").into_bytes()
        } else {
            format!("{machine_id}\n").into_bytes()
        };
        let src = neutral_dir.join(p.file_name().unwrap_or_default());
        std::fs::write(&src, content)?;
        let _ = mount(Some(&src), f, None, libc::MS_BIND | libc::MS_RDONLY, None);
    }
    // Neutraliza /etc/localtime para UTC (apps que ignoram TZ=UTC)
    let utc = Path::new("/usr/share/zoneinfo/UTC");
    if utc.exists() && Path::new("/etc/localtime").exists() {
        let _ = mount(Some(utc), "/etc/localtime", None, libc::MS_BIND | libc::MS_RDONLY, None);
    }

    // XDG_RUNTIME_DIR do sandbox: tmpfs 0700 com somente os sockets necessários
    std::fs::create_dir_all(run_dir)?;
    mount_str("tmpfs", run_dir.to_path_buf(), "tmpfs", libc::MS_NOSUID | libc::MS_NODEV, Some("size=1m,mode=0700"))?;
    if !opts.no_gui {
        let xrd = std::env::var("XDG_RUNTIME_DIR").unwrap_or_default();
        if !xrd.is_empty() {
            if let Ok(w) = std::env::var("WAYLAND_DISPLAY") {
                if !w.is_empty() && !w.contains('/') && !w.contains("..") {
                    let src = PathBuf::from(&xrd).join(&w);
                    if src.exists() {
                        let dst = run_dir.join(&w);
                        let _ = std::fs::File::create(&dst);
                        let _ = mount(Some(&src), dst.to_str().unwrap_or(""), None, libc::MS_BIND, None);
                    }
                }
            }
            let pulse = PathBuf::from(&xrd).join("pulse");
            if pulse.exists() {
                let dst = run_dir.join("pulse");
                let _ = std::fs::create_dir_all(&dst);
                let _ = mount(Some(&pulse), dst.to_str().unwrap_or(""), None, libc::MS_BIND | libc::MS_RDONLY, None);
            }
        }
        let x11 = PathBuf::from("/tmp/.X11-unix");
        if x11.exists() {
            let dst = run_dir.join(".X11-unix");
            let _ = std::fs::create_dir_all(&dst);
            let _ = mount(Some(&x11), dst.to_str().unwrap_or(""), None, libc::MS_BIND | libc::MS_RDONLY, None);
        }
    } else {
        for d in ["/tmp/.X11-unix", "/tmp/.ICE-unix", "/tmp/.XIM-unix", "/tmp/.font-unix"] {
            let d = PathBuf::from(d);
            if d.exists() {
                let _ = mount_str("tmpfs", d, "tmpfs", libc::MS_NOSUID | libc::MS_NODEV, Some("size=4k,mode=000"));
            }
        }
    }
    // Oculta sockets do host (dbus, wayland/pulse originais, gvfs, dconf) — falha fechada
    for d in [format!("/run/user/{outer_uid}"), "/run/dbus".to_string()] {
        let d = PathBuf::from(d);
        if d.exists() {
            mount_str("tmpfs", d, "tmpfs", libc::MS_NOSUID | libc::MS_NODEV, Some("size=4k,mode=000"))?;
        }
    }
    Ok(())
}

fn hostname_of(_opts: &RunOpts) -> String {
    // UTS já foi alterado; lê do próprio namespace
    let mut buf = [0u8; 64];
    if unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) } == 0 {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        return String::from_utf8_lossy(&buf[..end]).to_string();
    }
    "localhost".to_string()
}

// ------------------------------------------------ Landlock -------------

/// Syscalls brutos — a libc crate não expõe landlock no target gnu.
mod ll {
    pub const CREATE_RULESET: libc::c_long = 444;
    pub const ADD_RULE: libc::c_long = 445;
    pub const RESTRICT_SELF: libc::c_long = 446;
    pub const VERSION: u32 = 1;
    pub const FS_EXECUTE: u64 = 1 << 0;
    pub const FS_WRITE_FILE: u64 = 1 << 1;
    pub const FS_READ_FILE: u64 = 1 << 2;
    pub const FS_READ_DIR: u64 = 1 << 3;
    pub const FS_REMOVE_DIR: u64 = 1 << 4;
    pub const FS_REMOVE_FILE: u64 = 1 << 5;
    pub const FS_MAKE_CHAR: u64 = 1 << 6;
    pub const FS_MAKE_DIR: u64 = 1 << 7;
    pub const FS_MAKE_REG: u64 = 1 << 8;
    pub const FS_MAKE_SOCK: u64 = 1 << 9;
    pub const FS_MAKE_FIFO: u64 = 1 << 10;
    pub const FS_MAKE_BLOCK: u64 = 1 << 11;
    pub const FS_MAKE_SYM: u64 = 1 << 12; // ABI 1
    pub const FS_REFER: u64 = 1 << 13; // ABI 2
    pub const FS_TRUNCATE: u64 = 1 << 14; // ABI 3
    pub const FS_IOCTL_DEV: u64 = 1 << 15; // ABI 5
    pub const FS_RESOLVE_UNIX: u64 = 1 << 16; // ABI 9 (quando suportado)
    pub const SCOPE_ABSTRACT: u64 = 1 << 0; // ABI 6
    pub const SCOPE_SIGNAL: u64 = 1 << 1; // ABI 6
    pub const RULE_PATH_BENEATH: u32 = 1;
}

#[repr(C)]
struct RulesetAttr {
    fs: u64,
    net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneath {
    allowed: u64,
    parent_fd: i32,
}

/// Aplica Landlock ao processo atual (antes do exec). Best-effort por ABI:
/// leitura do sistema, escrita SÓ no HOME/TMP/run do sandbox, sockets unix
/// SÓ no run_dir (tor fica inalcançável mesmo lendo o caminho), e dispositivos
/// essenciais (/dev/null, urandom, GPU). Devolve a ABI usada (0 = sem landlock).
fn apply_landlock(home: &Path, tmp: &Path, run_dir: &Path, no_gui: bool) -> Result<i32> {
    let abi = unsafe { libc::syscall(ll::CREATE_RULESET, std::ptr::null::<libc::c_void>(), 0usize, ll::VERSION) };
    if abi < 1 {
        return Ok(0);
    }
    let abi = abi as u32;
    let mut fs = ll::FS_EXECUTE | ll::FS_WRITE_FILE | ll::FS_READ_FILE | ll::FS_READ_DIR | ll::FS_REMOVE_DIR
        | ll::FS_REMOVE_FILE | ll::FS_MAKE_CHAR | ll::FS_MAKE_DIR | ll::FS_MAKE_REG | ll::FS_MAKE_SOCK
        | ll::FS_MAKE_FIFO | ll::FS_MAKE_BLOCK | ll::FS_MAKE_SYM;
    if abi >= 2 {
        fs |= ll::FS_REFER;
    }
    if abi >= 3 {
        fs |= ll::FS_TRUNCATE;
    }
    if abi >= 5 {
        fs |= ll::FS_IOCTL_DEV;
    }
    if abi >= 9 {
        fs |= ll::FS_RESOLVE_UNIX;
    }
    let mut scoped = 0;
    if abi >= 6 {
        scoped |= ll::SCOPE_SIGNAL;
        if no_gui {
            scoped |= ll::SCOPE_ABSTRACT; // X11 usa sockets abstratos; sem GUI, fecha
        }
    }
    let attr = RulesetAttr { fs, net: 0, scoped };
    let rs = unsafe { libc::syscall(ll::CREATE_RULESET, &attr as *const RulesetAttr as *const libc::c_void, std::mem::size_of::<RulesetAttr>(), 0u32) };
    if rs < 0 {
        return Err(GhostError::Other(format!("landlock_create_ruleset: {}", std::io::Error::last_os_error())));
    }
    let rs = rs as i32;
    let ro = (ll::FS_EXECUTE | ll::FS_READ_FILE | ll::FS_READ_DIR) & fs;
    let rw = fs & !(ll::FS_RESOLVE_UNIX);
    let add = |access: u64, path: &Path| -> Result<()> {
        let allowed = access & fs;
        if allowed == 0 {
            return Ok(());
        }
        let c = CString::new(path.to_string_lossy().as_bytes()).map_err(|_| GhostError::Config("caminho inválido".into()))?;
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            return Ok(()); // caminho não existe: sem regra (fica negado)
        }
        let rule = PathBeneath { allowed, parent_fd: fd };
        let r = unsafe { libc::syscall(ll::ADD_RULE, rs, ll::RULE_PATH_BENEATH, &rule as *const PathBeneath as *const libc::c_void, 0u32) };
        unsafe { libc::close(fd) };
        if r < 0 {
            return Err(GhostError::Other(format!("landlock_add_rule({}): {}", path.display(), std::io::Error::last_os_error())));
        }
        Ok(())
    };
    add(ro, Path::new("/"))?;
    add(rw, home)?;
    add(rw, tmp)?;
    add(rw, run_dir)?;
    if abi >= 9 {
        add(ll::FS_RESOLVE_UNIX, run_dir)?;
    }
    // arquivos-dispositivo: só direitos de arquivo (bits de diretório → EINVAL)
    let rw_file = ll::FS_READ_FILE | ll::FS_WRITE_FILE | ll::FS_IOCTL_DEV;
    for dev in ["/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty"] {
        add(rw_file, Path::new(dev))?;
    }
    for dev_dir in ["/dev/pts", "/dev/shm"] {
        add(rw, Path::new(dev_dir))?;
    }
    add(ro | ll::FS_WRITE_FILE | ll::FS_IOCTL_DEV, Path::new("/dev/dri"))?;
    add(ro | ll::FS_WRITE_FILE, Path::new("/proc"))?;
    add(ro | ll::FS_WRITE_FILE, Path::new("/sys"))?;
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            libc::close(rs);
            return Err(GhostError::Other(format!("PR_SET_NO_NEW_PRIVS: {}", std::io::Error::last_os_error())));
        }
        // flags deve ser 0 (1 << 0 é inválido em ABI 1-6 e muta logs em ABI 7+)
        let r = libc::syscall(ll::RESTRICT_SELF, rs, 0u32);
        libc::close(rs);
        if r < 0 {
            return Err(GhostError::Other(format!("landlock_restrict_self: {}", std::io::Error::last_os_error())));
        }
    }
    Ok(abi as i32)
}

fn exec(cmd: &[String], env: &[CString]) -> Result<()> {
    let prog = CString::new(cmd[0].as_str()).map_err(|_| GhostError::Config("comando com NUL".into()))?;
    let mut argv: Vec<CString> = Vec::with_capacity(cmd.len());
    for a in cmd {
        argv.push(CString::new(a.as_str()).map_err(|_| GhostError::Config("argumento com NUL".into()))?);
    }
    let mut av: Vec<*mut libc::c_char> = argv.iter().map(|c| c.as_ptr() as *mut _).collect();
    av.push(std::ptr::null_mut());
    let mut ep: Vec<*mut libc::c_char> = env.iter().map(|c| c.as_ptr() as *mut _).collect();
    ep.push(std::ptr::null_mut());
    // execvpe: PATH do ambiente passado (não do host) + allowlist de env
    unsafe {
        libc::execvpe(prog.as_ptr(), av.as_ptr() as *const *const libc::c_char, ep.as_ptr() as *const *const libc::c_char);
    }
    Err(GhostError::Other(format!(
        "exec '{}' falhou: {}",
        cmd[0],
        std::io::Error::last_os_error()
    )))
}

/// Portas cujo tráfego é TLS de ponta a ponta (permitidas em --tls-only).
const TLS_PORTS: [u16; 7] = [443, 8443, 993, 995, 465, 853, 990];

/// Faixa virtual IPv4 que o tor mapeia .onion (`VirtualAddrNetworkIPv4 127.192.0.0/10`).
fn is_onion_virtual(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 127 && (o[1] & 0xc0) == 0xc0
}

/// Faixa virtual IPv6 do automap do tor: fe80::/10 (bytes iniciais 0xfe, 0x80..=0xbf).
fn is_onion_virtual_v6(ip: std::net::Ipv6Addr) -> bool {
    let s = ip.segments();
    (s[0] & 0xffc0) == 0xfe80
}

fn is_onion_host(host: &str) -> bool {
    let norm = host.trim_end_matches('.').to_ascii_lowercase();
    if norm.ends_with(".onion") {
        return true;
    }
    if let Ok(ip) = norm.parse::<Ipv4Addr>() {
        if is_onion_virtual(ip) {
            return true;
        }
    }
    if let Ok(ip6) = norm.parse::<std::net::Ipv6Addr>() {
        if is_onion_virtual_v6(ip6) {
            return true;
        }
    }
    false
}

/// Política --tls-only: CONNECT só pra portas TLS ou .onion (que já tem E2E
/// próprio do tor, mesmo na porta 80). RESOLVE (0xF0/0xF1) do tor sempre passa.
pub fn tls_policy_allows(cmd: u8, host: &str, port: u16) -> bool {
    match cmd {
        0x01 => {}
        0xF0 | 0xF1 => return true,
        _ => return false,
    }
    if is_onion_host(host) {
        return true;
    }
    TLS_PORTS.contains(&port)
}

fn read_socks5_greeting<S: Read>(s: &mut S) -> std::io::Result<Vec<u8>> {
    let mut h = [0u8; 2];
    s.read_exact(&mut h)?;
    if h[0] != 0x05 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "não é SOCKS5"));
    }
    let mut methods = vec![0u8; h[1] as usize];
    s.read_exact(&mut methods)?;
    let mut v = h.to_vec();
    v.extend_from_slice(&methods);
    Ok(v)
}

/// Lê um request SOCKS5 e devolve (cmd, host, porta, bytes crus).
fn read_socks5_request<S: Read>(s: &mut S) -> std::io::Result<(u8, String, u16, Vec<u8>)> {
    let mut h = [0u8; 4];
    s.read_exact(&mut h)?;
    if h[0] != 0x05 || h[2] != 0x00 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "cabeçalho SOCKS5 inválido"));
    }
    let mut raw = h.to_vec();
    let host = match h[3] {
        0x01 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a)?;
            raw.extend_from_slice(&a);
            Ipv4Addr::from(a).to_string()
        }
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l)?;
            let mut a = vec![0u8; l[0] as usize];
            s.read_exact(&mut a)?;
            raw.extend_from_slice(&l);
            raw.extend_from_slice(&a);
            String::from_utf8_lossy(&a).to_string()
        }
        0x04 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a)?;
            raw.extend_from_slice(&a);
            std::net::Ipv6Addr::from(a).to_string()
        }
        other => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("ATYP {other}"))),
    };
    let mut p = [0u8; 2];
    s.read_exact(&mut p)?;
    raw.extend_from_slice(&p);
    Ok((h[1], host, u16::from_be_bytes(p), raw))
}

/// Lê a resposta SOCKS5 do tor e devolve os bytes crus pra repassar ao app.
fn read_socks5_reply_bytes<S: Read>(s: &mut S) -> std::io::Result<Vec<u8>> {
    let mut h = [0u8; 4];
    s.read_exact(&mut h)?;
    let mut raw = h.to_vec();
    let n = match h[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l)?;
            raw.push(l[0]);
            l[0] as usize
        }
        _ => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "ATYP resposta")),
    };
    let mut rest = vec![0u8; n + 2];
    s.read_exact(&mut rest)?;
    raw.extend_from_slice(&rest);
    Ok(raw)
}

fn socks5_rule_error() -> Vec<u8> {
    vec![0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0] // "not allowed by ruleset"
}

fn pipe_tcp_unix(mut client: TcpStream, mut upstream: UnixStream) -> std::io::Result<()> {
    let mut cu = client.try_clone()?;
    let mut uu = upstream.try_clone()?;
    let a = thread::spawn(move || {
        let _ = std::io::copy(&mut client, &mut uu);
        let _ = uu.shutdown(Shutdown::Write);
    });
    let b = thread::spawn(move || {
        let _ = std::io::copy(&mut upstream, &mut cu);
        let _ = cu.shutdown(Shutdown::Write);
    });
    let _ = a.join();
    let _ = b.join();
    Ok(())
}

fn pipe_unix_tcp(mut client: UnixStream, mut upstream: TcpStream) -> std::io::Result<()> {
    let mut cu = client.try_clone()?;
    let mut uu = upstream.try_clone()?;
    let a = thread::spawn(move || {
        let _ = std::io::copy(&mut client, &mut uu);
        let _ = uu.shutdown(Shutdown::Write);
    });
    let b = thread::spawn(move || {
        let _ = std::io::copy(&mut upstream, &mut cu);
        let _ = cu.shutdown(Shutdown::Write);
    });
    let _ = a.join();
    let _ = b.join();
    Ok(())
}

/// Verifica se os 3 primeiros bytes são um TLS Handshake record (`0x16 0x03 0x00..=0x04`).
fn looks_like_tls_hello(b: &[u8; 3]) -> bool {
    b[0] == 0x16 && b[1] == 0x03 && (0x00..=0x04).contains(&b[2])
}

fn socks5_ok_reply() -> [u8; 10] {
    [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
}

/// Relay SOCKS5 com:
/// 1) Isolamento automático de circuito por execução (`iso_token` via RFC 1929 `IsolateSOCKSAuth`);
/// 2) Saída limpa opcional (`Tor → exit_proxy → destino`) para clearnet (mantendo `.onion` direto no Tor);
/// 3) Política `--tls-only` (porta TLS + inspeção real de `TLS ClientHello`).
fn handle_socks5_conn(
    mut client: TcpStream,
    socks: &Path,
    tls_only: bool,
    iso_token: &str,
    exit_pool: Option<&Arc<Mutex<crate::proxy::ExitPool>>>,
    dns_filter: &crate::dns_filter::DnsFilter,
) -> std::io::Result<()> {
    let _ = client.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(15)));
    let greet = read_socks5_greeting(&mut client)?;
    let client_methods = &greet[2..];

    // Se o próprio cliente ofereceu RFC 1929 (0x02, ex.: isolamento por aba do Firefox),
    // lemos a sub-credencial dele e combinamos com `iso_token` para preservar AMBOS os isolamentos!
    let sub_key = if client_methods.contains(&0x02) {
        client.write_all(&[0x05, 0x02])?;
        let mut ver_ulen = [0u8; 2];
        client.read_exact(&mut ver_ulen)?;
        let mut uname = vec![0u8; ver_ulen[1] as usize];
        client.read_exact(&mut uname)?;
        let mut plen = [0u8; 1];
        client.read_exact(&mut plen)?;
        let mut passwd = vec![0u8; plen[0] as usize];
        client.read_exact(&mut passwd)?;
        client.write_all(&[0x01, 0x00])?;
        let mut s = format!("{}:{}", String::from_utf8_lossy(&uname), String::from_utf8_lossy(&passwd));
        s.truncate(200);
        if s.is_empty() { "app".to_string() } else { s }
    } else if client_methods.contains(&0x00) {
        client.write_all(&[0x05, 0x00])?;
        "app".to_string()
    } else {
        client.write_all(&[0x05, 0xFF])?;
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "método auth socks5 não suportado"));
    };

    let (cmd, host, port, req) = read_socks5_request(&mut client)?;
    if dns_filter.is_blocked(&host) {
        client.write_all(&socks5_rule_error())?;
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("DNS-BLOCK {host}:{port} — bloqueado pelo filtro de conteúdo"),
        ));
    }
    if tls_only && !tls_policy_allows(cmd, &host, port) {
        client.write_all(&socks5_rule_error())?;
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("BLOQUEADO {host}:{port} — só portas TLS e .onion"),
        ));
    }

    let is_onion = is_onion_host(&host);
    let mut upstream = if cmd == 0x01 && !is_onion {
        if let Some(pool_arc) = exit_pool {
            // Cadeia limpa com AUTO-FAILOVER: tenta até 3 proxies saudáveis do pool
            let max_tries = pool_arc.lock().map(|p| p.len().min(3).max(1)).unwrap_or(1);
            let mut connected: Option<UnixStream> = None;
            let mut last_err = String::new();
            for attempt in 0..max_tries {
                let picked = pool_arc.lock().ok().and_then(|mut p| p.current());
                let Some((idx, proxy)) = picked else { break };
                let mut u = UnixStream::connect(socks)?;
                let _ = u.set_read_timeout(Some(Duration::from_secs(20)));
                let _ = u.set_write_timeout(Some(Duration::from_secs(12)));
                let hop_key = if attempt == 0 {
                    sub_key.clone()
                } else {
                    format!("{sub_key}-retry{attempt}")
                };
                if let Err(e) = crate::proxy::tor_socks5_hello_isolated(&mut u, iso_token, &hop_key)
                    .and_then(|_| crate::proxy::tor_socks5_connect(&mut u, &proxy.host, proxy.port))
                    .and_then(|_| crate::proxy::proxy_connect(&proxy, &mut u, &host, port))
                {
                    last_err = format!("{}:{} ({e})", proxy.host, proxy.port);
                    if let Ok(mut p) = pool_arc.lock() {
                        if let Some(next) = p.mark_failed(idx) {
                            eprintln!(
                                "[clean-exit] {}:{} falhou → failover para {}:{}",
                                proxy.host, proxy.port, next.host, next.port
                            );
                        }
                    }
                    continue;
                }
                if let Ok(mut p) = pool_arc.lock() {
                    p.mark_ok(idx);
                }
                connected = Some(u);
                break;
            }
            let Some(u) = connected else {
                let _ = client.write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    format!("saída limpa falhou p/ {host}:{port} após {max_tries} tentativa(s): {last_err}"),
                ));
            };
            client.write_all(&socks5_ok_reply())?;
            u
        } else {
            let mut u = UnixStream::connect(socks)?;
            let _ = u.set_read_timeout(Some(Duration::from_secs(30)));
            let _ = u.set_write_timeout(Some(Duration::from_secs(15)));
            crate::proxy::tor_socks5_hello_isolated(&mut u, iso_token, &sub_key)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
            u.write_all(&req)?;
            let rep = read_socks5_reply_bytes(&mut u)?;
            client.write_all(&rep)?;
            if rep[1] != 0x00 {
                return Ok(());
            }
            u
        }
    } else {
        // .onion ou RESOLVE (0xF0/0xF1): direto pelo Tor
        let mut u = UnixStream::connect(socks)?;
        let _ = u.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = u.set_write_timeout(Some(Duration::from_secs(15)));
        crate::proxy::tor_socks5_hello_isolated(&mut u, iso_token, &sub_key)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
        u.write_all(&req)?;
        let rep = read_socks5_reply_bytes(&mut u)?;
        client.write_all(&rep)?;
        if rep[1] != 0x00 {
            return Ok(());
        }
        u
    };

    // Em CONNECT para clearnet (não-.onion) com tls_only, exige TLS ClientHello real
    if tls_only && cmd == 0x01 && !is_onion {
        let mut first = [0u8; 3];
        client.read_exact(&mut first)?;
        if !looks_like_tls_hello(&first) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("BLOQUEADO {host}:{port} — payload inicial não é TLS ClientHello"),
            ));
        }
        upstream.write_all(&first)?;
    }

    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = upstream.set_read_timeout(None);
    let _ = upstream.set_write_timeout(None);
    pipe_tcp_unix(client, upstream)
}

const MAX_RELAY_CONNS: usize = 128;

/// Relay que vive DENTRO da netns: é a única "porta" para o tor.
fn relay(
    socks_sock: &Path,
    tls_only: bool,
    iso_token: &str,
    exit_proxies: Vec<crate::chain::Proxy>,
    dns_filter: crate::dns_filter::DnsFilter,
) {
    let socks = Arc::new(socks_sock.to_path_buf());
    let socks_tcp = socks.clone();
    let iso = Arc::new(iso_token.to_string());
    let iso_tcp = iso.clone();
    let dns_filter = Arc::new(dns_filter);
    let dns_filter_tcp = dns_filter.clone();
    let exit_pool: Option<Arc<Mutex<crate::proxy::ExitPool>>> = if exit_proxies.is_empty() {
        None
    } else {
        Some(Arc::new(Mutex::new(crate::proxy::ExitPool::new(exit_proxies))))
    };

    // deveres de init (PID 1 do pid ns): colher órfãos sem sair em ECHILD/EINTR
    thread::spawn(|| loop {
        let mut st = 0;
        let r = unsafe { libc::waitpid(-1, &mut st, libc::WNOHANG) };
        if r <= 0 {
            thread::sleep(Duration::from_millis(100));
        }
    });

    // TCP 9050 → tor SOCKS (unix) com isolamento por execução + saída limpa opcional
    let active_tcp = Arc::new(AtomicUsize::new(0));
    let t = thread::spawn(move || {
        let listener = match TcpListener::bind(SANDBOX_SOCKS) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("[relay] bind 9050: {e}");
                return;
            }
        };
        for conn in listener.incoming() {
            let Ok(client) = conn else { continue };
            if active_tcp.load(Ordering::Relaxed) >= MAX_RELAY_CONNS {
                continue;
            }
            active_tcp.fetch_add(1, Ordering::Relaxed);
            let active = active_tcp.clone();
            let socks = socks_tcp.clone();
            let iso = iso_tcp.clone();
            let ep = exit_pool.clone();
            let df = dns_filter_tcp.clone();
            thread::spawn(move || {
                struct Guard(Arc<AtomicUsize>);
                impl Drop for Guard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::Relaxed);
                    }
                }
                let _g = Guard(active);
                if let Err(e) = handle_socks5_conn(
                    client,
                    socks.as_path(),
                    tls_only,
                    iso.as_str(),
                    ep.as_ref(),
                    df.as_ref(),
                ) {
                    if e.kind() != std::io::ErrorKind::UnexpectedEof {
                        eprintln!("[relay] {e}");
                    }
                }
            });
        }
    });

    // UDP 53 → resolução do tor (extensão SOCKS5 RESOLVE, isolada por execução)
    let udp = match UdpSocket::bind("127.0.0.1:53") {
        Ok(u) => u,
        Err(e) => {
            eprintln!("[relay] bind 53: {e}");
            let _ = t.join();
            return;
        }
    };
    let active_dns = Arc::new(AtomicUsize::new(0));
    loop {
        let mut buf = [0u8; 1500];
        let Ok((n, peer)) = udp.recv_from(&mut buf) else { continue };
        if active_dns.load(Ordering::Relaxed) >= 64 {
            continue;
        }
        let query = buf[..n].to_vec();
        let udp = match udp.try_clone() {
            Ok(u) => u,
            Err(_) => break,
        };
        let socks = socks.clone();
        let iso = iso.clone();
        let df = dns_filter.clone();
        active_dns.fetch_add(1, Ordering::Relaxed);
        let active = active_dns.clone();
        thread::spawn(move || {
            let reply = dns_answer(socks.as_path(), &query, iso.as_str(), df.as_ref())
                .unwrap_or_else(|| dns_error_response(&query, 2)); // SERVFAIL
            let _ = udp.send_to(&reply, peer);
            active.fetch_sub(1, Ordering::Relaxed);
        });
    }
    let _ = t.join();
}

/// Responde uma query DNS usando o tor (com circuito isolado pelo `iso_token`):
///  - domínios bloqueados pelo DNS Content Blocker → `NXDOMAIN` instantâneo (<1ms).
///  - A/AAAA → extensão SOCKS5 RESOLVE (CMD 0xF0): o EXIT NODE resolve; `.onion` vira IP virtual.
///  - outros tipos → DNS-over-TCP a um resolver público explícito (9.9.9.9) ATRAVÉS do tor.
fn dns_answer(
    socks_sock: &Path,
    query: &[u8],
    iso_token: &str,
    dns_filter: &crate::dns_filter::DnsFilter,
) -> Option<Vec<u8>> {
    let (qname, qtype, _qend) = parse_question(query)?;
    if dns_filter.is_blocked(&qname) {
        return crate::dns_filter::build_nxdomain_reply(query);
    }
    let mut s = UnixStream::connect(socks_sock).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(8)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(8)));
    crate::proxy::tor_socks5_hello_isolated(&mut s, iso_token, "dns").ok()?;

    if qtype == 1 || qtype == 28 {
        let hb = qname.as_bytes();
        if hb.is_empty() || hb.len() > 255 {
            return None;
        }
        let mut req = vec![0x05, 0xF0, 0x00, 0x03, hb.len() as u8];
        req.extend_from_slice(hb);
        req.extend_from_slice(&[0, 0]);
        s.write_all(&req).ok()?;
        let mut h = [0u8; 4];
        s.read_exact(&mut h).ok()?;
        if h[0] != 0x05 || h[1] != 0x00 {
            // SERVFAIL (2) em vez de NXDOMAIN para evitar cache negativo em falha transitória
            return Some(dns_error_response(query, 2));
        }
        let rtype = match h[3] {
            0x01 => 1u16,
            0x04 => 28u16,
            _ => return None,
        };
        let rlen = if h[3] == 0x01 { 4 } else { 16 };
        let mut rdata = vec![0u8; rlen + 2];
        s.read_exact(&mut rdata).ok()?;
        let rdata = rdata[..rlen].to_vec();
        if rtype != qtype {
            return Some(dns_error_response(query, 0)); // NOERROR sem answers
        }
        return Some(build_dns_response(query, qtype, &rdata));
    }

    // outros tipos: já fizemos tor_socks5_hello acima → chama tor_socks5_connect (sem 2º hello!)
    // Usa 9.9.9.9 explícito (nunca /etc/resolv.conf que aponta p/ 127.0.0.1 ou ISP).
    crate::proxy::tor_socks5_connect(&mut s, "9.9.9.9", 53).ok()?;
    s.write_all(&frame_dns(query)).ok()?;
    let mut resp = read_dns_frame(&mut s)?;
    if resp.len() > 512 && resp.len() >= 12 {
        resp.truncate(512);
        resp[2] |= 0x02; // TC (Truncated) bit
    }
    Some(resp)
}

/// Lê a pergunta DNS (QNAME como string de pontos, QTYPE, offset do fim).
fn parse_question(q: &[u8]) -> Option<(String, u16, usize)> {
    if q.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([q[4], q[5]]);
    if qd == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let l = *q.get(pos)? as usize;
        if l == 0 {
            pos += 1;
            break;
        }
        if l & 0xC0 != 0 || l > 63 {
            return None; // compressão ou label > 63 bytes inválido na pergunta
        }
        pos += 1;
        let label = String::from_utf8_lossy(q.get(pos..pos + l)?).to_string();
        labels.push(label);
        pos += l;
    }
    // Exige QTYPE (2) + QCLASS (2) completos dentro do buffer
    if pos + 4 > q.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([q[pos], q[pos + 1]]);
    Some((labels.join("."), qtype, pos + 4))
}

/// Monta uma resposta DNS com uma answer de endereço (A/AAAA).
fn build_dns_response(query: &[u8], rtype: u16, rdata: &[u8]) -> Vec<u8> {
    let Some((_, _, qend)) = parse_question(query) else { return dns_error_response(query, 1) };
    let mut out = Vec::with_capacity(qend + 16 + rdata.len());
    out.extend_from_slice(&query[..2]); // ID
    out.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1, RCODE=0
    out.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]); // QD=1 AN=1
    out.extend_from_slice(&query[12..qend]); // pergunta intacta
    out.extend_from_slice(&[0xc0, 0x0c]); // nome: ponteiro p/ pergunta
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&[0, 1]); // CLASS IN
    out.extend_from_slice(&60u32.to_be_bytes()); // TTL 60
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

fn dns_error_response(query: &[u8], rcode: u8) -> Vec<u8> {
    let end = parse_question(query).map(|(_, _, e)| e).unwrap_or_else(|| query.len().min(12));
    let mut out = query[..end].to_vec();
    if out.len() >= 12 {
        out[2] = 0x81; // QR=1 RD=1
        out[3] = 0x80 | (rcode & 0x0f); // RA=1 + RCODE
        out[6..12].fill(0); // ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    }
    out
}

fn frame_dns(q: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(q.len() + 2);
    v.extend_from_slice(&(q.len() as u16).to_be_bytes());
    v.extend_from_slice(q);
    v
}

fn read_dns_frame<S: Read>(s: &mut S) -> Option<Vec<u8>> {
    let mut lp = [0u8; 2];
    s.read_exact(&mut lp).ok()?;
    let n = u16::from_be_bytes(lp) as usize;
    let mut buf = vec![0u8; n];
    s.read_exact(&mut buf).ok()?;
    Some(buf)
}

// ------------------------------------------------ relay privilegiado ------

/// Socket pelo qual o usuário alcança o tor privilegiado (debian-tor), criado
/// pelo `sudo ghost on` na casa do usuário — o sandbox só fala com unix sockets.
pub fn priv_sock_path() -> Result<PathBuf> {
    Ok(crate::config::data_dir()?.join("priv.sock"))
}

pub fn priv_sock_connectable() -> bool {
    priv_sock_path().ok().map(|p| std::os::unix::net::UnixStream::connect(p).is_ok()).unwrap_or(false)
}

/// PID do relay privilegiado sempre em diretório root-only (`0700`).
fn priv_relay_pid() -> Result<PathBuf> {
    Ok(crate::config::priv_state_dir()?.join("priv-relay.pid"))
}

fn pid_is_priv_relay(pid: i32, sock: &str) -> bool {
    if pid <= 1 || pid == std::process::id() as i32 {
        return false;
    }
    let Ok(cmd) = std::fs::read_to_string(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    let args: Vec<&str> = cmd.split('\0').collect();
    args.iter().any(|a| *a == "_relay") && args.iter().any(|a| *a == sock)
}

/// Root: garante que o relay unix→TCP está no ar (spawna processo único desanexado).
pub fn ensure_priv_relay(cfg: &Config) -> Result<()> {
    if priv_sock_connectable() {
        return Ok(());
    }
    if cfg.tor.socks_port == 0 {
        return Err(GhostError::Config("tor.socks_port = 0 impede o relay privilegiado".into()));
    }
    let listen = priv_sock_path()?;
    if let Some(parent) = listen.parent() {
        crate::config::ensure_dir(parent)?;
    }
    let exe = std::env::current_exe().map_err(GhostError::Io)?;
    let upstream = format!("127.0.0.1:{}", cfg.tor.socks_port);
    let mut cmd = std::process::Command::new(exe);
    cmd.args(["_relay", "--listen", &listen.to_string_lossy(), "--upstream", &upstream])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            detach_stdio();
            Ok(())
        });
    }
    let child = cmd.spawn().map_err(GhostError::Io)?;
    let pid_path = priv_relay_pid()?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&pid_path)
        .map_err(GhostError::Io)?;
    write!(f, "{}", child.id()).map_err(GhostError::Io)?;

    for _ in 0..40 {
        if priv_sock_connectable() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(GhostError::Other("relay privilegiado não abriu o socket a tempo".into()))
}

/// Redireciona 0/1/2 pra /dev/null num processo que vai virar daemon.
pub fn detach_stdio() {
    unsafe {
        let path = b"/dev/null\0";
        let fd = libc::open(path.as_ptr() as *const libc::c_char, libc::O_RDWR);
        if fd >= 0 {
            for target in 0..=2 {
                libc::dup2(fd, target);
            }
            if fd > 2 {
                libc::close(fd);
            }
        }
    }
}

/// Root: encerra o relay privilegiado validando `pid > 1` e `/proc/<pid>/cmdline`.
pub fn stop_priv_relay() -> Result<()> {
    let sock_path = priv_sock_path()?;
    let sock = sock_path.to_string_lossy().to_string();
    let pid_file = priv_relay_pid()?;
    if let Ok(raw) = std::fs::read_to_string(&pid_file) {
        if let Ok(pid) = raw.trim().parse::<i32>() {
            if pid_is_priv_relay(pid, &sock) {
                unsafe { libc::kill(pid, libc::SIGTERM) };
            }
        }
    }
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            let pid = e.file_name().to_string_lossy().parse::<i32>().unwrap_or(-1);
            if pid_is_priv_relay(pid, &sock) {
                unsafe { libc::kill(pid, libc::SIGTERM) };
            }
        }
    }
    std::thread::sleep(Duration::from_millis(150));
    let _ = std::fs::remove_file(&pid_file);
    if let Ok(meta) = std::fs::symlink_metadata(&sock_path) {
        if !meta.file_type().is_symlink() {
            let _ = std::fs::remove_file(&sock_path);
        }
    }
    Ok(())
}

/// `ghost _relay`: unix socket → TCP (tor privilegiado). Restrito a loopback e
/// ao diretório de dados do ghost, com permissão 0600 do usuário (nunca 0666).
pub fn relay_listen(cfg: &Config, listen: &str, upstream: &str) -> Result<()> {
    let upstream: SocketAddr = upstream
        .parse()
        .map_err(|_| GhostError::Config("upstream inválido".into()))?;
    if !upstream.ip().is_loopback() {
        return Err(GhostError::Config("upstream do _relay deve ser loopback (127.0.0.1)".into()));
    }
    if cfg.tor.socks_port != 0 && upstream.port() != cfg.tor.socks_port {
        return Err(GhostError::Config(format!(
            "porta do upstream ({}) difere de tor.socks_port ({})",
            upstream.port(),
            cfg.tor.socks_port
        )));
    }
    let listen_path = Path::new(listen);
    let expected_sock = priv_sock_path()?;
    if listen_path != expected_sock {
        return Err(GhostError::Config(format!(
            "_relay só pode escutar em {} (recebido {})",
            expected_sock.display(),
            listen_path.display()
        )));
    }
    if let Ok(meta) = std::fs::symlink_metadata(listen_path) {
        if meta.file_type().is_symlink() {
            return Err(GhostError::Config("recusando remover symlink em _relay".into()));
        }
        let _ = std::fs::remove_file(listen_path);
    }

    let listener = std::os::unix::net::UnixListener::bind(listen_path).map_err(GhostError::Io)?;
    // 0600 pertencente ao SUDO_USER (acessível só por ele e root — nunca 0666)
    std::fs::set_permissions(listen_path, std::fs::Permissions::from_mode(0o600))
        .map_err(GhostError::Io)?;
    if let Some(su) = crate::config::sudo_user() {
        if let Ok(c) = CString::new(listen_path.as_os_str().as_encoded_bytes()) {
            unsafe {
                libc::lchown(c.as_ptr(), su.uid, su.gid);
            }
        }
    }

    // Sobe o cache DNS local + Content Blocker + filtro instantâneo de AAAA/.lan
    // + auto-bypass por domínio (`firewall.bypass_domains` → `nftables @bypass_v4`)
    // na frente do DNSPort do Tor (reduz DNS repetido de ~200ms para <0.2ms).
    if cfg.tor.dns_port > 0 {
        if let Some(cport) = crate::dns_filter::cache_port(cfg.tor.dns_port) {
            let filter = crate::dns_filter::DnsFilter::from_config(&cfg.dns);
            crate::dns_filter::spawn_transparent_dns_cache(
                cport,
                cfg.tor.dns_port,
                filter,
                cfg.firewall.bypass_domains.clone(),
            );
        }
    }

    let active = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let Ok(client) = conn else { continue };
        if active.load(Ordering::Relaxed) >= MAX_RELAY_CONNS {
            continue;
        }
        active.fetch_add(1, Ordering::Relaxed);
        let active_c = active.clone();
        thread::spawn(move || {
            struct Guard(Arc<AtomicUsize>);
            impl Drop for Guard {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::Relaxed);
                }
            }
            let _g = Guard(active_c);
            if let Ok(up) = TcpStream::connect_timeout(&upstream, Duration::from_secs(10)) {
                let _ = pipe_unix_tcp(client, up);
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_only_policy() {
        assert!(tls_policy_allows(0x01, "1.2.3.4", 443));
        assert!(tls_policy_allows(0x01, "imap.example.com", 993));
        assert!(!tls_policy_allows(0x01, "1.2.3.4", 80), "HTTP puro deve bloquear");
        assert!(!tls_policy_allows(0x01, "1.2.3.4", 22), "SSH plain deve bloquear");
        assert!(tls_policy_allows(0x01, "abc.onion", 80), ".onion tem E2E próprio");
        assert!(tls_policy_allows(0x01, "ABC.ONION.", 80), ".onion maiúsculo/FQDN");
        assert!(tls_policy_allows(0x01, "127.192.5.5", 80), "IP virtual .onion");
        assert!(tls_policy_allows(0x01, "127.200.1.2", 80), "IP virtual .onion /10");
        assert!(!tls_policy_allows(0x01, "127.0.0.1", 80), "loopback comum na porta 80 não é onion");
        assert!(tls_policy_allows(0xF0, "example.com", 0), "RESOLVE do tor passa");
        assert!(!tls_policy_allows(0x02, "1.2.3.4", 443), "BIND não passa");
    }

    #[test]
    fn parses_socks5_request_domain_and_ipv4() {
        let mut a: &[u8] = &[0x05, 0x01, 0x00, 0x03, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 0x01, 0xBB];
        let (cmd, host, port, raw) = read_socks5_request(&mut a).unwrap();
        assert_eq!((cmd, host.as_str(), port), (1, "example.com", 443));
        assert_eq!(raw.len(), 4 + 1 + 11 + 2);
        let mut b: &[u8] = &[0x05, 0x01, 0x00, 0x01, 192, 0, 2, 1, 0x00, 0x50];
        let (_, host, port, _) = read_socks5_request(&mut b).unwrap();
        assert_eq!((host.as_str(), port), ("192.0.2.1", 80));
        // versão inválida deve ser rejeitada
        let mut bad: &[u8] = &[0x04, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0, 80];
        assert!(read_socks5_request(&mut bad).is_err());
    }

    #[test]
    fn onion_virtual_range() {
        assert!(is_onion_virtual("127.192.0.1".parse().unwrap()));
        assert!(is_onion_virtual("127.193.0.1".parse().unwrap()));
        assert!(is_onion_virtual("127.255.255.254".parse().unwrap()));
        assert!(!is_onion_virtual("127.191.255.255".parse().unwrap()));
        assert!(!is_onion_virtual("127.0.0.1".parse().unwrap()));
        assert!(is_onion_virtual_v6("fe9f:13a3:863d:2e86:79fa:86ef:54e6:eaf7".parse().unwrap()));
        assert!(is_onion_virtual_v6("fe80::1".parse().unwrap()));
        assert!(!is_onion_virtual_v6("fec0::1".parse().unwrap()), "fora de fe80::/10");
        assert!(!is_onion_virtual_v6("2001:db8::1".parse().unwrap()));
        assert!(tls_policy_allows(0x01, "fe9f:13a3:863d:2e86:79fa:86ef:54e6:eaf7", 80));
    }

    #[test]
    fn truncated_dns_question_returns_none() {
        // header + label "a" + QTYPE sem QCLASS
        let trunc = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1];
        assert!(parse_question(&trunc).is_none());
    }

    #[test]
    fn tls_hello_detection() {
        assert!(looks_like_tls_hello(&[0x16, 0x03, 0x01]));
        assert!(looks_like_tls_hello(&[0x16, 0x03, 0x03]));
        assert!(!looks_like_tls_hello(b"GET"));
    }
}
