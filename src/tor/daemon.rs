//! Daemon tor dedicado do ghost — por PROFILE.
//!
//! Um profile é uma instância tor completa e independente: DataDirectory,
//! guards, circuits e sockets próprios. O profile "default" é o principal;
//! cada persona cria outro (isolamento estrutural entre identidades: guards
//! diferentes = sem correlação de circuit entre personas).
//!
//! Transportes: SOCKS/controle/DNS via UNIX sockets (0600) — nada exposto na
//! pilha de rede. O profile default também expõe SOCKS TCP 9150 para
//! proxychains e ferramentas externas.
//!
//! Modo privilegiado (sudo): a instância roda com `--User debian-tor` para que
//! o kill switch possa whitelistar exclusivamente o uid do tor.

use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::config::{self, Config};
use crate::error::{GhostError, Result};
use crate::tor::control::ControlClient;

const TOR_BIN: &str = "/usr/bin/tor";
pub const TOR_SYSTEM_USER: &str = "debian-tor";
pub const DEFAULT_PROFILE: &str = "default";

/// Verifica se o `/usr/bin/tor` instalado tem versão >= `(maj, min, patch)`.
pub fn tor_version_at_least(maj: u32, min: u32, patch: u32) -> bool {
    let Ok(out) = Command::new(TOR_BIN).arg("--version").output() else {
        return false;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    parse_tor_version(&text)
        .map(|v| v >= (maj, min, patch))
        .unwrap_or(false)
}

/// Extrai `(major, minor, patch)` de strings como `"Tor version 0.4.8.12."`.
pub fn parse_tor_version(s: &str) -> Option<(u32, u32, u32)> {
    for tok in s.split_whitespace() {
        let clean = tok.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
        let mut parts = clean.split('.');
        let (Some(a), Some(b), Some(c)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if let (Ok(a), Ok(b), Ok(c)) = (a.parse::<u32>(), b.parse::<u32>(), c.parse::<u32>()) {
            return Some((a, b, c));
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    User,
    Privileged,
}

/// Identidade tor: um diretório + um conjunto de sockets/portas.
#[derive(Debug, Clone)]
pub struct Profile {
    pub name: String,
    pub base_dir: PathBuf,
    pub privileged: bool,
    /// Portas TCP opcionais (profile default). Personas: só unix sockets.
    pub socks_port: Option<u16>,
    pub trans_port: Option<u16>,
    pub dns_port: Option<u16>,
}

impl Profile {
    /// Instância principal do usuário (sem root), respeitando portas da config.
    pub fn default_user(cfg: &Config) -> Result<Self> {
        Ok(Self {
            name: DEFAULT_PROFILE.into(),
            base_dir: config::data_dir()?.join("tor"),
            privileged: false,
            socks_port: (cfg.tor.socks_port != 0).then_some(cfg.tor.socks_port),
            trans_port: (cfg.tor.trans_port != 0).then_some(cfg.tor.trans_port),
            dns_port: (cfg.tor.dns_port != 0).then_some(cfg.tor.dns_port),
        })
    }

    /// Instância principal privilegiada (sudo), rodando como usuário do tor.
    pub fn default_privileged(cfg: &Config) -> Result<Self> {
        Ok(Self {
            name: DEFAULT_PROFILE.into(),
            base_dir: PathBuf::from("/var/lib/ghost/tor"),
            privileged: true,
            socks_port: (cfg.tor.socks_port != 0).then_some(cfg.tor.socks_port),
            trans_port: (cfg.tor.trans_port != 0).then_some(cfg.tor.trans_port),
            dns_port: (cfg.tor.dns_port != 0).then_some(cfg.tor.dns_port),
        })
    }

    /// Profile do "default" conforme o privilégio atual.
    pub fn current_default(cfg: &Config) -> Result<Self> {
        if is_root() {
            Self::default_privileged(cfg)
        } else {
            Self::default_user(cfg)
        }
    }

    /// Nova persona: nome validado, diretório próprio, sem portas TCP.
    pub fn persona(name: &str) -> Result<Self> {
        if !valid_persona_name(name) {
            return Err(GhostError::Config(format!(
                "nome de persona inválido: '{name}' (2–24 chars [a-z0-9_-], começando por letra/dígito)"
            )));
        }
        Ok(Self {
            name: name.to_string(),
            base_dir: config::data_dir()?.join("personas").join(name),
            privileged: false,
            socks_port: None,
            trans_port: None,
            dns_port: None,
        })
    }

    pub fn data_dir(&self) -> PathBuf {
        self.base_dir.join("data")
    }
    pub fn torrc_path(&self) -> PathBuf {
        self.base_dir.join("torrc")
    }
    pub fn log_path(&self) -> PathBuf {
        self.base_dir.join("tor.log")
    }
    pub fn socks_sock(&self) -> PathBuf {
        self.data_dir().join("socks.sock")
    }
    pub fn control_sock(&self) -> PathBuf {
        self.data_dir().join("control.sock")
    }
    pub fn state_path(&self) -> PathBuf {
        self.base_dir.join("state.json")
    }

    /// unix sockets têm limite de 108 bytes no endereço ( sun_path).
    fn check_socket_paths(&self) -> Result<()> {
        for p in [self.socks_sock(), self.control_sock()] {
            let len = p.to_string_lossy().len();
            if len > 100 {
                return Err(GhostError::Config(format!(
                    "caminho de socket longo demais ({} bytes): {}",
                    len,
                    p.display()
                )));
            }
        }
        Ok(())
    }

    /// Lista personas existentes (diretórios em personas/).
    pub fn list_personas() -> Vec<String> {
        let Ok(dir) = config::data_dir().map(|d| d.join("personas")) else {
            return vec![];
        };
        let Ok(rd) = fs::read_dir(&dir) else {
            return vec![];
        };
        let mut names: Vec<String> = rd
            .flatten()
            .filter(|e| e.path().is_dir())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| valid_persona_name(n))
            .collect();
        names.sort();
        names
    }
}

pub fn valid_persona_name(s: &str) -> bool {
    let ok_len = (2..=24).contains(&s.len());
    ok_len
        && s.chars().next().map(|c| c.is_ascii_lowercase() || c.is_ascii_digit()).unwrap_or(false)
        && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct State {
    pub pid: u32,
    pub mode: Mode,
    pub profile: String,
}

pub struct TorHandle {
    #[allow(dead_code)]
    pub state: State,
    #[allow(dead_code)]
    pub child: Child,
}

/// Estado persistido pelo start (permite `status/stop` de outro processo).
pub fn load_state(profile: &Profile) -> Option<State> {
    let raw = fs::read_to_string(profile.state_path()).ok()?;
    serde_json::from_str(&raw).ok()
}

/// O tor do profile está aceitando conexões SOCKS?
///
/// Autoritativo: o unix socket do profile (um arquivo de socket "morto" dá
/// ECONNREFUSED → falso). SEM fallback TCP: o usuário e o privilegiado
/// compartilham a porta 9150, então "porta aberta" não diz QUEM está rodando —
/// e um falso positivo aqui fazia `sudo ghost stop` mirar a instância errada.
pub fn is_running(profile: &Profile) -> bool {
    std::os::unix::net::UnixStream::connect(profile.socks_sock()).is_ok()
}

/// O pid é mesmo o tor deste profile? (evita matar um pid reciclado pelo SO)
fn pid_is_profile_tor(pid: u32, profile: &Profile) -> bool {
    let Ok(cmd) = fs::read_to_string(format!("/proc/{pid}/cmdline")) else { return false };
    let torrc = profile.torrc_path().to_string_lossy().to_string();
    let mut parts = cmd.split('\0');
    parts.next() == Some(TOR_BIN) && parts.any(|a| a == torrc)
}

/// Espera a porta TCP liberar (instância anterior saindo). Ok se liberou.
fn wait_port_free(port: u16) -> bool {
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    false
}

/// Lista todas as personas + default com estado de execução.
pub fn list_all(cfg: &Config) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    if let Ok(def) = Profile::current_default(cfg) {
        out.push((DEFAULT_PROFILE.to_string(), is_running(&def)));
    }
    for p in Profile::list_personas() {
        if let Ok(pr) = Profile::persona(&p) {
            out.push((p, is_running(&pr)));
        }
    }
    out
}

/// Effective UID do processo atual via syscall `geteuid(2)`.
pub fn current_uid() -> Result<u32> {
    Ok(unsafe { libc::geteuid() })
}

pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// Resolve (uid, gid, nome) do usuário de sistema do Tor (`debian-tor`, `tor`, `_tor`).
pub fn tor_user_info() -> Result<(u32, u32, &'static str)> {
    for candidate in [TOR_SYSTEM_USER, "tor", "_tor"] {
        if let Ok(c) = CString::new(candidate) {
            unsafe {
                let pw = libc::getpwnam(c.as_ptr());
                if !pw.is_null() {
                    return Ok(((*pw).pw_uid, (*pw).pw_gid, candidate));
                }
            }
        }
    }
    Err(GhostError::Other(format!(
        "usuário do tor ('{TOR_SYSTEM_USER}', 'tor' ou '_tor') não existe (apt install tor)"
    )))
}

/// uid do usuário de sistema do Tor (owner-match no iptables).
pub fn tor_uid() -> Result<u32> {
    Ok(tor_user_info()?.0)
}

/// Senha de controle (config ou env), já envolta em Zeroizing.
fn control_password(cfg: &Config) -> Option<Zeroizing<String>> {
    cfg.tor
        .control_password
        .as_deref()
        .map(|p| Zeroizing::new(p.to_string()))
        .or_else(|| std::env::var("GHOST_TOR_CONTROL_PASSWORD").ok().map(Zeroizing::new))
        .filter(|p| !p.is_empty())
}

/// Conecta ao control do profile pelo unix socket (fallback TCP só no default).
pub fn connect_control(cfg: &Config, profile: &Profile) -> Result<ControlClient> {
    let pwd = control_password(cfg);
    let pwd = pwd.as_deref().map(|z| z.as_str());

    let sock = profile.control_sock();
    if sock.exists() {
        if let Ok(mut cc) = ControlClient::connect_unix(&sock) {
            cc.authenticate(pwd)?;
            return Ok(cc);
        }
    }
    // instâncias antigas (pré-unix-socket) do default: TCP
    if profile.name == DEFAULT_PROFILE {
        if let Ok(mut cc) = ControlClient::connect(&format!("127.0.0.1:{}", cfg.tor.control_port)) {
            cc.authenticate(pwd)?;
            return Ok(cc);
        }
    }
    Err(GhostError::Tor(format!(
        "sem acesso ao control do profile '{}' (unix socket {} ausente ou sem auth{})",
        profile.name,
        sock.display(),
        if profile.privileged { " — rode com sudo" } else { "" }
    )))
}

fn torrc_path_arg(p: &Path) -> Result<String> {
    let s = p.to_str().ok_or_else(|| {
        GhostError::Config(format!("caminho não-UTF8 no torrc: {}", p.display()))
    })?;
    if s.contains(['\n', '\r', '\0']) {
        return Err(GhostError::Config(format!(
            "caminho inválido no torrc (contém caractere de controle): {s:?}"
        )));
    }
    if s.contains([' ', '\t', '"', '\\']) {
        let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
        Ok(format!("\"{escaped}\""))
    } else {
        Ok(s.to_string())
    }
}

/// Monta o torrc endurecido do profile (inclui bridges da config).
pub fn build_torrc(cfg: &Config, p: &Profile) -> Result<String> {
    let mut s = String::from("# gerado por ghost — não edite (sobrescrito a cada start)\n");
    s.push_str(&format!("DataDirectory {}\n", torrc_path_arg(&p.data_dir())?));

    // SOCKS: unix (sandbox/relays) + TCP opcional (proxychains). Isolamento forte por destino/cliente/auth.
    let iso = if cfg.tor.isolate_dest {
        " IsolateDestAddr IsolateDestPort IsolateClientAddr IsolateSOCKSAuth"
    } else {
        ""
    };
    let socks_unix = format!("unix:{}", p.socks_sock().display());
    if socks_unix.contains(['\n', '\r', '\0']) {
        return Err(GhostError::Config("caminho de socks_sock inválido".into()));
    }
    if socks_unix.contains([' ', '\t', '"', '\\']) {
        let escaped = socks_unix.replace('\\', "\\\\").replace('"', "\\\"");
        s.push_str(&format!("SocksPort \"{escaped}\"{iso}\n"));
    } else {
        s.push_str(&format!("SocksPort {socks_unix}{iso}\n"));
    }
    if let Some(sp) = p.socks_port {
        s.push_str(&format!("SocksPort 127.0.0.1:{sp}{iso}\n"));
    }
    let ctrl_unix = format!("unix:{}", p.control_sock().display());
    if ctrl_unix.contains(['\n', '\r', '\0']) {
        return Err(GhostError::Config("caminho de control_sock inválido".into()));
    }
    if ctrl_unix.contains([' ', '\t', '"', '\\']) {
        let escaped = ctrl_unix.replace('\\', "\\\\").replace('"', "\\\"");
        s.push_str(&format!("ControlPort \"{escaped}\"\n"));
    } else {
        s.push_str(&format!("ControlPort {ctrl_unix}\n"));
    }
    // DNSPort NÃO suporta unix socket no tor (verificado): o sandbox resolve
    // via extensão SOCKS5 RESOLVE (0xF0) do tor — resolução no exit node.
    if let Some(t) = p.trans_port {
        s.push_str(&format!("TransPort 127.0.0.1:{t}\n"));
    }
    if let Some(d) = p.dns_port {
        s.push_str(&format!("DNSPort 127.0.0.1:{d}\n"));
    }

    s.push_str("CookieAuthentication 1\n");
    s.push_str("ClientOnly 1\n");
    s.push_str("SafeLogging 1\n");
    s.push_str("AutomapHostsOnResolve 1\n");
    s.push_str("UseEntryGuards 1\n");
    // Padrão oficial moderno do Tor (Proposal 271): 1 guard de alta banda evita
    // misturar guards lentos e reduz exposição a guards maliciosos.
    s.push_str("NumEntryGuards 1\n");
    // Otimizações de velocidade sem trade-off de anonimato:
    // - OptimisticData 1: economiza 1 RTT (-200..500ms) em cada nova conexão HTTPS;
    // - NumCPUs 0: paraleliza criptografia de células em todos os núcleos;
    // - LearnCircuitBuildTimeout 1 + MaxClientCircuitsPending 48: descarta circuitos lentos.
    s.push_str("OptimisticData 1\n");
    s.push_str("NumCPUs 0\n");
    s.push_str("LearnCircuitBuildTimeout 1\n");
    s.push_str("MaxClientCircuitsPending 48\n");
    s.push_str(&format!("MaxCircuitDirtiness {}\n", cfg.tor.max_circuit_dirtiness.max(10)));
    s.push_str("CircuitPadding 1\n");
    s.push_str("ConnectionPadding 1\n");
    // ReducedConnectionPadding 1 reduz sobrecarga de células de padding de conexão
    // (recomendação oficial do Tor para menor latência/banda mantendo CircuitPadding 1).
    s.push_str("ReducedConnectionPadding 1\n");
    s.push_str("AvoidDiskWrites 1\n");
    // Sempre ativo: NUNCA entrar em modo "dormente" mesmo após 24h+ sem tráfego
    // (evita o estado `0 circuits open` após ociosidade), mantém conexões vivas
    // através de NAT residencial (60s) e bloqueia DNS rebinding interno.
    s.push_str("DormantCanceledByStartup 1\n");
    s.push_str("DormantTimeoutEnabled 0\n");
    s.push_str("KeepalivePeriod 60\n");
    s.push_str("ClientDNSRejectInternalAddresses 1\n");
    // Proteção contra ataques de descoberta de guard em serviços .onion (Tor >= 0.4.7)
    if tor_version_at_least(0, 4, 7) {
        s.push_str("VanguardsLiteEnabled 1\n");
    }
    // Tor Conflux (Proposal 329 — Multipath): usa múltiplos circuitos simultâneos
    // até o Exit para maior banda ou menor latência (Tor >= 0.4.8).
    if tor_version_at_least(0, 4, 8) {
        if cfg.tor.conflux {
            s.push_str("ConfluxEnabled 1\n");
            let ux = match cfg.tor.conflux_ux.as_str() {
                "latency" | "minux" | "low_latency" => "latency",
                "latency_lowmem" => "latency_lowmem",
                "throughput_lowmem" => "throughput_lowmem",
                _ => "throughput",
            };
            s.push_str(&format!("ConfluxClientUX {ux}\n"));
        } else {
            s.push_str("ConfluxEnabled 0\n");
        }
    }

    // política geográfica de exits (validação estrita anti-injeção)
    let mut geo = String::new();
    if !cfg.tor.exit_countries.is_empty() {
        let mut codes = Vec::with_capacity(cfg.tor.exit_countries.len());
        for c in &cfg.tor.exit_countries {
            if !config::is_valid_country_code(c) {
                return Err(GhostError::Config(format!("exit_countries inválido: {c:?}")));
            }
            codes.push(format!("{{{}}}", c.to_ascii_lowercase()));
        }
        geo.push_str(&format!("ExitNodes {}\n", codes.join(",")));
    }
    if !cfg.tor.exclude_exit_countries.is_empty() {
        let mut codes = Vec::with_capacity(cfg.tor.exclude_exit_countries.len());
        for c in &cfg.tor.exclude_exit_countries {
            if !config::is_valid_country_code(c) {
                return Err(GhostError::Config(format!("exclude_exit_countries inválido: {c:?}")));
            }
            codes.push(format!("{{{}}}", c.to_ascii_lowercase()));
        }
        geo.push_str(&format!("ExcludeExitNodes {}\n", codes.join(",")));
    }
    if !cfg.tor.exclude_nodes.is_empty() {
        let mut codes = Vec::with_capacity(cfg.tor.exclude_nodes.len());
        for c in &cfg.tor.exclude_nodes {
            if !config::is_valid_country_code(c) {
                return Err(GhostError::Config(format!("exclude_nodes inválido: {c:?}")));
            }
            codes.push(format!("{{{}}}", c.to_ascii_lowercase()));
        }
        geo.push_str(&format!("ExcludeNodes {}\n", codes.join(",")));
    }
    if !cfg.tor.exit_countries.is_empty() {
        geo.push_str("StrictNodes 1\n");
    }
    s.push_str(&geo);

    // bridges / transportes plugáveis (contorno de DPI)
    let blines = crate::bridges::effective_lines(cfg);
    if !blines.is_empty() {
        s.push_str("UseBridges 1\n");
        for t in crate::bridges::transports_needed(&blines) {
            if let Some(plugin) = crate::bridges::plugin_for_transport(&t) {
                s.push_str(&format!("ClientTransportPlugin {t} exec {plugin}\n"));
            }
        }
        for l in &blines {
            s.push_str(&format!("Bridge {l}\n"));
        }
    }

    s.push_str(&format!("Log notice file {}\n", torrc_path_arg(&p.log_path())?));
    Ok(s)
}

fn lchown_path(path: &Path, uid: u32, gid: u32) -> Result<()> {
    let c = CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| GhostError::Other("caminho com NUL".into()))?;
    let rc = unsafe { libc::lchown(c.as_ptr(), uid, gid) };
    if rc != 0 {
        return Err(GhostError::IoContext {
            ctx: format!("lchown {}", path.display()),
            source: std::io::Error::last_os_error(),
        });
    }
    Ok(())
}

/// Chown recursivo sem seguir symlinks (usado apenas em `data/`).
fn chown_tree_nofollow(path: &Path, uid: u32, gid: u32) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|e| GhostError::IoContext {
        ctx: format!("lstat {}", path.display()),
        source: e,
    })?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    lchown_path(path, uid, gid)?;
    if meta.is_dir() {
        for entry in fs::read_dir(path).map_err(|e| GhostError::IoContext {
            ctx: format!("read_dir {}", path.display()),
            source: e,
        })? {
            if let Ok(e) = entry {
                chown_tree_nofollow(&e.path(), uid, gid)?;
            }
        }
    }
    Ok(())
}

/// Grava arquivo sem seguir symlinks, aplicando modo e dono no próprio fd.
fn write_secure_file(path: &Path, data: &[u8], mode: u32, owner: Option<(u32, u32)>) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(GhostError::Tor(format!(
                "recusando gravar em symlink: {}",
                path.display()
            )));
        }
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| GhostError::IoContext {
            ctx: format!("abrir {}", path.display()),
            source: e,
        })?;
    f.write_all(data).map_err(|e| GhostError::IoContext {
        ctx: format!("gravar {}", path.display()),
        source: e,
    })?;
    unsafe {
        libc::fchmod(f.as_raw_fd(), mode as libc::mode_t);
        if let Some((uid, gid)) = owner {
            if libc::fchown(f.as_raw_fd(), uid, gid) != 0 {
                return Err(GhostError::IoContext {
                    ctx: format!("fchown {}", path.display()),
                    source: std::io::Error::last_os_error(),
                });
            }
        }
    }
    Ok(())
}

/// Localiza o binário `arti` (implementação oficial do Tor em Rust) no PATH ou locais padrão.
pub fn arti_bin() -> Option<PathBuf> {
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let p = dir.join("arti");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    for c in ["/usr/local/bin/arti", "/usr/bin/arti"] {
        let p = Path::new(c);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

/// Gera configuração `arti.toml` isolada para o backend Tor 100% Rust (`tor.backend = "arti"`).
pub fn render_arti_toml(cfg: &Config, profile: &Profile) -> String {
    let state_dir = profile.data_dir().join("arti-state");
    let cache_dir = profile.data_dir().join("arti-cache");
    let socks = profile.socks_port.unwrap_or(cfg.tor.socks_port);
    let dns = profile.dns_port.unwrap_or(cfg.tor.dns_port);
    format!(
        "# Gerado automaticamente pelo ghost (backend Arti 100% Rust)\n\
         [storage]\n\
         state_dir = \"{state}\"\n\
         cache_dir = \"{cache}\"\n\n\
         [proxy]\n\
         socks_listen = [\"127.0.0.1:{socks}\"]\n\
         dns_listen = [\"127.0.0.1:{dns}\"]\n\n\
         [address_filter]\n\
         allow_onion_addrs = true\n",
        state = state_dir.display(),
        cache = cache_dir.display(),
    )
}

/// Inicia o backend `arti proxy` (Tor 100% Rust) e aguarda a porta SOCKS5 ficar pronta.
fn start_arti(cfg: &Config, profile: &Profile) -> Result<TorHandle> {
    let bin = arti_bin().ok_or_else(|| {
        GhostError::Tor(
            "tor.backend = \"arti\" configurado, mas o binário `arti` não foi encontrado (instale: cargo install arti)"
                .into(),
        )
    })?;
    let data_dir = profile.data_dir();
    fs::create_dir_all(data_dir.join("arti-state")).map_err(GhostError::Io)?;
    fs::create_dir_all(data_dir.join("arti-cache")).map_err(GhostError::Io)?;
    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).map_err(GhostError::Io)?;

    let arti_cfg = profile.base_dir.join("arti.toml");
    let content = render_arti_toml(cfg, profile);
    write_secure_file(&arti_cfg, content.as_bytes(), 0o600, None)?;

    let log_file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(profile.log_path())
        .map_err(GhostError::Io)?;
    let log_err = log_file.try_clone().map_err(GhostError::Io)?;

    let mut child = Command::new(&bin)
        .args(["proxy", "-c", &arti_cfg.to_string_lossy()])
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err))
        .spawn()
        .map_err(|e| GhostError::Tor(format!("falha ao iniciar arti ({}): {e}", bin.display())))?;

    let pid = child.id();
    let socks_port = profile.socks_port.unwrap_or(cfg.tor.socks_port);
    let mut ready = false;
    for _ in 0..60 {
        if let Ok(Some(st)) = child.try_wait() {
            return Err(GhostError::Tor(format!(
                "arti encerrou prematuramente ({st}); veja {}",
                profile.log_path().display()
            )));
        }
        if std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], socks_port)),
            Duration::from_millis(300),
        )
        .is_ok()
        {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }
    if !ready {
        let _ = child.kill();
        let _ = child.wait();
        return Err(GhostError::Tor(format!(
            "timeout aguardando Arti SOCKS5 na porta {socks_port}; veja {}",
            profile.log_path().display()
        )));
    }
    let state = State {
        pid,
        mode: if profile.privileged { Mode::Privileged } else { Mode::User },
        profile: profile.name.clone(),
    };
    let json = serde_json::to_string_pretty(&state).map_err(|e| GhostError::Other(e.to_string()))?;
    write_secure_file(&profile.state_path(), json.as_bytes(), 0o640, None)?;
    Ok(TorHandle { state, child })
}

/// Inicia a instância do profile. Bloqueia até o bootstrap chegar a 100%.
pub fn start(cfg: &Config, profile: &Profile) -> Result<TorHandle> {
    profile.check_socket_paths()?;
    if profile.privileged && !is_root() {
        return Err(GhostError::Privilege("start".into()));
    }
    if is_running(profile) {
        return Err(GhostError::Tor(format!(
            "profile '{}' já está rodando (ghost stop antes, ou use ghost status)",
            profile.name
        )));
    }
    if cfg.tor.backend.eq_ignore_ascii_case("arti") {
        return start_arti(cfg, profile);
    }

    let data_dir = profile.data_dir();
    fs::create_dir_all(&data_dir).map_err(|e| GhostError::IoContext {
        ctx: format!("criar {}", data_dir.display()),
        source: e,
    })?;
    // tor exige 0700 no diretório dos unix sockets ("permissions too permissive")
    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).map_err(GhostError::Io)?;

    let tor_info = if profile.privileged {
        // Mantém base_dir como root:tor_gid (0750) — debian-tor NÃO pode trocar
        // torrc/state.json por symlinks (evita LPE debian-tor → root).
        let (u, g, uname) = tor_user_info()?;
        lchown_path(&profile.base_dir, 0, g)?;
        fs::set_permissions(&profile.base_dir, fs::Permissions::from_mode(0o750))
            .map_err(GhostError::Io)?;
        chown_tree_nofollow(&data_dir, u, g)?;
        Some((u, g, uname))
    } else {
        fs::set_permissions(&profile.base_dir, fs::Permissions::from_mode(0o700))
            .map_err(GhostError::Io)?;
        None
    };

    let torrc_body = build_torrc(cfg, profile)?;
    if let Some((_u, g, _)) = tor_info {
        // torrc: root:tor_gid 0640 (tor lê mas não pode alterar)
        write_secure_file(&profile.torrc_path(), torrc_body.as_bytes(), 0o640, Some((0, g)))?;
    } else {
        write_secure_file(&profile.torrc_path(), torrc_body.as_bytes(), 0o600, None)?;
    }

    // log pré-criado sem seguir symlinks; stderr do tor vai para lá
    if let Ok(meta) = fs::symlink_metadata(profile.log_path()) {
        if meta.file_type().is_symlink() {
            return Err(GhostError::Tor(format!(
                "recusando abrir tor.log em symlink: {}",
                profile.log_path().display()
            )));
        }
    }
    let log_file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(profile.log_path())
        .map_err(|e| GhostError::IoContext {
            ctx: format!("abrir {}", profile.log_path().display()),
            source: e,
        })?;
    if let Some((u, g, _)) = tor_info {
        unsafe {
            libc::fchmod(log_file.as_raw_fd(), 0o600);
            if libc::fchown(log_file.as_raw_fd(), u, g) != 0 {
                return Err(GhostError::IoContext {
                    ctx: format!("fchown {}", profile.log_path().display()),
                    source: std::io::Error::last_os_error(),
                });
            }
        }
    }
    let log_err = Stdio::from(log_file.try_clone().map_err(GhostError::Io)?);

    // instância anterior pode estar liberando as portas: espera até 5s
    if let Some(p) = profile.socks_port {
        if !wait_port_free(p) {
            return Err(GhostError::Tor(format!(
                "porta {p} ainda em uso por outra instância — pare-a antes (ghost stop)"
            )));
        }
    }

    let mut cmd = Command::new(TOR_BIN);
    cmd.arg("-f").arg(profile.torrc_path());
    if let Some((_, _, uname)) = tor_info {
        cmd.arg("--User").arg(uname);
    }
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(log_err);
    let mut child = cmd
        .spawn()
        .map_err(|e| GhostError::Tor(format!("falha ao executar {TOR_BIN}: {e}")))?;
    let pid = child.id();

    let mut ready = false;
    let wait = crate::bridges::bootstrap_timeout(crate::bridges::enabled(cfg));
    let iters = (wait.as_millis() / 500) as u32;
    for _ in 0..iters {
        thread::sleep(Duration::from_millis(500));
        // try_wait detecta e colhe zumbi imediatamente (kill -0 falhava em detectar zumbis)
        if let Ok(Some(status)) = child.try_wait() {
            let tail = fs::read_to_string(profile.log_path()).unwrap_or_default();
            let last: Vec<&str> = tail.lines().rev().take(5).collect();
            return Err(GhostError::Tor(format!(
                "tor morreu durante o start ({status}). Últimas linhas do log:\n{}",
                last.into_iter().rev().collect::<Vec<_>>().join("\n")
            )));
        }
        if !is_running(profile) {
            continue;
        }
        if let Ok(mut cc) = connect_control(cfg, profile) {
            if let Ok((p, _)) = cc.bootstrap() {
                if p >= 100 {
                    ready = true;
                    break;
                }
            }
        }
    }
    if !ready {
        let _ = child.kill();
        let _ = child.wait();
        let tail = fs::read_to_string(profile.log_path()).unwrap_or_default();
        let last: Vec<&str> = tail.lines().rev().take(8).collect();
        return Err(GhostError::Tor(format!(
            "bootstrap não concluiu em {}s. Log:\n{}",
            wait.as_secs(),
            last.into_iter().rev().collect::<Vec<_>>().join("\n")
        )));
    }

    secure_sockets(profile)?;

    let state = State {
        pid,
        mode: if profile.privileged { Mode::Privileged } else { Mode::User },
        profile: profile.name.clone(),
    };
    let state_json = serde_json::to_string_pretty(&state)?;
    let owner = if profile.privileged { Some((0, 0)) } else { None };
    write_secure_file(&profile.state_path(), state_json.as_bytes(), 0o644, owner)?;

    Ok(TorHandle { state, child })
}

/// Perms dos sockets: controle 0600 do dono; SOCKS 0600 (sem seguir symlinks).
fn secure_sockets(profile: &Profile) -> Result<()> {
    for s in [profile.control_sock(), profile.socks_sock()] {
        if let Ok(meta) = fs::symlink_metadata(&s) {
            if !meta.file_type().is_symlink() {
                let _ = fs::set_permissions(&s, fs::Permissions::from_mode(0o600));
            }
        }
    }
    Ok(())
}

/// Para a instância: SIGNAL HALT via control, fallback SIGTERM no pid.
pub fn stop(cfg: &Config, profile: &Profile) -> Result<()> {
    let mut halted = false;
    if let Ok(mut cc) = connect_control(cfg, profile) {
        if cc.signal("HALT").is_ok() {
            halted = true;
        }
    }
    if !halted {
        // só manda sinal se o pid for MESMO o tor deste profile (pid reciclado = perigo)
        if let Some(state) = load_state(profile) {
            if state.pid > 1 && pid_is_profile_tor(state.pid, profile) {
                unsafe {
                    libc::kill(state.pid as libc::pid_t, libc::SIGTERM);
                }
            }
        }
    }
    for _ in 0..20 {
        if !is_running(profile) {
            let _ = fs::remove_file(profile.state_path());
            return Ok(());
        }
        thread::sleep(Duration::from_millis(500));
    }
    Err(GhostError::Tor(format!(
        "tor do profile '{}' não encerrou em 10s (mate com: kill <pid>)",
        profile.name
    )))
}

/// Apaga uma persona (precisa estar parada e nunca pode ser o profile default).
pub fn remove_persona(profile: &Profile) -> Result<()> {
    if profile.name == DEFAULT_PROFILE || profile.privileged {
        return Err(GhostError::Tor("não é permitido remover o profile default".into()));
    }
    if is_running(profile) {
        return Err(GhostError::Tor(format!("persona '{}' está rodando — pare antes", profile.name)));
    }
    if let Some(st) = load_state(profile) {
        if st.pid > 1 && pid_is_profile_tor(st.pid, profile) {
            return Err(GhostError::Tor(format!(
                "processo tor (pid {}) da persona '{}' ainda está ativo — pare antes",
                st.pid, profile.name
            )));
        }
    }
    fs::remove_dir_all(&profile.base_dir).map_err(GhostError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persona_name_rules() {
        assert!(valid_persona_name("work"));
        assert!(valid_persona_name("a1_b-2"));
        assert!(!valid_persona_name("A")); // 1 char e maiúscula
        assert!(!valid_persona_name("Bad Name"));
        assert!(!valid_persona_name("../etc"));
        assert!(!valid_persona_name("x;id"));
        assert!(!valid_persona_name(&"a".repeat(25)));
    }

    #[test]
    fn torrc_has_hardening_and_unix_sockets() {
        let cfg = Config::defaults();
        let p = Profile::persona("teste").unwrap();
        let rc = build_torrc(&cfg, &p).unwrap();
        assert!(rc.contains("SocksPort unix:"));
        assert!(rc.contains("ControlPort unix:"));
        assert!(!rc.contains("DNSPort unix:"), "tor não suporta DNSPort unix");
        assert!(rc.contains("MaxCircuitDirtiness 600"));
        assert!(rc.contains("CircuitPadding 1"));
        assert!(rc.contains("AvoidDiskWrites 1"));
        assert!(rc.contains("DormantCanceledByStartup 1"));
        assert!(rc.contains("DormantTimeoutEnabled 0"));
        assert!(rc.contains("KeepalivePeriod 60"));
        assert!(rc.contains("ClientDNSRejectInternalAddresses 1"));
        assert!(rc.contains("IsolateDestAddr"));
        assert!(!rc.contains("SocksPort 127.0.0.1"), "persona não deve expor TCP");
    }

    #[test]
    fn torrc_with_bridges() {
        let mut cfg = Config::defaults();
        cfg.bridges.lines = vec![format!("obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=x iat-mode=0")];
        // salvas mas desligadas → não entram no torrc
        let p = Profile::persona("br").unwrap();
        assert!(!build_torrc(&cfg, &p).unwrap().contains("UseBridges"));
        cfg.bridges.enabled = true;
        let rc = build_torrc(&cfg, &p).unwrap();
        assert!(rc.contains("UseBridges 1\n"));
        assert!(rc.contains("ClientTransportPlugin obfs4 exec"));
        assert!(rc.contains("\nBridge obfs4 192.0.2.1:443"));
        // sem bridges no default
        let rc2 = build_torrc(&Config::defaults(), &p).unwrap();
        assert!(!rc2.contains("UseBridges"));
    }

    #[test]
    fn torrc_geo_policy() {
        let mut cfg = Config::defaults();
        cfg.tor.exit_countries = vec!["NL".into(), "us".into()];
        cfg.tor.exclude_exit_countries = vec!["cn".into()];
        let p = Profile::persona("geo").unwrap();
        let rc = build_torrc(&cfg, &p).unwrap();
        assert!(rc.contains("ExitNodes {nl},{us}\n"));
        assert!(rc.contains("ExcludeExitNodes {cn}\n"));
        assert!(rc.contains("StrictNodes 1\n"));
    }
}
