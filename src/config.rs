//! Config central do ghost (~/.config/ghost/config.toml).
//!
//! Tudo tem default sensato; o arquivo é opcional. Portas altas escolhidas
//! para não colidir com o tor do sistema (9050/9051) nem com mDNS (5353).

use std::ffi::{CStr, CString};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::{GhostError, Result};

pub const SOCKS_PORT: u16 = 9150;
pub const CONTROL_PORT: u16 = 9151;
pub const TRANS_PORT: u16 = 9040;
pub const DNS_PORT: u16 = 5400;
pub const SYSTEM_CONTROL_PORT: u16 = 9051;
pub const SYSTEM_CONFIG_PATH: &str = "/etc/ghost/config.toml";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TorSection {
    #[serde(default = "default_socks")]
    pub socks_port: u16,
    #[serde(default = "default_control")]
    pub control_port: u16,
    #[serde(default = "default_trans")]
    pub trans_port: u16,
    #[serde(default = "default_dns")]
    pub dns_port: u16,
    /// Senha de controle (raro: normalmente usamos cookie auth).
    #[serde(default)]
    pub control_password: Option<String>,
    /// Cada destino ganha circuits próprios (mais anonimato, um pouco mais lento).
    #[serde(default = "default_true")]
    pub isolate_dest: bool,
    /// Segundos antes de rotacionar circuits sujos (tor default: 600).
    #[serde(default = "default_mcd")]
    pub max_circuit_dirtiness: u32,
    /// Códigos de país (ex.: ["us","nl"]) preferidos como exit; vazio = automático.
    #[serde(default)]
    pub exit_countries: Vec<String>,
    /// Países a evitar como exit (ex.: ["cn","ru"]); com strict, tor recusa esses exits.
    #[serde(default)]
    pub exclude_exit_countries: Vec<String>,
    /// Países a evitar em QUALQUER salto do circuito (guard/middle/exit). Use com moderação
    /// para não reduzir demais a entropia de relays disponíveis.
    #[serde(default)]
    pub exclude_nodes: Vec<String>,
    /// Proxy de saída limpa padrão opcional (`socks5://host:port` ou `http://host:port`)
    /// para evitar bloqueios/CAPTCHAs de exits públicos do Tor no sandbox.
    #[serde(default)]
    pub clean_exit: Option<String>,
    /// Backend Tor: "tor" (padrão, `/usr/bin/tor`) ou "arti" (Tor 100% em Rust via `arti proxy`).
    #[serde(default = "default_tor_backend")]
    pub backend: String,
    /// Tor Conflux (Multipath — Proposal 329): usa múltiplos circuitos em paralelo p/ mais velocidade.
    #[serde(default = "default_true")]
    pub conflux: bool,
    /// Modo Conflux: "throughput" (banda máxima) ou "minux" (menor latência).
    #[serde(default = "default_conflux_ux")]
    pub conflux_ux: String,
}

impl Drop for TorSection {
    fn drop(&mut self) {
        if let Some(ref mut p) = self.control_password {
            p.zeroize();
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_mcd() -> u32 {
    600
}
fn default_socks() -> u16 {
    SOCKS_PORT
}
fn default_control() -> u16 {
    CONTROL_PORT
}
fn default_trans() -> u16 {
    TRANS_PORT
}
fn default_dns() -> u16 {
    DNS_PORT
}
fn default_tor_backend() -> String {
    "tor".to_string()
}
fn default_conflux_ux() -> String {
    "latency".to_string()
}

impl Default for TorSection {
    fn default() -> Self {
        Self {
            socks_port: SOCKS_PORT,
            control_port: CONTROL_PORT,
            trans_port: TRANS_PORT,
            dns_port: DNS_PORT,
            control_password: None,
            isolate_dest: true,
            max_circuit_dirtiness: 600,
            exit_countries: Vec::new(),
            exclude_exit_countries: Vec::new(),
            exclude_nodes: Vec::new(),
            clean_exit: None,
            backend: default_tor_backend(),
            conflux: true,
            conflux_ux: default_conflux_ux(),
        }
    }
}

/// Ruído de cobertura anti-IA (inspirado em Mullvad DAITA) dentro do túnel.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChaffSection {
    /// Envia rajadas leves e aleatórias pelo túnel para mascarar timing/volume.
    #[serde(default)]
    pub enabled: bool,
    /// Intervalo mínimo entre rajadas (ms).
    #[serde(default = "default_chaff_min")]
    pub min_ms: u64,
    /// Intervalo máximo entre rajadas (ms).
    #[serde(default = "default_chaff_max")]
    pub max_ms: u64,
}

fn default_chaff_min() -> u64 {
    4000
}
fn default_chaff_max() -> u64 {
    18000
}

impl Default for ChaffSection {
    fn default() -> Self {
        Self {
            enabled: false,
            min_ms: default_chaff_min(),
            max_ms: default_chaff_max(),
        }
    }
}

/// Opções de firewall para uso contínuo (ex.: VPN em casa).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallSection {
    /// Libera acesso à rede local (RFC1918: roteador, NAS, impressora, SSH) com kill switch ativo.
    #[serde(default)]
    pub allow_lan: bool,
    /// Backend do firewall: "auto" (usa nftables se disponível, senão iptables), "nftables" ou "iptables".
    #[serde(default = "default_fw_backend")]
    pub backend: String,
    /// Lockdown persistente (estilo Mullvad): mantém rede bloqueada mesmo se o túnel cair ou reiniciar.
    #[serde(default)]
    pub lockdown_mode: bool,
    /// Nomes de processos (ex.: ["opencode", "agy"]) mantidos automaticamente no split-tunnel
    /// (`cgroup v2 ghost-bypass`) pelo watchdog para evitar HTTP 403 em APIs que bloqueiam Tor.
    #[serde(default)]
    pub bypass_apps: Vec<String>,
    /// Domínios (ex.: ["shodan.io"]) liberados automaticamente fora do Tor via set dinâmico
    /// `nftables` (`bypass_v4`) populado pelo cache DNS transparente ao resolver o domínio.
    #[serde(default)]
    pub bypass_domains: Vec<String>,
}

fn default_fw_backend() -> String {
    "auto".to_string()
}

impl Default for FirewallSection {
    fn default() -> Self {
        Self {
            allow_lan: false,
            backend: default_fw_backend(),
            lockdown_mode: false,
            bypass_apps: Vec::new(),
            bypass_domains: Vec::new(),
        }
    }
}

/// DNS Content Blocker integrado (estilo Mullvad DNS Blocker).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DnsSection {
    #[serde(default)]
    pub block_ads: bool,
    #[serde(default)]
    pub block_trackers: bool,
    #[serde(default)]
    pub block_malware: bool,
    #[serde(default)]
    pub block_adult: bool,
    #[serde(default)]
    pub block_gambling: bool,
    #[serde(default)]
    pub block_social: bool,
    #[serde(default)]
    pub custom_block: Vec<String>,
    #[serde(default)]
    pub allow: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub tor: TorSection,
    #[serde(default)]
    pub bridges: BridgesSection,
    #[serde(default)]
    pub ui: UiSection,
    #[serde(default)]
    pub firewall: FirewallSection,
    #[serde(default)]
    pub chaff: ChaffSection,
    #[serde(default)]
    pub dns: DnsSection,
}

/// Aparência do painel.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiSection {
    /// "dark" (padrão) | "light" | "matrix" | "contrast" | "retro"
    #[serde(default = "default_theme")]
    pub theme: String,
    /// Layout compacto (menos boxes, gráfico dominante) — também ativa sozinho em terminal pequeno
    #[serde(default)]
    pub compact: bool,
}

impl Default for UiSection {
    fn default() -> Self {
        Self { theme: default_theme(), compact: false }
    }
}

fn default_theme() -> String {
    "dark".to_string()
}

/// Bridges (transportes plugáveis). Linhas no formato torrc sem o prefixo "Bridge ":
/// `obfs4 IP:PORT FINGERPRINT cert=... iat-mode=0`
/// `webtunnel IP:PORT FINGERPRINT url=https://... ver=0.0.2`
/// Ou `snowflake = true` para WebRTC zero-config (sem precisar colar linhas).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct BridgesSection {
    /// Ligado/desligado sem perder as linhas salvas.
    #[serde(default)]
    pub enabled: bool,
    /// Usa bridges Snowflake integradas (WebRTC disfarçado de chamada de vídeo, zero config).
    #[serde(default)]
    pub snowflake: bool,
    #[serde(default)]
    pub lines: Vec<String>,
}

/// Valida um código de país ISO 3166-1 alpha-2 (2 letras ASCII).
pub fn is_valid_country_code(code: &str) -> bool {
    let b = code.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1].is_ascii_alphabetic()
}

impl Config {
    /// Lê `~/.config/ghost/config.toml` (ou `/etc/ghost/config.toml` em serviços
    /// systemd rodando como root sem `SUDO_USER`); senão usa defaults.
    pub fn load() -> Result<Self> {
        let user_path = Self::path()?;
        let path = if unsafe { libc::geteuid() == 0 }
            && sudo_user().is_none()
            && Path::new(SYSTEM_CONFIG_PATH).exists()
        {
            PathBuf::from(SYSTEM_CONFIG_PATH)
        } else if user_path.exists() {
            user_path
        } else if Path::new(SYSTEM_CONFIG_PATH).exists() {
            PathBuf::from(SYSTEM_CONFIG_PATH)
        } else {
            return Ok(Self::defaults());
        };
        let raw = fs::read_to_string(&path)
            .map_err(|e| GhostError::Config(format!("falha ao ler {}: {e}", path.display())))?;
        let cfg: Self =
            toml::from_str(&raw).map_err(|e| GhostError::Config(format!("toml inválido: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Grava uma cópia da config em `/etc/ghost/config.toml` para que os serviços
    /// `systemd` (`ghost.service` e `ghost-watchdog.service`) herdem `allow_lan`,
    /// `bridges`, `max_circuit_dirtiness` e `exit_countries` mesmo sem `SUDO_USER`.
    pub fn sync_system_config(&self, allow_lan: bool) -> Result<()> {
        let mut copy = self.clone();
        if allow_lan {
            copy.firewall.allow_lan = true;
        }
        copy.validate()?;
        let dst = Path::new(SYSTEM_CONFIG_PATH);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(GhostError::Io)?;
        }
        let body = toml::to_string_pretty(&copy)
            .map_err(|e| GhostError::Config(format!("serializar config: {e}")))?;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dst)
            .map_err(GhostError::Io)?;
        f.write_all(body.as_bytes()).map_err(GhostError::Io)?;
        Ok(())
    }

    pub fn defaults() -> Self {
        Self {
            tor: TorSection::default(),
            bridges: BridgesSection::default(),
            ui: UiSection::default(),
            firewall: FirewallSection::default(),
            chaff: ChaffSection::default(),
            dns: DnsSection::default(),
        }
    }

    /// Valida todos os campos de configuração contra injeção de torrc e colisões.
    pub fn validate(&self) -> Result<()> {
        for c in &self.tor.exit_countries {
            if !is_valid_country_code(c) {
                return Err(GhostError::Config(format!(
                    "exit_countries inválido: {c:?} (esperado código ISO de 2 letras, ex.: \"us\")"
                )));
            }
        }
        for c in &self.tor.exclude_exit_countries {
            if !is_valid_country_code(c) {
                return Err(GhostError::Config(format!(
                    "exclude_exit_countries inválido: {c:?} (esperado código ISO de 2 letras, ex.: \"cn\")"
                )));
            }
        }
        for c in &self.tor.exclude_nodes {
            if !is_valid_country_code(c) {
                return Err(GhostError::Config(format!(
                    "exclude_nodes inválido: {c:?} (esperado código ISO de 2 letras, ex.: \"us\")"
                )));
            }
        }
        if self.tor.max_circuit_dirtiness < 10 {
            return Err(GhostError::Config(
                "max_circuit_dirtiness deve ser >= 10 (mínimo do tor)".into(),
            ));
        }
        if !matches!(
            self.tor.conflux_ux.as_str(),
            "latency" | "throughput" | "latency_lowmem" | "throughput_lowmem" | "minux" | "low_latency" | "high_throughput"
        ) {
            return Err(GhostError::Config(format!(
                "tor.conflux_ux inválido: '{}' (use 'latency' ou 'throughput')",
                self.tor.conflux_ux
            )));
        }
        let ports = [
            ("socks_port", self.tor.socks_port),
            ("control_port", self.tor.control_port),
            ("trans_port", self.tor.trans_port),
            ("dns_port", self.tor.dns_port),
        ];
        for i in 0..ports.len() {
            for j in (i + 1)..ports.len() {
                if ports[i].1 != 0 && ports[i].1 == ports[j].1 {
                    return Err(GhostError::Config(format!(
                        "colisão de porta entre {} e {} ({})",
                        ports[i].0, ports[j].0, ports[i].1
                    )));
                }
            }
        }
        for line in &self.bridges.lines {
            if line.contains('\n')
                || line.contains('\r')
                || line.contains('\0')
                || line.trim_end().ends_with('\\')
            {
                return Err(GhostError::Config(
                    "linha de bridge contém caracteres de controle ou continuação (\\)".into(),
                ));
            }
        }
        if let Some(ref ce) = self.tor.clean_exit {
            crate::chain::Proxy::parse(ce)
                .map_err(|e| GhostError::Config(format!("tor.clean_exit inválido: {e}")))?;
        }
        if self.chaff.min_ms < 500 || self.chaff.max_ms < self.chaff.min_ms {
            return Err(GhostError::Config(
                "chaff.min_ms deve ser >= 500 e chaff.max_ms >= chaff.min_ms".into(),
            ));
        }
        let tb = self.tor.backend.to_ascii_lowercase();
        if !matches!(tb.as_str(), "tor" | "arti") {
            return Err(GhostError::Config(format!(
                "tor.backend inválido: {:?} (use \"tor\" ou \"arti\")",
                self.tor.backend
            )));
        }
        let fb = self.firewall.backend.to_ascii_lowercase();
        if !matches!(fb.as_str(), "auto" | "nftables" | "iptables") {
            return Err(GhostError::Config(format!(
                "firewall.backend inválido: {:?} (use \"auto\" | \"nftables\" | \"iptables\")",
                self.firewall.backend
            )));
        }
        for d in &self.firewall.bypass_domains {
            let clean = d.trim().trim_end_matches('.').to_ascii_lowercase();
            if clean.is_empty()
                || clean.ends_with(".onion")
                || !clean.contains('.')
                || !clean
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            {
                return Err(GhostError::Config(format!(
                    "firewall.bypass_domains inválido: {d:?}"
                )));
            }
        }
        let theme = self.ui.theme.to_ascii_lowercase();
        if !matches!(theme.as_str(), "dark" | "light" | "matrix" | "contrast" | "retro") {
            return Err(GhostError::Config(format!(
                "ui.theme inválido: {:?} (use dark | light | matrix | contrast | retro)",
                self.ui.theme
            )));
        }
        Ok(())
    }

    /// Grava a config de volta em `config.toml` de forma atômica, sem seguir
    /// symlinks e preservando dono do `SUDO_USER` quando invocado via sudo.
    pub fn save(&self) -> Result<PathBuf> {
        self.validate()?;
        let path = Self::path()?;
        if let Some(parent) = path.parent() {
            ensure_dir(parent)?;
        }
        // Rejeita symlink no destino (evita sobrescrita/chmod arbitrário como root).
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                return Err(GhostError::Config(format!(
                    "recusando gravar config em symlink: {}",
                    path.display()
                )));
            }
        }
        let body = toml::to_string_pretty(self)
            .map_err(|e| GhostError::Config(format!("serializar config: {e}")))?;

        let parent = path
            .parent()
            .ok_or_else(|| GhostError::Config("caminho de config sem diretório pai".into()))?;
        let tmp_name = format!(
            ".config.toml.tmp.{}.{:08x}",
            std::process::id(),
            rand::random::<u32>()
        );
        let tmp_path = parent.join(tmp_name);

        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)
            .map_err(|e| GhostError::IoContext {
                ctx: format!("criar {}", tmp_path.display()),
                source: e,
            })?;

        let write_res = (|| -> std::io::Result<()> {
            f.write_all(body.as_bytes())?;
            f.write_all(b"\n")?;
            f.sync_all()?;
            if let Some(su) = sudo_user() {
                if path.starts_with(&su.home) {
                    let rc = unsafe { libc::fchown(f.as_raw_fd(), su.uid, su.gid) };
                    if rc != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
            }
            Ok(())
        })();

        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(GhostError::IoContext {
                ctx: format!("gravar {}", tmp_path.display()),
                source: e,
            });
        }
        drop(f);

        if let Err(e) = fs::rename(&tmp_path, &path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(GhostError::IoContext {
                ctx: format!("renomear {} -> {}", tmp_path.display(), path.display()),
                source: e,
            });
        }
        // Quando rodando como root (sudo), sincroniza também /etc/ghost/config.toml
        // para que ghost.service e ghost-watchdog.service nunca fiquem defasados.
        if unsafe { libc::geteuid() == 0 } && path != Path::new(SYSTEM_CONFIG_PATH) {
            let _ = self.sync_system_config(self.firewall.allow_lan);
        }
        Ok(path)
    }

    /// Caminho da config. Sob sudo (root), usa a config do usuário que
    /// INVOCOU o sudo (SUDO_USER) — senão `sudo ghost start` perderia bridges,
    /// política de exits etc. e subiria um tor "direto" sem o usuário saber.
    pub fn path() -> Result<PathBuf> {
        Ok(config_dir()?.join("config.toml"))
    }
}

/// Diretório de config do ghost (`~/.config/ghost`), respeitando `SUDO_USER`.
pub fn config_dir() -> Result<PathBuf> {
    if let Some(su) = sudo_user() {
        return Ok(su.home.join(".config").join("ghost"));
    }
    let base = dirs::config_dir()
        .ok_or_else(|| GhostError::Config("sem diretório de config".into()))?;
    Ok(base.join("ghost"))
}

/// Informações do usuário original quando rodando sob `sudo` (euid == 0).
#[derive(Debug, Clone)]
pub struct SudoUser {
    pub home: PathBuf,
    pub uid: u32,
    pub gid: u32,
}

/// Resolve `SUDO_USER` via `getpwnam(3)` quando euid == 0 (funciona com passwd, LDAP, SSSD, homed).
pub fn sudo_user() -> Option<SudoUser> {
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let user = std::env::var("SUDO_USER").ok()?;
    if user.is_empty() || user.contains('\0') {
        return None;
    }
    let c_user = CString::new(user).ok()?;
    unsafe {
        let pw = libc::getpwnam(c_user.as_ptr());
        if pw.is_null() {
            return None;
        }
        let dir_ptr = (*pw).pw_dir;
        if dir_ptr.is_null() {
            return None;
        }
        let home = CStr::from_ptr(dir_ptr).to_str().ok()?;
        if home.is_empty() {
            return None;
        }
        Some(SudoUser {
            home: PathBuf::from(home),
            uid: (*pw).pw_uid,
            gid: (*pw).pw_gid,
        })
    }
}

/// Diretório de dados persistentes: `~/.local/share/ghost`.
///
/// Sob sudo (root), usa o diretório do usuário que INVOCOU o sudo: é lá que
/// está a instância de usuário (sockets, state.json) — senão `sudo ghost stop`
/// olharia `/root/.local/share/ghost`, não acharia nada e não pararia nada.
/// O profile privilegiado não é afetado (usa /var/lib/ghost).
pub fn data_dir() -> Result<PathBuf> {
    if let Some(su) = sudo_user() {
        return Ok(su.home.join(".local").join("share").join("ghost"));
    }
    let base =
        dirs::data_dir().ok_or_else(|| GhostError::Config("sem diretório de dados".into()))?;
    Ok(base.join("ghost"))
}

/// Diretório de estado privilegiado (root-only, `0700`) para PIDs, logs e
/// flags do watchdog e do relay privilegiado. Nunca confia no HOME do usuário.
pub fn priv_state_dir() -> Result<PathBuf> {
    let candidates = [PathBuf::from("/run/ghost"), PathBuf::from("/var/lib/ghost/run")];
    for dir in &candidates {
        if dir.exists() {
            let meta = fs::symlink_metadata(dir).map_err(|e| GhostError::IoContext {
                ctx: format!("stat {}", dir.display()),
                source: e,
            })?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(GhostError::Config(format!(
                    "{} não é um diretório regular",
                    dir.display()
                )));
            }
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            return Ok(dir.clone());
        }
        if fs::DirBuilder::new().mode(0o700).create(dir).is_ok() {
            return Ok(dir.clone());
        }
        // Tenta criar diretório pai se for /var/lib/ghost/run
        if let Some(parent) = dir.parent() {
            if parent == Path::new("/var/lib/ghost") {
                let _ = fs::DirBuilder::new().mode(0o755).create(parent);
                if fs::DirBuilder::new().mode(0o700).create(dir).is_ok() {
                    return Ok(dir.clone());
                }
            }
        }
    }
    Err(GhostError::Config(
        "não foi possível criar /run/ghost nem /var/lib/ghost/run".into(),
    ))
}

/// Garante que um diretório exista. Se rodar sob sudo dentro do HOME do
/// `SUDO_USER`, ajusta o dono dos diretórios criados para `SUDO_UID:SUDO_GID`.
pub fn ensure_dir(p: &Path) -> Result<()> {
    let su = sudo_user();
    let mut to_chown = Vec::new();
    if let Some(ref s) = su {
        if p.starts_with(&s.home) {
            let mut cur = p;
            while cur != s.home && !cur.exists() {
                to_chown.push(cur.to_path_buf());
                match cur.parent() {
                    Some(par) => cur = par,
                    None => break,
                }
            }
        }
    }
    fs::create_dir_all(p).map_err(|e| GhostError::IoContext {
        ctx: format!("criar diretório {}", p.display()),
        source: e,
    })?;
    if let Some(ref s) = su {
        for dir in to_chown {
            if let Ok(c) = CString::new(dir.as_os_str().as_encoded_bytes()) {
                unsafe {
                    libc::lchown(c.as_ptr(), s.uid, s.gid);
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_country_codes_and_injection() {
        let mut cfg = Config::defaults();
        cfg.tor.exit_countries = vec!["us".into(), "nl".into()];
        assert!(cfg.validate().is_ok());

        cfg.tor.exit_countries = vec!["us}\nControlPort 9051".into()];
        assert!(cfg.validate().is_err());

        cfg.tor.exit_countries = vec!["usa".into()];
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_unknown_fields_and_port_collisions() {
        let bad_toml = "[tor]\nexclude_exit_country = [\"cn\"]\n";
        assert!(toml::from_str::<Config>(bad_toml).is_err());

        let mut cfg = Config::defaults();
        cfg.tor.socks_port = 9040;
        cfg.tor.trans_port = 9040;
        assert!(cfg.validate().is_err());
    }
}
