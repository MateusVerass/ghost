//! Gerador de cadeia de proxies para o proxychains4.
//!
//! Ordem da cadeia: entradas do usuário primeiro, tor por ÚLTIMO — o exit
//! sempre é um exit node do tor, e o tráfego entra já escorando nos proxies
//! do usuário (quebra a correlação IP real ↔ guard node).

use std::fmt;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use crate::config::{self, Config};
use crate::error::{GhostError, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyKind {
    Socks5,
    Socks4,
    Http,
}

impl fmt::Display for ProxyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProxyKind::Socks5 => write!(f, "socks5"),
            ProxyKind::Socks4 => write!(f, "socks4"),
            ProxyKind::Http => write!(f, "http"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Proxy {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub pass: Option<String>,
}

impl Proxy {
    /// Parseia "socks5://user:pass@host:1080", "http://host:8080", "host:1080" (socks5 default).
    ///
    /// Segurança: host/user/pass são validados contra listas fechadas de
    /// caracteres — sem whitespace, CR/LF ou controle — para que nem um
    /// argumento malicioso nem uma lista remota comprometida consigam
    /// injetar linhas no [ProxyList] do proxychains.conf.
    pub fn parse(url: &str) -> Result<Proxy> {
        let (kind, rest) = if let Some(r) = url.strip_prefix("socks5://") {
            (ProxyKind::Socks5, r)
        } else if let Some(r) = url.strip_prefix("socks4://") {
            (ProxyKind::Socks4, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (ProxyKind::Http, r)
        } else {
            (ProxyKind::Socks5, url)
        };

        let (creds, hostport) = match rest.split_once('@') {
            Some((c, h)) => (Some(c.to_string()), h.to_string()),
            None => (None, rest.to_string()),
        };
        let (user, pass) = match creds {
            Some(c) => match c.split_once(':') {
                Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
                None => (Some(c), None),
            },
            None => (None, None),
        };
        let (host, port) = if hostport.starts_with('[') {
            let close = hostport
                .find(']')
                .ok_or_else(|| GhostError::Config(format!("IPv6 sem ']' em '{url}'")))?;
            let h = hostport[1..close].to_string();
            let tail = &hostport[close + 1..];
            let p = if let Some(rest) = tail.strip_prefix(':') {
                rest.to_string()
            } else if tail.is_empty() {
                String::new()
            } else {
                return Err(GhostError::Config(format!("porta inválida após ']' em '{url}'")));
            };
            (h, p)
        } else {
            hostport
                .rsplit_once(':')
                .map(|(h, p)| (h.to_string(), p.to_string()))
                .unwrap_or_else(|| (hostport.clone(), String::new()))
        };
        let port: u16 = if port.is_empty() {
            match kind {
                ProxyKind::Http => 8080,
                _ => 1080,
            }
        } else {
            port.parse().map_err(|_| GhostError::Config(format!("porta inválida em '{url}'")))?
        };
        validate_host(&host).map_err(|e| GhostError::Config(format!("proxy '{url}': {e}")))?;
        if let Some(u) = &user {
            validate_token(u, "usuário").map_err(|e| GhostError::Config(format!("proxy '{url}': {e}")))?;
        }
        if let Some(p) = &pass {
            validate_token(p, "senha").map_err(|e| GhostError::Config(format!("proxy '{url}': {e}")))?;
        }
        Ok(Proxy { kind, host, port, user, pass })
    }

    fn to_line(&self) -> String {
        let mut line = format!("{} {} {}", self.kind, self.host, self.port);
        if let Some(u) = &self.user {
            line.push(' ');
            line.push_str(u);
            if let Some(p) = &self.pass {
                line.push(' ');
                line.push_str(p);
            }
        }
        line
    }

    /// URL canônica `tipo://[user[:pass]@]host:port`.
    pub fn url(&self) -> String {
        let creds = match (&self.user, &self.pass) {
            (Some(u), Some(p)) => format!("{u}:{p}@"),
            (Some(u), None) => format!("{u}@"),
            _ => String::new(),
        };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!("{}://{creds}{host}:{}", self.kind, self.port)
    }
}

/// Modo de encadeamento do proxychains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainMode {
    /// Usa TODOS os proxies na ordem (cada conexão passa por todos).
    Strict,
    /// Como strict, mas pula proxies mortos.
    Dynamic,
    /// chain_len proxies aleatórios da lista.
    Random,
    /// chain_len proxies em sequência (rotaciona a cada conexição).
    RoundRobin,
}

impl ChainMode {
    fn keyword(self) -> &'static str {
        match self {
            ChainMode::Strict => "strict_chain",
            ChainMode::Dynamic => "dynamic_chain",
            ChainMode::Random => "random_chain",
            ChainMode::RoundRobin => "round_robin_chain",
        }
    }
}

pub struct ChainOpts {
    /// tor primeiro na lista: proxies públicos só enxergam o exit do tor,
    /// nunca o IP real. Para proxies próprios/confiáveis, ordem inversa.
    pub tor_first: bool,
    pub mode: ChainMode,
    pub chain_len: usize,
}

impl Default for ChainOpts {
    fn default() -> Self {
        Self { tor_first: false, mode: ChainMode::Strict, chain_len: 2 }
    }
}

/// Host: hostname, IPv4 ou IPv6 — sem whitespace/controle, até 253 chars.
pub fn validate_host(h: &str) -> std::result::Result<(), String> {
    if h.is_empty() || h.len() > 253 {
        return Err("host vazio ou longo demais".into());
    }
    if !h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_')) {
        return Err("host com caracteres não permitidos".into());
    }
    Ok(())
}

/// user/pass: printable ASCII sem espaço, `#`, `@` ou `:` (formato do proxychains e URL).
fn validate_token(t: &str, what: &str) -> std::result::Result<(), String> {
    if t.is_empty() || t.len() > 255 {
        return Err(format!("{what} vazio ou longo demais"));
    }
    if !t.chars().all(|c| c.is_ascii_graphic() && !matches!(c, '#' | '@' | ':')) {
        return Err(format!("{what} contém espaço, comentário (#) ou caractere inválido"));
    }
    Ok(())
}

/// Gera o proxychains.conf (modo 0600 sem janela TOCTOU, respeitando `SUDO_USER`).
pub fn generate(cfg: &Config, entries: &[Proxy], opts: &ChainOpts, out: Option<PathBuf>) -> Result<PathBuf> {
    let path = match out {
        Some(p) => p,
        None => config::config_dir()?.join("proxychains.conf"),
    };
    if let Some(parent) = path.parent() {
        config::ensure_dir(parent)?;
    }
    for p in entries {
        validate_host(&p.host).map_err(|e| GhostError::Config(format!("chain: {e}")))?;
        if let Some(u) = &p.user {
            validate_token(u, "usuário").map_err(|e| GhostError::Config(format!("chain: {e}")))?;
        }
        if let Some(pass) = &p.pass {
            validate_token(pass, "senha").map_err(|e| GhostError::Config(format!("chain: {e}")))?;
        }
    }

    let tor_line = format!("socks5 127.0.0.1 {}", cfg.tor.socks_port);
    let mut body = String::new();
    body.push_str("# proxychains.conf gerado por ghost — não edite manualmente\n");
    body.push_str("# uso: proxychains4 -f <este arquivo> <comando>\n");
    body.push_str("# confira o IP visto pelo alvo ANTES de usar: proxychains4 -f <este> curl ifconfig.me\n");
    if opts.mode != ChainMode::Strict {
        body.push_str("# AVISO OPSEC: modos dynamic/random/round-robin podem pular o tor se ele estiver offline.\n");
    }
    body.push('\n');
    body.push_str(opts.mode.keyword());
    body.push('\n');
    if matches!(opts.mode, ChainMode::Random | ChainMode::RoundRobin) {
        body.push_str(&format!("chain_len {}\n", opts.chain_len.max(1)));
    }
    body.push_str("proxy_dns\n");
    body.push_str("remote_dns_subnet 224\n");
    body.push_str("tcp_read_time_out 15000\n");
    body.push_str("tcp_connect_time_out 8000\n\n");
    body.push_str("[ProxyList]\n");
    if opts.tor_first {
        body.push_str(&tor_line);
        body.push('\n');
    }
    for p in entries {
        body.push_str(&p.to_line());
        body.push('\n');
    }
    if !opts.tor_first {
        body.push_str(&tor_line);
        body.push('\n');
    }

    // 0600 atômico na criação (sem janela 0644) e sem seguir symlinks
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            return Err(GhostError::Config(format!("recusando gravar em symlink: {}", path.display())));
        }
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|e| GhostError::IoContext {
            ctx: format!("gravar {}", path.display()),
            source: e,
        })?;
    f.write_all(body.as_bytes()).map_err(GhostError::Io)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_forms() {
        let p = Proxy::parse("socks5://u:p@1.2.3.4:1080").unwrap();
        assert_eq!((p.kind, p.host.as_str(), p.port), (ProxyKind::Socks5, "1.2.3.4", 1080));
        assert_eq!(p.user.as_deref(), Some("u"));
        let p = Proxy::parse("http://proxy.example:8080").unwrap();
        assert_eq!((p.kind, p.port), (ProxyKind::Http, 8080));
        let p = Proxy::parse("example.com").unwrap();
        assert_eq!(p.port, 1080);
        assert_eq!(p.url(), "socks5://example.com:1080");
    }

    #[test]
    fn rejects_conf_injection() {
        // newline injetaria uma linha nova no [ProxyList]
        assert!(Proxy::parse("socks5://1.2.3.4:1080\nhttp evil 8080").is_err());
        assert!(Proxy::parse("socks5://evil host:1080").is_err());
        assert!(Proxy::parse("socks5://bad\nuser:1080@1.2.3.4:1080").is_err());
        assert!(Proxy::parse("socks5://u\np@1.2.3.4:1080").is_err());
        assert!(Proxy::parse("socks5://:1080").is_err());
    }

    #[test]
    fn line_format_is_proxychains_compatible() {
        let p = Proxy::parse("socks5://user:secret@10.0.0.1:9050").unwrap();
        assert_eq!(p.to_line(), "socks5 10.0.0.1 9050 user secret");
    }
}
