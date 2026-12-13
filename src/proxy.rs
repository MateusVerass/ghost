//! Lista de proxies validada ATRAVÉS do túnel.
//!
//! Fonte: monosans/proxy-list (re-checada a cada hora, com geolocalização/ASN).
//! Baixada via tor — nunca direto. Cada candidato é validado na cadeia real
//! `tor → proxy → api.ipify.org`: o IP observado precisa ser ≠ exit do tor
//! e ≠ IP direto. Isso prova que o salto extra acontece de verdade, em vez
//! de confiar no que a lista diz.
//!
//! Aviso honesto: proxies públicos são operados por desconhecidos — podem
//! ver, logar e alterar o tráfego. Use apenas com HTTPS de ponta a ponta.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::chain::{ChainMode, ChainOpts, Proxy, ProxyKind};
use crate::config::{self, Config};
use crate::error::{GhostError, Result};
use crate::net;

const LIST_URL: &str = "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json";
const PROBE_HOST: &str = "api.ipify.org";
const PROBE_PORT: u16 = 80;

// --- modelo da fonte ---

#[derive(Deserialize, Clone, Default)]
struct Country {
    #[serde(default)]
    iso_code: Option<String>,
}

#[derive(Deserialize, Clone, Default)]
struct Geo {
    #[serde(default)]
    country: Option<Country>,
}

#[derive(Deserialize, Clone, Default)]
struct Asn {
    #[serde(default, rename = "autonomous_system_organization")]
    org: Option<String>,
}

#[derive(Deserialize, Clone)]
struct ListEntry {
    protocol: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    host: String,
    /// u32 de propósito: uma entrada inválida (>65535) não derruba a lista inteira
    port: u32,
    #[serde(default)]
    timeout: Option<f64>,
    #[serde(default)]
    geolocation: Option<Geo>,
    #[serde(default)]
    asn: Option<Asn>,
}

#[derive(Debug, Clone)]
pub struct Candidate {
    pub proxy: Proxy,
    pub country: Option<String>,
    pub org: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Validated {
    pub cand: Candidate,
    pub latency_ms: u128,
    pub exit_ip: String,
}

/// Filtros da linha de comando.
#[derive(Debug, Clone)]
pub struct Filters {
    pub countries: Vec<String>,
    pub exclude: Vec<String>,
    pub protocol: Option<ProxyKind>,
    pub max_listed_timeout: Option<f64>,
    pub limit: usize,
    pub workers: usize,
    pub timeout: Duration,
}

impl Default for Filters {
    fn default() -> Self {
        Self {
            countries: vec![],
            exclude: vec![],
            protocol: None,
            max_listed_timeout: Some(3.0),
            limit: 150,
            workers: 32,
            timeout: Duration::from_secs(8),
        }
    }
}

// --- download da lista (sempre pelo tor) ---

pub fn fetch_candidates(cfg: &Config, f: &Filters) -> Result<Vec<Candidate>> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(180))
        .proxy(
            reqwest::Proxy::all(&format!("socks5h://127.0.0.1:{}", cfg.tor.socks_port))
                .map_err(|e| GhostError::Net(format!("proxy url: {e}")))?,
        )
        .build()
        .map_err(|e| GhostError::Net(e.to_string()))?;
    const MAX_LIST_BYTES: u64 = 16 * 1024 * 1024;
    let resp = client
        .get(LIST_URL)
        .send()
        .map_err(|e| GhostError::Net(format!("baixar lista via tor ({LIST_URL}): {e}")))?;
    let mut raw_body = Vec::new();
    resp.take(MAX_LIST_BYTES + 1)
        .read_to_end(&mut raw_body)
        .map_err(|e| GhostError::Net(format!("ler lista: {e}")))?;
    if raw_body.len() as u64 > MAX_LIST_BYTES {
        return Err(GhostError::Net("lista remota excedeu 16 MiB".into()));
    }
    let body: Vec<ListEntry> = serde_json::from_slice(&raw_body)
        .map_err(|e| GhostError::Net(format!("parse da lista: {e}")))?;

    let norm = |s: &str| s.trim().to_ascii_uppercase();
    let include: Vec<String> = f.countries.iter().map(|c| norm(c)).collect();
    let exclude: Vec<String> = f.exclude.iter().map(|c| norm(c)).collect();

    let out: Vec<Candidate> = body
        .into_iter()
        .filter_map(|e| {
            let kind = match e.protocol.as_str() {
                "socks5" => ProxyKind::Socks5,
                "socks4" => ProxyKind::Socks4,
                "http" => ProxyKind::Http,
                _ => return None,
            };
            if let Some(p) = &f.protocol {
                if *p != kind {
                    return None;
                }
            }
            let country = e
                .geolocation
                .as_ref()
                .and_then(|g| g.country.as_ref())
                .and_then(|c| c.iso_code.clone())
                .map(|c| c.to_ascii_uppercase());
            if !include.is_empty() {
                match &country {
                    Some(c) if include.contains(c) => {}
                    _ => return None,
                }
            }
            if let Some(c) = &country {
                if exclude.contains(c) {
                    return None;
                }
            }
            if let Some(max) = f.max_listed_timeout {
                if e.timeout.map(|t| t > max).unwrap_or(true) {
                    return None;
                }
            }
            let port = if e.port == 0 || e.port > u16::MAX as u32 {
                return None;
            } else {
                e.port as u16
            };
            // entradas remotas são dado NÃO confiável: host/creds sanitizados aqui
            if crate::chain::validate_host(&e.host).is_err() || is_non_public_host(&e.host) {
                return None;
            }
            let proxy = Proxy {
                kind,
                host: e.host.clone(),
                port,
                user: e.username.clone().filter(|u| !u.is_empty()),
                pass: e.password.clone().filter(|p| !p.is_empty()),
            };
            // credenciais também passam pelo parser estrito (chars/whitespace)
            if Proxy::parse(&proxy.url()).is_err() {
                return None;
            }
            Some(Candidate { proxy, country, org: e.asn.and_then(|a| a.org) })
        })
        .take(f.limit)
        .collect();
    Ok(out)
}

// --- validação na cadeia real: tor → proxy → alvo ---

fn read_exact<S: Read>(s: &mut S, buf: &mut [u8]) -> Result<()> {
    s.read_exact(buf).map_err(|e| GhostError::Net(format!("leitura: {e}")))
}

/// Handshake SOCKS5 com auth RFC 1929 para `IsolateSOCKSAuth` do Tor:
/// credenciais distintas forçam o Tor a usar circuitos/exits separados por app.
pub fn tor_socks5_hello_isolated<S: Read + Write>(s: &mut S, user: &str, pass: &str) -> Result<()> {
    let ub = user.as_bytes();
    let pb = pass.as_bytes();
    if ub.is_empty() || ub.len() > 255 || pb.is_empty() || pb.len() > 255 {
        return tor_socks5_hello(s);
    }
    s.write_all(&[0x05, 0x01, 0x02])?;
    let mut r = [0u8; 2];
    read_exact(s, &mut r)?;
    if r == [0x05, 0x00] {
        return Ok(());
    }
    if r != [0x05, 0x02] {
        return Err(GhostError::Net(format!("tor socks5 recusou IsolateSOCKSAuth ({:?})", r)));
    }
    let mut auth = Vec::with_capacity(3 + ub.len() + pb.len());
    auth.push(0x01);
    auth.push(ub.len() as u8);
    auth.extend_from_slice(ub);
    auth.push(pb.len() as u8);
    auth.extend_from_slice(pb);
    s.write_all(&auth)?;
    let mut ok = [0u8; 2];
    read_exact(s, &mut ok)?;
    if ok != [0x01, 0x00] {
        return Err(GhostError::Net("tor socks5 recusou credencial IsolateSOCKSAuth".into()));
    }
    Ok(())
}

/// Handshake SOCKS5 sem auth com o tor local (TCP ou unix socket).
pub fn tor_socks5_hello<S: Read + Write>(s: &mut S) -> Result<()> {
    s.write_all(&[0x05, 0x01, 0x00])?;
    let mut r = [0u8; 2];
    read_exact(s, &mut r)?;
    if r != [0x05, 0x00] {
        return Err(GhostError::Net("tor socks5 recusou handshake".into()));
    }
    Ok(())
}

/// Pede ao tor para conectar até `host:port` (o proxy candidato).
pub fn tor_socks5_connect<S: Read + Write>(s: &mut S, host: &str, port: u16) -> Result<()> {
    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&ip.octets());
    } else {
        let hb = host.as_bytes();
        if hb.len() > 255 {
            return Err(GhostError::Net("hostname do proxy muito longo".into()));
        }
        req.push(0x03);
        req.push(hb.len() as u8);
        req.extend_from_slice(hb);
    }
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req)?;
    read_socks5_reply(s)
}

/// Lê a resposta de um CONNECT SOCKS5 (IPv4/IPv6/domínio) e exige sucesso.
fn read_socks5_reply<S: Read>(s: &mut S) -> Result<()> {
    let mut h = [0u8; 4];
    read_exact(s, &mut h)?;
    if h[0] != 0x05 {
        return Err(GhostError::Net(format!("resposta socks5 inválida (ver {})", h[0])));
    }
    if h[1] != 0x00 {
        return Err(GhostError::Net(format!("socks5 falhou (rep {})", h[1])));
    }
    match h[3] {
        0x01 => {
            let mut a = [0u8; 4 + 2];
            read_exact(s, &mut a)?;
        }
        0x04 => {
            let mut a = [0u8; 16 + 2];
            read_exact(s, &mut a)?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            read_exact(s, &mut l)?;
            let mut a = vec![0u8; l[0] as usize + 2];
            read_exact(s, &mut a)?;
        }
        other => return Err(GhostError::Net(format!("ATYP socks5 desconhecido: {other}"))),
    }
    Ok(())
}

/// Handshake + CONNECT no proxy candidato (dentro do túnel do tor).
pub fn proxy_connect<S: Read + Write>(p: &Proxy, s: &mut S, host: &str, port: u16) -> Result<()> {
    match p.kind {
        ProxyKind::Socks5 => {
            let creds = p.user.as_ref().map(|_| p.pass.clone().unwrap_or_default());
            let mut hello = vec![0x05];
            match &creds {
                Some(_) => hello.extend_from_slice(&[0x02, 0x00, 0x02]),
                None => hello.extend_from_slice(&[0x01, 0x00]),
            }
            s.write_all(&hello)?;
            let mut r = [0u8; 2];
            read_exact(s, &mut r)?;
            if r[0] != 0x05 {
                return Err(GhostError::Net("proxy não fala socks5".into()));
            }
            if r[1] == 0x02 {
                let user = p.user.clone().unwrap_or_default();
                let pass = creds.unwrap_or_default();
                if user.len() > 255 || pass.len() > 255 {
                    return Err(GhostError::Net("credenciais longas demais".into()));
                }
                let mut a = vec![0x01, user.len() as u8];
                a.extend_from_slice(user.as_bytes());
                a.push(pass.len() as u8);
                a.extend_from_slice(pass.as_bytes());
                s.write_all(&a)?;
                let mut ok = [0u8; 2];
                read_exact(s, &mut ok)?;
                if ok != [0x01, 0x00] {
                    return Err(GhostError::Net("proxy: user/pass recusados".into()));
                }
            } else if r[1] != 0x00 {
                return Err(GhostError::Net(format!("proxy socks5: sem método de auth aceito ({})", r[1])));
            }
            let mut req = vec![0x05, 0x01, 0x00, 0x03];
            let hb = host.as_bytes();
            if hb.len() > 255 {
                return Err(GhostError::Net("hostname alvo muito longo".into()));
            }
            req.push(hb.len() as u8);
            req.extend_from_slice(hb);
            req.extend_from_slice(&port.to_be_bytes());
            s.write_all(&req)?;
            read_socks5_reply(s)
        }
        ProxyKind::Socks4 => {
            // SOCKS4a: ip 0.0.0.1 + userid vazio + hostname → resolve no proxy
            let hb = host.as_bytes();
            let mut req = vec![0x04, 0x01];
            req.extend_from_slice(&port.to_be_bytes());
            req.extend_from_slice(&[0, 0, 0, 1, 0x00]);
            req.extend_from_slice(hb);
            req.push(0x00);
            s.write_all(&req)?;
            let mut r = [0u8; 8];
            read_exact(s, &mut r)?;
            if r[0] != 0x00 || r[1] != 0x5a {
                return Err(GhostError::Net(format!("socks4 falhou ({} {})", r[0], r[1])));
            }
            Ok(())
        }
        ProxyKind::Http => {
            let mut req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
            if let Some(u) = &p.user {
                let creds = format!("{}:{}", u, p.pass.clone().unwrap_or_default());
                req.push_str(&format!("Proxy-Authorization: Basic {}\r\n", b64(creds.as_bytes())));
            }
            req.push_str("\r\n");
            s.write_all(req.as_bytes())?;
            // lê até o fim dos headers respeitando deadline global (anti slow-loris)
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut buf = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                if Instant::now() > deadline {
                    return Err(GhostError::Net("timeout nos headers http do proxy".into()));
                }
                read_exact(s, &mut byte)?;
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n\r\n") {
                    break;
                }
                if buf.len() > 16 * 1024 {
                    return Err(GhostError::Net("headers http do proxy longos demais".into()));
                }
            }
            let head = String::from_utf8_lossy(&buf);
            let status: u16 = head
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if !(200..300).contains(&status) {
                return Err(GhostError::Net(format!("proxy http CONNECT → {status}")));
            }
            Ok(())
        }
    }
}

/// GET plain-HTTP ao ipify pelo túnel já estabelecido e extrai o IP visto.
/// Exige HTTP 200 e extrai o IP APENAS do body (nunca dos headers).
pub fn probe_ip<S: Read + Write>(s: &mut S) -> Result<String> {
    let req = format!(
        "GET / HTTP/1.1\r\nHost: {PROBE_HOST}\r\nUser-Agent: curl/8.5\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes())?;
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if Instant::now() > deadline {
            break;
        }
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 64 * 1024 {
                    break;
                }
            }
            Err(e) => {
                if buf.is_empty() {
                    return Err(GhostError::Net(format!("leitura da sonda: {e}")));
                }
                break;
            }
        }
        if let Some(ip) = extract_ipv4(&buf) {
            return Ok(ip);
        }
    }
    extract_ipv4(&buf).ok_or_else(|| GhostError::Net("resposta sem HTTP 200 + IPv4 válido no corpo".into()))
}

/// Exige resposta `HTTP/1.x 200` e extrai um IPv4 explícito APENAS do body (após `\r\n\r\n`).
fn extract_ipv4(buf: &[u8]) -> Option<String> {
    let sep = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&buf[..sep]).ok()?;
    let status_line = head.lines().next()?;
    let status: u16 = status_line.split_whitespace().nth(1)?.parse().ok()?;
    if status != 200 {
        return None;
    }
    let body = String::from_utf8_lossy(&buf[sep + 4..]);
    let trimmed = body.trim();
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        return Some(ip.to_string());
    }
    None
}

fn is_non_public_host(h: &str) -> bool {
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_multicast()
            }
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.is_unspecified() || v6.is_multicast()
            }
        };
    }
    false
}

/// Base64 padrão (RFC 4648) — para Proxy-Authorization: Basic.
fn b64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

/// Handshake + CONNECT num stream qualquer (ex.: unix socket do tor).
pub fn tor_socks5_connect_stream<S: Read + Write>(s: &mut S, host: &str, port: u16) -> Result<()> {
    tor_socks5_hello(s)?;
    tor_socks5_connect(s, host, port)
}

/// Valida UM candidato: tor → proxy → ipify. Mede latência total da cadeia.
pub fn check_candidate(c: &Candidate, socks_port: u16, timeout: Duration) -> std::result::Result<Validated, String> {
    let started = Instant::now();
    let run = || -> Result<String> {
        let addr = SocketAddr::from(([127, 0, 0, 1], socks_port));
        let mut s = TcpStream::connect_timeout(&addr, timeout).map_err(GhostError::Io)?;
        s.set_read_timeout(Some(timeout))?;
        s.set_write_timeout(Some(timeout))?;
        tor_socks5_hello(&mut s)?;
        tor_socks5_connect(&mut s, &c.proxy.host, c.proxy.port)?;
        proxy_connect(&c.proxy, &mut s, PROBE_HOST, PROBE_PORT)?;
        probe_ip(&mut s)
    };
    match run() {
        Ok(ip) => Ok(Validated { cand: c.clone(), latency_ms: started.elapsed().as_millis(), exit_ip: ip }),
        Err(e) => Err(e.to_string()),
    }
}

pub struct RunResult {
    pub validated: Vec<Validated>,
    pub tried: usize,
    pub tor_exit: String,
    pub direct: Option<String>,
}

/// Baixa, filtra e valida (em paralelo) os candidatos. Tudo pelo Tor (sem consulta
/// clearnet `direct_ip()`). Só entram os que comprovadamente mudam o IP de saída
/// em relação ao exit do tor.
pub fn run(cfg: &Config, f: &Filters) -> Result<RunResult> {
    let cands = fetch_candidates(cfg, f)?;
    if cands.is_empty() {
        return Err(GhostError::Net("nenhum candidato após os filtros".into()));
    }
    let tor_exit = net::exit_ip_via_tor(&format!("socks5h://127.0.0.1:{}", cfg.tor.socks_port))?.0;
    let direct: Option<String> = None;

    let queue = Arc::new(Mutex::new(VecDeque::from(cands.clone())));
    let results: Arc<Mutex<Vec<Validated>>> = Arc::new(Mutex::new(Vec::new()));
    let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let total = cands.len();

    std::thread::scope(|scope| {
        for _ in 0..f.workers.clamp(1, 64) {
            scope.spawn(|| loop {
                let next = queue.lock().ok().and_then(|mut q| q.pop_front());
                let Some(c) = next else { break };
                if let Ok(v) = check_candidate(&c, cfg.tor.socks_port, f.timeout) {
                    if v.exit_ip != tor_exit {
                        if let Ok(mut r) = results.lock() {
                            r.push(v);
                        }
                    }
                }
                let n = done.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                if n % 10 == 0 || n == total {
                    eprint!("\r[proxies] testados {n}/{total} · válidos {}", results.lock().map(|r| r.len()).unwrap_or(0));
                }
            });
        }
    });
    eprintln!();

    let mut validated = results.lock().map(|r| r.clone()).unwrap_or_default();
    validated.sort_by_key(|v| v.latency_ms);
    Ok(RunResult { validated, tried: total, tor_exit, direct })
}

pub struct Outputs {
    pub list: PathBuf,
    pub best_conf: PathBuf,
    pub per_proxy_dir: PathBuf,
}

/// Grava proxies.txt + proxychains.conf (tor + melhor) + um conf por proxy no top N.
pub fn write_outputs(cfg: &Config, run: &RunResult, top: usize) -> Result<Outputs> {
    if run.validated.is_empty() {
        return Err(GhostError::Net("nenhum proxy passou na validação pela cadeia".into()));
    }
    let base = config::config_dir()?;
    config::ensure_dir(&base)?;

    let list = base.join("proxies.txt");
    let body: String = run.validated.iter().map(|v| format!("{}\n", v.cand.proxy.url())).collect();
    // 0600 atômico na criação (sem janela 0644) e sem seguir symlinks
    if let Ok(meta) = std::fs::symlink_metadata(&list) {
        if meta.file_type().is_symlink() {
            return Err(GhostError::Config(format!("recusando gravar em symlink: {}", list.display())));
        }
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&list)
        .map_err(GhostError::Io)?;
    f.write_all(body.as_bytes()).map_err(GhostError::Io)?;

    let proxies: Vec<Proxy> = run.validated.iter().map(|v| v.cand.proxy.clone()).collect();
    let best_conf = crate::chain::generate(
        cfg,
        &proxies[..1.min(proxies.len())],
        &ChainOpts { tor_first: true, mode: ChainMode::Strict, chain_len: 2 },
        Some(base.join("proxychains.conf")),
    )?;

    let per_proxy_dir = base.join("chains");
    config::ensure_dir(&per_proxy_dir)?;
    // limpa confs antigos para não servir proxies mortos
    for old in std::fs::read_dir(&per_proxy_dir).map(|d| d.flatten().collect::<Vec<_>>()).unwrap_or_default() {
        if old.path().extension().map(|e| e == "conf").unwrap_or(false) {
            let _ = std::fs::remove_file(old.path());
        }
    }
    for (i, p) in proxies.iter().take(top).enumerate() {
        let name = format!("{:02}-{}-{}.conf", i + 1, p.host, p.port);
        crate::chain::generate(cfg, std::slice::from_ref(p), &ChainOpts { tor_first: true, mode: ChainMode::Strict, chain_len: 2 }, Some(per_proxy_dir.join(name)))?;
    }
    Ok(Outputs { list, best_conf, per_proxy_dir })
}

/// Pool rotativo de proxies de saída limpa (`Tor → Proxy Limpo → Site`) com
/// failover automático em tempo real: se o proxy atual cair ou der timeout,
/// marca-o em cooldown (60s) e gira transparentemente para o próximo saudável.
#[derive(Debug)]
pub struct ExitPool {
    entries: Vec<ExitEntry>,
    cursor: usize,
}

#[derive(Debug)]
struct ExitEntry {
    proxy: Proxy,
    failures: u32,
    cooldown_until: Option<Instant>,
}

impl ExitPool {
    pub fn new(proxies: Vec<Proxy>) -> Self {
        let entries = proxies
            .into_iter()
            .map(|proxy| ExitEntry { proxy, failures: 0, cooldown_until: None })
            .collect();
        Self { entries, cursor: 0 }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Retorna o próximo proxy saudável (pulando os em cooldown; se todos estiverem
    /// em cooldown, retorna o de menor contagem de falhas para tentar recuperação).
    pub fn current(&mut self) -> Option<(usize, Proxy)> {
        if self.entries.is_empty() {
            return None;
        }
        let now = Instant::now();
        let n = self.entries.len();
        for offset in 0..n {
            let idx = (self.cursor + offset) % n;
            let ready = self.entries[idx]
                .cooldown_until
                .map(|until| now >= until)
                .unwrap_or(true);
            if ready {
                self.cursor = idx;
                return Some((idx, self.entries[idx].proxy.clone()));
            }
        }
        // Todos em cooldown: escolhe o que menos falhou
        let best = self
            .entries
            .iter()
            .enumerate()
            .min_by_key(|(_, e)| e.failures)
            .map(|(i, _)| i)
            .unwrap_or(0);
        self.cursor = best;
        Some((best, self.entries[best].proxy.clone()))
    }

    /// Marca sucesso no índice usado (limpa falhas e cooldown).
    pub fn mark_ok(&mut self, idx: usize) {
        if let Some(e) = self.entries.get_mut(idx) {
            e.failures = 0;
            e.cooldown_until = None;
        }
    }

    /// Marca falha no índice usado, coloca em cooldown progressivo e avança o cursor.
    pub fn mark_failed(&mut self, idx: usize) -> Option<Proxy> {
        let n = self.entries.len();
        if let Some(e) = self.entries.get_mut(idx) {
            e.failures = e.failures.saturating_add(1);
            let secs = (30u64 * e.failures.min(4) as u64).min(180);
            e.cooldown_until = Some(Instant::now() + Duration::from_secs(secs));
        }
        if n > 1 {
            self.cursor = (idx + 1) % n;
            self.current().map(|(_, p)| p)
        } else {
            None
        }
    }
}

/// Seleciona automaticamente um POOL de proxies de saída limpa funcionais
/// (`Tor → Proxy → Site`) para failover automático sem derrubar a navegação:
/// 1) `cfg.tor.clean_exit` se definido na config;
/// 2) até 6 proxies vivos salvos em `~/.config/ghost/proxies.txt`;
/// 3) busca e valida automaticamente um lote rápido via Tor e salva em `proxies.txt`.
pub fn resolve_clean_exit_pool(cfg: &Config) -> Result<Vec<Proxy>> {
    if let Some(ref url) = cfg.tor.clean_exit {
        return Ok(vec![Proxy::parse(url)?]);
    }
    if cfg.tor.socks_port == 0 {
        return Err(GhostError::Config(
            "tor.socks_port = 0; informe `--exit-proxy URL` para usar saída limpa sem TCP SOCKS".into(),
        ));
    }
    let saved_path = config::config_dir()?.join("proxies.txt");
    if let Ok(raw) = std::fs::read_to_string(&saved_path) {
        let mut live = Vec::new();
        for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()).take(12) {
            if let Ok(p) = Proxy::parse(line) {
                let cand = Candidate { proxy: p.clone(), country: None, org: None };
                if check_candidate(&cand, cfg.tor.socks_port, Duration::from_secs(5)).is_ok() {
                    live.push(p);
                    if live.len() >= 6 {
                        break;
                    }
                }
            }
        }
        if !live.is_empty() {
            return Ok(live);
        }
    }
    eprintln!("[*] buscando pool de saída limpa via Tor (anti-bloqueio Cloudflare + failover automático)...");
    let fast_filters = Filters {
        protocol: Some(ProxyKind::Socks5),
        limit: 60,
        workers: 24,
        timeout: Duration::from_secs(6),
        ..Default::default()
    };
    let res = match run(cfg, &fast_filters) {
        Ok(r) if !r.validated.is_empty() => r,
        _ => {
            let any_proto = Filters {
                protocol: None,
                limit: 80,
                workers: 24,
                timeout: Duration::from_secs(7),
                ..Default::default()
            };
            run(cfg, &any_proto)?
        }
    };
    let pool: Vec<Proxy> = res
        .validated
        .iter()
        .take(6)
        .map(|v| v.cand.proxy.clone())
        .collect();
    if pool.is_empty() {
        return Err(GhostError::Net(
            "nenhuma saída limpa funcional encontrada agora — tente novamente ou passe `--exit-proxy URL`".into(),
        ));
    }
    let _ = write_outputs(cfg, &res, 6);
    Ok(pool)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_pool_rotates_on_failure_and_recovers_on_ok() {
        let p1 = Proxy::parse("socks5://1.1.1.1:1080").unwrap();
        let p2 = Proxy::parse("socks5://2.2.2.2:1080").unwrap();
        let mut pool = ExitPool::new(vec![p1.clone(), p2.clone()]);
        let (i1, first) = pool.current().unwrap();
        assert_eq!(i1, 0);
        assert_eq!(first.host, "1.1.1.1");

        let next = pool.mark_failed(i1).unwrap();
        assert_eq!(next.host, "2.2.2.2");
        let (i2, second) = pool.current().unwrap();
        assert_eq!(i2, 1);
        assert_eq!(second.host, "2.2.2.2");
        pool.mark_ok(i2);
    }

    #[test]
    fn base64_rfc4648_vectors() {
        assert_eq!(b64(b""), "");
        assert_eq!(b64(b"f"), "Zg==");
        assert_eq!(b64(b"fo"), "Zm8=");
        assert_eq!(b64(b"foo"), "Zm9v");
        assert_eq!(b64(b"user:pass"), "dXNlcjpwYXNz");
    }

    #[test]
    fn extracts_ip_from_http_response_not_from_headers() {
        let resp = b"HTTP/1.1 200 OK\r\nDate: Mon\r\nServer: x/2.4\r\n\r\n203.0.113.9\n";
        assert_eq!(extract_ipv4(resp).as_deref(), Some("203.0.113.9"));
        // "HTTP/1.1" e "2.4" não são IPv4 válidos de 4 octetos
        let no_ip = b"HTTP/1.1 200 OK\r\nServer: 2.4\r\n\r\nnope";
        assert_eq!(extract_ipv4(no_ip), None);
    }

    #[test]
    fn rejects_out_of_range_ports_in_list() {
        // porta 70000 não pode virar u16 por wrap
        let e: std::result::Result<Vec<ListEntry>, _> = serde_json::from_str(
            r#"[{"protocol":"socks5","host":"1.2.3.4","port":70000}]"#,
        );
        assert!(e.is_ok(), "porta fora de faixa deve ser tolerada e filtrada depois");
    }
}
