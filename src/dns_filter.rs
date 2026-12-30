//! DNS Content Blocker integrado (inspirado no Mullvad DNS Blocker).
//!
//! Filtra consultas DNS diretamente no relay do sandbox (`127.0.0.1:53`) em <1ms,
//! retornando `NXDOMAIN` antes mesmo do pacote sair para a rede Tor:
//! - Categorias configuráveis: `ads`, `trackers`, `malware`, `adult`, `gambling`, `social`
//! - Domínios customizados (`dns.custom_block`) e exceções (`dns.allow`)
//! - Atualização opcional de listas completas (`ghost dns update`) sempre via Tor.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::config::{self, Config, DnsSection};
use crate::error::{GhostError, Result};

const DNS_CACHE_MAX_ENTRIES: usize = 4096;
const DNS_CACHE_TTL_SECS: u64 = 300;
const DNS_MAX_INFLIGHT: usize = 64;

/// Regras base embutidas por categoria (funcionam offline / zero-config).
const BUILTIN_ADS: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "ads.yahoo.com",
    "adnxs.com",
    "adsrvr.org",
    "taboola.com",
    "outbrain.com",
    "criteo.com",
    "pubmatic.com",
    "rubiconproject.com",
    "openx.net",
    "amazon-adsystem.com",
    "moatads.com",
    "advertising.com",
    "adcolony.com",
    "unityads.unity3d.com",
    "applovin.com",
];

const BUILTIN_TRACKERS: &[&str] = &[
    "google-analytics.com",
    "googletagmanager.com",
    "analytics.google.com",
    "connect.facebook.net",
    "pixel.facebook.com",
    "tr.snapchat.com",
    "analytics.tiktok.com",
    "hotjar.com",
    "mixpanel.com",
    "segment.io",
    "segment.com",
    "amplitude.com",
    "fullstory.com",
    "clarity.ms",
    "scorecardresearch.com",
    "quantserve.com",
    "newrelic.com",
    "nr-data.net",
    "sentry.io",
    "bugsnag.com",
    "branch.io",
    "appsflyer.com",
    "adjust.com",
    "telemetry.mozilla.org",
    "incoming.telemetry.mozilla.org",
    "events.data.microsoft.com",
    "vortex.data.microsoft.com",
];

const BUILTIN_MALWARE: &[&str] = &[
    "coinhive.com",
    "coin-hive.com",
    "cryptoloot.pro",
    "jsecoin.com",
    "minero.cc",
    "authedmine.com",
];

const BUILTIN_GAMBLING: &[&str] = &[
    "bet365.com",
    "betano.com",
    "betfair.com",
    "blaze.com",
    "stake.com",
    "draftkings.com",
    "fanduel.com",
    "pokerstars.com",
    "888casino.com",
    "1xbet.com",
];

const BUILTIN_SOCIAL: &[&str] = &[
    "facebook.com",
    "fbcdn.net",
    "instagram.com",
    "tiktok.com",
    "tiktokcdn.com",
    "twitter.com",
    "x.com",
    "snapchat.com",
    "linkedin.com",
    "pinterest.com",
    "threads.net",
];

const BUILTIN_ADULT: &[&str] = &[
    "pornhub.com",
    "xvideos.com",
    "xnxx.com",
    "xhamster.com",
    "redtube.com",
    "onlyfans.com",
    "chaturbate.com",
];

/// Motor de filtragem DNS em memória (lookup O(labels) por sufixo de domínio).
#[derive(Debug, Clone, Default)]
pub struct DnsFilter {
    blocked: HashSet<String>,
    allowed: HashSet<String>,
}

impl DnsFilter {
    pub fn from_config(sec: &DnsSection) -> Self {
        let mut blocked = HashSet::new();
        fn add(out: &mut HashSet<String>, list: &[&str]) {
            for &d in list {
                out.insert(d.to_ascii_lowercase());
            }
        }
        if sec.block_ads {
            add(&mut blocked, BUILTIN_ADS);
            load_cached_list("ads", &mut blocked);
        }
        if sec.block_trackers {
            add(&mut blocked, BUILTIN_TRACKERS);
            load_cached_list("trackers", &mut blocked);
        }
        if sec.block_malware {
            add(&mut blocked, BUILTIN_MALWARE);
            load_cached_list("malware", &mut blocked);
        }
        if sec.block_gambling {
            add(&mut blocked, BUILTIN_GAMBLING);
        }
        if sec.block_social {
            add(&mut blocked, BUILTIN_SOCIAL);
        }
        if sec.block_adult {
            add(&mut blocked, BUILTIN_ADULT);
        }
        for d in &sec.custom_block {
            let clean = normalize_domain(d);
            if !clean.is_empty() {
                blocked.insert(clean);
            }
        }
        let allowed: HashSet<String> = sec
            .allow
            .iter()
            .map(|d| normalize_domain(d))
            .filter(|d| !d.is_empty())
            .collect();
        Self { blocked, allowed }
    }

    pub fn rule_count(&self) -> usize {
        self.blocked.len()
    }

    pub fn is_active(&self) -> bool {
        !self.blocked.is_empty()
    }

    /// Retorna `true` se `domain` (ou qualquer domínio pai) estiver na blocklist
    /// e NÃO estiver na allowlist.
    pub fn is_blocked(&self, domain: &str) -> bool {
        if self.blocked.is_empty() {
            return false;
        }
        let norm = normalize_domain(domain);
        if norm.is_empty() || norm.ends_with(".onion") {
            return false;
        }
        if matches_any_suffix(&norm, &self.allowed) {
            return false;
        }
        matches_any_suffix(&norm, &self.blocked)
    }
}

fn normalize_domain(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn matches_any_suffix(domain: &str, set: &HashSet<String>) -> bool {
    if set.contains(domain) {
        return true;
    }
    let mut rest = domain;
    while let Some(pos) = rest.find('.') {
        rest = &rest[pos + 1..];
        if set.contains(rest) {
            return true;
        }
    }
    false
}

fn lists_dir() -> Option<PathBuf> {
    config::data_dir().ok().map(|d| d.join("dns-lists"))
}

fn load_cached_list(cat: &str, out: &mut HashSet<String>) {
    let Some(dir) = lists_dir() else { return };
    let path = dir.join(format!("{cat}.txt"));
    let Ok(raw) = fs::read_to_string(path) else { return };
    for line in raw.lines() {
        let l = line.split('#').next().unwrap_or("").trim();
        if l.is_empty() {
            continue;
        }
        // Suporta formato hosts (`0.0.0.0 domain.com`) ou domínio puro (`domain.com`)
        let dom = l.split_whitespace().last().unwrap_or("");
        let clean = normalize_domain(dom);
        if clean.contains('.') && !matches!(clean.as_str(), "localhost" | "0.0.0.0" | "127.0.0.1") {
            out.insert(clean);
        }
    }
}

/// Baixa blocklists atualizadas (HaGeZi / StevenBlack) SEMPRE através do Tor SOCKS5.
pub fn update_lists(cfg: &Config) -> Result<()> {
    let dir = config::data_dir()?.join("dns-lists");
    config::ensure_dir(&dir)?;
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(90))
        .proxy(
            reqwest::Proxy::all(&format!("socks5h://127.0.0.1:{}", cfg.tor.socks_port))
                .map_err(|e| GhostError::Net(format!("proxy url: {e}")))?,
        )
        .build()
        .map_err(|e| GhostError::Net(e.to_string()))?;

    let sources = [
        ("ads", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/light.txt"),
        ("malware", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/tif.mini.txt"),
    ];
    for (name, url) in sources {
        eprintln!("[*] baixando lista DNS '{name}' via Tor...");
        match client.get(url).send() {
            Ok(resp) if resp.status().is_success() => {
                let text = resp.text().map_err(|e| GhostError::Net(e.to_string()))?;
                let count = text.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')).count();
                fs::write(dir.join(format!("{name}.txt")), text).map_err(GhostError::Io)?;
                println!("[+] lista '{name}' atualizada ({count} domínios)");
            }
            Ok(resp) => eprintln!("[!] lista '{name}' retornou HTTP {}", resp.status()),
            Err(e) => eprintln!("[!] falha ao baixar lista '{name}': {e}"),
        }
    }
    Ok(())
}

/// Constrói resposta DNS NXDOMAIN (RCODE=3) para um pacote de query DNS válido.
pub fn build_nxdomain_reply(query: &[u8]) -> Option<Vec<u8>> {
    build_empty_reply(query, 3)
}

/// Constrói resposta DNS NODATA (RCODE=0, ANCOUNT=0) — usada p/ AAAA em modo IPv4-only.
pub fn build_nodata_reply(query: &[u8]) -> Option<Vec<u8>> {
    build_empty_reply(query, 0)
}

fn build_empty_reply(query: &[u8], rcode: u8) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    // Encontra o fim da seção Question (QNAME + QTYPE(2) + QCLASS(2))
    let mut i = 12usize;
    while i < query.len() {
        let len = query[i] as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if len > 63 || i + len > query.len() {
            return None;
        }
        i += len;
    }
    if i + 4 > query.len() {
        return None;
    }
    let q_end = i + 4;
    let mut resp = Vec::with_capacity(q_end);
    resp.extend_from_slice(&query[..q_end]);
    // QR=1 (response), RD copiado da query, RA=1, RCODE=rcode
    resp[2] = 0x80 | (query[2] & 0x01);
    resp[3] = 0x80 | (rcode & 0x0f);
    // ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    resp[6..12].fill(0);
    Some(resp)
}

/// Extrai `(qname_normalizado, qtype)` da 1ª Question de uma query DNS UDP.
pub fn parse_dns_question(pkt: &[u8]) -> Option<(String, u16)> {
    if pkt.len() < 17 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut i = 12usize;
    let mut labels = Vec::new();
    while i < pkt.len() {
        let len = pkt[i] as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if len > 63 || i + len > pkt.len() {
            return None;
        }
        let lbl = std::str::from_utf8(&pkt[i..i + len]).ok()?;
        labels.push(lbl.to_ascii_lowercase());
        i += len;
    }
    if i + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[i], pkt[i + 1]]);
    Some((labels.join("."), qtype))
}

/// Domínios locais/mDNS/sufixos de `search lan` que nunca devem atravessar o Tor.
pub fn is_local_search_domain(domain: &str) -> bool {
    let d = normalize_domain(domain);
    if d.is_empty() || !d.contains('.') {
        return true;
    }
    d.ends_with(".lan")
        || d.ends_with(".local")
        || d.ends_with(".home")
        || d.ends_with(".home.arpa")
        || d.ends_with(".internal")
        || d.ends_with(".localdomain")
        || d.ends_with(".in-addr.arpa")
        || d.ends_with(".ip6.arpa")
}

/// Porta local do proxy de cache+filtro DNS transparente (`dns_port + 1`).
pub fn cache_port(dns_port: u16) -> Option<u16> {
    if dns_port == 0 {
        None
    } else {
        dns_port.checked_add(1)
    }
}

/// Testa em <150ms se o proxy de cache DNS local está escutando na porta `port`.
pub fn probe_cache_port(port: u16) -> bool {
    let Ok(sock) = UdpSocket::bind("127.0.0.1:0") else {
        return false;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(150)));
    // Query mínima para `probe.lan` (A, IN) — respondida em <0.1ms com NXDOMAIN
    let q: [u8; 27] = [
        0x42, 0x24, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        5, b'p', b'r', b'o', b'b', b'e', 3, b'l', b'a', b'n', 0,
        0x00, 0x01, 0x00, 0x01,
    ];
    let dst = SocketAddr::from(([127, 0, 0, 1], port));
    if sock.send_to(&q, dst).is_err() {
        return false;
    }
    let mut buf = [0u8; 128];
    matches!(sock.recv_from(&mut buf), Ok((n, _)) if n >= 12 && buf[0] == 0x42 && buf[1] == 0x24)
}

/// Verifica se `domain` (ou algum domínio pai) está na lista `bypass_domains`.
/// Nunca dá match em `.onion`.
pub fn matches_bypass_domain(domain: &str, bypass: &HashSet<String>) -> bool {
    if bypass.is_empty() {
        return false;
    }
    let norm = normalize_domain(domain);
    if norm.is_empty() || norm.ends_with(".onion") {
        return false;
    }
    matches_any_suffix(&norm, bypass)
}

/// Pula um nome DNS (labels normais ou ponteiro de compressão `0xC0..`) a partir de `pos`.
fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0usize;
    while pos < pkt.len() {
        let len = pkt[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 2 > pkt.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if len > 63 {
            return None;
        }
        pos = pos.checked_add(1 + len as usize)?;
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
    None
}

/// Extrai todos os registros IPv4 (`TYPE=A`, `CLASS=IN`, `RDLENGTH=4`) da seção Answer
/// de uma resposta DNS UDP para popular `nftables @bypass_v4`.
pub fn extract_a_records(pkt: &[u8]) -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();
    if pkt.len() < 12 {
        return ips;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if ancount == 0 {
        return ips;
    }
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, pos) else { return ips };
        if next + 4 > pkt.len() {
            return ips;
        }
        pos = next + 4;
    }
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(pkt, pos) else { break };
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_start = next + 10;
        if rdata_start + rdlen > pkt.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            ips.push(Ipv4Addr::new(
                pkt[rdata_start],
                pkt[rdata_start + 1],
                pkt[rdata_start + 2],
                pkt[rdata_start + 3],
            ));
        }
        pos = rdata_start + rdlen;
    }
    ips
}

fn normalize_domain_set(list: &[String]) -> HashSet<String> {
    list.iter()
        .map(|d| normalize_domain(d))
        .filter(|d| !d.is_empty() && !d.ends_with(".onion"))
        .collect()
}

/// Inicia em background o proxy UDP de cache DNS + Content Blocker + bloqueio instantâneo
/// de sufixos `.lan`/IPv6 (`AAAA`) + auto-bypass por domínio (`nftables @bypass_v4`)
/// na frente do `DNSPort` do Tor (`127.0.0.1:upstream_port`).
///
/// Reduz DNS repetido de ~200ms (Tor) para <0.2ms e corta ~50% das queries (AAAA + ads/trackers).
pub fn spawn_transparent_dns_cache(
    listen_port: u16,
    upstream_port: u16,
    filter: DnsFilter,
    bypass_domains: Vec<String>,
) {
    let Ok(sock) = UdpSocket::bind(("127.0.0.1", listen_port)) else {
        return;
    };
    let sock = Arc::new(sock);
    let upstream = SocketAddr::from(([127, 0, 0, 1], upstream_port));
    let filter = Arc::new(filter);
    let bypass_set = Arc::new(Mutex::new(normalize_domain_set(&bypass_domains)));
    let cache: Arc<Mutex<HashMap<(String, u16), (Vec<u8>, Instant)>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let inflight = Arc::new(AtomicUsize::new(0));

    // Recarrega `firewall.bypass_domains` a cada 5s para que `sudo ghost split-tunnel domain-add`
    // entre em vigor ao vivo sem precisar reiniciar o `ghost.service`.
    let bypass_reloader = bypass_set.clone();
    thread::spawn(move || loop {
        thread::sleep(Duration::from_secs(5));
        if let Ok(cfg) = Config::load() {
            let fresh = normalize_domain_set(&cfg.firewall.bypass_domains);
            if let Ok(mut guard) = bypass_reloader.lock() {
                *guard = fresh;
            }
        }
    });

    thread::spawn(move || {
        let mut buf = [0u8; 1500];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                continue;
            };
            if n < 12 {
                continue;
            }
            let query = buf[..n].to_vec();
            if let Some((qname, qtype)) = parse_dns_question(&query) {
                // 1) Sufixos locais (.lan/.local/sem ponto): NXDOMAIN instantâneo (<0.1ms)
                if is_local_search_domain(&qname) {
                    if let Some(resp) = build_nxdomain_reply(&query) {
                        let _ = sock.send_to(&resp, peer);
                    }
                    continue;
                }
                let is_bypass = bypass_set
                    .lock()
                    .map(|s| matches_bypass_domain(&qname, &s))
                    .unwrap_or(false);
                // 2) Bloqueio de ads/trackers/malware configurado no ghost dns (<0.1ms)
                if !is_bypass && filter.is_blocked(&qname) {
                    if let Some(resp) = build_nxdomain_reply(&query) {
                        let _ = sock.send_to(&resp, peer);
                    }
                    continue;
                }
                // 3) Em modo transparente IPv4-only, IPv6 é bloqueado no firewall — responder
                //    NODATA imediato para AAAA (qtype=28) corta 50% do DNS sobre Tor!
                if qtype == 28 && !qname.ends_with(".onion") {
                    if let Some(resp) = build_nodata_reply(&query) {
                        let _ = sock.send_to(&resp, peer);
                    }
                    continue;
                }
                // 4) Cache em memória (não cacheia .onion)
                if !qname.ends_with(".onion") {
                    if let Ok(map) = cache.lock() {
                        if let Some((cached, exp)) = map.get(&(qname.clone(), qtype)) {
                            if Instant::now() < *exp && cached.len() >= 12 {
                                if is_bypass {
                                    let ips = extract_a_records(cached);
                                    crate::nft::add_bypass_ips_v4(&ips);
                                }
                                let mut reply = cached.clone();
                                reply[0] = query[0];
                                reply[1] = query[1];
                                let _ = sock.send_to(&reply, peer);
                                continue;
                            }
                        }
                    }
                }

                // 5) Cache miss → encaminha ao DNSPort do Tor em worker limitado
                let prev = inflight.fetch_add(1, Ordering::AcqRel);
                if prev >= DNS_MAX_INFLIGHT {
                    inflight.fetch_sub(1, Ordering::AcqRel);
                    continue;
                }
                let sock_c = sock.clone();
                let cache_c = cache.clone();
                let inflight_c = inflight.clone();
                thread::spawn(move || {
                    let _ = (|| {
                        let up = UdpSocket::bind("127.0.0.1:0").ok()?;
                        let _ = up.set_read_timeout(Some(Duration::from_secs(5)));
                        up.send_to(&query, upstream).ok()?;
                        let mut rbuf = [0u8; 1500];
                        let (rn, _) = up.recv_from(&mut rbuf).ok()?;
                        if rn >= 12 {
                            let resp = rbuf[..rn].to_vec();
                            // Para domínios em `bypass_domains`, popula @bypass_v4 no nftables
                            // ANTES de entregar a resposta DNS ao cliente (zero race condition!)
                            if is_bypass {
                                let ips = extract_a_records(&resp);
                                crate::nft::add_bypass_ips_v4(&ips);
                            }
                            let _ = sock_c.send_to(&resp, peer);
                            // Cacheia apenas respostas válidas (RCODE 0 NOERROR ou 3 NXDOMAIN)
                            let rcode = resp[3] & 0x0f;
                            if !qname.ends_with(".onion") && (rcode == 0 || rcode == 3) {
                                if let Ok(mut map) = cache_c.lock() {
                                    let now = Instant::now();
                                    if map.len() >= DNS_CACHE_MAX_ENTRIES {
                                        map.retain(|_, (_, exp)| *exp > now);
                                        if map.len() >= DNS_CACHE_MAX_ENTRIES {
                                            map.clear();
                                        }
                                    }
                                    let ttl = if rcode == 3 { 60 } else { DNS_CACHE_TTL_SECS };
                                    map.insert((qname, qtype), (resp, now + Duration::from_secs(ttl)));
                                }
                            }
                        }
                        Some(())
                    })();
                    inflight_c.fetch_sub(1, Ordering::AcqRel);
                });
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_subdomains_and_respects_allowlist_and_onion() {
        let mut sec = DnsSection::default();
        sec.block_ads = true;
        sec.block_trackers = true;
        sec.allow.push("analytics.google.com".into());
        let f = DnsFilter::from_config(&sec);

        assert!(f.is_blocked("doubleclick.net"));
        assert!(f.is_blocked("ad.sub.doubleclick.net"));
        assert!(!f.is_blocked("analytics.google.com"));
        assert!(!f.is_blocked("duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"));
        assert!(!f.is_blocked("example.com"));
    }

    #[test]
    fn builds_valid_nxdomain_response() {
        // Query simples para a.co (A, IN)
        let mut q = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(&[1, b'a', 2, b'c', b'o', 0, 0, 1, 0, 1]);
        let r = build_nxdomain_reply(&q).unwrap();
        assert_eq!(r[0], 0xab);
        assert_eq!(r[1], 0xcd);
        assert_eq!(r[2] & 0x80, 0x80); // QR=1
        assert_eq!(r[3] & 0x0f, 3);    // RCODE=NXDOMAIN

        let nd = build_nodata_reply(&q).unwrap();
        assert_eq!(nd[3] & 0x0f, 0);   // RCODE=NOERROR (NODATA)
        assert_eq!(parse_dns_question(&q), Some(("a.co".into(), 1)));
    }

    #[test]
    fn detects_local_search_domains() {
        assert!(is_local_search_domain("google.com.lan"));
        assert!(is_local_search_domain("printer.local"));
        assert!(is_local_search_domain("router"));
        assert!(!is_local_search_domain("check.torproject.org"));
        assert!(!is_local_search_domain("example.onion"));
    }

    #[test]
    fn extracts_a_records_and_matches_bypass_domains() {
        let mut set = HashSet::new();
        set.insert("shodan.io".to_string());
        assert!(matches_bypass_domain("shodan.io", &set));
        assert!(matches_bypass_domain("www.shodan.io", &set));
        assert!(matches_bypass_domain("api.shodan.io", &set));
        assert!(!matches_bypass_domain("notshodan.io", &set));
        assert!(!matches_bypass_domain("shodan.io.onion", &set));

        // Pacote DNS resposta com 1 question (a.co) + 1 answer A com ponteiro 0xC0 0x0C -> 104.18.1.2
        let mut pkt = vec![
            0x12, 0x34, 0x81, 0x80, // id, flags
            0x00, 0x01, 0x00, 0x01, // qdcount=1, ancount=1
            0x00, 0x00, 0x00, 0x00, // nscount=0, arcount=0
        ];
        pkt.extend_from_slice(&[1, b'a', 2, b'c', b'o', 0, 0, 1, 0, 1]); // question
        pkt.extend_from_slice(&[
            0xC0, 0x0C, // compressed name pointer
            0x00, 0x01, // TYPE A
            0x00, 0x01, // CLASS IN
            0x00, 0x00, 0x01, 0x2C, // TTL 300
            0x00, 0x04, // RDLENGTH 4
            104, 18, 1, 2,
        ]);
        assert_eq!(extract_a_records(&pkt), vec![Ipv4Addr::new(104, 18, 1, 2)]);
    }
}
