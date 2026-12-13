//! DNS Content Blocker integrado (inspirado no Mullvad DNS Blocker).
//!
//! Filtra consultas DNS diretamente no relay do sandbox (`127.0.0.1:53`) em <1ms,
//! retornando `NXDOMAIN` antes mesmo do pacote sair para a rede Tor:
//! - Categorias configuráveis: `ads`, `trackers`, `malware`, `adult`, `gambling`, `social`
//! - Domínios customizados (`dns.custom_block`) e exceções (`dns.allow`)
//! - Atualização opcional de listas completas (`ghost dns update`) sempre via Tor.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use crate::config::{self, Config, DnsSection};
use crate::error::{GhostError, Result};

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
    // QR=1 (response), RD copiado da query, RA=1, RCODE=3 (NXDOMAIN)
    resp[2] = 0x80 | (query[2] & 0x01);
    resp[3] = 0x83;
    // ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    resp[6..12].fill(0);
    Some(resp)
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
    }
}
