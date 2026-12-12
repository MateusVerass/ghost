//! Sincronização segura de relógio via Tor (`ghost time-sync [--apply]`).
//!
//! Inspirado no `sdwdate` (Whonix) e `tordate` (Tails): o NTP tradicional usa
//! UDP 123 fora do túnel (bloqueado pelo kill switch e capaz de vazar IP/boot time).
//! Este módulo consulta 5 fontes HTTPS independentes **exclusivamente via Tor**,
//! extrai o cabeçalho HTTP `Date` (RFC 7231), descarta outliers usando a **mediana**
//! (consenso tolerante a falhas/servidores maliciosos) e opcionalmente ajusta o
//! relógio do sistema (`clock_settime`).

use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::config::Config;
use crate::error::{GhostError, Result};
use crate::tor::daemon;

const SOURCES: [&str; 5] = [
    "https://check.torproject.org",
    "https://www.mozilla.org",
    "https://proton.me",
    "https://www.quad9.net",
    "https://www.cloudflare.com",
];

pub struct SyncReport {
    pub samples: Vec<(String, i64)>,
    pub median_unix: i64,
    pub local_unix: i64,
    pub skew_secs: i64,
    pub applied: bool,
}

/// Consulta as fontes HTTPS via Tor SOCKS5h, calcula a mediana e opcionalmente aplica (`--apply`).
pub fn sync(cfg: &Config, apply: bool) -> Result<SyncReport> {
    if apply && !daemon::is_root() {
        return Err(GhostError::Privilege("time-sync --apply".into()));
    }
    if cfg.tor.socks_port == 0 {
        return Err(GhostError::Config(
            "tor.socks_port = 0; habilite a porta SOCKS para usar time-sync".into(),
        ));
    }
    let socks_url = format!("socks5h://127.0.0.1:{}", cfg.tor.socks_port);
    let results: Mutex<Vec<(String, i64)>> = Mutex::new(Vec::new());

    std::thread::scope(|scope| {
        for url in SOURCES {
            let socks = socks_url.clone();
            let res_ref = &results;
            scope.spawn(move || {
                if let Some(ts) = fetch_https_date(&socks, url) {
                    if let Ok(mut guard) = res_ref.lock() {
                        guard.push((url.to_string(), ts));
                    }
                }
            });
        }
    });

    let mut samples = results.into_inner().unwrap_or_default();
    if samples.len() < 3 {
        return Err(GhostError::Net(format!(
            "consenso insuficiente: apenas {}/{} fontes responderam via Tor (mínimo 3)",
            samples.len(),
            SOURCES.len()
        )));
    }
    samples.sort_by_key(|(_, ts)| *ts);
    let median_unix = samples[samples.len() / 2].1;
    let local_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let skew_secs = median_unix - local_unix;

    let mut applied = false;
    if apply {
        let ts = libc::timespec {
            tv_sec: median_unix as libc::time_t,
            tv_nsec: 0,
        };
        let rc = unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) };
        if rc != 0 {
            return Err(GhostError::IoContext {
                ctx: "clock_settime(CLOCK_REALTIME)".into(),
                source: std::io::Error::last_os_error(),
            });
        }
        applied = true;
    }

    Ok(SyncReport {
        samples,
        median_unix,
        local_unix,
        skew_secs,
        applied,
    })
}

fn fetch_https_date(socks_url: &str, url: &str) -> Option<i64> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .proxy(reqwest::Proxy::all(socks_url).ok()?)
        .build()
        .ok()?;
    let resp = client.head(url).send().ok()?;
    let date_hdr = resp.headers().get(reqwest::header::DATE)?.to_str().ok()?;
    parse_http_date(date_hdr)
}

/// Parseia cabeçalho HTTP `Date` (IMF-fixdate RFC 7231: `Sun, 06 Nov 1994 08:49:37 GMT`)
/// para epoch Unix (segundos UTC).
pub fn parse_http_date(s: &str) -> Option<i64> {
    let rest = match s.split_once(',') {
        Some((_, after)) => after.trim(),
        None => s.trim(),
    };
    let mut p = rest.split_whitespace();
    let day: u32 = p.next()?.parse().ok()?;
    let mon_str = p.next()?;
    let year: i32 = p.next()?.parse().ok()?;
    let hms = p.next()?;
    let tz = p.next()?;
    if tz != "GMT" && tz != "UTC" {
        return None;
    }
    let month: u32 = match mon_str {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    if !(1970..=2200).contains(&year) || !(1..=31).contains(&day) {
        return None;
    }
    let mut t = hms.split(':');
    let hour: u32 = t.next()?.parse().ok()?;
    let min: u32 = t.next()?.parse().ok()?;
    let sec: u32 = t.next()?.parse().ok()?;
    if hour > 23 || min > 59 || sec > 60 {
        return None;
    }

    let days = days_from_civil(year, month, day)?;
    Some(days * 86_400 + (hour as i64) * 3_600 + (min as i64) * 60 + (sec.min(59) as i64))
}

/// Algoritmo civil → dias desde 1970-01-01 (Howard Hinnant).
fn days_from_civil(y: i32, m: u32, d: u32) -> Option<i64> {
    let max_d = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if d > max_d {
        return None;
    }
    let y = y as i64 - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe as i64 - 719_468)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc7231_dates_accurately() {
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_777));
        assert_eq!(parse_http_date("Sat, 12 Dec 2026 06:00:00 GMT"), Some(1_797_055_200));
        // dia inválido (30 de fevereiro) deve retornar None
        assert_eq!(parse_http_date("Mon, 30 Feb 2026 00:00:00 GMT"), None);
    }
}
