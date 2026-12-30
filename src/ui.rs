//! Interface gráfica web local embutida (`ghost ui` — somente `127.0.0.1`).
//!
//! Zero dependências pesadas (sem GTK/Electron/WebKit): serve um painel moderno
//! em HTML/CSS/JS em `127.0.0.1:9159` protegido por token CSRF aleatório por sessão
//! e abre automaticamente como janela de aplicativo (`--app=...` ou `xdg-open`).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use rand::Rng;
use serde::Deserialize;

use crate::config::Config;
use crate::error::{GhostError, Result};
use crate::tor::daemon::{self, Profile};
use crate::{bridges, bypass, dns_filter, firewall, harden, net, share, vpn};

const DEFAULT_UI_PORT: u16 = 9159;

fn random_session_token() -> String {
    let mut rng = rand::thread_rng();
    let a: u64 = rng.gen();
    let b: u64 = rng.gen();
    format!("{a:016x}{b:016x}")
}

fn ghost_bin() -> String {
    std::env::current_exe()
        .ok()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "/usr/local/bin/ghost".to_string())
}

fn read_net_totals() -> (u64, u64) {
    let Ok(raw) = std::fs::read_to_string("/proc/net/dev") else {
        return (0, 0);
    };
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    for line in raw.lines().skip(2) {
        let Some((iface_raw, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface_raw.trim();
        if iface == "lo"
            || iface.starts_with("docker")
            || iface.starts_with("br-")
            || iface.starts_with("veth")
        {
            continue;
        }
        let mut cols = rest.split_whitespace();
        let rx = cols.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        let tx = cols.nth(7).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        rx_total = rx_total.saturating_add(rx);
        tx_total = tx_total.saturating_add(tx);
    }
    (rx_total, tx_total)
}

fn build_status_json() -> serde_json::Value {
    let cfg = Config::load().unwrap_or_default();
    let socks_up = cfg.tor.socks_port != 0
        && TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], cfg.tor.socks_port)),
            Duration::from_millis(120),
        )
        .is_ok();
    let fw = firewall::state();
    let pub_fw = firewall::load_public_status();

    let (killswitch, transparent, vpn_active, panic, backend, allow_lan, exit_ip) = if fw.known {
        (
            fw.killswitch,
            fw.transparent,
            fw.vpn,
            fw.panic,
            firewall::backend_label(&cfg).to_string(),
            cfg.firewall.allow_lan,
            pub_fw.as_ref().and_then(|p| p.exit_ip.clone()),
        )
    } else if let Some(ref ps) = pub_fw {
        (
            ps.killswitch,
            ps.transparent,
            ps.vpn,
            ps.panic,
            ps.backend.clone(),
            ps.allow_lan,
            ps.exit_ip.clone(),
        )
    } else {
        (
            false,
            false,
            vpn::load_state().is_some(),
            false,
            firewall::backend_label(&cfg).to_string(),
            cfg.firewall.allow_lan,
            None,
        )
    };

    let (rx_bytes, tx_bytes) = read_net_totals();
    let dns_rules = dns_filter::DnsFilter::from_config(&cfg.dns).rule_count();
    let dns_cache_up = dns_filter::cache_port(cfg.tor.dns_port)
        .is_some_and(dns_filter::probe_cache_port);
    let personas = Profile::list_personas();
    let split_pids = bypass::cgroup_list_pids().len();
    let (harden_ok, harden_total) = harden::hardened_score();
    let tcp_cc = harden::read_param("net.ipv4.tcp_congestion_control").unwrap_or_else(|| "?".into());
    let qdisc = harden::read_param("net.core.default_qdisc").unwrap_or_else(|| "?".into());
    let bridges_label = if bridges::enabled(&cfg) {
        let lines = bridges::effective_lines(&cfg);
        let t = bridges::transports_needed(&lines).join("/");
        format!("{t} ({})", lines.len())
    } else {
        "Tor direto".to_string()
    };
    let started_at = pub_fw
        .as_ref()
        .map(|p| if p.started_at > 0 { p.started_at } else { p.updated_at })
        .unwrap_or(0);
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let uptime_secs = if started_at > 0 && now_unix >= started_at {
        now_unix - started_at
    } else {
        0
    };

    serde_json::json!({
        "running": socks_up || killswitch || transparent,
        "socks_up": socks_up,
        "socks_port": cfg.tor.socks_port,
        "dns_port": cfg.tor.dns_port,
        "dns_cache_up": dns_cache_up,
        "killswitch": killswitch,
        "transparent": transparent,
        "vpn": vpn_active,
        "panic": panic,
        "backend": backend,
        "allow_lan": allow_lan,
        "exit_ip": exit_ip,
        "rx_bytes": rx_bytes,
        "tx_bytes": tx_bytes,
        "bypass_apps": cfg.firewall.bypass_apps,
        "bypass_domains": cfg.firewall.bypass_domains,
        "split_pids": split_pids,
        "personas": personas,
        "conflux": cfg.tor.conflux,
        "conflux_ux": cfg.tor.conflux_ux,
        "exit_countries": cfg.tor.exit_countries,
        "bridges": bridges_label,
        "chaff": cfg.chaff.enabled,
        "harden_ok": harden_ok,
        "harden_total": harden_total,
        "tcp_cc": tcp_cc,
        "qdisc": qdisc,
        "uptime_secs": uptime_secs,
        "is_root": daemon::is_root(),
        "dns": {
            "block_ads": cfg.dns.block_ads,
            "block_trackers": cfg.dns.block_trackers,
            "block_malware": cfg.dns.block_malware,
            "block_adult": cfg.dns.block_adult,
            "block_gambling": cfg.dns.block_gambling,
            "block_social": cfg.dns.block_social,
            "rule_count": dns_rules,
        }
    })
}

/// Executa um subcomando privilegiado do `ghost` (diretamente se root, ou via `pkexec` se usuário).
fn run_priv_ghost(args: &[&str]) -> std::result::Result<String, String> {
    let bin = ghost_bin();
    let out = if daemon::is_root() {
        Command::new(&bin).args(args).output()
    } else if Path::new("/usr/bin/pkexec").exists() {
        Command::new("/usr/bin/pkexec").arg(&bin).args(args).output()
    } else {
        return Err("requer privilégio (instale `pkexec` ou rode `sudo ghost ...` no terminal)".into());
    };
    let out = out.map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if out.status.success() {
        Ok(if stdout.is_empty() { "OK".into() } else { stdout })
    } else {
        Err(if stderr.is_empty() { stdout } else { stderr })
    }
}

#[derive(Deserialize)]
struct DomainReq {
    domain: String,
}

#[derive(Deserialize)]
struct AppReq {
    name: String,
}

#[derive(Deserialize)]
struct DnsReq {
    block_ads: bool,
    block_trackers: bool,
    block_malware: bool,
    block_adult: bool,
    block_gambling: bool,
    block_social: bool,
}

#[derive(Deserialize)]
struct ActionReq {
    action: String,
    #[serde(default)]
    value: String,
}

fn handle_post(path: &str, body: &str) -> (u16, serde_json::Value) {
    match path {
        "/api/domain/add" => {
            let Ok(req) = serde_json::from_str::<DomainReq>(body) else {
                return (400, serde_json::json!({"ok": false, "error": "JSON inválido"}));
            };
            let dom = req.domain.trim();
            if dom.is_empty() {
                return (400, serde_json::json!({"ok": false, "error": "domínio vazio"}));
            }
            match run_priv_ghost(&["split-tunnel", "domain-add", dom]) {
                Ok(msg) => (200, serde_json::json!({"ok": true, "message": msg})),
                Err(e) => (500, serde_json::json!({"ok": false, "error": e})),
            }
        }
        "/api/domain/remove" => {
            let Ok(req) = serde_json::from_str::<DomainReq>(body) else {
                return (400, serde_json::json!({"ok": false, "error": "JSON inválido"}));
            };
            match run_priv_ghost(&["split-tunnel", "domain-remove", req.domain.trim()]) {
                Ok(msg) => (200, serde_json::json!({"ok": true, "message": msg})),
                Err(e) => (500, serde_json::json!({"ok": false, "error": e})),
            }
        }
        "/api/app/add" => {
            let Ok(req) = serde_json::from_str::<AppReq>(body) else {
                return (400, serde_json::json!({"ok": false, "error": "JSON inválido"}));
            };
            let name = req.name.trim();
            if name.is_empty() {
                return (400, serde_json::json!({"ok": false, "error": "nome vazio"}));
            }
            match run_priv_ghost(&["split-tunnel", "app-add", name]) {
                Ok(msg) => (200, serde_json::json!({"ok": true, "message": msg})),
                Err(e) => (500, serde_json::json!({"ok": false, "error": e})),
            }
        }
        "/api/app/remove" => {
            let Ok(req) = serde_json::from_str::<AppReq>(body) else {
                return (400, serde_json::json!({"ok": false, "error": "JSON inválido"}));
            };
            match run_priv_ghost(&["split-tunnel", "app-remove", req.name.trim()]) {
                Ok(msg) => (200, serde_json::json!({"ok": true, "message": msg})),
                Err(e) => (500, serde_json::json!({"ok": false, "error": e})),
            }
        }
        "/api/dns" => {
            let Ok(req) = serde_json::from_str::<DnsReq>(body) else {
                return (400, serde_json::json!({"ok": false, "error": "JSON inválido"}));
            };
            let Ok(mut cfg) = Config::load() else {
                return (500, serde_json::json!({"ok": false, "error": "falha ao ler config"}));
            };
            cfg.dns.block_ads = req.block_ads;
            cfg.dns.block_trackers = req.block_trackers;
            cfg.dns.block_malware = req.block_malware;
            cfg.dns.block_adult = req.block_adult;
            cfg.dns.block_gambling = req.block_gambling;
            cfg.dns.block_social = req.block_social;
            match cfg.save() {
                Ok(_) => (200, serde_json::json!({"ok": true, "message": "filtro DNS salvo"})),
                Err(e) => (500, serde_json::json!({"ok": false, "error": e.to_string()})),
            }
        }
        "/api/action" => {
            let Ok(req) = serde_json::from_str::<ActionReq>(body) else {
                return (400, serde_json::json!({"ok": false, "error": "JSON inválido"}));
            };
            match req.action.as_str() {
                "nym" => match run_priv_ghost(&["nym", "--show-ip"]) {
                    Ok(msg) => (200, serde_json::json!({"ok": true, "message": msg})),
                    Err(e) => (500, serde_json::json!({"ok": false, "error": e})),
                },
                "unblock" => {
                    let url = if req.value.trim().is_empty() {
                        "https://www.shodan.io"
                    } else {
                        req.value.trim()
                    };
                    match run_priv_ghost(&["nym", "--unblock", url]) {
                        Ok(msg) => (200, serde_json::json!({"ok": true, "message": msg})),
                        Err(e) => (500, serde_json::json!({"ok": false, "error": e})),
                    }
                }
                "country" => {
                    let code = if req.value.trim().is_empty() { "auto" } else { req.value.trim() };
                    match run_priv_ghost(&["country", code]) {
                        Ok(msg) => (200, serde_json::json!({"ok": true, "message": msg})),
                        Err(e) => (500, serde_json::json!({"ok": false, "error": e})),
                    }
                }
                "firefox" | "firefox_clean" => {
                    let bin = ghost_bin();
                    let mut cmd = Command::new(&bin);
                    cmd.args(["browser", "firefox"]);
                    if req.action == "firefox_clean" {
                        cmd.arg("--clean-exit");
                    }
                    if !req.value.trim().is_empty() {
                        cmd.arg(req.value.trim());
                    }
                    let _ = cmd
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn();
                    (200, serde_json::json!({"ok": true, "message": "Firefox isolado iniciado"}))
                }
                "on" => match run_priv_ghost(&["on", "--allow-lan"]) {
                    Ok(msg) => (200, serde_json::json!({"ok": true, "message": msg})),
                    Err(e) => (500, serde_json::json!({"ok": false, "error": e})),
                },
                "off" => match run_priv_ghost(&["off"]) {
                    Ok(msg) => (200, serde_json::json!({"ok": true, "message": msg})),
                    Err(e) => (500, serde_json::json!({"ok": false, "error": e})),
                },
                "probe" => {
                    let cfg = Config::load().unwrap_or_default();
                    let socks = format!("socks5h://127.0.0.1:{}", cfg.tor.socks_port);
                    let t0 = std::time::Instant::now();
                    match net::exit_ip_via_tor(&socks) {
                        Ok((ip, is_tor)) => {
                            let ms = t0.elapsed().as_millis();
                            if daemon::is_root() && !ip.is_empty() {
                                firewall::sync_public_status_auto(Some(&ip));
                            }
                            (
                                200,
                                serde_json::json!({
                                    "ok": true,
                                    "exit_ip": ip,
                                    "is_tor": is_tor,
                                    "latency_ms": ms,
                                    "message": format!("Exit {ip} · Tor={} · {ms} ms", if is_tor { "OK" } else { "NÃO" })
                                }),
                            )
                        }
                        Err(e) => (500, serde_json::json!({"ok": false, "error": e.to_string()})),
                    }
                }
                "dns_update" => {
                    let cfg = Config::load().unwrap_or_default();
                    match dns_filter::update_lists(&cfg) {
                        Ok(()) => (200, serde_json::json!({"ok": true, "message": "Listas DNS (HaGeZi) atualizadas via Tor ✓"})),
                        Err(e) => (500, serde_json::json!({"ok": false, "error": e.to_string()})),
                    }
                }
                "harden" => match run_priv_ghost(&["harden", "apply"]) {
                    Ok(msg) => (200, serde_json::json!({"ok": true, "message": msg})),
                    Err(e) => (500, serde_json::json!({"ok": false, "error": e})),
                },
                "panic" => match run_priv_ghost(&["panic"]) {
                    Ok(msg) => (200, serde_json::json!({"ok": true, "message": msg})),
                    Err(e) => (500, serde_json::json!({"ok": false, "error": e})),
                },
                _ => (400, serde_json::json!({"ok": false, "error": "ação desconhecida"})),
            }
        }
        _ => (404, serde_json::json!({"ok": false, "error": "rota não encontrada"})),
    }
}

/// Valida o cabeçalho Host para impedir DNS rebinding contra `127.0.0.1`.
pub fn is_valid_local_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let without_port = h.split(':').next().unwrap_or("");
    matches!(without_port, "127.0.0.1" | "localhost")
}

fn write_http(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Internal Server Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Content-Security-Policy: default-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:;\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
}

fn handle_client(mut stream: TcpStream, token: &str) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let mut buf = vec![0u8; 16 * 1024];
    let n = match stream.read(&mut buf) {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let raw = String::from_utf8_lossy(&buf[..n]);
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");

    let mut host = "";
    let mut req_token = "";
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "host" {
                host = val;
            } else if kl == "x-ghost-token" {
                req_token = val;
            }
        }
    }
    if !host.is_empty() && !is_valid_local_host(host) {
        write_http(&mut stream, 403, "text/plain; charset=utf-8", b"Forbidden Host");
        return;
    }

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            let html = UI_HTML.replace("__GHOST_SESSION_TOKEN__", token);
            write_http(&mut stream, 200, "text/html; charset=utf-8", html.as_bytes());
        }
        ("GET", "/api/status") => {
            let json = build_status_json().to_string();
            write_http(&mut stream, 200, "application/json; charset=utf-8", json.as_bytes());
        }
        ("POST", p) if p.starts_with("/api/") => {
            if !share::const_time_eq(req_token.as_bytes(), token.as_bytes()) {
                write_http(
                    &mut stream,
                    403,
                    "application/json; charset=utf-8",
                    r#"{"ok":false,"error":"token CSRF inválido"}"#.as_bytes(),
                );
                return;
            }
            let (code, val) = handle_post(p, body);
            let s = val.to_string();
            write_http(&mut stream, code, "application/json; charset=utf-8", s.as_bytes());
        }
        ("GET", _) => write_http(&mut stream, 404, "text/plain; charset=utf-8", b"Not Found"),
        _ => write_http(&mut stream, 405, "text/plain; charset=utf-8", b"Method Not Allowed"),
    }
}

/// Abre a URL local em modo janela de aplicativo (`--app=`) ou no navegador padrão.
fn open_app_window(url: &str) {
    let app_arg = format!("--app={url}");
    for bin in [
        "brave-browser",
        "brave",
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
    ] {
        if Command::new(bin)
            .args([&app_arg, "--window-size=1080,760"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
        {
            return;
        }
    }
    let _ = Command::new("xdg-open")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

/// Inicia a interface gráfica local do `ghost` em `127.0.0.1:<port>`.
pub fn run(port: Option<u16>, open_browser: bool) -> Result<()> {
    let preferred = port.unwrap_or(DEFAULT_UI_PORT);
    let listener = TcpListener::bind(("127.0.0.1", preferred))
        .or_else(|_| TcpListener::bind("127.0.0.1:0"))
        .map_err(GhostError::Io)?;
    let actual_port = listener.local_addr().map_err(GhostError::Io)?.port();
    let url = format!("http://127.0.0.1:{actual_port}/");
    let token = Arc::new(random_session_token());

    println!("[+] ghost UI rodando em {url} (somente loopback · CSRF protegido ✓)");
    println!("[i] pressione Ctrl+C para encerrar");

    if open_browser {
        open_app_window(&url);
    }

    for conn in listener.incoming() {
        let Ok(stream) = conn else { continue };
        let tok = token.clone();
        thread::spawn(move || handle_client(stream, &tok));
    }
    Ok(())
}

const UI_HTML: &str = r##"<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ghost — Painel OPSEC</title>
<style>
  :root {
    --bg: #05080f;
    --sidebar: rgba(10, 14, 24, 0.94);
    --card: linear-gradient(180deg, rgba(18, 26, 43, 0.78), rgba(12, 18, 31, 0.86));
    --border: rgba(148, 163, 184, 0.11);
    --border-hi: rgba(148, 163, 184, 0.24);
    --text: #f8fafc;
    --muted: #8a9bb5;
    --green: #10b981;
    --green-hi: #34d399;
    --green-soft: rgba(16, 185, 129, 0.14);
    --cyan: #38bdf8;
    --cyan-soft: rgba(56, 189, 248, 0.14);
    --purple: #a78bfa;
    --purple-soft: rgba(167, 139, 250, 0.14);
    --red: #f43f5e;
    --red-soft: rgba(244, 63, 94, 0.14);
    --radius: 18px;
  }
  * { box-sizing: border-box; font-family: 'Inter', system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif; }
  html, body { height: 100%; margin: 0; background: var(--bg); color: var(--text); overflow-x: hidden; -webkit-font-smoothing: antialiased; }
  body {
    background-image:
      radial-gradient(920px 460px at 22% -12%, rgba(16, 185, 129, 0.13), transparent 62%),
      radial-gradient(760px 420px at 92% -4%, rgba(56, 189, 248, 0.10), transparent 60%),
      radial-gradient(600px 360px at 55% 110%, rgba(167, 139, 250, 0.06), transparent 65%);
  }
  .app { display: grid; grid-template-columns: 244px 1fr; min-height: 100vh; }

  /* Sidebar */
  aside {
    background: var(--sidebar);
    border-right: 1px solid var(--border);
    padding: 22px 14px 16px;
    display: flex; flex-direction: column; justify-content: space-between; gap: 16px;
    position: sticky; top: 0; height: 100vh;
    backdrop-filter: blur(16px);
  }
  .logo { display: flex; align-items: center; gap: 12px; padding: 2px 8px 16px; border-bottom: 1px solid var(--border); }
  .logo-icon {
    width: 40px; height: 40px; border-radius: 12px;
    background: linear-gradient(145deg, rgba(16,185,129,.26), rgba(56,189,248,.14));
    border: 1px solid rgba(52,211,153,.38);
    display: grid; place-items: center;
    box-shadow: 0 0 24px rgba(16,185,129,.22), inset 0 1px 0 rgba(255,255,255,.15);
  }
  .logo h1 { margin: 0; font-size: 18px; font-weight: 750; letter-spacing: .3px; }
  .logo small { display: block; font-size: 11px; color: var(--muted); margin-top: 1px; letter-spacing: .2px; }

  nav { display: flex; flex-direction: column; gap: 5px; margin-top: 12px; }
  .nav-btn {
    display: flex; align-items: center; gap: 11px; width: 100%;
    background: transparent; border: 1px solid transparent; color: var(--muted);
    padding: 10px 12px; border-radius: 12px; font-size: 13.5px; font-weight: 500;
    cursor: pointer; text-align: left; transition: all .18s ease;
  }
  .nav-btn:hover { background: rgba(255,255,255,.045); color: var(--text); }
  .nav-btn.active {
    background: linear-gradient(90deg, rgba(16,185,129,.18), rgba(56,189,248,.05));
    border-color: rgba(16,185,129,.32); color: #ecfdf5; font-weight: 600;
    box-shadow: inset 0 1px 0 rgba(255,255,255,.07);
  }
  .nav-btn svg { width: 17px; height: 17px; opacity: .9; flex-shrink: 0; }

  .side-footer {
    background: linear-gradient(180deg, rgba(255,255,255,.035), rgba(255,255,255,.015));
    border: 1px solid var(--border);
    border-radius: 15px; padding: 13px;
    box-shadow: inset 0 1px 0 rgba(255,255,255,.05);
  }
  .status-line { display: flex; align-items: center; gap: 9px; font-size: 12.5px; font-weight: 600; margin-bottom: 4px; }
  .side-sub { font-size: 11px; color: var(--muted); font-family: ui-monospace, monospace; margin-bottom: 11px; padding-left: 18px; }
  .pulse { width: 9px; height: 9px; border-radius: 50%; background: var(--red); box-shadow: 0 0 10px var(--red); flex-shrink: 0; }
  .pulse.on { background: var(--green); box-shadow: 0 0 12px var(--green); animation: beat 2.2s infinite; }
  @keyframes beat { 0%,100% { opacity: 1; transform: scale(1); } 50% { opacity: .55; transform: scale(1.28); } }
  .power-row { display: grid; grid-template-columns: 1fr 1fr; gap: 7px; }

  /* Main */
  main { padding: 26px 30px 40px; max-width: 1100px; width: 100%; margin: 0 auto; }
  .tab { display: none; animation: fade .2s ease; }
  .tab.active { display: block; }
  @keyframes fade { from { opacity: 0; transform: translateY(5px); } to { opacity: 1; transform: none; } }

  /* Hero */
  .hero {
    background: linear-gradient(135deg, rgba(17, 25, 42, 0.94), rgba(10, 15, 26, 0.92));
    border: 1px solid rgba(148, 163, 184, 0.16);
    border-radius: 22px; padding: 24px 26px;
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 18px;
    box-shadow: 0 20px 48px rgba(0,0,0,.38), inset 0 1px 0 rgba(255,255,255,.07);
    margin-bottom: 18px;
    position: relative; overflow: hidden;
  }
  .hero::before {
    content: ""; position: absolute; inset: 0 0 auto 0; height: 2px;
    background: linear-gradient(90deg, transparent, var(--green), var(--cyan), transparent);
    opacity: .8;
  }
  .hero::after {
    content: ""; position: absolute; width: 260px; height: 260px; left: -60px; top: -110px;
    background: radial-gradient(circle, rgba(16,185,129,.14), transparent 70%);
    pointer-events: none;
  }
  .hero-left { display: flex; align-items: center; gap: 18px; position: relative; z-index: 1; }
  .shield {
    width: 62px; height: 62px; border-radius: 18px;
    background: linear-gradient(145deg, rgba(244,63,94,.2), rgba(244,63,94,.06));
    border: 1px solid rgba(244,63,94,.4);
    display: grid; place-items: center; flex-shrink: 0; transition: .3s;
  }
  .shield.on {
    background: linear-gradient(145deg, rgba(16,185,129,.26), rgba(56,189,248,.1));
    border-color: rgba(52,211,153,.48);
    box-shadow: 0 0 0 6px rgba(16,185,129,.08), 0 0 32px rgba(16,185,129,.25);
  }
  .hero-title { font-size: 11.5px; color: var(--green-hi); text-transform: uppercase; letter-spacing: 1.1px; font-weight: 700; }
  .hero-ip { display: flex; align-items: center; gap: 10px; margin-top: 4px; }
  .hero-ip strong {
    font-size: 26px; font-weight: 750; letter-spacing: -.4px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-variant-numeric: tabular-nums;
  }
  .badges { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 9px; }
  .badge {
    font-size: 11.5px; font-weight: 600; padding: 3.5px 10px; border-radius: 999px;
    background: rgba(148,163,184,.09); color: var(--muted); border: 1px solid var(--border);
  }
  .badge.green { background: var(--green-soft); color: #6ee7b7; border-color: rgba(16,185,129,.34); }
  .badge.cyan { background: var(--cyan-soft); color: #7dd3fc; border-color: rgba(56,189,248,.34); }
  .hero-actions { display: flex; flex-wrap: wrap; gap: 9px; position: relative; z-index: 1; }

  /* Buttons */
  .btn {
    cursor: pointer; border: 1px solid var(--border-hi);
    background: rgba(30, 41, 59, 0.72); color: var(--text);
    padding: 9.5px 15px; border-radius: 11px; font-size: 13px; font-weight: 600;
    display: inline-flex; align-items: center; justify-content: center; gap: 7px;
    transition: all .16s ease;
    box-shadow: inset 0 1px 0 rgba(255,255,255,.06);
  }
  .btn svg { width: 15px; height: 15px; flex-shrink: 0; }
  .btn:hover { background: rgba(51, 65, 85, 0.92); transform: translateY(-1px); border-color: rgba(148,163,184,.38); }
  .btn:active { transform: translateY(0); }
  .btn.primary {
    background: linear-gradient(135deg, #10b981, #059669);
    border-color: rgba(52,211,153,.55); color: #fff;
    box-shadow: 0 8px 22px rgba(16,185,129,.26), inset 0 1px 0 rgba(255,255,255,.22);
  }
  .btn.primary:hover { filter: brightness(1.08); }
  .btn.cyan {
    background: linear-gradient(135deg, #0ea5e9, #0284c7);
    border-color: rgba(56,189,248,.5); color: #fff;
    box-shadow: 0 8px 22px rgba(14,165,233,.22), inset 0 1px 0 rgba(255,255,255,.2);
  }
  .btn.cyan:hover { filter: brightness(1.08); }
  .btn.danger { background: var(--red-soft); border-color: rgba(244,63,94,.36); color: #fda4af; }
  .btn.danger:hover { background: rgba(244,63,94,.24); color: #fff; }
  .btn.sm { padding: 6px 10px; font-size: 12px; border-radius: 9px; }

  /* KPI Strip */
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 13px; margin-bottom: 18px; }
  .kpi {
    background: var(--card); border: 1px solid var(--border); border-radius: var(--radius);
    padding: 15px 17px; backdrop-filter: blur(10px);
    box-shadow: inset 0 1px 0 rgba(255,255,255,.05), 0 10px 26px rgba(0,0,0,.22);
    transition: border-color .18s ease, transform .18s ease;
  }
  .kpi:hover { border-color: var(--border-hi); transform: translateY(-1px); }
  .kpi-top { display: flex; align-items: center; justify-content: space-between; }
  .kpi-lbl { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .8px; font-weight: 600; }
  .kpi-ic { width: 26px; height: 26px; border-radius: 8px; display: grid; place-items: center; }
  .kpi-ic svg { width: 14px; height: 14px; }
  .kpi-val {
    font-size: 21px; font-weight: 750; margin-top: 8px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-variant-numeric: tabular-nums;
  }

  /* Cards */
  .card {
    background: var(--card); border: 1px solid var(--border); border-radius: var(--radius);
    padding: 20px 22px; backdrop-filter: blur(10px); margin-bottom: 16px;
    box-shadow: inset 0 1px 0 rgba(255,255,255,.05), 0 14px 34px rgba(0,0,0,.24);
  }
  .card-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 15px; }
  .card h2 { margin: 0; font-size: 14.5px; font-weight: 650; letter-spacing: .2px; }
  .card-sub { font-size: 12px; color: var(--muted); margin-top: 2px; }
  .grid-2 { display: grid; grid-template-columns: repeat(2, 1fr); gap: 16px; }

  /* Chart */
  .chart-wrap {
    position: relative; background: #060911; border: 1px solid var(--border);
    border-radius: 14px; padding: 12px 12px 8px;
    box-shadow: inset 0 2px 12px rgba(0,0,0,.45);
  }
  canvas { width: 100%; height: 190px; display: block; }
  .legend { display: flex; align-items: center; gap: 16px; font-size: 12px; color: var(--muted); font-variant-numeric: tabular-nums; }
  .legend i { display: inline-block; width: 10px; height: 3px; border-radius: 2px; vertical-align: middle; margin-right: 6px; }
  .info-list { display: flex; flex-direction: column; gap: 2px; }
  .info-row {
    display: flex; align-items: center; justify-content: space-between;
    padding: 8px 0; border-bottom: 1px solid rgba(148,163,184,.07); font-size: 13px;
  }
  .info-row:last-child { border-bottom: 0; }
  .info-row span { color: var(--muted); }
  .info-row strong { font-family: ui-monospace, monospace; font-weight: 600; font-variant-numeric: tabular-nums; }
  .tool-btns { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }

  /* Inputs & Tags */
  .row { display: flex; gap: 9px; margin-bottom: 13px; }
  input {
    flex: 1; background: #060911; border: 1px solid var(--border-hi); color: var(--text);
    padding: 10px 13px; border-radius: 11px; font-size: 13.5px; outline: none; transition: .16s;
  }
  input:focus { border-color: var(--cyan); box-shadow: 0 0 0 3px rgba(56,189,248,.15); }
  .tags { display: flex; flex-wrap: wrap; gap: 8px; min-height: 36px; }
  .tag {
    display: inline-flex; align-items: center; gap: 8px;
    background: rgba(30,41,59,.7); border: 1px solid var(--border-hi);
    padding: 6px 11px; border-radius: 999px; font-size: 12.5px;
    font-family: ui-monospace, monospace;
    transition: border-color .15s;
  }
  .tag:hover { border-color: rgba(148,163,184,.42); }
  .tag button {
    border: 0; background: rgba(244,63,94,.16); color: #fda4af; width: 18px; height: 18px;
    border-radius: 50%; cursor: pointer; display: grid; place-items: center; font-size: 12px; padding: 0; transition: .14s;
  }
  .tag button:hover { background: var(--red); color: #fff; }

  /* Switches */
  .switch-list { display: grid; grid-template-columns: repeat(2, 1fr); gap: 11px; }
  .sw-item {
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    background: rgba(6,9,17,.75); border: 1px solid var(--border);
    padding: 13px 15px; border-radius: 13px; cursor: pointer; transition: .16s;
  }
  .sw-item:hover { border-color: var(--border-hi); background: rgba(15,23,42,.75); }
  .sw-item strong { display: block; font-size: 13.5px; font-weight: 600; }
  .sw-item small { font-size: 11.5px; color: var(--muted); }
  .sw { position: relative; width: 44px; height: 24px; flex-shrink: 0; }
  .sw input { opacity: 0; width: 0; height: 0; }
  .slider {
    position: absolute; inset: 0; background: #1e293b; border-radius: 999px;
    transition: .2s; border: 1px solid var(--border-hi);
  }
  .slider::before {
    content: ""; position: absolute; width: 18px; height: 18px; left: 2px; top: 2px;
    background: #cbd5e1; border-radius: 50%; transition: .2s;
    box-shadow: 0 2px 5px rgba(0,0,0,.35);
  }
  .sw input:checked + .slider { background: var(--green); border-color: var(--green-hi); box-shadow: 0 0 12px rgba(16,185,129,.35); }
  .sw input:checked + .slider::before { transform: translateX(20px); background: #fff; }

  /* Country Grid */
  .countries { display: grid; grid-template-columns: repeat(4, 1fr); gap: 11px; }
  .c-card {
    position: relative;
    background: rgba(6,9,17,.78); border: 1px solid var(--border); border-radius: 14px;
    padding: 13px 14px; cursor: pointer; text-align: left; color: var(--text); transition: all .16s ease;
  }
  .c-card:hover { border-color: var(--cyan); background: rgba(56,189,248,.09); transform: translateY(-2px); }
  .c-card.active {
    border-color: rgba(52,211,153,.55);
    background: linear-gradient(145deg, rgba(16,185,129,.18), rgba(16,185,129,.05));
    box-shadow: 0 0 20px rgba(16,185,129,.14);
  }
  .c-card.active::after {
    content: ""; position: absolute; top: 12px; right: 12px; width: 8px; height: 8px;
    border-radius: 50%; background: var(--green); box-shadow: 0 0 8px var(--green);
  }
  .c-flag { font-size: 22px; display: block; margin-bottom: 5px; }
  .c-name { font-size: 13.5px; font-weight: 600; display: block; }
  .c-code { font-size: 11px; color: var(--muted); text-transform: uppercase; font-family: ui-monospace, monospace; }

  /* Toast */
  #toast {
    position: fixed; bottom: 22px; right: 22px; z-index: 99;
    background: rgba(15, 23, 42, 0.96); border: 1px solid var(--border-hi); color: var(--text);
    padding: 11px 16px; border-radius: 12px; font-size: 13px; font-weight: 500;
    box-shadow: 0 14px 36px rgba(0,0,0,.5); display: none; max-width: 420px;
    backdrop-filter: blur(12px);
  }

  @media (max-width: 840px) {
    .app { grid-template-columns: 1fr; }
    aside { position: static; height: auto; border-right: 0; border-bottom: 1px solid var(--border); }
    nav { flex-direction: row; flex-wrap: wrap; }
    .nav-btn { width: auto; }
    .kpis { grid-template-columns: repeat(2, 1fr); }
    .grid-2, .switch-list { grid-template-columns: 1fr; }
    .countries { grid-template-columns: repeat(2, 1fr); }
  }
</style>
</head>
<body>
<div class="app">
  <aside>
    <div>
      <div class="logo">
        <div class="logo-icon">
          <svg width="22" height="22" viewBox="0 0 64 64" fill="none">
            <path d="M32 8c-12 0-20 9-20 21v23l6.5-5.5L25 52l7-5.5L39 52l6.5-5.5L52 52V29C52 17 44 8 32 8z" fill="#10b981"/>
            <circle cx="24" cy="29" r="3.8" fill="#05080f"/>
            <circle cx="40" cy="29" r="3.8" fill="#05080f"/>
          </svg>
        </div>
        <div>
          <h1>ghost</h1>
          <small>OPSEC Anonymity Suite</small>
        </div>
      </div>

      <nav>
        <button class="nav-btn active" onclick="openTab('overview', this)">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>
          Visão Geral
        </button>
        <button class="nav-btn" onclick="openTab('split', this)">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M16 3h5v5M4 20L21 3M21 16v5h-5M15 15l6 6M4 4l5 5"/></svg>
          Split-Tunnel
        </button>
        <button class="nav-btn" onclick="openTab('dns', this)">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
          DNS Blocker
        </button>
        <button class="nav-btn" onclick="openTab('exit', this)">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>
          País &amp; Desbloqueio
        </button>
      </nav>
    </div>

    <div class="side-footer">
      <div class="status-line">
        <span id="dot" class="pulse"></span>
        <span id="side_status">Conectando...</span>
      </div>
      <div class="side-sub" id="side_sub">127.0.0.1:9150</div>
      <div class="power-row">
        <button class="btn primary sm" onclick="act('on')">Ligar</button>
        <button class="btn danger sm" onclick="act('off')">Desligar</button>
      </div>
    </div>
  </aside>

  <main>
    <!-- TAB 1: VISÃO GERAL -->
    <section id="tab-overview" class="tab active">
      <div class="hero">
        <div class="hero-left">
          <div id="shield" class="shield">
            <svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="#10b981" stroke-width="2">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
              <path d="M9 12l2 2 4-4"/>
            </svg>
          </div>
          <div>
            <div class="hero-title" id="hero_state">Verificando túnel...</div>
            <div class="hero-ip">
              <strong id="exit_ip">—</strong>
              <button class="btn sm" onclick="copyIp()" title="Copiar Exit IP">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                Copiar
              </button>
            </div>
            <div class="badges" id="hero_badges"></div>
          </div>
        </div>
        <div class="hero-actions">
          <button class="btn primary" onclick="act('nym')">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M21 12a9 9 0 1 1-2.64-6.36L21 8"/><path d="M21 3v5h-5"/></svg>
            Nova Identidade
          </button>
          <button class="btn cyan" onclick="act('firefox_clean')">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M2 12h20"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10"/></svg>
            Firefox Limpo
          </button>
        </div>
      </div>

      <div class="kpis">
        <div class="kpi">
          <div class="kpi-top">
            <span class="kpi-lbl">Download</span>
            <span class="kpi-ic" style="background:var(--green-soft);color:var(--green)">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path d="M12 5v14M5 12l7 7 7-7"/></svg>
            </span>
          </div>
          <div class="kpi-val" id="rx_rate" style="color:var(--green-hi)">0 B/s</div>
        </div>
        <div class="kpi">
          <div class="kpi-top">
            <span class="kpi-lbl">Upload</span>
            <span class="kpi-ic" style="background:var(--cyan-soft);color:var(--cyan)">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path d="M12 19V5M5 12l7-7 7 7"/></svg>
            </span>
          </div>
          <div class="kpi-val" id="tx_rate" style="color:var(--cyan)">0 B/s</div>
        </div>
        <div class="kpi">
          <div class="kpi-top">
            <span class="kpi-lbl">DNS Blocker</span>
            <span class="kpi-ic" style="background:var(--purple-soft);color:var(--purple)">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
            </span>
          </div>
          <div class="kpi-val" id="dns_count">0</div>
        </div>
        <div class="kpi">
          <div class="kpi-top">
            <span class="kpi-lbl">Split-Tunnel</span>
            <span class="kpi-ic" style="background:var(--cyan-soft);color:var(--cyan)">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M16 3h5v5M4 20L21 3"/></svg>
            </span>
          </div>
          <div class="kpi-val" id="split_total">0</div>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h2>Tráfego da Rede em Tempo Real</h2>
            <div class="card-sub">Últimos 60 segundos · curva suavizada em alta resolução</div>
          </div>
          <div class="legend">
            <span><i style="background:var(--green)"></i>Download</span>
            <span><i style="background:var(--cyan)"></i>Upload</span>
            <span id="chart_peak" style="font-family:ui-monospace,monospace;color:var(--text)"></span>
          </div>
        </div>
        <div class="chart-wrap">
          <canvas id="chart"></canvas>
        </div>
      </div>

      <div class="grid-2">
        <div class="card">
          <div class="card-head">
            <div>
              <h2>Telemetria &amp; Kernel OPSEC</h2>
              <div class="card-sub">Estado em tempo real do sistema e do túnel</div>
            </div>
            <span class="badge green" id="harden_badge">—</span>
          </div>
          <div class="info-list">
            <div class="info-row"><span>Tempo ativo (serviço)</span><strong id="uptime">—</strong></div>
            <div class="info-row"><span>Total na sessão (↓ / ↑)</span><strong id="sess_totals">0 B / 0 B</strong></div>
            <div class="info-row"><span>Cache DNS local</span><strong id="dns_cache_st">—</strong></div>
            <div class="info-row"><span>TCP / Qdisc (Kernel)</span><strong id="tcp_stack">—</strong></div>
            <div class="info-row"><span>Bridges / DAITA Chaff</span><strong id="bridges_st">—</strong></div>
          </div>
        </div>

        <div class="card">
          <div class="card-head">
            <div>
              <h2>Diagnóstico &amp; Ações Rápidas</h2>
              <div class="card-sub">Teste de latência real, personas e proteção</div>
            </div>
          </div>
          <div class="info-list">
            <div class="info-row"><span>Último teste Tor</span><strong id="probe_res">clique em Testar</strong></div>
            <div class="info-row"><span>Personas isoladas</span><strong id="personas_list">—</strong></div>
          </div>
          <div class="tool-btns">
            <button class="btn sm cyan" onclick="runProbe()">⚡ Testar Latência &amp; Tor</button>
            <button class="btn sm" onclick="act('harden')">🛡 Aplicar Hardening</button>
            <button class="btn sm" onclick="act('dns_update')">↻ Atualizar Listas DNS</button>
            <button class="btn sm danger" onclick="confirmPanic()">🚨 PANIC!</button>
          </div>
        </div>
      </div>
    </section>

    <!-- TAB 2: SPLIT-TUNNEL -->
    <section id="tab-split" class="tab">
      <div class="grid-2">
        <div class="card">
          <div class="card-head">
            <div>
              <h2>Auto-Bypass por Domínio</h2>
              <div class="card-sub">Popula <code style="color:var(--cyan)">nftables @bypass_v4</code> automaticamente em &lt;5s</div>
            </div>
          </div>
          <div class="row">
            <input id="dom_in" placeholder="ex.: shodan.io" onkeydown="if(event.key==='Enter')addDomain()">
            <button class="btn cyan" onclick="addDomain()">Liberar</button>
          </div>
          <div id="dom_tags" class="tags"></div>
        </div>

        <div class="card">
          <div class="card-head">
            <div>
              <h2>Auto-Bypass por App</h2>
              <div class="card-sub">Validado via <code style="color:var(--green-hi)">/proc/PID/exe</code> + cgroup v2 (<span id="pids">0</span> PIDs)</div>
            </div>
          </div>
          <div class="row">
            <input id="app_in" placeholder="ex.: opencode, agy, antigravity" onkeydown="if(event.key==='Enter')addApp()">
            <button class="btn cyan" onclick="addApp()">Adicionar</button>
          </div>
          <div id="app_tags" class="tags"></div>
        </div>
      </div>
    </section>

    <!-- TAB 3: DNS BLOCKER -->
    <section id="tab-dns" class="tab">
      <div class="card">
        <div class="card-head">
          <div>
            <h2>Filtro DNS Local (&lt;0.1ms antes do Tor)</h2>
            <div class="card-sub">Bloqueia domínios indesejados antes mesmo de abrir circuito Tor</div>
          </div>
          <span class="badge green" id="dns_badge">0 regras</span>
        </div>
        <div class="switch-list">
          <label class="sw-item">
            <div><strong>Anúncios (Ads)</strong><small>DoubleClick, Google Ads, Taboola, etc.</small></div>
            <span class="sw"><input type="checkbox" id="d_ads" onchange="saveDns()"><span class="slider"></span></span>
          </label>
          <label class="sw-item">
            <div><strong>Rastreadores</strong><small>Analytics, Pixels, Telemetria</small></div>
            <span class="sw"><input type="checkbox" id="d_trk" onchange="saveDns()"><span class="slider"></span></span>
          </label>
          <label class="sw-item">
            <div><strong>Malware &amp; Cryptojacking</strong><small>Mineradores e domínios maliciosos</small></div>
            <span class="sw"><input type="checkbox" id="d_mal" onchange="saveDns()"><span class="slider"></span></span>
          </label>
          <label class="sw-item">
            <div><strong>Conteúdo Adulto</strong><small>Bloqueio de sites adultos</small></div>
            <span class="sw"><input type="checkbox" id="d_adt" onchange="saveDns()"><span class="slider"></span></span>
          </label>
          <label class="sw-item">
            <div><strong>Apostas (Gambling)</strong><small>Casas de aposta e cassinos</small></div>
            <span class="sw"><input type="checkbox" id="d_gmb" onchange="saveDns()"><span class="slider"></span></span>
          </label>
          <label class="sw-item">
            <div><strong>Redes Sociais</strong><small>Facebook, Instagram, TikTok, X</small></div>
            <span class="sw"><input type="checkbox" id="d_soc" onchange="saveDns()"><span class="slider"></span></span>
          </label>
        </div>
      </div>
    </section>

    <!-- TAB 4: PAÍS & DESBLOQUEIO -->
    <section id="tab-exit" class="tab">
      <div class="card">
        <div class="card-head">
          <div>
            <h2>País do Exit Node</h2>
            <div class="card-sub">Clique em um país para trocar o circuito ao vivo</div>
          </div>
        </div>
        <div class="countries" id="country_grid">
          <button class="c-card" data-c="auto" onclick="act('country','auto')"><span class="c-flag">🌍</span><span class="c-name">Automático</span><span class="c-code">mais rápido</span></button>
          <button class="c-card" data-c="us" onclick="act('country','us')"><span class="c-flag">🇺🇸</span><span class="c-name">Estados Unidos</span><span class="c-code">us</span></button>
          <button class="c-card" data-c="nl" onclick="act('country','nl')"><span class="c-flag">🇳🇱</span><span class="c-name">Holanda</span><span class="c-code">nl</span></button>
          <button class="c-card" data-c="ch" onclick="act('country','ch')"><span class="c-flag">🇨🇭</span><span class="c-name">Suíça</span><span class="c-code">ch</span></button>
          <button class="c-card" data-c="de" onclick="act('country','de')"><span class="c-flag">🇩🇪</span><span class="c-name">Alemanha</span><span class="c-code">de</span></button>
          <button class="c-card" data-c="se" onclick="act('country','se')"><span class="c-flag">🇸🇪</span><span class="c-name">Suécia</span><span class="c-code">se</span></button>
          <button class="c-card" data-c="br" onclick="act('country','br')"><span class="c-flag">🇧🇷</span><span class="c-name">Brasil</span><span class="c-code">br</span></button>
          <button class="c-card" data-c="jp" onclick="act('country','jp')"><span class="c-flag">🇯🇵</span><span class="c-name">Japão</span><span class="c-code">jp</span></button>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h2>Buscar Exit Limpo (Anti-Cloudflare)</h2>
            <div class="card-sub">Rotaciona circuitos Tor automaticamente até encontrar um IP aceito pelo site</div>
          </div>
        </div>
        <div class="row">
          <input id="unblock_url" value="https://www.shodan.io" placeholder="https://...">
          <button class="btn primary" onclick="act('unblock', document.getElementById('unblock_url').value)">Buscar Exit Limpo</button>
        </div>
      </div>
    </section>
  </main>
</div>

<div id="toast"></div>

<script>
const TOKEN = "__GHOST_SESSION_TOKEN__";
const histRx = new Array(60).fill(0), histTx = new Array(60).fill(0);
let prevRx = null, prevTx = null, prevT = null, baseRx = null, baseTx = null, dnsLoaded = false, lastIp = "";

function openTab(id, btn) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + id).classList.add('active');
  btn.classList.add('active');
  if (id === 'overview') drawChart();
}
function toast(msg, isErr) {
  const el = document.getElementById('toast');
  el.textContent = (isErr ? '⚠ ' : '✓ ') + msg;
  el.style.borderColor = isErr ? '#f43f5e' : '#10b981';
  el.style.display = 'block';
  clearTimeout(window._tt);
  window._tt = setTimeout(() => el.style.display = 'none', 4500);
}
function fmtRate(b) {
  if (b < 1024) return Math.round(b) + ' B/s';
  if (b < 1048576) return (b / 1024).toFixed(1) + ' KB/s';
  return (b / 1048576).toFixed(2) + ' MB/s';
}
function fmtBytes(b) {
  if (b < 1024) return Math.round(b) + ' B';
  if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
  if (b < 1073741824) return (b / 1048576).toFixed(2) + ' MB';
  return (b / 1073741824).toFixed(2) + ' GB';
}
function fmtUptime(s) {
  if (!s) return '—';
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${sec}s`;
  return `${sec}s`;
}
async function runProbe() {
  document.getElementById('probe_res').textContent = 'testando...';
  toast('Testando exit IP e latência via Tor...', false);
  try {
    const r = await fetch('/api/action', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Ghost-Token': TOKEN },
      body: JSON.stringify({ action: 'probe', value: '' })
    });
    const j = await r.json();
    if (j.ok) {
      document.getElementById('probe_res').textContent =
        (j.is_tor ? 'Tor ✓ ' : 'ATENÇÃO ⚠ ') + j.latency_ms + ' ms · ' + j.exit_ip;
      if (j.exit_ip) {
        lastIp = j.exit_ip;
        document.getElementById('exit_ip').textContent = j.exit_ip;
      }
      toast(j.message, false);
    } else {
      document.getElementById('probe_res').textContent = 'falhou';
      toast(j.error || 'Falha no teste', true);
    }
  } catch (e) { toast('Erro ao testar', true); }
}
function confirmPanic() {
  if (confirm('ATENÇÃO: PANIC vai travar 100% da rede, encerrar sandboxes/Tor e girar MAC. Continuar?')) {
    act('panic');
  }
}
function copyIp() {
  if (!lastIp) return;
  navigator.clipboard?.writeText(lastIp);
  toast('Exit IP copiado: ' + lastIp, false);
}
async function post(url, data) {
  toast('Aplicando...', false);
  try {
    const r = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Ghost-Token': TOKEN },
      body: JSON.stringify(data)
    });
    const j = await r.json();
    if (j.ok) { toast(j.message || 'Atualizado!', false); poll(); }
    else { toast(j.error || ('HTTP ' + r.status), true); }
  } catch (e) { toast('Falha de comunicação local', true); }
}
function act(action, value='') { post('/api/action', { action, value }); }
function addDomain() {
  const el = document.getElementById('dom_in');
  if (!el.value.trim()) return;
  post('/api/domain/add', { domain: el.value.trim() });
  el.value = '';
}
function rmDomain(domain) { post('/api/domain/remove', { domain }); }
function addApp() {
  const el = document.getElementById('app_in');
  if (!el.value.trim()) return;
  post('/api/app/add', { name: el.value.trim() });
  el.value = '';
}
function rmApp(name) { post('/api/app/remove', { name }); }
function saveDns() {
  post('/api/dns', {
    block_ads: document.getElementById('d_ads').checked,
    block_trackers: document.getElementById('d_trk').checked,
    block_malware: document.getElementById('d_mal').checked,
    block_adult: document.getElementById('d_adt').checked,
    block_gambling: document.getElementById('d_gmb').checked,
    block_social: document.getElementById('d_soc').checked
  });
}
function drawChart() {
  const c = document.getElementById('chart');
  if (!c) return;
  const dpr = window.devicePixelRatio || 1;
  const rect = c.getBoundingClientRect();
  if (rect.width < 10) return;
  c.width = Math.round(rect.width * dpr);
  c.height = Math.round(rect.height * dpr);
  const ctx = c.getContext('2d');
  ctx.scale(dpr, dpr);
  const w = rect.width, h = rect.height;
  ctx.clearRect(0, 0, w, h);

  const max = Math.max(2048, ...histRx, ...histTx) * 1.18;
  document.getElementById('chart_peak').textContent = 'pico ' + fmtRate(max);

  // Dashed gridlines + Y labels
  ctx.save();
  ctx.setLineDash([4, 5]);
  ctx.strokeStyle = 'rgba(148,163,184,0.10)';
  ctx.fillStyle = 'rgba(148,163,184,0.45)';
  ctx.font = '10px ui-monospace, monospace';
  ctx.lineWidth = 1;
  for (let g = 1; g <= 3; g++) {
    const y = (h / 4) * g;
    ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
    const val = max * (1 - g / 4);
    ctx.fillText(fmtRate(val), 4, y - 4);
  }
  ctx.restore();

  const plotSmooth = (arr, stroke, fillTop) => {
    const pts = arr.map((v, i) => ({
      x: (i / (arr.length - 1)) * w,
      y: h - 8 - (v / max) * (h - 22)
    }));
    ctx.save();
    ctx.beginPath();
    ctx.moveTo(pts[0].x, pts[0].y);
    for (let i = 1; i < pts.length - 1; i++) {
      const mx = (pts[i].x + pts[i + 1].x) / 2;
      const my = (pts[i].y + pts[i + 1].y) / 2;
      ctx.quadraticCurveTo(pts[i].x, pts[i].y, mx, my);
    }
    const last = pts[pts.length - 1];
    ctx.lineTo(last.x, last.y);
    ctx.strokeStyle = stroke;
    ctx.lineWidth = 2.4;
    ctx.shadowColor = stroke;
    ctx.shadowBlur = 8;
    ctx.stroke();

    ctx.shadowBlur = 0;
    ctx.lineTo(w, h); ctx.lineTo(0, h); ctx.closePath();
    const grad = ctx.createLinearGradient(0, 0, 0, h);
    grad.addColorStop(0, fillTop);
    grad.addColorStop(1, 'rgba(0,0,0,0)');
    ctx.fillStyle = grad;
    ctx.fill();

    // Glowing live endpoint dot
    ctx.beginPath();
    ctx.arc(last.x - 2, last.y, 3.5, 0, Math.PI * 2);
    ctx.fillStyle = stroke;
    ctx.shadowColor = stroke;
    ctx.shadowBlur = 10;
    ctx.fill();
    ctx.restore();
  };
  plotSmooth(histTx, '#38bdf8', 'rgba(56,189,248,0.18)');
  plotSmooth(histRx, '#10b981', 'rgba(16,185,129,0.26)');
}
window.addEventListener('resize', drawChart);

async function poll() {
  try {
    const r = await fetch('/api/status');
    const d = await r.json();
    document.getElementById('dot').className = 'pulse' + (d.running ? ' on' : '');
    document.getElementById('shield').className = 'shield' + (d.running ? ' on' : '');
    document.getElementById('side_status').textContent = d.running ? ('Protegido · ' + d.backend) : 'Desconectado';
    document.getElementById('side_sub').textContent = d.socks_up ? ('SOCKS 127.0.0.1:' + d.socks_port) : 'túnel parado';
    document.getElementById('hero_state').textContent = d.running ? 'Túnel Anônimo Ativo' : 'Túnel Desligado';
    document.getElementById('hero_state').style.color = d.running ? 'var(--green-hi)' : 'var(--red)';

    lastIp = d.exit_ip || '';
    document.getElementById('exit_ip').textContent = d.exit_ip || (d.socks_up ? '127.0.0.1:' + d.socks_port : 'Offline');

    const badges = [];
    if (d.killswitch) badges.push('<span class="badge green">Kill Switch ON</span>');
    if (d.transparent) badges.push('<span class="badge cyan">Transparente</span>');
    if (d.allow_lan) badges.push('<span class="badge">LAN Liberada</span>');
    if (d.conflux) badges.push('<span class="badge">Conflux ' + d.conflux_ux + '</span>');
    badges.push('<span class="badge">' + d.backend + '</span>');
    document.getElementById('hero_badges').innerHTML = badges.join('');

    document.getElementById('dns_count').textContent = d.dns.rule_count;
    document.getElementById('dns_badge').textContent = d.dns.rule_count + ' regras ativas';
    document.getElementById('pids').textContent = d.split_pids;
    document.getElementById('split_total').textContent =
      (d.bypass_domains.length + d.bypass_apps.length) + ' regras';
    document.getElementById('harden_badge').textContent = d.harden_ok + '/' + d.harden_total + ' sysctl';
    document.getElementById('uptime').textContent = fmtUptime(d.uptime_secs);
    document.getElementById('dns_cache_st').textContent = d.dns_cache_up
      ? ('ATIVO (127.0.0.1:' + (d.dns_port + 1) + ')')
      : ('direto Tor :' + d.dns_port);
    document.getElementById('tcp_stack').textContent = d.tcp_cc.toUpperCase() + ' + ' + d.qdisc.toUpperCase();
    document.getElementById('bridges_st').textContent = d.bridges + ' · Chaff ' + (d.chaff ? 'ON' : 'OFF');
    document.getElementById('personas_list').textContent = (d.personas && d.personas.length)
      ? d.personas.join(', ')
      : 'nenhuma';

    if (!dnsLoaded) {
      dnsLoaded = true;
      document.getElementById('d_ads').checked = d.dns.block_ads;
      document.getElementById('d_trk').checked = d.dns.block_trackers;
      document.getElementById('d_mal').checked = d.dns.block_malware;
      document.getElementById('d_adt').checked = d.dns.block_adult;
      document.getElementById('d_gmb').checked = d.dns.block_gambling;
      document.getElementById('d_soc').checked = d.dns.block_social;
    }

    const curC = (d.exit_countries && d.exit_countries.length === 1) ? d.exit_countries[0].toLowerCase() : 'auto';
    document.querySelectorAll('.c-card').forEach(el => {
      el.classList.toggle('active', el.dataset.c === curC);
    });

    document.getElementById('dom_tags').innerHTML = d.bypass_domains.length
      ? d.bypass_domains.map(x => `<div class="tag">${x}<button onclick="rmDomain('${x}')" title="Remover">×</button></div>`).join('')
      : '<span class="card-sub">Nenhum domínio liberado ainda</span>';

    document.getElementById('app_tags').innerHTML = d.bypass_apps.length
      ? d.bypass_apps.map(x => `<div class="tag">${x}<button onclick="rmApp('${x}')" title="Remover">×</button></div>`).join('')
      : '<span class="card-sub">Nenhum app configurado</span>';

    const now = performance.now();
    if (baseRx === null) { baseRx = d.rx_bytes; baseTx = d.tx_bytes; }
    document.getElementById('sess_totals').textContent =
      fmtBytes(Math.max(0, d.rx_bytes - baseRx)) + ' / ' + fmtBytes(Math.max(0, d.tx_bytes - baseTx));
    if (prevT !== null) {
      const dt = Math.max(0.1, (now - prevT) / 1000);
      const rx = Math.max(0, d.rx_bytes - prevRx) / dt;
      const tx = Math.max(0, d.tx_bytes - prevTx) / dt;
      histRx.push(rx); histRx.shift();
      histTx.push(tx); histTx.shift();
      document.getElementById('rx_rate').textContent = fmtRate(rx);
      document.getElementById('tx_rate').textContent = fmtRate(tx);
      drawChart();
    }
    prevRx = d.rx_bytes; prevTx = d.tx_bytes; prevT = now;
  } catch (e) {}
}
poll();
setInterval(poll, 1000);
</script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_local_host_header() {
        assert!(is_valid_local_host("127.0.0.1:9159"));
        assert!(is_valid_local_host("localhost:9159"));
        assert!(is_valid_local_host("127.0.0.1"));
        assert!(!is_valid_local_host("evil.com:9159"));
        assert!(!is_valid_local_host("127.0.0.1.evil.com"));
    }

    #[test]
    fn status_json_contains_core_fields() {
        let v = build_status_json();
        assert!(v.get("running").is_some());
        assert!(v.get("bypass_domains").is_some());
        assert!(v.get("dns").is_some());
    }
}
