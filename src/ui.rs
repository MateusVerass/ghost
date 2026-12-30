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
use crate::{bypass, dns_filter, firewall, share, vpn};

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
    let personas = Profile::list_personas();
    let split_pids = bypass::cgroup_list_pids().len();

    serde_json::json!({
        "running": socks_up || killswitch || transparent,
        "socks_up": socks_up,
        "socks_port": cfg.tor.socks_port,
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
    --bg: #0b0f17; --card: #121826; --border: #1e293b; --text: #e2e8f0;
    --muted: #94a3b8; --accent: #22c55e; --accent2: #38bdf8; --danger: #ef4444; --warn: #f59e0b;
  }
  * { box-sizing: border-box; font-family: system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif; }
  body { margin: 0; background: var(--bg); color: var(--text); padding: 20px; }
  .wrap { max-width: 1040px; margin: 0 auto; }
  header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
           background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 16px 20px; margin-bottom: 16px; }
  .brand { display: flex; align-items: center; gap: 12px; }
  .dot { width: 12px; height: 12px; border-radius: 50%; background: var(--danger); box-shadow: 0 0 12px var(--danger); }
  .dot.on { background: var(--accent); box-shadow: 0 0 14px var(--accent); }
  h1 { margin: 0; font-size: 20px; letter-spacing: .5px; }
  .pill { font-size: 12px; padding: 4px 10px; border-radius: 999px; background: #1e293b; color: var(--muted); }
  .pill.on { background: rgba(34,197,94,.16); color: #86efac; border: 1px solid rgba(34,197,94,.35); }
  .actions { display: flex; flex-wrap: wrap; gap: 8px; }
  button { cursor: pointer; border: 1px solid var(--border); background: #1e293b; color: var(--text);
           padding: 8px 13px; border-radius: 9px; font-size: 13px; font-weight: 600; transition: .15s; }
  button:hover { background: #334155; }
  button.primary { background: #16a34a; border-color: #22c55e; color: #fff; }
  button.primary:hover { background: #15803d; }
  button.blue { background: #0284c7; border-color: #38bdf8; color: #fff; }
  button.blue:hover { background: #0369a1; }
  button.danger { background: rgba(239,68,68,.15); border-color: rgba(239,68,68,.4); color: #fca5a5; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(310px, 1fr)); gap: 16px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 16px 18px; }
  .card h2 { margin: 0 0 12px; font-size: 14px; text-transform: uppercase; letter-spacing: .8px; color: var(--muted); }
  .kv { display: flex; justify-content: space-between; padding: 6px 0; border-bottom: 1px solid rgba(255,255,255,.04); font-size: 14px; }
  .kv:last-child { border-bottom: 0; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  canvas { width: 100%; height: 120px; display: block; border-radius: 8px; background: #090d14; }
  .rates { display: flex; justify-content: space-between; margin-top: 8px; font-size: 13px; color: var(--muted); }
  .row { display: flex; gap: 8px; margin-bottom: 10px; }
  input, select { flex: 1; background: #090d14; border: 1px solid var(--border); color: var(--text);
                  padding: 8px 10px; border-radius: 8px; font-size: 13px; }
  .tags { display: flex; flex-wrap: wrap; gap: 6px; min-height: 28px; }
  .tag { display: inline-flex; align-items: center; gap: 6px; background: #1e293b; border: 1px solid #334155;
         padding: 4px 9px; border-radius: 999px; font-size: 12px; }
  .tag span { cursor: pointer; color: #f87171; font-weight: 700; }
  .checks { display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; margin-bottom: 10px; }
  label.chk { display: flex; align-items: center; gap: 8px; font-size: 13px; cursor: pointer; }
  #toast { position: fixed; bottom: 18px; right: 18px; background: #1e293b; border: 1px solid #334155;
           color: var(--text); padding: 10px 14px; border-radius: 10px; font-size: 13px; display: none; max-width: 380px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div id="dot" class="dot"></div>
      <div>
        <h1>ghost</h1>
        <div style="font-size:12px;color:var(--muted)" id="subtitle">Carregando...</div>
      </div>
      <span id="pill" class="pill">...</span>
    </div>
    <div class="actions">
      <button class="primary" onclick="act('nym')">Nova Identidade</button>
      <button class="blue" onclick="act('firefox_clean')">Firefox Limpo</button>
      <button onclick="act('on')">Ligar</button>
      <button class="danger" onclick="act('off')">Desligar</button>
    </div>
  </header>

  <div class="grid">
    <div class="card">
      <h2>Status do Túnel</h2>
      <div class="kv"><span>Exit IP</span><strong id="exit_ip" class="mono">—</strong></div>
      <div class="kv"><span>Firewall</span><span id="fw" class="mono">—</span></div>
      <div class="kv"><span>Proxy Transparente</span><span id="trans">—</span></div>
      <div class="kv"><span>Conflux Multipath</span><span id="conflux" class="mono">—</span></div>
      <div class="kv"><span>PIDs em Split-Tunnel</span><span id="pids" class="mono">0</span></div>
    </div>

    <div class="card">
      <h2>Tráfego ao Vivo (60s)</h2>
      <canvas id="chart" width="420" height="120"></canvas>
      <div class="rates">
        <span>↓ Download: <strong id="rx_rate" style="color:var(--accent)">0 B/s</strong></span>
        <span>↑ Upload: <strong id="tx_rate" style="color:var(--accent2)">0 B/s</strong></span>
      </div>
    </div>

    <div class="card">
      <h2>Auto-Bypass por Domínio (nftables)</h2>
      <div class="row">
        <input id="dom_in" placeholder="ex.: shodan.io" onkeydown="if(event.key==='Enter')addDomain()">
        <button class="blue" onclick="addDomain()">Liberar</button>
      </div>
      <div id="dom_tags" class="tags"></div>
      <p style="font-size:11px;color:var(--muted);margin:10px 0 0">Domínios aqui saem fora do Tor automaticamente em até 5s (o resto da máquina continua 100% no Tor).</p>
    </div>

    <div class="card">
      <h2>Auto-Bypass por App (cgroup v2)</h2>
      <div class="row">
        <input id="app_in" placeholder="ex.: opencode, agy" onkeydown="if(event.key==='Enter')addApp()">
        <button class="blue" onclick="addApp()">Adicionar</button>
      </div>
      <div id="app_tags" class="tags"></div>
    </div>

    <div class="card">
      <h2>DNS Blocker (<span id="dns_count">0</span> regras)</h2>
      <div class="checks">
        <label class="chk"><input type="checkbox" id="d_ads"> Anúncios (Ads)</label>
        <label class="chk"><input type="checkbox" id="d_trk"> Rastreadores</label>
        <label class="chk"><input type="checkbox" id="d_mal"> Malware</label>
        <label class="chk"><input type="checkbox" id="d_adt"> Adulto</label>
        <label class="chk"><input type="checkbox" id="d_gmb"> Apostas</label>
        <label class="chk"><input type="checkbox" id="d_soc"> Redes Sociais</label>
      </div>
      <button onclick="saveDns()">Salvar Filtro DNS</button>
    </div>

    <div class="card">
      <h2>País de Saída &amp; Desbloqueio</h2>
      <div class="row">
        <select id="country_sel">
          <option value="auto">Automático (mais rápido)</option>
          <option value="us">Estados Unidos (us)</option>
          <option value="nl">Holanda (nl)</option>
          <option value="ch">Suíça (ch)</option>
          <option value="de">Alemanha (de)</option>
          <option value="se">Suécia (se)</option>
          <option value="br">Brasil (br)</option>
          <option value="jp">Japão (jp)</option>
        </select>
        <button onclick="act('country', document.getElementById('country_sel').value)">Aplicar</button>
      </div>
      <div class="row">
        <input id="unblock_url" value="https://www.shodan.io" placeholder="URL para buscar exit limpo">
        <button onclick="act('unblock', document.getElementById('unblock_url').value)">Buscar Exit Limpo</button>
      </div>
    </div>
  </div>
</div>
<div id="toast"></div>
<script>
const TOKEN = "__GHOST_SESSION_TOKEN__";
const histRx = new Array(60).fill(0), histTx = new Array(60).fill(0);
let prevRx = null, prevTx = null, prevT = null, dnsLoaded = false;

function toast(msg, isErr) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.borderColor = isErr ? '#ef4444' : '#22c55e';
  el.style.display = 'block';
  clearTimeout(window._tt);
  window._tt = setTimeout(() => el.style.display = 'none', 4500);
}
function fmtRate(b) {
  if (b < 1024) return Math.round(b) + ' B/s';
  if (b < 1048576) return (b / 1024).toFixed(1) + ' KB/s';
  return (b / 1048576).toFixed(2) + ' MB/s';
}
async function post(url, data) {
  toast('Executando...', false);
  const r = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Ghost-Token': TOKEN },
    body: JSON.stringify(data)
  });
  const j = await r.json();
  if (j.ok) { toast(j.message || 'Feito!', false); poll(); }
  else { toast('Erro: ' + (j.error || r.status), true); }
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
  const c = document.getElementById('chart'), ctx = c.getContext('2d');
  const w = c.width, h = c.height;
  ctx.clearRect(0, 0, w, h);
  const max = Math.max(1024, ...histRx, ...histTx);
  const plot = (arr, color) => {
    ctx.beginPath();
    arr.forEach((v, i) => {
      const x = (i / (arr.length - 1)) * w;
      const y = h - 8 - (v / max) * (h - 16);
      i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
    });
    ctx.strokeStyle = color; ctx.lineWidth = 2; ctx.stroke();
  };
  plot(histRx, '#22c55e');
  plot(histTx, '#38bdf8');
}
async function poll() {
  try {
    const r = await fetch('/api/status');
    const d = await r.json();
    const dot = document.getElementById('dot'), pill = document.getElementById('pill');
    dot.className = 'dot' + (d.running ? ' on' : '');
    pill.className = 'pill' + (d.running ? ' on' : '');
    pill.textContent = d.running ? ('ATIVO · ' + d.backend) : 'PARADO';
    document.getElementById('subtitle').textContent = d.transparent
      ? ('Proxy transparente · ' + (d.allow_lan ? 'LAN liberada' : 'LAN bloqueada'))
      : (d.socks_up ? ('SOCKS 127.0.0.1:' + d.socks_port) : 'Túnel desligado');
    document.getElementById('exit_ip').textContent = d.exit_ip || (d.socks_up ? 'via Tor' : '—');
    document.getElementById('fw').textContent = (d.killswitch ? 'Kill Switch ON' : 'Kill Switch OFF') + ' (' + d.backend + ')';
    document.getElementById('trans').textContent = d.transparent ? 'ATIVO' : 'inativo';
    document.getElementById('conflux').textContent = d.conflux ? ('ON (' + d.conflux_ux + ')') : 'OFF';
    document.getElementById('pids').textContent = d.split_pids;
    document.getElementById('dns_count').textContent = d.dns.rule_count;

    if (!dnsLoaded) {
      dnsLoaded = true;
      document.getElementById('d_ads').checked = d.dns.block_ads;
      document.getElementById('d_trk').checked = d.dns.block_trackers;
      document.getElementById('d_mal').checked = d.dns.block_malware;
      document.getElementById('d_adt').checked = d.dns.block_adult;
      document.getElementById('d_gmb').checked = d.dns.block_gambling;
      document.getElementById('d_soc').checked = d.dns.block_social;
    }

    const domTags = document.getElementById('dom_tags');
    domTags.innerHTML = d.bypass_domains.length
      ? d.bypass_domains.map(x => `<div class="tag">${x}<span onclick="rmDomain('${x}')">×</span></div>`).join('')
      : '<span style="font-size:12px;color:var(--muted)">Nenhum domínio liberado</span>';

    const appTags = document.getElementById('app_tags');
    appTags.innerHTML = d.bypass_apps.length
      ? d.bypass_apps.map(x => `<div class="tag">${x}<span onclick="rmApp('${x}')">×</span></div>`).join('')
      : '<span style="font-size:12px;color:var(--muted)">Nenhum app configurado</span>';

    const now = performance.now();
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
