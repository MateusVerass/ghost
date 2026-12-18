//! Compartilhamento instantâneo via Onion Service v3 efêmero (`ghost share`).
//!
//! Inspirado no OnionShare: usa `ADD_ONION NEW:ED25519-V3` no ControlPort do Tor
//! dedicado (nada gravado em disco, chave privada morre ao fechar o comando) e
//! expõe um arquivo único (com token aleatório na URL) ou uma porta TCP local
//! em `http://<56-chars>.onion` — sem abrir porta no roteador.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use rand::Rng;

use crate::config::Config;
use crate::error::{GhostError, Result};
use crate::tor::control::ControlClient;
use crate::tor::daemon::{self, Profile};

/// Extrai o `ServiceID` da resposta do comando `ADD_ONION` do ControlPort.
pub fn parse_service_id(lines: &[String]) -> Option<String> {
    for l in lines {
        if let Some(id) = l.strip_prefix("ServiceID=") {
            let clean = id.trim();
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    None
}

/// Gera token URL-safe aleatório de 24 caracteres hex (96 bits) para proteger
/// o link de download contra enumeração.
fn random_token() -> String {
    let mut rng = rand::thread_rng();
    let a: u64 = rng.gen();
    let b: u32 = rng.gen();
    format!("{a:016x}{b:08x}")
}

/// Verifica se o alvo é uma porta TCP local (`1..=65535`) ou um caminho de arquivo.
enum ShareTarget {
    Port(u16),
    File(PathBuf),
}

fn parse_target(target: &str) -> Result<ShareTarget> {
    if let Ok(port) = target.trim().parse::<u16>() {
        if port > 0 {
            return Ok(ShareTarget::Port(port));
        }
    }
    let p = PathBuf::from(target);
    if !p.exists() {
        return Err(GhostError::Config(format!(
            "alvo '{}' não existe (informe um arquivo existente ou porta TCP local, ex.: 8080)",
            target
        )));
    }
    if p.is_dir() {
        return Err(GhostError::Config(
            "para compartilhar uma pasta, compacte antes (ex.: `tar czf pasta.tar.gz pasta/ && ghost share pasta.tar.gz`)".into(),
        ));
    }
    Ok(ShareTarget::File(p))
}

fn serve_file_conn(mut stream: TcpStream, expected_path: &str, filename: &str, data: &[u8]) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let mut buf = [0u8; 2048];
    let n = match stream.read(&mut buf) {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    if !matches!(method, "GET" | "HEAD") {
        let _ = stream.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        return;
    }
    if path != expected_path {
        let body = b"404 Not Found\n";
        let resp = format!(
            "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        if method == "GET" {
            let _ = stream.write_all(body);
        }
        return;
    }
    let safe_name: String = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let header = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/octet-stream\r\n\
         Content-Disposition: attachment; filename=\"{safe_name}\"\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\r\n",
        data.len()
    );
    if stream.write_all(header.as_bytes()).is_ok() && method == "GET" {
        let _ = stream.write_all(data);
        println!("[+] download entregue ({} bytes)", data.len());
    }
}

/// Publica um arquivo ou porta TCP local como Onion Service v3 efêmero.
pub fn run(cfg: &Config, target: &str, public: bool, pow: bool) -> Result<()> {
    let parsed = parse_target(target)?;
    let profile = Profile::current_default(cfg)?;
    if !daemon::is_running(&profile) {
        return Err(GhostError::Tor(
            "tor dedicado não está rodando (rode `ghost start` ou `sudo ghost share ...` se estiver usando ghost.service)".into(),
        ));
    }

    let mut cc: ControlClient = daemon::connect_control(cfg, &profile)?;
    if pow {
        // Ativa proteção Proof-of-Work anti-DDoS do Tor (0.4.8+) quando suportado
        let _ = cc.cmd("SETCONF HiddenServicePoWDefensesEnabled=1");
    }

    let stop = Arc::new(AtomicBool::new(false));
    let (local_port, url_suffix, server_handle) = match parsed {
        ShareTarget::Port(port) => (port, String::new(), None),
        ShareTarget::File(path) => {
            let data = Arc::new(fs::read(&path).map_err(|e| GhostError::IoContext {
                ctx: format!("ler {}", path.display()),
                source: e,
            })?);
            let filename = path
                .file_name()
                .and_then(|s| s.to_str())
                .filter(|n| is_safe_filename(n))
                .unwrap_or("file.bin")
                .to_string();
            let token = random_token();
            let expected_path = if public {
                format!("/{filename}")
            } else {
                format!("/{token}/{filename}")
            };
            let listener = TcpListener::bind("127.0.0.1:0").map_err(GhostError::Io)?;
            listener.set_nonblocking(true).map_err(GhostError::Io)?;
            let bound_port = listener.local_addr().map_err(GhostError::Io)?.port();

            let stop_srv = stop.clone();
            let exp_clone = expected_path.clone();
            let fname_clone = filename.clone();
            let handle = thread::spawn(move || {
                while !stop_srv.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let d = data.clone();
                            let ep = exp_clone.clone();
                            let fnm = fname_clone.clone();
                            thread::spawn(move || serve_file_conn(stream, &ep, &fnm, &d));
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(80));
                        }
                        Err(_) => break,
                    }
                }
            });
            (bound_port, expected_path, Some(handle))
        }
    };

    let cmd = format!("ADD_ONION NEW:ED25519-V3 Flags=DiscardPK Port=80,127.0.0.1:{local_port}");
    let reply = cc.cmd(&cmd)?;
    let service_id = parse_service_id(&reply).ok_or_else(|| {
        GhostError::Tor(format!("ADD_ONION não retornou ServiceID: {}", reply.join(" | ")))
    })?;

    println!("[+] Onion Service v3 efêmero ATIVO (chave descartada da memória/disco ✓)");
    if pow {
        println!("[+] Proof-of-Work anti-DDoS solicitado (Tor >= 0.4.8)");
    }
    println!();
    println!("    http://{service_id}.onion{url_suffix}");
    println!();
    println!("[i] abra no Tor Browser ou `ghost browser firefox` · pressione Enter para encerrar e destruir o .onion");

    // Aguarda Enter (ou EOF) mantendo a conexão ControlPort aberta (Tor só mantém
    // ADD_ONION vivo enquanto o ControlClient permanecer conectado!)
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);

    stop.store(true, Ordering::Relaxed);
    let _ = cc.cmd(&format!("DEL_ONION {service_id}"));
    if let Some(h) = server_handle {
        let _ = h.join();
    }
    println!("[+] Onion Service {service_id}.onion destruído ✓");
    Ok(())
}

/// Verifica se o alvo é um caminho seguro (usado em testes).
pub fn is_safe_filename(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && !name.contains('\\') && !name.contains("..")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_add_onion_service_id() {
        let lines = vec![
            "ServiceID=duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad".to_string(),
            "OK".to_string(),
        ];
        assert_eq!(
            parse_service_id(&lines).as_deref(),
            Some("duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad")
        );
    }

    #[test]
    fn rejects_path_traversal_filenames() {
        assert!(is_safe_filename("relatorio.pdf"));
        assert!(!is_safe_filename("../etc/passwd"));
        assert!(!is_safe_filename("a/b"));
    }
}
