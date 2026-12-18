//! Bridges (transportes plugáveis) — contorno de censura/DPI.
//!
//! Quando o tor direto é bloqueado (inspeção profunda de pacotes), o cliente
//! conecta a "bridges" por um transporte ofuscado. O ghost gera o torrc com
//! `UseBridges 1`, os plugins (lyrebird/obfs4proxy) e as linhas `Bridge`.
//!
//! As linhas de bridge são fornecidas pelo usuário — o Tor Project as entrega
//! só com interação humana por design (bridges.torproject.org com captcha,
//! Telegram @GetBridgesBot, e-mail bridges@torproject.org). `ghost bridges howto`
//! explica. Validação estrita: linhas são escrito no torrc → sem CR/LF/controle.

use std::path::Path;
use std::time::Duration;

use crate::config::Config;
use crate::error::{GhostError, Result};
use crate::tor::daemon::{self, Profile};

pub const LYREBIRD: &str = "/usr/bin/lyrebird";
pub const OBFS4PROXY: &str = "/usr/bin/obfs4proxy";
pub const SNOWFLAKE_CLIENT: &str = "/usr/bin/snowflake-client";
const TRANSPORTS: [&str; 4] = ["obfs4", "webtunnel", "snowflake", "vanilla"];

/// Bridges oficiais Snowflake do Tor Project (WebRTC efêmero + domain fronting + uTLS).
pub const SNOWFLAKE_DEFAULT_BRIDGES: [&str; 2] = [
    "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,stun:stun.epygi.com:3478,stun:stun.sonetel.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478 utls-imitate=hellorandomizedalpn",
    "snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,stun:stun.epygi.com:3478,stun:stun.sonetel.net:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478 utls-imitate=hellorandomizedalpn",
];

/// Caminho do plugin instalado para um transporte específico.
/// `webtunnel` exige `lyrebird`; `snowflake` usa `lyrebird` (se suportado) ou `snowflake-client`.
pub fn plugin_for_transport(transport: &str) -> Option<&'static str> {
    match transport {
        "webtunnel" => Path::new(LYREBIRD).exists().then_some(LYREBIRD),
        "snowflake" => {
            if Path::new(SNOWFLAKE_CLIENT).exists() {
                Some(SNOWFLAKE_CLIENT)
            } else if Path::new(LYREBIRD).exists() {
                Some(LYREBIRD)
            } else {
                None
            }
        }
        _ => plugin_path(),
    }
}

/// Resumo dos transportes plugáveis instalados no sistema (lyrebird / obfs4proxy / snowflake).
pub fn installed_transports_summary() -> String {
    let mut parts = Vec::new();
    if Path::new(LYREBIRD).exists() {
        parts.push("lyrebird (obfs4 + webtunnel + snowflake)");
    } else if Path::new(OBFS4PROXY).exists() {
        parts.push("obfs4proxy (obfs4)");
    }
    if Path::new(SNOWFLAKE_CLIENT).exists() {
        parts.push("snowflake-client");
    }
    if parts.is_empty() {
        "nenhum (sudo apt install lyrebird)".to_string()
    } else {
        parts.join(", ")
    }
}

/// Caminho do plugin instalado (lyrebird é o sucessor oficial do obfs4proxy).
pub fn plugin_path() -> Option<&'static str> {
    if Path::new(LYREBIRD).exists() {
        Some(LYREBIRD)
    } else if Path::new(OBFS4PROXY).exists() {
        Some(OBFS4PROXY)
    } else {
        None
    }
}

/// Transporte de uma linha de bridge ("obfs4 ..." → "obfs4").
pub fn transport_of(line: &str) -> Option<&'static str> {
    let first = line.split_whitespace().next()?;
    TRANSPORTS.iter().copied().find(|t| *t == first)
}

/// Pula um eventual bloco `[url=... ...]` no início de webtunnel, sem confundir
/// com endereço IPv6 `[2602:...]:443`.
fn strip_webtunnel_opts<'a>(transport: &str, rest: &'a str) -> Result<&'a str> {
    if transport == "webtunnel" && rest.starts_with('[') {
        if let Some(close) = rest.find(']') {
            let inside = &rest[1..close];
            if inside.contains('=') {
                let after = &rest[close + 1..];
                if after.starts_with(' ') || after.starts_with('\t') {
                    return Ok(after.trim_start());
                }
                return Err(GhostError::Config("webtunnel com bloco '[...]' malformado".into()));
            }
        } else {
            return Err(GhostError::Config("webtunnel com '[' sem fechar".into()));
        }
    }
    Ok(rest)
}

/// Valida e normaliza uma linha de bridge. Aceita com ou sem o prefixo "Bridge ".
pub fn validate_line(raw: &str) -> Result<String> {
    let line = raw.trim();
    let line = line.strip_prefix("Bridge ").or_else(|| line.strip_prefix("bridge ")).unwrap_or(line).trim();

    if line.is_empty() || line.len() > 1024 {
        return Err(GhostError::Config("linha de bridge vazia ou longa demais (máx 1024)".into()));
    }
    // anti-injeção no torrc: só printable ASCII e sem continuação de linha '\'
    if !line.chars().all(|c| c.is_ascii_graphic() || c == ' ') || line.ends_with('\\') {
        return Err(GhostError::Config("linha de bridge contém caractere de controle/quebra ou '\\' final".into()));
    }
    let transport = transport_of(line)
        .ok_or_else(|| GhostError::Config(format!("transporte desconhecido em '{line}' (obfs4 | webtunnel | snowflake | vanilla)")))?;

    let rest = line[transport.len()..].trim_start();
    let body = strip_webtunnel_opts(transport, rest)?;
    let mut it = body.split_whitespace();
    let addr = it.next().ok_or_else(|| GhostError::Config(format!("endereço ausente em '{line}'")))?;
    let fp = it.next().ok_or_else(|| GhostError::Config(format!("fingerprint ausente em '{line}'")))?;
    let valid_addr = addr
        .rsplit_once(':')
        .and_then(|(h, p)| {
            let port: u16 = p.parse().ok()?;
            if port == 0 {
                return None;
            }
            let host = if h.starts_with('[') && h.ends_with(']') {
                &h[1..h.len() - 1]
            } else {
                h
            };
            host.parse::<std::net::IpAddr>().ok().map(|_| ())
        })
        .is_some();
    if !valid_addr {
        return Err(GhostError::Config(format!("endereço IP:PORT inválido em '{line}'")));
    }
    let fp_clean = fp.trim_start_matches('$');
    if fp_clean.len() != 40 || !fp_clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(GhostError::Config(format!("fingerprint deve ter 40 hex em '{line}'")));
    }
    if transport == "obfs4" && (!line.contains("cert=") || !line.contains("iat-mode=")) {
        return Err(GhostError::Config(format!("bridge obfs4 precisa de cert= e iat-mode= em '{line}'")));
    }
    if transport == "webtunnel" && !line.contains("url=") {
        return Err(GhostError::Config(format!("bridge webtunnel precisa de url= em '{line}'")));
    }
    if transport == "snowflake" && (!line.contains("url=") || !line.contains("ice=")) {
        return Err(GhostError::Config(format!("bridge snowflake precisa de url= e ice= em '{line}'")));
    }
    Ok(line.to_string())
}

/// Linhas válidas da config (ou Snowflake integrado quando `cfg.bridges.snowflake = true`).
pub fn effective_lines(cfg: &Config) -> Vec<String> {
    if !cfg.bridges.enabled {
        return Vec::new();
    }
    if cfg.bridges.snowflake {
        return SNOWFLAKE_DEFAULT_BRIDGES.iter().map(|s| (*s).to_string()).collect();
    }
    cfg.bridges
        .lines
        .iter()
        .filter_map(|l| match validate_line(l) {
            Ok(v) => Some(v),
            Err(e) => {
                eprintln!("[bridges] ignorando linha inválida: {e}");
                None
            }
        })
        .collect()
}

pub fn enabled(cfg: &Config) -> bool {
    cfg.bridges.enabled && (cfg.bridges.snowflake || !cfg.bridges.lines.is_empty())
}

/// Transportes distintos exigidos pelas linhas.
pub fn transports_needed(lines: &[String]) -> Vec<&'static str> {
    let mut out = Vec::new();
    for l in lines {
        if let Some(t) = transport_of(l) {
            if t != "vanilla" && !out.contains(&t) {
                out.push(t);
            }
        }
    }
    out
}

/// Endereço (ip, porta) de uma linha de bridge, aceitando IPv4 e IPv6 `[..]:port`.
fn addr_of(line: &str) -> Option<(String, u16)> {
    let transport = transport_of(line)?;
    let rest = line[transport.len()..].trim_start();
    let body = strip_webtunnel_opts(transport, rest).ok()?;
    let addr = body.split_whitespace().next()?;
    let (host, port) = addr.rsplit_once(':')?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    Some((host.to_string(), port.parse().ok()?))
}

/// Pré-cheque: tenta TCP em cada bridge não-webtunnel (webtunnel usa IP placeholder).
/// Pula se o kill switch estiver ativo (evita falso-negativo bloqueado pelo firewall).
fn preflight(lines: &[String]) -> Result<()> {
    if crate::firewall::state().killswitch {
        println!("    (kill switch ativo — pulando pré-cheque TCP direto)");
        return Ok(());
    }
    let checkable: Vec<&String> = lines
        .iter()
        .filter(|l| !matches!(transport_of(l), Some("webtunnel" | "snowflake")))
        .collect();
    if checkable.is_empty() {
        println!("    (webtunnel/snowflake usam broker HTTPS/WebRTC, sem pré-cheque TCP direto)");
        return Ok(());
    }
    let mut reachable = 0usize;
    let mut v6_only = true;
    for l in checkable {
        let Some((host, port)) = addr_of(l) else { continue };
        let is_v6 = host.contains(':');
        if !is_v6 {
            v6_only = false;
        }
        let sock: std::net::SocketAddr = if is_v6 {
            match host.parse::<std::net::Ipv6Addr>() {
                Ok(ip) => std::net::SocketAddr::new(ip.into(), port),
                Err(_) => continue,
            }
        } else {
            match host.parse::<std::net::Ipv4Addr>() {
                Ok(ip) => std::net::SocketAddr::new(ip.into(), port),
                Err(_) => continue,
            }
        };
        if std::net::TcpStream::connect_timeout(&sock, Duration::from_secs(5)).is_ok() {
            reachable += 1;
            println!("    ✓ {host}:{port} alcançável");
        } else {
            println!("    ✗ {host}:{port} sem resposta");
        }
    }
    if reachable == 0 {
        let hint = if v6_only && !has_ipv6_route() {
            "\n  ATENÇÃO: todas as bridges são IPv6 e esta máquina não tem rota IPv6.\n  Peça bridges IPv4 (Telegram @GetBridgesBot /obfs4 costuma entregar)."
        } else {
            "\n  Bridges podem estar bloqueadas/expiradas — pegue outras (ghost bridges howto)."
        };
        return Err(GhostError::Other(format!(
            "nenhuma bridge alcançável por TCP (pré-cheque){hint}"
        )));
    }
    Ok(())
}

/// Existe rota default IPv6 e algum endereço global v6?
fn has_ipv6_route() -> bool {
    let ip_bin = if Path::new("/usr/sbin/ip").exists() {
        "/usr/sbin/ip"
    } else if Path::new("/sbin/ip").exists() {
        "/sbin/ip"
    } else {
        "ip"
    };
    let route = std::process::Command::new(ip_bin).args(["-6", "route", "show", "default"]).output();
    if let Ok(o) = route {
        if !String::from_utf8_lossy(&o.stdout).trim().is_empty() {
            return true;
        }
    }
    false
}

/// Ativa bridges Snowflake zero-config (WebRTC disfarçado de chamada de vídeo).
pub fn install_snowflake(cfg: &mut Config) -> Result<()> {
    if plugin_for_transport("snowflake").is_none() {
        return Err(GhostError::Other(
            "Snowflake precisa do cliente oficial: sudo apt install snowflake-client".into(),
        ));
    }
    let prev = (cfg.bridges.enabled, cfg.bridges.snowflake, cfg.bridges.lines.clone());
    cfg.bridges.enabled = true;
    cfg.bridges.snowflake = true;
    let path = cfg.save()?;
    println!("[+] Snowflake ativado (zero-config WebRTC) em {}", path.display());

    let profile = Profile::current_default(cfg)?;
    if daemon::is_running(&profile) {
        daemon::stop(cfg, &profile)?;
    }
    println!("[*] iniciando tor via Snowflake (proxies WebRTC voluntários)...");
    match daemon::start(cfg, &profile) {
        Ok(_) => {
            println!("[+] tor bootstrapped ATRAVÉS DO SNOWFLAKE ✓ (tráfego disfarçado de WebRTC)");
            Ok(())
        }
        Err(e) => {
            println!("[!] bootstrap via Snowflake falhou: {e}");
            cfg.bridges.enabled = prev.0;
            cfg.bridges.snowflake = prev.1;
            cfg.bridges.lines = prev.2;
            let _ = cfg.save();
            let _ = daemon::stop(cfg, &profile);
            let _ = daemon::start(cfg, &profile);
            Err(e)
        }
    }
}

/// Instala (ou religa) bridges. Sem `raw_lines`, valida e reutiliza as linhas já salvas (ou Snowflake).
pub fn install(cfg: &mut Config, raw_lines: &[String], use_snowflake: bool) -> Result<()> {
    if use_snowflake || (raw_lines.is_empty() && cfg.bridges.snowflake) {
        return install_snowflake(cfg);
    }
    cfg.bridges.snowflake = false;
    let mut lines = Vec::new();
    for r in raw_lines {
        lines.push(validate_line(r)?);
    }
    if lines.is_empty() {
        if cfg.bridges.lines.is_empty() {
            return Err(GhostError::Config(
                "nenhuma bridge salva — informe --bridge '<linha>' (veja ghost bridges howto)".into(),
            ));
        }
        for saved in &cfg.bridges.lines {
            lines.push(validate_line(saved)?);
        }
        println!("[*] religando {} bridge(s) salvas", lines.len());
    }
    let needs = transports_needed(&lines);
    for t in &needs {
        if plugin_for_transport(t).is_none() {
            return Err(GhostError::Other(format!(
                "bridge {t} precisa de plugin compatível: sudo apt install lyrebird"
            )));
        }
    }
    println!("[*] pré-cheque de alcançabilidade das bridges:");
    preflight(&lines)?;

    let previous = (cfg.bridges.enabled, cfg.bridges.lines.clone());
    cfg.bridges.lines = lines.clone();
    cfg.bridges.enabled = true;
    let path = cfg.save()?;
    println!("[+] {} bridge(s) salvas em {}", lines.len(), path.display());

    let profile = Profile::current_default(cfg)?;
    if daemon::is_running(&profile) {
        daemon::stop(cfg, &profile)?;
    }
    println!("[*] reiniciando tor com UseBridges 1 (bootstrap via bridge pode levar minutos)...");
    match daemon::start(cfg, &profile) {
        Ok(_) => {
            println!("[+] tor bootstrapped ATRAVÉS DE BRIDGES ✓");
            println!("    transports: {}", needs.join(", "));
            Ok(())
        }
        Err(e) => {
            println!("[!] bootstrap via bridge falhou: {e}");
            // ROLLBACK: nunca deixa o usuário sem túnel (linhas ficam salvas, desligadas)
            cfg.bridges.enabled = previous.0;
            cfg.bridges.lines = previous.1;
            let _ = cfg.save();
            let _ = daemon::stop(cfg, &profile);
            match daemon::start(cfg, &profile) {
                Ok(_) => println!("[i] ROLLBACK: tor direto restaurado, bridges descartadas"),
                Err(e2) => println!("[!] ROLLBACK falhou ao restaurar tor direto: {e2}"),
            }
            Err(e)
        }
    }
}

/// Desliga as bridges mantendo as linhas salvas (`ghost bridges enable` religa).
pub fn disable(cfg: &mut Config) -> Result<()> {
    let had = cfg.bridges.enabled;
    cfg.bridges.enabled = false;
    cfg.save()?;
    let profile = Profile::current_default(cfg)?;
    if daemon::is_running(&profile) {
        daemon::stop(cfg, &profile)?;
        daemon::start(cfg, &profile)?;
    }
    if had {
        println!("        ({} linhas salvas; `ghost bridges enable` religa)", cfg.bridges.lines.len());
        println!("[+] bridges DESLIGADAS; tor direto reiniciado");
    } else {
        println!("[i] bridges já estavam desligadas");
    }
    Ok(())
}

pub fn status(cfg: &Config) -> Result<String> {
    let mut out = String::new();
    let lines = effective_lines(cfg);
    out.push_str(&format!(
        "bridges: {}{} · {} linha(s) ativa(s)\n",
        if cfg.bridges.enabled { "LIGADAS" } else { "DESLIGADAS" },
        if cfg.bridges.snowflake { " (Snowflake WebRTC)" } else { "" },
        lines.len()
    ));
    for l in &lines {
        out.push_str(&format!("  {l}\n"));
    }
    out.push_str(&format!(
        "plugins: obfs4/webtunnel={} · snowflake={}\n",
        plugin_path().unwrap_or("AUSENTE (apt install lyrebird)"),
        plugin_for_transport("snowflake").unwrap_or("AUSENTE (apt install snowflake-client)")
    ));
    let profile = Profile::current_default(cfg)?;
    if daemon::is_running(&profile) {
        if let Ok(mut cc) = daemon::connect_control(cfg, &profile) {
            let (p, s) = cc.bootstrap().unwrap_or((0, "?".into()));
            out.push_str(&format!("bootstrap: {p}% ({s})\n"));
            // descritores de bridge conhecidos = está realmente usando bridges
            match cc.get_info("ns/purpose/bridge") {
                Ok(v) => out.push_str(&format!("bridges conhecidas pelo tor: {}\n", v.lines().filter(|l| l.starts_with('r')).count())),
                Err(_) => {}
            }
        }
    } else {
        out.push_str("tor: parado\n");
    }
    Ok(out)
}

pub fn howto() -> String {
    format!(
        "Como ativar bridges (contorno de DPI e ocultação do uso de Tor no ISP):\n\
         \n\
         OPÇÃO RÁPIDA (ZERO CONFIGURAÇÃO — WebRTC Snowflake):\n\
         \x20  sudo apt install snowflake-client\n\
         \x20  ghost bridges enable --snowflake\n\
         \n\
         OPÇÃO MANUAL (obfs4 / webtunnel — o Tor Project exige interação humana):\n\
         1. Navegador: https://bridges.torproject.org — escolha obfs4/webtunnel.\n\
         2. Telegram: @GetBridgesBot — envie /obfs4 ou /webtunnel.\n\
         3. E-mail (Gmail/Riseup): bridges@torproject.org com corpo 'get transport obfs4'.\n\
         \n\
         Depois:\n\
         \x20  ghost bridges enable --bridge 'obfs4 IP:PORT FP cert=... iat-mode=0' \\\n\
         \x20                   --bridge 'webtunnel [IPv6]:PORT FP url=https://... ver=0.0.2'\n\
         \n\
         Plugins: {LYREBIRD} (obfs4/webtunnel) · {SNOWFLAKE_CLIENT} (snowflake)\n"
    )
}

/// Espera extra de bootstrap quando há bridges (caminho mais lento).
pub fn bootstrap_timeout(enabled: bool) -> Duration {
    if enabled {
        Duration::from_secs(240)
    } else {
        Duration::from_secs(120)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "0123456789ABCDEF0123456789ABCDEF01234567";

    #[test]
    fn accepts_valid_lines() {
        let l = validate_line(&format!("obfs4 192.0.2.1:443 {FP} cert=AbCd iat-mode=0")).unwrap();
        assert!(l.starts_with("obfs4 192.0.2.1"));
        let l = validate_line(&format!("Bridge obfs4 192.0.2.1:443 {FP} cert=AbCd iat-mode=0")).unwrap();
        assert!(!l.starts_with("Bridge"));
        let l = validate_line(&format!("webtunnel [url=https://x.example/ver=0.0.2] 192.0.2.1:443 {FP}")).unwrap();
        assert!(l.starts_with("webtunnel"));
        let l_wt_v6 = validate_line(&format!("webtunnel [2001:db8::1]:443 {FP} url=https://x.example/path ver=0.0.2")).unwrap();
        assert!(l_wt_v6.starts_with("webtunnel [2001:db8::1]:443"));
        for sf in SNOWFLAKE_DEFAULT_BRIDGES {
            assert!(validate_line(sf).is_ok(), "snowflake default deve ser válida: {sf}");
        }
        assert!(validate_line(&format!("vanilla 192.0.2.1:443 {FP}")).is_ok());
    }

    #[test]
    fn rejects_injection_and_garbage() {
        assert!(validate_line("obfs4 1.2.3.4:443 FP\nUseBridges 0").is_err()); // quebra
        assert!(validate_line("obfs4 1.2.3.4:443 FP cert=x iat-mode=0\r\nSocksPort 0.0.0.0:9050").is_err());
        assert!(validate_line(&format!("obfs4 192.0.2.1:443 {FP}")).is_err()); // sem cert
        assert!(validate_line(&format!("obfs4 192.0.2.1 {FP} cert=x iat-mode=0")).is_err()); // sem porta
        assert!(validate_line(&format!("obfs4 192.0.2.1:443 ABC {FP} cert=x iat-mode=0")).is_err()); // fp curto
        assert!(validate_line(&format!("snowflake 192.0.2.1:443 {FP}")).is_err()); // transporte
        assert!(validate_line("").is_err());
    }

    #[test]
    fn accepts_ipv6_bridges_and_parses_addr() {
        let l = format!("obfs4 [2602:ffd5:909:2::2]:23577 {FP} cert=xidr4+emk iat-mode=0");
        assert!(validate_line(&l).is_ok());
        assert_eq!(addr_of(&l), Some(("2602:ffd5:909:2::2".into(), 23577)));
        let l4 = format!("obfs4 192.0.2.1:443 {FP} cert=x iat-mode=0");
        assert_eq!(addr_of(&l4), Some(("192.0.2.1".into(), 443)));
    }

    #[test]
    fn detects_transports() {
        let lines = vec![
            format!("obfs4 192.0.2.1:443 {FP} cert=x iat-mode=0"),
            format!("vanilla 192.0.2.2:443 {FP}"),
        ];
        assert_eq!(transports_needed(&lines), vec!["obfs4"]);
        let wt = vec![format!("webtunnel [url=https://x/ ver=0.0.2] 192.0.2.1:443 {FP}")];
        assert_eq!(transports_needed(&wt), vec!["webtunnel"]);
    }
}
