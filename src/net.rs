//! Verificações de rede: IP direto vs IP de saída do tor, teste de vazamento
//! de DNS (query TXT crua via UDP — revela o IP do resolvedor recursivo) e
//! consistência entre instâncias.

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Duration;

use rand::Rng;
use serde::Deserialize;

use crate::error::{GhostError, Result};

#[derive(Deserialize)]
struct Ipify {
    ip: String,
}

#[derive(Deserialize)]
struct CheckTor {
    #[serde(rename = "IsTor")]
    is_tor: bool,
    #[serde(rename = "IP")]
    ip: String,
}

/// Resultado de uma sonda de vazamento de DNS para um resolvedor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsProbeResult {
    /// Resolvedor respondeu — vazamento confirmado (conteúdo TXT retornado).
    Leaked(String),
    /// Sem resposta / timeout / recusado — bloqueado ou inacessível (ok sob kill switch).
    Blocked,
    /// Erro técnico na sonda (não pode ser tratado como "bloqueado/ok").
    Error(String),
}

/// HTTP GET direto (SEM proxy e ignorando env `HTTP_PROXY`/`ALL_PROXY`) —
/// mostra a identidade real da máquina.
pub fn direct_ip() -> Result<String> {
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| GhostError::Net(e.to_string()))?;
    let ip: Ipify = client
        .get("https://api.ipify.org?format=json")
        .send()
        .map_err(|e| GhostError::Net(format!("api.ipify.org: {e}")))?
        .json()
        .map_err(|e| GhostError::Net(format!("parse ipify: {e}")))?;
    Ok(ip.ip)
}

/// HTTP GET via SOCKS5h (DNS resolvido remotamente pelo tor) — mostra a
/// identidade de saída e confirma que o tráfego sai por um exit node.
pub fn exit_ip_via_tor(socks_url: &str) -> Result<(String, bool)> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(60))
        .proxy(
            reqwest::Proxy::all(socks_url)
                .map_err(|e| GhostError::Net(format!("proxy url: {e}")))?,
        )
        .build()
        .map_err(|e| GhostError::Net(e.to_string()))?;
    let info: CheckTor = client
        .get("https://check.torproject.org/api/ip")
        .send()
        .map_err(|e| GhostError::Net(format!("check.torproject.org: {e}")))?
        .json()
        .map_err(|e| GhostError::Net(format!("parse check: {e}")))?;
    Ok((info.ip, info.is_tor))
}

/// IP de saída consultado pelo SOCKS **unix** do tor (personas/sandbox).
/// cliente SOCKS5 cru → api.ipify.org (plain HTTP; sem IsTor).
pub fn exit_ip_via_unix(sock: &std::path::Path) -> Result<String> {
    use std::os::unix::net::UnixStream;
    let mut s = UnixStream::connect(sock)
        .map_err(|e| GhostError::Net(format!("unix socks {}: {e}", sock.display())))?;
    s.set_read_timeout(Some(Duration::from_secs(40)))?;
    s.set_write_timeout(Some(Duration::from_secs(20)))?;
    crate::proxy::tor_socks5_connect_stream(&mut s, "api.ipify.org", 80)?;
    crate::proxy::probe_ip(&mut s)
}

/// Resolvedores do `/etc/resolv.conf` (suporta tabs, múltiplos espaços e comentários inline).
pub fn system_resolvers() -> Vec<String> {
    let raw = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    parse_resolv_conf(&raw)
}

fn parse_resolv_conf(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let code = line.split(['#', ';']).next().unwrap_or("").trim();
        let mut parts = code.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(ip) = parts.next() {
                if ip.parse::<IpAddr>().is_ok() {
                    out.push(ip.to_string());
                }
            }
        }
    }
    out
}

/// Consulta TXT crua a `whoami.ds.akahelp.net` (IPv4 e IPv6, porta efêmera do SO,
/// validando Transaction ID, QR, RCODE e endereço do remetente).
pub fn dns_leak_probe(resolver: &str) -> DnsProbeResult {
    let target_ip: IpAddr = match resolver.parse() {
        Ok(ip) => ip,
        Err(e) => return DnsProbeResult::Error(format!("IP inválido '{resolver}': {e}")),
    };
    let bind_addr: SocketAddr = match target_ip {
        IpAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
        IpAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
    };
    let sock = match UdpSocket::bind(bind_addr) {
        Ok(s) => s,
        Err(e) => return DnsProbeResult::Error(format!("bind UDP: {e}")),
    };
    if let Err(e) = sock.set_read_timeout(Some(Duration::from_secs(4))) {
        return DnsProbeResult::Error(format!("timeout UDP: {e}"));
    }

    let (txid, packet) = build_txt_query("whoami.ds.akahelp.net");
    let target = SocketAddr::new(target_ip, 53);
    if let Err(e) = sock.send_to(&packet, target) {
        // EPERM / EACCES / ENETUNREACH / EHOSTUNREACH = bloqueado pelo firewall ou sem rota
        let kind = e.kind();
        if matches!(
            kind,
            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ConnectionRefused
        ) || matches!(
            e.raw_os_error(),
            Some(libc::EPERM | libc::ENETUNREACH | libc::EHOSTUNREACH | libc::ECONNREFUSED)
        ) {
            return DnsProbeResult::Blocked;
        }
        return DnsProbeResult::Error(format!("send_to {target}: {e}"));
    }

    let mut buf = [0u8; 2048];
    let deadline = std::time::Instant::now() + Duration::from_secs(4);
    while std::time::Instant::now() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                if from.ip() != target_ip || from.port() != 53 {
                    continue; // ignora pacotes espúrios de outra origem
                }
                if let Some(txt) = parse_txt_ip_checked(&buf[..n], Some(txid)) {
                    return DnsProbeResult::Leaked(txt);
                }
                return DnsProbeResult::Blocked;
            }
            Err(_) => return DnsProbeResult::Blocked,
        }
    }
    DnsProbeResult::Blocked
}

/// Monta query DNS padrão: retorna `(txid, bytes)` com header + pergunta TXT IN.
fn build_txt_query(qname: &str) -> (u16, Vec<u8>) {
    let mut p = Vec::with_capacity(64);
    let id: u16 = rand::thread_rng().gen();
    p.extend_from_slice(&id.to_be_bytes()); // ID
    p.extend_from_slice(&[0x01, 0x00]); // flags: RD=1
    p.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // QD=1
    for label in qname.split('.') {
        p.push(label.len() as u8);
        p.extend_from_slice(label.as_bytes());
    }
    p.push(0x00);
    p.extend_from_slice(&16u16.to_be_bytes()); // QTYPE=TXT
    p.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    (id, p)
}

/// Extrai a string TXT da primeira answer validando QR=1, RCODE=0 e (opcionalmente) TXID.
fn parse_txt_ip_checked(buf: &[u8], expected_id: Option<u16>) -> Option<String> {
    if buf.len() < 12 {
        return None;
    }
    if let Some(id) = expected_id {
        let got_id = u16::from_be_bytes([buf[0], buf[1]]);
        if got_id != id {
            return None;
        }
    }
    // QR deve ser 1 (resposta) e RCODE deve ser 0 (NOERROR)
    if (buf[2] & 0x80) == 0 || (buf[3] & 0x0f) != 0 {
        return None;
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut i = 12usize;
    for _ in 0..qd {
        i = skip_name(buf, i)?;
        if i + 4 > buf.len() {
            return None;
        }
        i += 4;
    }
    for _ in 0..an {
        i = skip_name(buf, i)?;
        if i + 10 > buf.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([buf[i], buf[i + 1]]);
        let rdlen = u16::from_be_bytes([buf[i + 8], buf[i + 9]]) as usize;
        if i + 10 + rdlen > buf.len() {
            return None;
        }
        let rdata = &buf[i + 10..i + 10 + rdlen];
        if rtype == 16 {
            let mut texts: Vec<String> = Vec::new();
            let mut j = 0usize;
            while j < rdata.len() {
                let l = rdata[j] as usize;
                let end = (j + 1 + l).min(rdata.len());
                texts.push(String::from_utf8_lossy(&rdata[j + 1..end]).to_string());
                j = end;
            }
            return Some(texts.join(" "));
        }
        i += 10 + rdlen;
    }
    None
}

#[cfg(test)]
fn parse_txt_ip(buf: &[u8]) -> Option<String> {
    parse_txt_ip_checked(buf, None)
}

/// Avança um nome DNS (com tolerância a compressão por ponteiro); None = pacote malformado.
fn skip_name(buf: &[u8], mut i: usize) -> Option<usize> {
    let mut steps = 0usize;
    loop {
        if i >= buf.len() || steps > 128 {
            return None;
        }
        steps += 1;
        let l = buf[i];
        match l & 0xC0 {
            0xC0 => {
                if i + 2 > buf.len() {
                    return None;
                }
                return Some(i + 2);
            }
            0x00 => {
                if l == 0 {
                    return Some(i + 1);
                }
                let next = i.checked_add(1 + l as usize)?;
                if next > buf.len() {
                    return None;
                }
                i = next;
            }
            // 0x40 / 0x80 são reservados/inválidos em nomes DNS
            _ => return None,
        }
    }
}

/// Resumo da auditoria de identidade.
pub struct IdentityReport {
    pub direct: Option<String>,
    pub exit: Option<String>,
    pub is_tor: bool,
    pub resolvers: Vec<(String, DnsProbeResult)>,
}

pub fn audit(socks_url: &str) -> IdentityReport {
    let direct = direct_ip().ok();
    let (exit, is_tor) = exit_ip_via_tor(socks_url).unwrap_or((String::new(), false));
    let exit = if exit.is_empty() { None } else { Some(exit) };
    let mut resolvers = Vec::new();
    for r in system_resolvers() {
        let res = dns_leak_probe(&r);
        resolvers.push((r, res));
    }
    IdentityReport { direct, exit, is_tor, resolvers }
}

/// Formata o relatório em texto amigável.
pub fn format_report(r: &IdentityReport) -> String {
    let mut out = String::new();
    let direct = r.direct.as_deref().unwrap_or("indisponível");
    let exit = r.exit.as_deref().unwrap_or("indisponível");
    out.push_str(&format!("IP direto (identidade real): {direct}\n"));
    out.push_str(&format!("IP de saída (exit node):     {exit}\n"));
    out.push_str(&format!(
        "tráfego via tor confirmado:  {}\n",
        if r.is_tor { "sim ✓" } else { "NÃO ✗" }
    ));
    if let (Some(d), Some(e)) = (r.direct.as_deref(), r.exit.as_deref()) {
        if d != e && r.is_tor {
            out.push_str("IPs divergentes: seu tráfego NÃO está expondo o IP real ✓\n");
        } else if d == e {
            out.push_str("⚠️  ATENÇÃO: IP de saída == IP direto. Você NÃO está anônimo!\n");
        }
    }
    if r.resolvers.is_empty() {
        out.push_str("resolvedores locais: nenhum encontrado\n");
    } else {
        out.push_str("vazamento de DNS (query TXT 'whoami' por resolvedor local):\n");
        for (srv, res) in &r.resolvers {
            match res {
                DnsProbeResult::Leaked(ip) => {
                    out.push_str(&format!("  {srv}: vazaria via '{ip}' ⚠️\n"))
                }
                DnsProbeResult::Blocked => {
                    out.push_str(&format!("  {srv}: sem resposta (bloqueado/ok) ✓\n"))
                }
                DnsProbeResult::Error(e) => {
                    out.push_str(&format!("  {srv}: erro na sonda ({e}) ⚠️\n"))
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_txt_packet_shape() {
        let (_id, q) = build_txt_query("whoami.ds.akahelp.net");
        assert_eq!(&q[4..6], &[0, 1]); // QDCOUNT=1
        assert_eq!(&q[q.len() - 4..q.len() - 2], &[0, 16]); // QTYPE=TXT
        assert_eq!(&q[q.len() - 2..], &[0, 1]); // QCLASS=IN
    }

    #[test]
    fn malformed_dns_never_panics() {
        assert_eq!(parse_txt_ip(&[]), None);
        assert_eq!(parse_txt_ip(&[0u8; 5]), None);
        assert_eq!(parse_txt_ip(&[0u8; 12]), None);
        // answer com rdlen além do pacote
        let bad = [
            0u8, 1, 0x80, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 16, 0, 1, 0, 0, 0, 0, 0xff, 0xff, b'a',
        ];
        assert_eq!(parse_txt_ip(&bad), None);
        // ponteiro truncado
        assert_eq!(skip_name(&[0xc0], 0), None);
    }

    #[test]
    fn parses_txt_answer_with_compressed_name() {
        let mut p = vec![0, 1, 0x80, 0, 0, 1, 0, 1, 0, 0, 0, 0];
        p.extend_from_slice(&[1, b'a', 0, 0, 16, 0, 1]);
        p.extend_from_slice(&[0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 0, 0, 19]);
        let txt = "\"ip\"=\"203.0.113.9\"";
        assert_eq!(txt.len(), 18);
        p.push(18);
        p.extend_from_slice(txt.as_bytes());
        assert_eq!(parse_txt_ip(&p).as_deref(), Some(txt));
        // TXID diferente deve ser rejeitado
        assert_eq!(parse_txt_ip_checked(&p, Some(0x9999)), None);
        assert_eq!(parse_txt_ip_checked(&p, Some(1)).as_deref(), Some(txt));
    }

    #[test]
    fn parses_resolv_conf_tabs_and_comments() {
        let raw = "# comment\nnameserver\t1.1.1.1 # cloudflare\nnameserver 2606:4700:4700::1111 ; v6\nnameserver invalid\n";
        assert_eq!(
            parse_resolv_conf(raw),
            vec!["1.1.1.1".to_string(), "2606:4700:4700::1111".to_string()]
        );
    }
}
