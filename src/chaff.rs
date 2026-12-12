//! Proteção contra análise de tráfego por IA (inspirado em Mullvad DAITA).
//!
//! Modelos modernos de *Website Fingerprinting* inferem qual site está sendo
//! acessado observando apenas o tamanho e o intervalo entre pacotes cifrados
//! na conexão do provedor. O módulo `chaff` injeta rajadas leves, espaçadas
//! aleatoriamente e com *padding* variável dentro do próprio túnel Tor,
//! embaralhando a assinatura estatística sem expor nenhum tráfego fora do túnel.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rand::Rng;

const CHAFF_TARGETS: [(&str, u16); 3] = [
    ("check.torproject.org", 443),
    ("www.torproject.org", 443),
    ("bridges.torproject.org", 443),
];

/// Envia uma rajada de cobertura (cover burst) com tamanho e circuito aleatórios
/// através do socket UNIX do Tor.
pub fn send_one_burst(socks_sock: &Path) -> bool {
    let mut rng = rand::thread_rng();
    let (host, port) = CHAFF_TARGETS[rng.gen_range(0..CHAFF_TARGETS.len())];
    let iso_user = format!("chaff-{:012x}", rng.gen::<u64>() & 0xffff_ffff_ffff);

    let Ok(mut s) = UnixStream::connect(socks_sock) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(10)));

    if crate::proxy::tor_socks5_hello_isolated(&mut s, &iso_user, "pad").is_err() {
        return false;
    }
    if crate::proxy::tor_socks5_connect(&mut s, host, port).is_err() {
        return false;
    }

    // Monta um ClientHello TLS 1.2/1.3 sintético com extensão de padding (0x0015, RFC 7685)
    // de comprimento aleatório (64..=1200 bytes) para variar o número de células Tor (514 B).
    let pad_len: usize = rng.gen_range(64..=1200);
    let record = build_padded_tls_client_hello(host, pad_len);
    if s.write_all(&record).is_err() {
        return false;
    }
    // Lê a resposta ServerHello e encerra de forma limpa
    let mut sink = [0u8; 2048];
    let _ = s.read(&mut sink);
    true
}

/// Constrói um TLS ClientHello válido com SNI + extensão RFC 7685 Padding (`0x0015`)
/// de tamanho `pad_len`, gerando tráfego TLS indistinguível na saída.
pub fn build_padded_tls_client_hello(sni: &str, pad_len: usize) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut random = [0u8; 32];
    rng.fill(&mut random);

    // Extensão server_name (0x0000)
    let hb = sni.as_bytes();
    let mut exts = Vec::with_capacity(64 + pad_len);
    let sni_list_len = (hb.len() + 3) as u16;
    let sni_ext_len = sni_list_len + 2;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&sni_ext_len.to_be_bytes());
    exts.extend_from_slice(&sni_list_len.to_be_bytes());
    exts.push(0x00); // host_name
    exts.extend_from_slice(&(hb.len() as u16).to_be_bytes());
    exts.extend_from_slice(hb);

    // Extensão padding (0x0015 — RFC 7685)
    let clamped_pad = pad_len.min(4096);
    exts.extend_from_slice(&0x0015u16.to_be_bytes());
    exts.extend_from_slice(&(clamped_pad as u16).to_be_bytes());
    exts.resize(exts.len() + clamped_pad, 0u8);

    // Corpo do ClientHello
    let mut body = Vec::with_capacity(64 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy_version
    body.extend_from_slice(&random);
    body.push(0x00); // session_id len = 0
    // Cipher suites: TLS_AES_128_GCM_SHA256 (0x1301), TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xc02f)
    body.extend_from_slice(&4u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01, 0xc0, 0x2f]);
    body.extend_from_slice(&[0x01, 0x00]); // compression methods: null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake header: ClientHello (0x01) + 24-bit length
    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01);
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    // TLS Record header: Handshake (0x16), legacy TLS 1.0 (0x0301), 16-bit length
    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// Spawna worker de ruído de cobertura em background até `stop` virar `true`.
pub fn spawn_background(
    socks_sock: PathBuf,
    min_ms: u64,
    max_ms: u64,
    stop: Arc<AtomicBool>,
) -> JoinHandle<()> {
    let low = min_ms.max(500);
    let high = max_ms.max(low + 500);
    thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            let wait_ms = rand::thread_rng().gen_range(low..=high);
            let mut slept = 0u64;
            while slept < wait_ms && !stop.load(Ordering::Relaxed) {
                let step = 250.min(wait_ms - slept);
                thread::sleep(Duration::from_millis(step));
                slept += step;
            }
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let _ = send_one_burst(&socks_sock);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padded_client_hello_has_valid_tls_record_header_and_length() {
        let pkt = build_padded_tls_client_hello("check.torproject.org", 500);
        assert_eq!(&pkt[..3], &[0x16, 0x03, 0x01]);
        let rec_len = u16::from_be_bytes([pkt[3], pkt[4]]) as usize;
        assert_eq!(rec_len + 5, pkt.len());
        assert!(pkt.len() > 500);
    }
}
