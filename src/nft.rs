//! Backend nativo `nftables` (`table inet ghost`) — atômico via `nft -f -`.
//!
//! Vantagens sobre `iptables` legado:
//! - Tabela única dual-stack (`inet ghost`) cobrindo IPv4 e IPv6 juntos;
//! - Coexiste limpo com Docker, UFW, firewalld e Mullvad sem sobrescrever chains alheias;
//! - Desativação instantânea e atômica (`delete table inet ghost`).

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::process::{Command, Stdio};

use crate::error::{GhostError, Result};

const TABLE: &str = "inet ghost";

pub fn nft_bin() -> Option<&'static str> {
    for c in ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"] {
        if Path::new(c).exists() {
            return Some(c);
        }
    }
    None
}

pub fn is_available() -> bool {
    nft_bin().is_some()
}

fn apply_nft(script: &str) -> Result<()> {
    let bin = nft_bin().ok_or_else(|| GhostError::Other("binário `nft` não encontrado (instale nftables)".into()))?;
    let mut child = Command::new(bin)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| GhostError::Other(format!("{bin}: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes()).map_err(GhostError::Io)?;
    }
    let out = child.wait_with_output().map_err(GhostError::Io)?;
    if !out.status.success() {
        return Err(GhostError::Other(format!(
            "`nft -f -` falhou: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

/// Verifica se uma chain específica está ativa dentro de `table inet ghost`.
pub fn chain_active(chain: &str) -> bool {
    let Some(bin) = nft_bin() else { return false };
    Command::new(bin)
        .args(["list", "chain", "inet", "ghost", chain])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Verifica se a tabela `inet ghost` existe.
pub fn table_exists() -> bool {
    let Some(bin) = nft_bin() else { return false };
    Command::new(bin)
        .args(["list", "table", "inet", "ghost"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Remove a tabela `inet ghost` inteira atomicamente (idempotente).
pub fn delete_table() {
    let Some(bin) = nft_bin() else { return };
    if table_exists() {
        let _ = Command::new(bin)
            .args(["delete", "table", "inet", "ghost"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Gera script atômico `nftables` para kill switch + proxy transparente opcional.
pub fn build_tor_script(
    tor_uid: u32,
    bypass_gid: Option<u32>,
    allow_lan: bool,
    transparent: Option<(u16, u16)>,
) -> String {
    let mut s = String::new();
    s.push_str("table inet ghost\n");
    s.push_str("delete table inet ghost\n");
    s.push_str("table inet ghost {\n");

    // Set dinâmico com timeout para split-tunnel automático por domínio (`firewall.bypass_domains`)
    s.push_str("    set bypass_v4 {\n");
    s.push_str("        type ipv4_addr\n");
    s.push_str("        flags timeout\n");
    s.push_str("        timeout 30m\n");
    s.push_str("    }\n");

    // Chain de saída (kill switch + anti-vazamento IPv6/UDP)
    s.push_str("    chain ks_output {\n");
    s.push_str("        type filter hook output priority 0; policy accept;\n");
    s.push_str("        oifname \"lo\" accept\n");
    s.push_str("        udp sport 68 udp dport 67 accept\n");
    s.push_str(&format!("        meta skuid {tor_uid} accept\n"));
    if let Some(gid) = bypass_gid {
        s.push_str(&format!("        meta skgid {gid} accept\n"));
    }
    if crate::bypass::cgroup_v2_available() && Path::new("/sys/fs/cgroup/ghost-bypass").exists() {
        s.push_str("        socket cgroupv2 level 1 \"ghost-bypass\" accept\n");
    }
    s.push_str("        ip daddr @bypass_v4 accept\n");
    if allow_lan {
        s.push_str("        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept\n");
        s.push_str("        ip6 daddr { fe80::/10, fc00::/7 } accept\n");
    }
    if transparent.is_some() {
        // Permite TCP redirecionado para TransPort e DNS UDP para DNSPort (já NATeados para 127.0.0.1)
        s.push_str("        ip daddr 127.0.0.0/8 accept\n");
    }
    // Bloqueia todo o resto (IPv4 + IPv6, TCP/UDP/ICMP)
    s.push_str("        ip protocol tcp reject with tcp reset\n");
    s.push_str("        reject with icmpx type admin-prohibited\n");
    s.push_str("    }\n");

    // Chain forward: impede roteamento acidental de containers/VMs fora do túnel
    s.push_str("    chain ks_forward {\n");
    s.push_str("        type filter hook forward priority 0; policy accept;\n");
    if allow_lan {
        s.push_str("        ip saddr { 172.16.0.0/12, 192.168.0.0/16 } ip daddr { 172.16.0.0/12, 192.168.0.0/16 } accept\n");
    }
    s.push_str("        drop\n");
    s.push_str("    }\n");

    // Proxy transparente NAT (TCP + UDP 53 + .onion 127.192.0.0/10)
    if let Some((trans_port, dns_port)) = transparent {
        s.push_str("    chain trans_nat {\n");
        s.push_str("        type nat hook output priority -100; policy accept;\n");
        s.push_str(&format!("        meta skuid {tor_uid} return\n"));
        if let Some(gid) = bypass_gid {
            s.push_str(&format!("        meta skgid {gid} return\n"));
        }
        if crate::bypass::cgroup_v2_available() && Path::new("/sys/fs/cgroup/ghost-bypass").exists() {
            s.push_str("        socket cgroupv2 level 1 \"ghost-bypass\" return\n");
        }
        // DNS e .onion ANTES de qualquer return de lo/LAN/CGNAT/bypass_v4!
        s.push_str(&format!("        udp dport 53 redirect to :{dns_port}\n"));
        s.push_str(&format!("        tcp dport 53 redirect to :{dns_port}\n"));
        s.push_str(&format!("        ip daddr 127.192.0.0/10 tcp dport 1-65535 redirect to :{trans_port}\n"));
        s.push_str("        ip daddr @bypass_v4 return\n");
        s.push_str("        oifname \"lo\" return\n");
        s.push_str("        ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 } return\n");
        s.push_str(&format!("        ip protocol tcp redirect to :{trans_port}\n"));
        s.push_str("    }\n");
    }

    s.push_str("}\n");
    s
}

/// Gera script atômico `nftables` para kill switch de VPN WireGuard/AmneziaWG.
pub fn build_vpn_script(
    iface: &str,
    endpoints: &[(IpAddr, u16)],
    bypass_gid: Option<u32>,
    allow_lan: bool,
) -> Result<String> {
    if !crate::mac::valid_iface(iface) {
        return Err(GhostError::Config(format!("interface VPN inválida: '{iface}'")));
    }
    let mut s = String::new();
    s.push_str("table inet ghost\n");
    s.push_str("delete table inet ghost\n");
    s.push_str("table inet ghost {\n");
    s.push_str("    chain vpn_output {\n");
    s.push_str("        type filter hook output priority 0; policy accept;\n");
    s.push_str("        oifname \"lo\" accept\n");
    s.push_str("        udp sport 68 udp dport 67 accept\n");
    s.push_str(&format!("        oifname \"{iface}\" accept\n"));
    if let Some(gid) = bypass_gid {
        s.push_str(&format!("        meta skgid {gid} accept\n"));
    }
    if crate::bypass::cgroup_v2_available() && Path::new("/sys/fs/cgroup/ghost-bypass").exists() {
        s.push_str("        socket cgroupv2 level 1 \"ghost-bypass\" accept\n");
    }
    for (ip, port) in endpoints {
        match ip {
            IpAddr::V4(v4) => s.push_str(&format!("        ip daddr {v4} udp dport {port} accept\n")),
            IpAddr::V6(v6) => s.push_str(&format!("        ip6 daddr {v6} udp dport {port} accept\n")),
        }
    }
    if allow_lan {
        s.push_str("        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept\n");
        s.push_str("        ip6 daddr { fe80::/10, fc00::/7 } accept\n");
    }
    s.push_str("        ip protocol tcp reject with tcp reset\n");
    s.push_str("        reject with icmpx type admin-prohibited\n");
    s.push_str("    }\n");
    s.push_str("    chain vpn_forward {\n");
    s.push_str("        type filter hook forward priority 0; policy accept;\n");
    if allow_lan {
        s.push_str("        ip saddr { 172.16.0.0/12, 192.168.0.0/16 } ip daddr { 172.16.0.0/12, 192.168.0.0/16 } accept\n");
    }
    s.push_str("        drop\n");
    s.push_str("    }\n");
    s.push_str("}\n");
    Ok(s)
}

/// Gera script atômico `nftables` para lockdown de emergência (`ghost panic`).
pub fn build_panic_script() -> String {
    let mut s = String::new();
    s.push_str("table inet ghost\n");
    s.push_str("delete table inet ghost\n");
    s.push_str("table inet ghost {\n");
    s.push_str("    chain panic_output {\n");
    s.push_str("        type filter hook output priority -10; policy accept;\n");
    s.push_str("        oifname \"lo\" accept\n");
    s.push_str("        drop\n");
    s.push_str("    }\n");
    s.push_str("    chain panic_forward {\n");
    s.push_str("        type filter hook forward priority -10; policy accept;\n");
    s.push_str("        drop\n");
    s.push_str("    }\n");
    s.push_str("}\n");
    s
}

pub fn apply_tor(
    tor_uid: u32,
    bypass_gid: Option<u32>,
    allow_lan: bool,
    transparent: Option<(u16, u16)>,
) -> Result<()> {
    let _ = TABLE;
    let script = build_tor_script(tor_uid, bypass_gid, allow_lan, transparent);
    apply_nft(&script)
}

pub fn apply_vpn(
    iface: &str,
    endpoints: &[(IpAddr, u16)],
    bypass_gid: Option<u32>,
    allow_lan: bool,
) -> Result<()> {
    let script = build_vpn_script(iface, endpoints, bypass_gid, allow_lan)?;
    apply_nft(&script)
}

pub fn apply_panic() -> Result<()> {
    apply_nft(&build_panic_script())
}

/// Adiciona endereços IPv4 públicos ao set dinâmico `inet ghost bypass_v4` (timeout 30m),
/// permitindo que domínios configurados em `firewall.bypass_domains` saiam fora do Tor
/// sem reiniciar o firewall.
pub fn add_bypass_ips_v4(ips: &[Ipv4Addr]) {
    let Some(bin) = nft_bin() else { return };
    let valid: Vec<String> = ips
        .iter()
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() && !ip.is_multicast())
        .map(|ip| format!("{ip} timeout 30m"))
        .collect();
    if valid.is_empty() {
        return;
    }
    let elem = format!("{{ {} }}", valid.join(", "));
    let _ = Command::new(bin)
        .args(["add", "element", "inet", "ghost", "bypass_v4", &elem])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn tor_nft_script_orders_dns_and_onion_before_lan_returns() {
        let s = build_tor_script(115, Some(999), true, Some((9040, 5400)));
        let dns_pos = s.find("udp dport 53 redirect to :5400").unwrap();
        let onion_pos = s.find("127.192.0.0/10").unwrap();
        let lo_pos = s.find("oifname \"lo\" return").unwrap();
        assert!(dns_pos < lo_pos, "DNS NAT deve vir antes do return de lo");
        assert!(onion_pos < lo_pos, ".onion NAT deve vir antes do return de lo");
        assert!(s.contains("meta skuid 115 accept"));
        assert!(s.contains("meta skgid 999 accept"));
    }

    #[test]
    fn vpn_nft_script_whitelists_iface_and_endpoint() {
        let ep = vec![(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 51820)];
        let s = build_vpn_script("wg0", &ep, Some(999), true).unwrap();
        assert!(s.contains("oifname \"wg0\" accept"));
        assert!(s.contains("udp sport 68 udp dport 67 accept"));
        assert!(s.contains("meta skgid 999 accept"));
        assert!(s.contains("ip daddr 198.51.100.10 udp dport 51820 accept"));
        assert!(s.contains("chain vpn_forward"));
        assert!(s.contains("drop"));
    }

    #[test]
    fn vpn_nft_script_rejects_injected_iface() {
        let ep = vec![(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 51820)];
        assert!(build_vpn_script("wg0\" accept\n#", &ep, None, false).is_err());
        assert!(build_vpn_script("", &ep, None, false).is_err());
    }

    #[test]
    fn panic_nft_script_drops_everything_except_lo() {
        let s = build_panic_script();
        assert!(s.contains("chain panic_output"));
        assert!(s.contains("oifname \"lo\" accept"));
        assert!(s.contains("drop"));
    }
}
