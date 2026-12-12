//! Kill switch e proxy transparente via iptables/ip6tables — NÃO destrutivo e atômico.
//!
//! Cada modo vive em chains dedicadas (`GHOST_KS` / `GHOST_KS6` / `GHOST_NAT` /
//! `GHOST_T4` / `GHOST_T6`) penduradas em OUTPUT com um único jump.
//! As chains são populadas atomicamente via `iptables-restore --noflush -w`
//! (sem janela *fail-open* durante reaplicação) e sem tocar nas regras do ufw,
//! docker ou firewalld nem nas policies padrão.

use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use crate::error::{GhostError, Result};
use crate::tor::daemon;

const CHAIN_KS4: &str = "GHOST_KS";
const CHAIN_KS6: &str = "GHOST_KS6";
const CHAIN_NAT: &str = "GHOST_NAT";
const CHAIN_T4: &str = "GHOST_T4";
const CHAIN_T6: &str = "GHOST_T6";
const CHAIN_FWD4: &str = "GHOST_FWD";
const CHAIN_FWD6: &str = "GHOST_FWD6";
const CHAIN_VPN4: &str = "GHOST_VPN4";
const CHAIN_VPN6: &str = "GHOST_VPN6";
const CHAIN_PANIC4: &str = "GHOST_PANIC4";
const CHAIN_PANIC6: &str = "GHOST_PANIC6";

fn resolve_bin(candidates: &[&'static str]) -> &'static str {
    for c in candidates {
        if Path::new(c).exists() {
            return c;
        }
    }
    candidates[0]
}

fn ipt_bin() -> &'static str {
    resolve_bin(&["/usr/sbin/iptables", "/sbin/iptables"])
}

fn ipt6_bin() -> &'static str {
    resolve_bin(&["/usr/sbin/ip6tables", "/sbin/ip6tables"])
}

fn ipt_restore_bin() -> &'static str {
    resolve_bin(&["/usr/sbin/iptables-restore", "/sbin/iptables-restore"])
}

fn ipt6_restore_bin() -> &'static str {
    resolve_bin(&["/usr/sbin/ip6tables-restore", "/sbin/ip6tables-restore"])
}

fn ipt(bin: &str, args: &[&str]) -> Result<Output> {
    Command::new(bin)
        .arg("-w")
        .args(args)
        .output()
        .map_err(|e| GhostError::Other(format!("{bin}: {e}")))
}

fn run(bin: &str, args: &[&str]) -> Result<()> {
    let out = ipt(bin, args)?;
    if !out.status.success() {
        return Err(GhostError::Other(format!(
            "`{} {}` falhou: {}",
            bin,
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

fn run_ignore(bin: &str, args: &[&str]) {
    let _ = run(bin, args);
}

fn exists(bin: &str, args: &[&str]) -> bool {
    ipt(bin, args).map(|o| o.status.success()).unwrap_or(false)
}

/// Verifica se a chain existe, tem jump em OUTPUT e possui ao menos uma regra.
fn chain_active(bin: &str, table: Option<&str>, chain: &str) -> bool {
    let mut check_args = Vec::new();
    let mut list_args = Vec::new();
    if let Some(t) = table {
        check_args.extend(["-t", t]);
        list_args.extend(["-t", t]);
    }
    check_args.extend(["-C", "OUTPUT", "-j", chain]);
    list_args.extend(["-S", chain]);
    if !exists(bin, &check_args) {
        return false;
    }
    ipt(bin, &list_args)
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).lines().count() >= 2)
        .unwrap_or(false)
}

/// Aplica um bloco de regras atomicamente via `iptables-restore --noflush -w`.
fn apply_restore(restore_bin: &str, script: &str) -> Result<()> {
    let mut child = Command::new(restore_bin)
        .args(["--noflush", "-w"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| GhostError::Other(format!("{restore_bin}: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes()).map_err(GhostError::Io)?;
    }
    let out = child.wait_with_output().map_err(GhostError::Io)?;
    if !out.status.success() {
        return Err(GhostError::Other(format!(
            "`{restore_bin} --noflush` falhou: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

fn require_root(what: &str) -> Result<()> {
    if daemon::is_root() {
        Ok(())
    } else {
        Err(GhostError::Privilege(what.into()))
    }
}

/// Uid dono da instância tor que o firewall deve whitelistar.
/// Privilegiado → usuário do Tor (`debian-tor`/`tor`); modo usuário → uid atual.
pub fn target_uid(privileged: bool) -> Result<u32> {
    if privileged {
        return daemon::tor_uid();
    }
    daemon::current_uid()
}

/// Garante um único jump `<hook> -> chain` no topo de `<hook>` sem janela fail-open.
fn ensure_jump_first_on(bin: &str, table: Option<&str>, hook: &str, chain: &str) -> Result<()> {
    let mut prefix: Vec<&str> = Vec::new();
    if let Some(t) = table {
        prefix.extend(["-t", t]);
    }
    let mut list_args = prefix.clone();
    list_args.extend(["-S", hook]);
    if let Ok(o) = ipt(bin, &list_args) {
        let s = String::from_utf8_lossy(&o.stdout);
        let rule_prefix = format!("-A {hook} ");
        let rules: Vec<&str> = s.lines().filter(|l| l.starts_with(&rule_prefix)).collect();
        let needle = format!("-A {hook} -j {chain}");
        let count = rules.iter().filter(|r| **r == needle).count();
        if count == 1 && rules.first() == Some(&needle.as_str()) {
            return Ok(());
        }
        let mut ins = prefix.clone();
        ins.extend(["-I", hook, "1", "-j", chain]);
        run(bin, &ins)?;
        for _ in 0..count {
            let mut num_args = prefix.clone();
            num_args.extend(["-L", hook, "--line-numbers", "-n"]);
            if let Ok(lo) = ipt(bin, &num_args) {
                let text = String::from_utf8_lossy(&lo.stdout);
                let mut found: Vec<String> = text
                    .lines()
                    .filter_map(|l| {
                        let mut parts = l.split_whitespace();
                        let num = parts.next()?;
                        let target = parts.next()?;
                        if target == chain && num.chars().all(|c| c.is_ascii_digit()) {
                            Some(num.to_string())
                        } else {
                            None
                        }
                    })
                    .collect();
                if found.len() > 1 {
                    if let Some(last_num) = found.pop() {
                        let mut del = prefix.clone();
                        del.extend(["-D", hook, &last_num]);
                        run_ignore(bin, &del);
                    }
                }
            }
        }
        return Ok(());
    }
    let mut ins = prefix;
    ins.extend(["-I", hook, "1", "-j", chain]);
    run(bin, &ins)
}

fn ensure_jump_first(bin: &str, table: Option<&str>, chain: &str) -> Result<()> {
    ensure_jump_first_on(bin, table, "OUTPUT", chain)
}

fn remove_jump_on(bin: &str, table: Option<&str>, hook: &str, chain: &str) {
    let mut prefix: Vec<&str> = Vec::new();
    if let Some(t) = table {
        prefix.extend(["-t", t]);
    }
    let mut check = prefix.clone();
    check.extend(["-C", hook, "-j", chain]);
    let mut del = prefix.clone();
    del.extend(["-D", hook, "-j", chain]);
    let mut flush = prefix.clone();
    flush.extend(["-F", chain]);
    let mut del_chain = prefix;
    del_chain.extend(["-X", chain]);

    let mut n = 0;
    while exists(bin, &check) && n < 8 {
        run_ignore(bin, &del);
        n += 1;
    }
    run_ignore(bin, &flush);
    run_ignore(bin, &del_chain);
}

fn remove_jump(bin: &str, table: Option<&str>, chain: &str) {
    remove_jump_on(bin, table, "OUTPUT", chain);
}

/// Bloqueia tráfego roteado (`FORWARD`: Docker/VMs/tethering) para impedir vazamentos fora do túnel.
fn forward_block_on() -> Result<()> {
    let f4 = format!(
        "*filter\n\
         :{CHAIN_FWD4} - [0:0]\n\
         -F {CHAIN_FWD4}\n\
         -A {CHAIN_FWD4} -j DROP\n\
         COMMIT\n"
    );
    let f6 = format!(
        "*filter\n\
         :{CHAIN_FWD6} - [0:0]\n\
         -F {CHAIN_FWD6}\n\
         -A {CHAIN_FWD6} -j DROP\n\
         COMMIT\n"
    );
    apply_restore(ipt_restore_bin(), &f4)?;
    ensure_jump_first_on(ipt_bin(), None, "FORWARD", CHAIN_FWD4)?;
    apply_restore(ipt6_restore_bin(), &f6)?;
    ensure_jump_first_on(ipt6_bin(), None, "FORWARD", CHAIN_FWD6)?;
    Ok(())
}

fn forward_block_off() {
    remove_jump_on(ipt_bin(), None, "FORWARD", CHAIN_FWD4);
    remove_jump_on(ipt6_bin(), None, "FORWARD", CHAIN_FWD6);
}

/// Kill switch (Whonix-style) NÃO destrutivo e atômico: dentro da chain GHOST_KS
/// só loopback, destinos locais (REDIRECT do transparente) e o uid do tor passam.
/// Quando `allow_lan = true`, libera RFC1918 (roteador, NAS, impressora em casa).
/// Também bloqueia `FORWARD` (Docker/VMs) para evitar vazamentos laterais.
pub fn killswitch_on(uid: u32, allow_lan: bool) -> Result<()> {
    require_root("killswitch on")?;
    let lan_target = if allow_lan { "ACCEPT" } else { "REJECT" };
    let bypass_gid = crate::bypass::ensure_bypass_group().ok();
    let bypass4 = bypass_gid
        .map(|g| format!("-A {CHAIN_KS4} -m owner --gid-owner {g} -j ACCEPT\n"))
        .unwrap_or_default();
    let bypass6 = bypass_gid
        .map(|g| format!("-A {CHAIN_KS6} -m owner --gid-owner {g} -j ACCEPT\n"))
        .unwrap_or_default();
    let v4 = format!(
        "*filter\n\
         :{CHAIN_KS4} - [0:0]\n\
         -F {CHAIN_KS4}\n\
         -A {CHAIN_KS4} -o lo -j ACCEPT\n\
         -A {CHAIN_KS4} -m addrtype --dst-type LOCAL -j ACCEPT\n\
         -A {CHAIN_KS4} -m owner --uid-owner {uid} -j ACCEPT\n\
         {bypass4}\
         -A {CHAIN_KS4} -d 10.0.0.0/8 -j {lan_target}\n\
         -A {CHAIN_KS4} -d 172.16.0.0/12 -j {lan_target}\n\
         -A {CHAIN_KS4} -d 192.168.0.0/16 -j {lan_target}\n\
         -A {CHAIN_KS4} -j REJECT --reject-with icmp-admin-prohibited\n\
         COMMIT\n"
    );
    let v6 = format!(
        "*filter\n\
         :{CHAIN_KS6} - [0:0]\n\
         -F {CHAIN_KS6}\n\
         -A {CHAIN_KS6} -o lo -j ACCEPT\n\
         -A {CHAIN_KS6} -m owner --uid-owner {uid} -j ACCEPT\n\
         {bypass6}\
         -A {CHAIN_KS6} -j DROP\n\
         COMMIT\n"
    );

    let res = (|| -> Result<()> {
        apply_restore(ipt_restore_bin(), &v4)?;
        ensure_jump_first(ipt_bin(), None, CHAIN_KS4)?;
        apply_restore(ipt6_restore_bin(), &v6)?;
        ensure_jump_first(ipt6_bin(), None, CHAIN_KS6)?;
        forward_block_on()?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = killswitch_off();
        return Err(e);
    }
    Ok(())
}

pub fn killswitch_off() -> Result<()> {
    require_root("killswitch off")?;
    remove_jump(ipt_bin(), None, CHAIN_KS4);
    remove_jump(ipt6_bin(), None, CHAIN_KS6);
    if !chain_active(ipt_bin(), None, CHAIN_VPN4) {
        forward_block_off();
    }
    Ok(())
}

/// Kill switch dedicado para WireGuard (`ghost vpn up`): só permite tráfego
/// pela interface `iface` (wg*), loopback, o endpoint UDP do servidor WireGuard
/// (handshake/túnel) e opcionalmente LAN RFC1918. Bloqueia todo o resto (v4/v6/FORWARD).
pub fn vpn_killswitch_on(
    iface: &str,
    endpoint_ip: IpAddr,
    endpoint_port: u16,
    allow_lan: bool,
) -> Result<()> {
    require_root("vpn up")?;
    if !crate::mac::valid_iface(iface) {
        return Err(GhostError::Config(format!("interface VPN inválida: '{iface}'")));
    }
    let lan_target = if allow_lan { "ACCEPT" } else { "REJECT" };
    let v4_ep = match endpoint_ip {
        IpAddr::V4(ip) => format!("-A {CHAIN_VPN4} -d {ip}/32 -p udp --dport {endpoint_port} -j ACCEPT\n"),
        IpAddr::V6(_) => String::new(),
    };
    let v6_ep = match endpoint_ip {
        IpAddr::V6(ip) => format!("-A {CHAIN_VPN6} -d {ip}/128 -p udp --dport {endpoint_port} -j ACCEPT\n"),
        IpAddr::V4(_) => String::new(),
    };
    let v4 = format!(
        "*filter\n\
         :{CHAIN_VPN4} - [0:0]\n\
         -F {CHAIN_VPN4}\n\
         -A {CHAIN_VPN4} -o lo -j ACCEPT\n\
         -A {CHAIN_VPN4} -o {iface} -j ACCEPT\n\
         {v4_ep}\
         -A {CHAIN_VPN4} -d 10.0.0.0/8 -j {lan_target}\n\
         -A {CHAIN_VPN4} -d 172.16.0.0/12 -j {lan_target}\n\
         -A {CHAIN_VPN4} -d 192.168.0.0/16 -j {lan_target}\n\
         -A {CHAIN_VPN4} -j REJECT --reject-with icmp-admin-prohibited\n\
         COMMIT\n"
    );
    let v6 = format!(
        "*filter\n\
         :{CHAIN_VPN6} - [0:0]\n\
         -F {CHAIN_VPN6}\n\
         -A {CHAIN_VPN6} -o lo -j ACCEPT\n\
         -A {CHAIN_VPN6} -o {iface} -j ACCEPT\n\
         {v6_ep}\
         -A {CHAIN_VPN6} -j DROP\n\
         COMMIT\n"
    );

    let res = (|| -> Result<()> {
        apply_restore(ipt_restore_bin(), &v4)?;
        ensure_jump_first(ipt_bin(), None, CHAIN_VPN4)?;
        apply_restore(ipt6_restore_bin(), &v6)?;
        ensure_jump_first(ipt6_bin(), None, CHAIN_VPN6)?;
        forward_block_on()?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = vpn_killswitch_off();
        return Err(e);
    }
    Ok(())
}

pub fn vpn_killswitch_off() -> Result<()> {
    require_root("vpn down")?;
    remove_jump(ipt_bin(), None, CHAIN_VPN4);
    remove_jump(ipt6_bin(), None, CHAIN_VPN6);
    if !chain_active(ipt_bin(), None, CHAIN_KS4) {
        forward_block_off();
    }
    Ok(())
}

/// Proxy transparente via chain NAT `GHOST_NAT` + chains filter `GHOST_T4`/`GHOST_T6`:
/// todo TCP → `TransPort`, DNS UDP/53 → `DNSPort`; UDP não-DNS (QUIC/WebRTC), ICMP
/// e todo IPv6 fora do uid do Tor são bloqueados mesmo se o kill switch estiver off.
pub fn transparent_on(uid: u32, trans_port: u16, dns_port: u16) -> Result<()> {
    require_root("transparent on")?;
    if trans_port == 0 || dns_port == 0 {
        return Err(GhostError::Config(
            "trans_port e dns_port precisam ser > 0 para o proxy transparente".into(),
        ));
    }
    let bypass_gid = crate::bypass::ensure_bypass_group().ok();
    let bypass_nat = bypass_gid
        .map(|g| format!("-A {CHAIN_NAT} -m owner --gid-owner {g} -j RETURN\n"))
        .unwrap_or_default();
    let bypass_t4 = bypass_gid
        .map(|g| format!("-A {CHAIN_T4} -m owner --gid-owner {g} -j ACCEPT\n"))
        .unwrap_or_default();
    let bypass_t6 = bypass_gid
        .map(|g| format!("-A {CHAIN_T6} -m owner --gid-owner {g} -j ACCEPT\n"))
        .unwrap_or_default();

    let v4_nat = format!(
        "*nat\n\
         :{CHAIN_NAT} - [0:0]\n\
         -F {CHAIN_NAT}\n\
         -A {CHAIN_NAT} -o lo -j RETURN\n\
         -A {CHAIN_NAT} -m owner --uid-owner {uid} -j RETURN\n\
         {bypass_nat}\
         -A {CHAIN_NAT} -d 127.0.0.0/8 -j RETURN\n\
         -A {CHAIN_NAT} -d 10.0.0.0/8 -j RETURN\n\
         -A {CHAIN_NAT} -d 172.16.0.0/12 -j RETURN\n\
         -A {CHAIN_NAT} -d 192.168.0.0/16 -j RETURN\n\
         -A {CHAIN_NAT} -d 169.254.0.0/16 -j RETURN\n\
         -A {CHAIN_NAT} -d 100.64.0.0/10 -j RETURN\n\
         -A {CHAIN_NAT} -d 224.0.0.0/4 -j RETURN\n\
         -A {CHAIN_NAT} -p udp --dport 53 -j REDIRECT --to-ports {dns_port}\n\
         -A {CHAIN_NAT} -p tcp -j REDIRECT --to-ports {trans_port}\n\
         COMMIT\n"
    );

    // Bloqueia UDP não-DNS (QUIC/WebRTC/STUN) e ICMP em IPv4 fora do Tor/local/bypass
    let v4_filter = format!(
        "*filter\n\
         :{CHAIN_T4} - [0:0]\n\
         -F {CHAIN_T4}\n\
         -A {CHAIN_T4} -o lo -j ACCEPT\n\
         -A {CHAIN_T4} -m addrtype --dst-type LOCAL -j ACCEPT\n\
         -A {CHAIN_T4} -m owner --uid-owner {uid} -j ACCEPT\n\
         {bypass_t4}\
         -A {CHAIN_T4} -p tcp -j ACCEPT\n\
         -A {CHAIN_T4} -j REJECT --reject-with icmp-admin-prohibited\n\
         COMMIT\n"
    );

    let v6_filter = format!(
        "*filter\n\
         :{CHAIN_T6} - [0:0]\n\
         -F {CHAIN_T6}\n\
         -A {CHAIN_T6} -o lo -j ACCEPT\n\
         -A {CHAIN_T6} -m owner --uid-owner {uid} -j ACCEPT\n\
         {bypass_t6}\
         -A {CHAIN_T6} -j DROP\n\
         COMMIT\n"
    );

    let res = (|| -> Result<()> {
        apply_restore(ipt_restore_bin(), &v4_nat)?;
        ensure_jump_first(ipt_bin(), Some("nat"), CHAIN_NAT)?;
        apply_restore(ipt_restore_bin(), &v4_filter)?;
        ensure_jump_first(ipt_bin(), None, CHAIN_T4)?;
        apply_restore(ipt6_restore_bin(), &v6_filter)?;
        ensure_jump_first(ipt6_bin(), None, CHAIN_T6)?;
        Ok(())
    })();

    if let Err(e) = res {
        let _ = transparent_off();
        return Err(e);
    }
    Ok(())
}

pub fn transparent_off() -> Result<()> {
    require_root("transparent off")?;
    remove_jump(ipt_bin(), Some("nat"), CHAIN_NAT);
    remove_jump(ipt_bin(), None, CHAIN_T4);
    remove_jump(ipt6_bin(), None, CHAIN_T6);
    Ok(())
}

/// Lockdown total de emergência (`sudo ghost panic`): bloqueia TODO tráfego
/// IPv4 e IPv6 em INPUT, OUTPUT e FORWARD (exceto `lo`).
pub fn panic_lockdown_on() -> Result<()> {
    require_root("panic")?;
    let p4 = format!(
        "*filter\n\
         :{CHAIN_PANIC4} - [0:0]\n\
         -F {CHAIN_PANIC4}\n\
         -A {CHAIN_PANIC4} -i lo -j ACCEPT\n\
         -A {CHAIN_PANIC4} -o lo -j ACCEPT\n\
         -A {CHAIN_PANIC4} -j DROP\n\
         COMMIT\n"
    );
    let p6 = format!(
        "*filter\n\
         :{CHAIN_PANIC6} - [0:0]\n\
         -F {CHAIN_PANIC6}\n\
         -A {CHAIN_PANIC6} -i lo -j ACCEPT\n\
         -A {CHAIN_PANIC6} -o lo -j ACCEPT\n\
         -A {CHAIN_PANIC6} -j DROP\n\
         COMMIT\n"
    );
    apply_restore(ipt_restore_bin(), &p4)?;
    for hook in ["INPUT", "OUTPUT", "FORWARD"] {
        ensure_jump_first_on(ipt_bin(), None, hook, CHAIN_PANIC4)?;
    }
    apply_restore(ipt6_restore_bin(), &p6)?;
    for hook in ["INPUT", "OUTPUT", "FORWARD"] {
        ensure_jump_first_on(ipt6_bin(), None, hook, CHAIN_PANIC6)?;
    }
    Ok(())
}

pub fn panic_lockdown_off() -> Result<()> {
    require_root("off")?;
    for hook in ["INPUT", "OUTPUT", "FORWARD"] {
        remove_jump_on(ipt_bin(), None, hook, CHAIN_PANIC4);
        remove_jump_on(ipt6_bin(), None, hook, CHAIN_PANIC6);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default)]
pub struct State {
    /// `false` quando chamado sem root (não é possível ler iptables com segurança).
    pub known: bool,
    pub ks4: bool,
    pub ks6: bool,
    pub nat: bool,
    pub t4: bool,
    pub t6: bool,
    pub vpn4: bool,
    pub vpn6: bool,
    pub panic: bool,
    /// Verdadeiro apenas quando AMBOS IPv4 e IPv6 estão ativos e com regras.
    pub killswitch: bool,
    /// Verdadeiro apenas quando NAT IPv4 + filter IPv4 + drop IPv6 estão ativos.
    pub transparent: bool,
    /// Verdadeiro apenas quando o kill switch de VPN WireGuard está ativo em v4 e v6.
    pub vpn: bool,
}

/// Estado lido das próprias regras (não de arquivo).
pub fn state() -> State {
    if !daemon::is_root() {
        return State::default();
    }
    let ks4 = chain_active(ipt_bin(), None, CHAIN_KS4);
    let ks6 = chain_active(ipt6_bin(), None, CHAIN_KS6);
    let nat = chain_active(ipt_bin(), Some("nat"), CHAIN_NAT);
    let t4 = chain_active(ipt_bin(), None, CHAIN_T4);
    let t6 = chain_active(ipt6_bin(), None, CHAIN_T6);
    let vpn4 = chain_active(ipt_bin(), None, CHAIN_VPN4);
    let vpn6 = chain_active(ipt6_bin(), None, CHAIN_VPN6);
    let panic = chain_active(ipt_bin(), None, CHAIN_PANIC4) || chain_active(ipt6_bin(), None, CHAIN_PANIC6);
    State {
        known: true,
        ks4,
        ks6,
        nat,
        t4,
        t6,
        vpn4,
        vpn6,
        panic,
        killswitch: ks4 && ks6,
        transparent: nat && t4 && t6,
        vpn: vpn4 && vpn6,
    }
}

pub fn is_active() -> bool {
    let s = state();
    s.known
        && (s.killswitch
            || s.transparent
            || s.vpn
            || s.ks4
            || s.ks6
            || s.nat
            || s.t4
            || s.t6
            || s.vpn4
            || s.vpn6)
}

/// Dump legível das chains do ghost (para `status`).
pub fn dump() -> String {
    let mut out = String::new();
    for (bin, args) in [
        (ipt_bin(), vec!["-S", CHAIN_KS4]),
        (ipt6_bin(), vec!["-S", CHAIN_KS6]),
        (ipt_bin(), vec!["-t", "nat", "-S", CHAIN_NAT]),
        (ipt_bin(), vec!["-S", CHAIN_T4]),
        (ipt6_bin(), vec!["-S", CHAIN_T6]),
        (ipt_bin(), vec!["-S", CHAIN_VPN4]),
        (ipt6_bin(), vec!["-S", CHAIN_VPN6]),
        (ipt_bin(), vec!["-S", CHAIN_FWD4]),
        (ipt6_bin(), vec!["-S", CHAIN_FWD6]),
    ] {
        if let Ok(o) = ipt(bin, &args) {
            let s = String::from_utf8_lossy(&o.stdout).to_string();
            if !s.trim().is_empty() {
                out.push_str(&s);
            }
        }
    }
    out
}
