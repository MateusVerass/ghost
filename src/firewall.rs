//! Kill switch e proxy transparente via iptables/ip6tables — NÃO destrutivo e atômico.
//!
//! Cada modo vive em chains dedicadas (`GHOST_KS` / `GHOST_KS6` / `GHOST_NAT` /
//! `GHOST_T4` / `GHOST_T6`) penduradas em OUTPUT com um único jump.
//! As chains são populadas atomicamente via `iptables-restore --noflush -w`
//! (sem janela *fail-open* durante reaplicação) e sem tocar nas regras do ufw,
//! docker ou firewalld nem nas policies padrão.

use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::{GhostError, Result};
use crate::tor::daemon;

/// Snapshot somente-leitura (0644) do estado do firewall privilegiado em `/run`,
/// permitindo que `ghost status` e barras (Waybar/Polybar) sem `sudo` exibam o
/// estado real do `ghost.service` sem relaxar as permissões de `/run/ghost` (0700).
pub const PUBLIC_STATUS_PATH: &str = "/run/ghost-status.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicStatus {
    pub killswitch: bool,
    pub transparent: bool,
    pub vpn: bool,
    pub panic: bool,
    pub backend: String,
    pub allow_lan: bool,
    pub exit_ip: Option<String>,
    #[serde(default)]
    pub started_at: u64,
    pub updated_at: u64,
}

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

/// Bloqueia tráfego roteado (`FORWARD`: Docker/VMs/tethering) para a internet externa.
/// Quando `allow_lan = true`, permite comunicação interna entre containers Docker locais
/// (`docker0`/`br-*`) sem permitir que saiam para interfaces físicas/WAN.
fn forward_block_on(allow_lan: bool) -> Result<()> {
    let docker_internal = if allow_lan {
        "-A GHOST_FWD -i docker0 -o docker0 -j ACCEPT\n\
         -A GHOST_FWD -i br-+ -o br-+ -j ACCEPT\n"
    } else {
        ""
    };
    let f4 = format!(
        "*filter\n\
         :{CHAIN_FWD4} - [0:0]\n\
         -F {CHAIN_FWD4}\n\
         {docker_internal}\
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
    let cg_ok = crate::bypass::ensure_cgroup_dir_silent();
    let cg_ks4 = if cg_ok {
        format!("-A {CHAIN_KS4} -m cgroup --path ghost-bypass -j ACCEPT\n")
    } else {
        String::new()
    };
    let cg_ks6 = if cg_ok {
        format!("-A {CHAIN_KS6} -m cgroup --path ghost-bypass -j ACCEPT\n")
    } else {
        String::new()
    };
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
         -A {CHAIN_KS4} -p udp --sport 68 --dport 67 -j ACCEPT\n\
         {bypass4}\
         {cg_ks4}\
         -A {CHAIN_KS4} -p tcp --dport 53 -j REJECT --reject-with tcp-reset\n\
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
         {cg_ks6}\
         -A {CHAIN_KS6} -p tcp -j REJECT --reject-with tcp-reset\n\
         -A {CHAIN_KS6} -j REJECT --reject-with icmp6-adm-prohibited\n\
         COMMIT\n"
    );

    let res = (|| -> Result<()> {
        apply_restore(ipt_restore_bin(), &v4)?;
        ensure_jump_first(ipt_bin(), None, CHAIN_KS4)?;
        apply_restore(ipt6_restore_bin(), &v6)?;
        ensure_jump_first(ipt6_bin(), None, CHAIN_KS6)?;
        forward_block_on(allow_lan)?;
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
    crate::nft::delete_table();
    remove_jump(ipt_bin(), None, CHAIN_KS4);
    remove_jump(ipt6_bin(), None, CHAIN_KS6);
    if !chain_active(ipt_bin(), None, CHAIN_VPN4) {
        forward_block_off();
    }
    sync_public_status_auto(None);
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
    let cfg = crate::config::Config::load().unwrap_or_default();
    if use_nftables(&cfg) {
        let _ = crate::bypass::ensure_cgroup_dir_silent();
        let bypass_gid = crate::bypass::lookup_bypass_gid();
        crate::nft::apply_vpn(
            iface,
            &[(endpoint_ip, endpoint_port)],
            bypass_gid,
            allow_lan,
        )?;
        save_public_status("nftables", allow_lan, None);
        return Ok(());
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
        forward_block_on(allow_lan)?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = vpn_killswitch_off();
        return Err(e);
    }
    save_public_status("iptables", allow_lan, None);
    Ok(())
}

pub fn vpn_killswitch_off() -> Result<()> {
    require_root("vpn down")?;
    crate::nft::delete_table();
    remove_jump(ipt_bin(), None, CHAIN_VPN4);
    remove_jump(ipt6_bin(), None, CHAIN_VPN6);
    if !chain_active(ipt_bin(), None, CHAIN_KS4) {
        forward_block_off();
    }
    sync_public_status_auto(None);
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
    let cg_ok = crate::bypass::ensure_cgroup_dir_silent();
    let cg_nat = if cg_ok {
        format!("-A {CHAIN_NAT} -m cgroup --path ghost-bypass -j RETURN\n")
    } else {
        String::new()
    };
    let cg_t4 = if cg_ok {
        format!("-A {CHAIN_T4} -m cgroup --path ghost-bypass -j ACCEPT\n")
    } else {
        String::new()
    };
    let cg_t6 = if cg_ok {
        format!("-A {CHAIN_T6} -m cgroup --path ghost-bypass -j ACCEPT\n")
    } else {
        String::new()
    };
    let bypass_nat = bypass_gid
        .map(|g| format!("-A {CHAIN_NAT} -m owner --gid-owner {g} -j RETURN\n"))
        .unwrap_or_default();
    let bypass_t4 = bypass_gid
        .map(|g| format!("-A {CHAIN_T4} -m owner --gid-owner {g} -j ACCEPT\n"))
        .unwrap_or_default();
    let bypass_t6 = bypass_gid
        .map(|g| format!("-A {CHAIN_T6} -m owner --gid-owner {g} -j ACCEPT\n"))
        .unwrap_or_default();

    // Ordem crítica em GHOST_NAT:
    // 1) Tor (uid) e processos autorizados (`ghost-bypass` gid/cgroup) saem direto;
    // 2) Pacotes que já miram `127.0.0.1:{dns_port,trans_port}` não entram em loop;
    // 3) Faixa virtual `.onion` (`127.192.0.0/10`) vai ao TransPort ANTES de `-o lo`/`127.0.0.0/8`;
    // 4) TODO DNS UDP/53 vai ao DNSPort ANTES dos RETURNs de LAN/CGNAT/loopback
    //    (corrige perda total de internet quando /etc/resolv.conf aponta para
    //    192.168.x.x do roteador, 10.x.x.x, 100.64.0.31 do Mullvad ou 127.0.0.53!);
    // 5) Tráfego não-DNS local/LAN/Docker/CGNAT/multicast retorna sem ir ao TransPort;
    // 6) Todo o restante de TCP vai ao TransPort do Tor.
    let v4_nat = format!(
        "*nat\n\
         :{CHAIN_NAT} - [0:0]\n\
         -F {CHAIN_NAT}\n\
         -A {CHAIN_NAT} -m owner --uid-owner {uid} -j RETURN\n\
         {bypass_nat}\
         {cg_nat}\
         -A {CHAIN_NAT} -d 127.0.0.1/32 -p udp --dport {dns_port} -j RETURN\n\
         -A {CHAIN_NAT} -d 127.0.0.1/32 -p tcp --dport {trans_port} -j RETURN\n\
         -A {CHAIN_NAT} -d 127.192.0.0/10 -p tcp -j REDIRECT --to-ports {trans_port}\n\
         -A {CHAIN_NAT} -p udp --dport 53 -j REDIRECT --to-ports {dns_port}\n\
         -A {CHAIN_NAT} -o lo -j RETURN\n\
         -A {CHAIN_NAT} -d 127.0.0.0/8 -j RETURN\n\
         -A {CHAIN_NAT} -d 10.0.0.0/8 -j RETURN\n\
         -A {CHAIN_NAT} -d 172.16.0.0/12 -j RETURN\n\
         -A {CHAIN_NAT} -d 192.168.0.0/16 -j RETURN\n\
         -A {CHAIN_NAT} -d 169.254.0.0/16 -j RETURN\n\
         -A {CHAIN_NAT} -d 100.64.0.0/10 -j RETURN\n\
         -A {CHAIN_NAT} -d 224.0.0.0/4 -j RETURN\n\
         -A {CHAIN_NAT} -p tcp -j REDIRECT --to-ports {trans_port}\n\
         COMMIT\n"
    );

    // Bloqueia UDP não-DNS (QUIC/WebRTC/STUN) e ICMP em IPv4 fora do Tor/local/bypass.
    // Rejeita TCP/53 local/LAN com TCP RST rápido p/ forçar fallback imediato ao UDP/53 → DNSPort.
    let v4_filter = format!(
        "*filter\n\
         :{CHAIN_T4} - [0:0]\n\
         -F {CHAIN_T4}\n\
         -A {CHAIN_T4} -o lo -j ACCEPT\n\
         -A {CHAIN_T4} -m addrtype --dst-type LOCAL -j ACCEPT\n\
         -A {CHAIN_T4} -m owner --uid-owner {uid} -j ACCEPT\n\
         {bypass_t4}\
         {cg_t4}\
         -A {CHAIN_T4} -p tcp --dport 53 -j REJECT --reject-with tcp-reset\n\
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
         {cg_t6}\
         -A {CHAIN_T6} -p tcp -j REJECT --reject-with tcp-reset\n\
         -A {CHAIN_T6} -j REJECT --reject-with icmp6-adm-prohibited\n\
         COMMIT\n"
    );

    let res = (|| -> Result<()> {
        apply_restore(ipt_restore_bin(), &v4_nat)?;
        ensure_jump_first(ipt_bin(), Some("nat"), CHAIN_NAT)?;
        apply_restore(ipt_restore_bin(), &v4_filter)?;
        ensure_jump_first(ipt_bin(), None, CHAIN_T4)?;
        apply_restore(ipt6_restore_bin(), &v6_filter)?;
        ensure_jump_first(ipt6_bin(), None, CHAIN_T6)?;
        // Só fixa `/etc/resolv.conf` em `127.0.0.1` quando há VPN externa com nftables
        // conflitante; em hosts normais preservar o resolv.conf permite que apps em
        // split-tunnel (`ghost-bypass`) resolvam DNS direto sem ECONNREFUSED em 127.0.0.1:53
        // enquanto todo o resto segue redirecionado em GHOST_NAT (`udp/53 -> DNSPort`).
        if detect_conflicting_vpn().is_some() {
            pin_local_resolv_conf();
        }
        Ok(())
    })();

    if let Err(e) = res {
        let _ = transparent_off();
        return Err(e);
    }
    Ok(())
}

/// Resolve se deve usar o backend nativo `nftables` conforme `config.toml`.
pub fn use_nftables(cfg: &crate::config::Config) -> bool {
    match cfg.firewall.backend.to_ascii_lowercase().as_str() {
        "nftables" => crate::nft::is_available(),
        "iptables" => false,
        _ => crate::nft::is_available(),
    }
}

pub fn backend_label(cfg: &crate::config::Config) -> &'static str {
    if use_nftables(cfg) {
        "nftables"
    } else {
        "iptables"
    }
}

/// Aplica kill switch (+ proxy transparente opcional) via `nftables` nativo (`table inet ghost`).
pub fn nft_tor_on(
    tor_uid: u32,
    allow_lan: bool,
    transparent: Option<(u16, u16)>,
) -> Result<()> {
    require_root("killswitch/transparent (nftables)")?;
    if transparent.is_some() && detect_conflicting_vpn().is_some() {
        pin_local_resolv_conf();
    }
    let _ = crate::bypass::ensure_cgroup_dir_silent();
    let bypass_gid = crate::bypass::lookup_bypass_gid();
    crate::nft::apply_tor(tor_uid, bypass_gid, allow_lan, transparent)
}

pub fn transparent_off() -> Result<()> {
    require_root("transparent off")?;
    restore_resolv_conf();
    crate::nft::delete_table();
    remove_jump(ipt_bin(), Some("nat"), CHAIN_NAT);
    remove_jump(ipt_bin(), None, CHAIN_T4);
    remove_jump(ipt6_bin(), None, CHAIN_T6);
    sync_public_status_auto(None);
    Ok(())
}

/// Faz backup de `/etc/resolv.conf` em `/run/ghost/resolv.conf.bak` e aponta para
/// `127.0.0.1` enquanto o proxy transparente estiver ativo — assim todo pacote DNS
/// já nasce em `oifname = lo` (compatível inclusive com firewalls nftables externos).
fn pin_local_resolv_conf() {
    let Ok(dir) = crate::config::priv_state_dir() else { return };
    let bak = dir.join("resolv.conf.bak");
    let etc = Path::new("/etc/resolv.conf");
    let Ok(meta) = std::fs::symlink_metadata(etc) else { return };
    if meta.file_type().is_symlink() {
        return; // respeita symlinks do systemd-resolved (GHOST_NAT já captura UDP/53)
    }
    if !bak.exists() {
        if let Ok(orig) = std::fs::read(etc) {
            let _ = std::fs::write(&bak, orig);
        }
    }
    let _ = std::fs::write(etc, b"# gerenciado temporariamente por ghost (restaurado no ghost off)\nnameserver 127.0.0.1\n");
}

fn restore_resolv_conf() {
    for dir in [Path::new("/run/ghost"), Path::new("/var/lib/ghost/run")] {
        let bak = dir.join("resolv.conf.bak");
        if bak.exists() {
            if let Ok(orig) = std::fs::read(&bak) {
                let _ = std::fs::write("/etc/resolv.conf", orig);
            }
            let _ = std::fs::remove_file(&bak);
        }
    }
}

/// Detecta VPN externa com firewall nftables próprio que pode bloquear `iptables REDIRECT`
/// (ex.: `wg0-mullvad` do Mullvad Daemon, `nordlynx`, `proton0`).
pub fn detect_conflicting_vpn() -> Option<String> {
    for (iface, label) in [
        ("wg0-mullvad", "Mullvad VPN (wg0-mullvad)"),
        ("mullvad", "Mullvad VPN"),
        ("nordlynx", "NordVPN (nordlynx)"),
        ("proton0", "ProtonVPN (proton0)"),
    ] {
        if Path::new(&format!("/sys/class/net/{iface}")).exists() {
            return Some(label.to_string());
        }
    }
    None
}

/// Auto-teste fim-a-fim após ativar o proxy transparente + kill switch:
/// testa resolução DNS real pela pilha do kernel (capturada por `GHOST_NAT → DNSPort`)
/// e conexão TCP transparente (`GHOST_NAT → TransPort`) como UID não-Tor.
/// Retorna `Some(exit_ip)` se passou (reaproveitado no `ghost on` sem 2ª consulta HTTPS),
/// ou `None` se outro firewall bloqueou o `REDIRECT`.
pub fn verify_transparent_connectivity() -> Option<String> {
    use std::net::{SocketAddr, TcpStream, UdpSocket};
    use std::time::Duration;

    // 1) Testa DNS UDP/53 transparente (envia query A `check.torproject.org`)
    let dns_ok = (|| -> bool {
        let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return false };
        let _ = sock.set_read_timeout(Some(Duration::from_secs(6)));
        // Query DNS simples: ID=0x1234, RD=1, QD=1, QNAME=check.torproject.org, A (1), IN (1)
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for lbl in ["check", "torproject", "org"] {
            q.push(lbl.len() as u8);
            q.extend_from_slice(lbl.as_bytes());
        }
        q.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
        let resolver = crate::net::system_resolvers()
            .first()
            .and_then(|r| r.parse::<IpAddr>().ok())
            .unwrap_or_else(|| IpAddr::from([127, 0, 0, 1]));
        if sock.send_to(&q, SocketAddr::new(resolver, 53)).is_err() {
            return false;
        }
        let mut buf = [0u8; 512];
        let Ok((n, _)) = sock.recv_from(&mut buf) else { return false };
        n >= 12 && buf[0] == 0x12 && buf[1] == 0x34 && (buf[3] & 0x0f) == 0 && buf[7] >= 1
    })();
    if !dns_ok {
        return None;
    }

    // 2) Testa HTTP/HTTPS transparente REAL fim-a-fim (SEM proxy explícito!):
    //    prova que DNS (UDP 53 → DNSPort) + TCP 443 (→ TransPort → circuito Tor real)
    //    estão realmente carregando páginas web e já extrai o Exit IP!
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(12))
        .build()
        .ok()?;
    if let Ok(resp) = client.get("https://check.torproject.org/api/ip").send() {
        if resp.status().is_success() {
            if let Ok(body) = resp.text() {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                    if v.get("IsTor").and_then(|b| b.as_bool()) == Some(true) {
                        let ip = v
                            .get("IP")
                            .and_then(|s| s.as_str())
                            .unwrap_or("")
                            .to_string();
                        return Some(ip);
                    }
                } else if body.contains("\"IsTor\":true") {
                    return Some(String::new());
                }
            }
        }
    }
    // Fallback leve caso check.torproject.org esteja lento momentaneamente
    let target = SocketAddr::from(([1, 1, 1, 1], 443));
    if TcpStream::connect_timeout(&target, Duration::from_secs(5)).is_err() {
        return None;
    }
    client
        .get("https://api.ipify.org")
        .send()
        .ok()
        .filter(|r| r.status().is_success())
        .and_then(|r| r.text().ok())
        .map(|s| s.trim().to_string())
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
    if crate::nft::is_available() {
        let _ = crate::nft::apply_panic();
    }
    sync_public_status_auto(None);
    Ok(())
}

pub fn panic_lockdown_off() -> Result<()> {
    require_root("off")?;
    crate::nft::delete_table();
    for hook in ["INPUT", "OUTPUT", "FORWARD"] {
        remove_jump_on(ipt_bin(), None, hook, CHAIN_PANIC4);
        remove_jump_on(ipt6_bin(), None, hook, CHAIN_PANIC6);
    }
    sync_public_status_auto(None);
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
    let nft_ks = crate::nft::chain_active("ks_output");
    let nft_nat = crate::nft::chain_active("trans_nat");
    let nft_vpn = crate::nft::chain_active("vpn_output");
    let nft_panic = crate::nft::chain_active("panic_output");
    let ks4 = chain_active(ipt_bin(), None, CHAIN_KS4) || nft_ks;
    let ks6 = chain_active(ipt6_bin(), None, CHAIN_KS6) || nft_ks;
    let nat = chain_active(ipt_bin(), Some("nat"), CHAIN_NAT) || nft_nat;
    let t4 = chain_active(ipt_bin(), None, CHAIN_T4) || nft_nat;
    let t6 = chain_active(ipt6_bin(), None, CHAIN_T6) || nft_nat;
    let vpn4 = chain_active(ipt_bin(), None, CHAIN_VPN4) || nft_vpn;
    let vpn6 = chain_active(ipt6_bin(), None, CHAIN_VPN6) || nft_vpn;
    let panic = chain_active(ipt_bin(), None, CHAIN_PANIC4)
        || chain_active(ipt6_bin(), None, CHAIN_PANIC6)
        || nft_panic;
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

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Atualiza `/run/ghost-status.json` (0644) a partir do estado real das regras no kernel.
/// Se nenhuma regra estiver ativa, remove o arquivo para evitar estado obsoleto.
pub fn save_public_status(backend: &str, allow_lan: bool, exit_ip: Option<&str>) {
    if !daemon::is_root() {
        return;
    }
    let st = state();
    if !st.known || (!st.killswitch && !st.transparent && !st.vpn && !st.panic) {
        clear_public_status();
        return;
    }
    let now = unix_now();
    let prev = load_public_status();
    let started_at = prev
        .as_ref()
        .map(|p| if p.started_at > 0 { p.started_at } else { p.updated_at })
        .filter(|&t| t > 0)
        .unwrap_or(now);
    let snap = PublicStatus {
        killswitch: st.killswitch,
        transparent: st.transparent,
        vpn: st.vpn,
        panic: st.panic,
        backend: backend.to_string(),
        allow_lan,
        exit_ip: exit_ip
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .or_else(|| prev.and_then(|p| p.exit_ip)),
        started_at,
        updated_at: now,
    };
    let Ok(json) = serde_json::to_string_pretty(&snap) else { return };
    let tmp = format!("{PUBLIC_STATUS_PATH}.tmp");
    if let Ok(mut f) = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
    {
        if f.write_all(json.as_bytes()).is_ok() {
            let _ = fs::rename(&tmp, PUBLIC_STATUS_PATH);
        }
    }
}

/// Versão automática que infere backend/allow_lan do config atual quando disponível.
pub fn sync_public_status_auto(exit_ip: Option<&str>) {
    if !daemon::is_root() {
        return;
    }
    let cfg = crate::config::Config::load().unwrap_or_default();
    save_public_status(backend_label(&cfg), cfg.firewall.allow_lan, exit_ip);
}

pub fn clear_public_status() {
    if daemon::is_root() {
        let _ = fs::remove_file(PUBLIC_STATUS_PATH);
    }
}

/// Lê o snapshot público `/run/ghost-status.json` (funciona sem `sudo`).
pub fn load_public_status() -> Option<PublicStatus> {
    let raw = fs::read_to_string(PUBLIC_STATUS_PATH).ok()?;
    serde_json::from_str(&raw).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_status_roundtrip_json() {
        let ps = PublicStatus {
            killswitch: true,
            transparent: true,
            vpn: false,
            panic: false,
            backend: "nftables".into(),
            allow_lan: true,
            exit_ip: Some("192.42.116.16".into()),
            started_at: 1_699_999_000,
            updated_at: 1_700_000_000,
        };
        let raw = serde_json::to_string(&ps).unwrap();
        let back: PublicStatus = serde_json::from_str(&raw).unwrap();
        assert_eq!(ps, back);
    }

    #[test]
    fn use_nftables_respects_explicit_iptables() {
        let mut cfg = crate::config::Config::default();
        cfg.firewall.backend = "iptables".into();
        assert!(!use_nftables(&cfg));
        assert_eq!(backend_label(&cfg), "iptables");
    }
}
