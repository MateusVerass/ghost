//! Auditoria OPSEC da máquina (`ghost doctor`).
//!
//! Verificações baratas e determinísticas, cada uma com veredito
//! OK / WARN / FAIL e (quando couber) o comando de correção.

use std::fs;

use crate::config::Config;
use crate::error::Result;
use crate::mac;
use crate::net::{self, DnsProbeResult};
use crate::tor::daemon;

const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Ok,
    Warn,
    Fail,
}

impl Verdict {
    fn icon(self) -> &'static str {
        match self {
            Verdict::Ok => "✓",
            Verdict::Warn => "!",
            Verdict::Fail => "✗",
        }
    }
}

pub struct Finding {
    pub verdict: Verdict,
    pub title: String,
    pub detail: String,
}

impl Finding {
    fn fmt(&self) -> String {
        format!("{} {:<18} {}", self.verdict.icon(), self.title, self.detail)
    }
}

/// IPv6 habilitado globalmente ou na interface default?
fn ipv6_enabled(default_iface: Option<&str>) -> bool {
    let all_disabled = fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6")
        .ok()
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    let iface_disabled = default_iface
        .and_then(|ifn| fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{ifn}/disable_ipv6")).ok())
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    !(all_disabled && iface_disabled)
}

fn ip_forward_enabled() -> bool {
    let v4 = fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .ok()
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    let v6 = fs::read_to_string("/proc/sys/net/ipv6/conf/all/forwarding")
        .ok()
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    v4 || v6
}

pub fn run(cfg: &Config) -> Result<Vec<Finding>> {
    let mut out: Vec<Finding> = Vec::new();
    let def_iface = mac::default_iface();

    // 1. tor dedicado (respeita modo privilegiado quando sob sudo)
    let profile = daemon::Profile::current_default(cfg)?;
    if let Ok(mut cc) = daemon::connect_control(cfg, &profile) {
        let ver = cc.version().unwrap_or_else(|_| "?".into());
        let (progress, summary) = cc.bootstrap().unwrap_or((0, "?".into()));
        let circuits = cc.built_circuits().unwrap_or(0);
        out.push(Finding {
            verdict: if progress >= 100 { Verdict::Ok } else { Verdict::Warn },
            title: "tor dedicado".into(),
            detail: format!(
                "v{ver} · bootstrap {progress}% ({summary}) · {circuits} circuits prontos"
            ),
        });
    } else {
        out.push(Finding {
            verdict: Verdict::Fail,
            title: "tor dedicado".into(),
            detail: if daemon::is_root() {
                "instância privilegiada não está rodando → rode `sudo ghost on`".into()
            } else {
                "não está rodando → rode `ghost start` (ou `sudo ghost doctor` se usou `sudo ghost on`)".into()
            },
        });
    }

    // 2. identidade de rede (via Tor — sem consulta clearnet automática para não vazar IP)
    if cfg.tor.socks_port == 0 {
        out.push(Finding {
            verdict: Verdict::Warn,
            title: "identidade".into(),
            detail: "tor.socks_port = 0 (TCP SOCKS desativado)".into(),
        });
    } else {
        match net::exit_ip_via_tor(&format!("socks5h://127.0.0.1:{}", cfg.tor.socks_port)) {
            Ok((exit_ip, is_tor)) => {
                out.push(Finding {
                    verdict: if is_tor { Verdict::Ok } else { Verdict::Fail },
                    title: "identidade".into(),
                    detail: format!(
                        "exit {exit_ip} · tor={} (use `ghost ip` para comparar com IP direto)",
                        if is_tor { "sim" } else { "NÃO" }
                    ),
                });
            }
            Err(e) => out.push(Finding {
                verdict: Verdict::Fail,
                title: "identidade".into(),
                detail: format!("falha ao verificar saída via Tor ({e})"),
            }),
        }
    }

    // 3. DNS local — resolvedores que vazariam sem kill switch
    let resolvers = net::system_resolvers();
    if resolvers.is_empty() {
        out.push(Finding {
            verdict: Verdict::Warn,
            title: "dns local".into(),
            detail: "nenhum resolvedor em /etc/resolv.conf".into(),
        });
    } else {
        let mut leaks = 0;
        let mut errors = 0;
        for r in &resolvers {
            match net::dns_leak_probe(r) {
                DnsProbeResult::Leaked(_) => leaks += 1,
                DnsProbeResult::Blocked => {}
                DnsProbeResult::Error(_) => errors += 1,
            }
        }
        let verdict = if leaks > 0 {
            Verdict::Fail
        } else if errors > 0 {
            Verdict::Warn
        } else {
            Verdict::Ok
        };
        out.push(Finding {
            verdict,
            title: "dns local".into(),
            detail: format!(
                "{}/{} vazam · {} erro(s) de sonda (com kill switch: 0 vazamentos esperado)",
                leaks,
                resolvers.len(),
                errors
            ),
        });
    }

    // 4. kill switch / regras
    let fw = crate::firewall::state();
    if fw.known {
        let (verdict, detail) = if fw.killswitch {
            (Verdict::Ok, "regras iptables/ip6tables ATIVAS (GHOST_KS + GHOST_KS6)".into())
        } else if fw.ks4 || fw.ks6 {
            (Verdict::Fail, "PARCIAL — apenas um protocolo (IPv4 ou IPv6) está protegido! Reaplique `sudo ghost killswitch on`".into())
        } else {
            (Verdict::Warn, "INATIVO — tráfego fora do tor não está bloqueado".into())
        };
        out.push(Finding { verdict, title: "kill switch".into(), detail });
    } else {
        out.push(Finding {
            verdict: Verdict::Warn,
            title: "kill switch".into(),
            detail: "estado indeterminado sem root (sudo ghost killswitch status)".into(),
        });
    }

    // 5. ip_forward (tráfego roteado/Docker/VMs passa por FORWARD, não OUTPUT)
    let fwd = ip_forward_enabled();
    out.push(Finding {
        verdict: if fwd { Verdict::Warn } else { Verdict::Ok },
        title: "ip_forward".into(),
        detail: if fwd {
            "habilitado (Docker/VM/tethering) — pacotes FORWARD não passam pelo kill switch de OUTPUT".into()
        } else {
            "desabilitado".into()
        },
    });

    // 6. IPv6
    let v6_on = ipv6_enabled(def_iface.as_deref());
    out.push(Finding {
        verdict: if v6_on { Verdict::Warn } else { Verdict::Ok },
        title: "ipv6".into(),
        detail: if v6_on {
            "habilitado — vaza fora do túnel se o kill switch/transparente não estiver ativo".into()
        } else {
            "desabilitado (all + interface default)".into()
        },
    });

    // 7. MAC da interface default
    match def_iface {
        Some(ref iface) => match mac::show(iface) {
            Ok(info) => {
                let (verdict, msg) = match info.permanent.as_deref() {
                    Some(perm) if info.current != perm => (Verdict::Ok, "spoofado ✓"),
                    Some(_) => (Verdict::Warn, "original exposto → sudo ghost mac <iface> rotate"),
                    None => (Verdict::Warn, "MAC permanente indisponível no driver (não confirmado)"),
                };
                out.push(Finding {
                    verdict,
                    title: format!("mac ({iface})"),
                    detail: format!(
                        "atual {} · permanente {} · {}",
                        info.current,
                        info.permanent.as_deref().unwrap_or("n/d"),
                        msg
                    ),
                });
            }
            Err(e) => out.push(Finding {
                verdict: Verdict::Warn,
                title: format!("mac ({iface})"),
                detail: format!("não verificado ({e})"),
            }),
        },
        None => out.push(Finding {
            verdict: Verdict::Warn,
            title: "mac".into(),
            detail: "interface default não encontrada".into(),
        }),
    }

    // 8. relógio — tor exige hora certa; dessincronizado quebra handshakes/certificados
    let ntp_ok = std::process::Command::new("timedatectl")
        .args(["show", "-p", "NTPSynchronized", "--value"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "yes")
        .unwrap_or(false);
    out.push(Finding {
        verdict: if ntp_ok { Verdict::Ok } else { Verdict::Warn },
        title: "relógio (NTP)".into(),
        detail: if ntp_ok {
            "sincronizado".into()
        } else {
            "SEM sincronização NTP confirmada — tor precisa de hora exata (timedatectl set-ntp true)".into()
        },
    });

    // 9. Landlock — camada extra de isolamento do sandbox
    let abi = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            1u32,
        )
    };
    out.push(Finding {
        verdict: if abi >= 1 { Verdict::Ok } else { Verdict::Warn },
        title: "landlock".into(),
        detail: if abi >= 1 {
            format!("ABI {abi} — sandbox restringe escrita e sockets unix do app")
        } else {
            "indisponível no kernel — sandbox só com namespaces".into()
        },
    });

    // 10. hostname ativo do kernel — default do sistema é fingerprint barato
    let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| fs::read_to_string("/etc/hostname"))
        .unwrap_or_default();
    let h = hostname.trim();
    let generic = ["kali", "localhost", "debian", "ubuntu"].contains(&h.to_lowercase().as_str())
        || h.is_empty();
    out.push(Finding {
        verdict: if generic { Verdict::Warn } else { Verdict::Ok },
        title: "hostname".into(),
        detail: if generic {
            format!("'{h}' é fingerprint óbvio → sudo hostnamectl set-hostname <algo-neutro>")
        } else {
            format!("'{h}' (neutro)")
        },
    });

    // 11. VPN WireGuard + Watchdog
    if let Some(vst) = crate::vpn::load_state() {
        out.push(Finding {
            verdict: Verdict::Ok,
            title: "vpn wireguard".into(),
            detail: format!("ativa ({}) → {}:{} (allow_lan={})", vst.iface, vst.endpoint_ip, vst.endpoint_port, vst.allow_lan),
        });
    } else {
        out.push(Finding {
            verdict: Verdict::Ok,
            title: "vpn wireguard".into(),
            detail: "inativa (opcional: `sudo ghost vpn up <wg.conf> --allow-lan`)".into(),
        });
    }
    let armed = crate::watchdog::is_armed();
    out.push(Finding {
        verdict: if armed { Verdict::Ok } else { Verdict::Warn },
        title: "watchdog".into(),
        detail: if armed {
            "armado (rearma kill switch e relança Tor automaticamente)".into()
        } else {
            "desarmado (ativa junto com `sudo ghost on` / `sudo ghost killswitch on`)".into()
        },
    });

    // 12. Permissões de arquivos sensíveis (config.toml, proxies.txt)
    use std::os::unix::fs::PermissionsExt;
    let mut bad_perms = Vec::new();
    if let Ok(cfg_dir) = crate::config::config_dir() {
        for name in ["config.toml", "proxies.txt", "proxychains.conf"] {
            let p = cfg_dir.join(name);
            if let Ok(m) = fs::symlink_metadata(&p) {
                let mode = m.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    bad_perms.push(format!("{name} ({mode:04o})"));
                }
            }
        }
    }
    out.push(Finding {
        verdict: if bad_perms.is_empty() { Verdict::Ok } else { Verdict::Warn },
        title: "perms config".into(),
        detail: if bad_perms.is_empty() {
            "arquivos sensíveis restritos ao dono (0600)".into()
        } else {
            format!("legível por grupo/outros: {} → chmod 600", bad_perms.join(", "))
        },
    });

    // 13. Hardening do kernel (ptrace_scope, core dumps, mDNS/avahi)
    let ptrace = fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "?".into());
    out.push(Finding {
        verdict: if ptrace == "1" || ptrace == "2" || ptrace == "3" { Verdict::Ok } else { Verdict::Warn },
        title: "ptrace_scope".into(),
        detail: format!("yama.ptrace_scope={ptrace} (recomendado >= 1 para bloquear leitura de memória entre processos)"),
    });

    let avahi_active = std::process::Command::new("systemctl")
        .args(["is-active", "--quiet", "avahi-daemon"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    out.push(Finding {
        verdict: if avahi_active { Verdict::Warn } else { Verdict::Ok },
        title: "mDNS (avahi)".into(),
        detail: if avahi_active {
            "avahi-daemon ativo — anuncia hostname na rede local (sudo systemctl disable --now avahi-daemon)".into()
        } else {
            "inativo (sem anúncio mDNS na LAN)".into()
        },
    });

    // 14. Coexistência com VPN externa (Mullvad / Nord / Proton)
    if let Some(ext) = crate::firewall::detect_conflicting_vpn() {
        out.push(Finding {
            verdict: Verdict::Warn,
            title: "vpn externa".into(),
            detail: format!(
                "{ext} ativa — ótimo para `ghost on` / `ghost firefox` (VPN → Tor), mas desconecte-a se quiser usar `sudo ghost on` transparente no sistema todo"
            ),
        });
    }

    // 15. Tor Conflux (Multipath Proposal 329) & VanguardsLite
    let conflux_cap = daemon::tor_version_at_least(0, 4, 8);
    out.push(Finding {
        verdict: if conflux_cap && cfg.tor.conflux { Verdict::Ok } else { Verdict::Warn },
        title: "conflux".into(),
        detail: if !conflux_cap {
            "Tor < 0.4.8 (atualize `tor` para habilitar Conflux multipath)".into()
        } else if cfg.tor.conflux {
            format!("ATIVO (modo {} · VanguardsLite ON)", cfg.tor.conflux_ux)
        } else {
            "desligado em config.toml (tor.conflux = true para multiplicar banda)".into()
        },
    });

    // 16. Kernel sysctl hardening (Whonix security-misc)
    let (h_ok, h_tot) = crate::harden::hardened_score();
    out.push(Finding {
        verdict: if h_tot > 0 && h_ok == h_tot { Verdict::Ok } else { Verdict::Warn },
        title: "kernel harden".into(),
        detail: if h_tot > 0 && h_ok == h_tot {
            format!("{h_ok}/{h_tot} parâmetros sysctl OPSEC ativos ✓")
        } else {
            format!("{h_ok}/{h_tot} ativos → `sudo ghost harden apply` (reversível)")
        },
    });

    // 17. Stack avançada anti-censura / PQC / anti-biometria (lyrebird, rosenpass, wstunnel, kloak, tirdad)
    let transports = crate::bridges::installed_transports_summary();
    let rp = crate::vpn::rosenpass_bin().is_some();
    let ws = crate::vpn::wstunnel_bin().is_some();
    let kloak = std::path::Path::new("/usr/sbin/kloak").exists()
        || std::path::Path::new("/usr/bin/kloak").exists();
    let tirdad = fs::read_to_string("/proc/modules")
        .map(|m| m.lines().any(|l| l.starts_with("tirdad ")))
        .unwrap_or(false);
    out.push(Finding {
        verdict: Verdict::Ok,
        title: "stack opsec".into(),
        detail: format!(
            "bridges=[{transports}] · rosenpass(PQC)={} · wstunnel={} · kloak={} · tirdad={}",
            if rp { "ok" } else { "-" },
            if ws { "ok" } else { "-" },
            if kloak { "ok" } else { "-" },
            if tirdad { "ok" } else { "-" },
        ),
    });

    Ok(out)
}

/// Impressão formatada do relatório.
pub fn print_report(findings: &[Finding]) {
    for f in findings {
        println!("{}", f.fmt());
    }
    let fail = findings.iter().filter(|f| f.verdict == Verdict::Fail).count();
    let warn = findings.iter().filter(|f| f.verdict == Verdict::Warn).count();
    println!();
    println!(
        "resumo: {} ok · {} avisos · {} falhas",
        findings.len() - fail - warn,
        warn,
        fail
    );
}
