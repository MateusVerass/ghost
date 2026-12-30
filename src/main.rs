//! ghost — OPSEC toolkit de anonimato.
//!
//! Fluxo típico:
//!   ghost start            # tor dedicado (sem root)
//!   ghost ip               # confere identidade de saída
//!   ghost nym              # nova identidade (NEWNYM)
//!   ghost leak             # caça vazamentos de DNS/IP
//!   sudo ghost killswitch on   # trava o sistema: só o tor fala
//!   proxychains4 -f ~/.config/ghost/proxychains.conf <app>

mod bridges;
mod bypass;
mod chaff;
mod chain;
mod cli;
mod config;
mod desktop;
mod dns_filter;
mod doctor;
mod error;
mod exit_setup;
mod firewall;
mod harden;
mod mac;
mod net;
mod nft;
mod panel;
mod panic;
mod persona;
mod proxy;
mod sandbox;
mod scrub;
mod seccomp;
mod service;
mod share;
mod timesync;
mod tor;
mod tun;
mod ui;
mod vpn;
mod watchdog;

use std::thread;
use std::time::Duration;

use clap::Parser as _;
use cli::{Command, MacAction, SwitchAction};
use config::Config;
use error::Result;
use tor::control::ControlClient;
use tor::daemon::{self, Mode, Profile};

fn main() {
    harden_process();
    let cli = cli::Cli::parse();
    let mut cfg = match Config::load() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("erro: {e}");
            std::process::exit(2);
        }
    };
    let Some(command) = cli.command else {
        print_welcome();
        return;
    };
    if let Err(e) = run(&command, &mut cfg) {
        eprintln!("erro: {e}");
        std::process::exit(1);
    }
}

/// Guia exibido com `ghost` sem argumentos.
fn print_welcome() {
    println!("ghost — anonimato OPSEC no terminal");
    println!();
    println!("Comece por aqui:");
    println!("  ghost on                    sobe o tor e mostra seu exit IP");
    println!("  ghost run -- <comando>      roda um app no sandbox (sem rota fora do túnel, só TLS)");
    println!("  ghost panel                 painel com tráfego ao vivo, identidade e personas");
    println!("  sudo ghost on               MÁQUINA INTEIRA pelo túnel + kill switch (navegador incluso)");
    println!("  ghost off                   desfaz tudo");
    println!();
    println!("Verificações:  ghost status · ghost ip · ghost leak · ghost doctor");
    println!("Identidades:   ghost persona create <nome>  →  ghost run --persona <nome> -- <app>");
    println!("Censura/DPI:   ghost bridges howto");
    println!();
    println!("Todos os comandos: ghost --help");
}

fn default_profile(cfg: &Config) -> Result<Profile> {
    Profile::current_default(cfg)
}

fn connect_control(cfg: &Config) -> Result<ControlClient> {
    daemon::connect_control(cfg, &default_profile(cfg)?)
}

/// Conecta ao tor do SISTEMA (TCP 9051) — modo `start --system`.
fn connect_system_control(cfg: &Config) -> Result<ControlClient> {
    use crate::config::SYSTEM_CONTROL_PORT;
    use zeroize::Zeroizing;
    let mut cc = ControlClient::connect(&format!("127.0.0.1:{SYSTEM_CONTROL_PORT}"))?;
    let env_pwd = std::env::var("GHOST_TOR_CONTROL_PASSWORD").ok().map(Zeroizing::new);
    let pwd = cfg.tor.control_password.as_deref().or_else(|| env_pwd.as_deref().map(|s| s.as_str()));
    cc.authenticate(pwd)?;
    Ok(cc)
}

/// Endurece o próprio processo: não-dumpável impede que outro processo do
/// mesmo usuário leia nossa memória (cookie/senha de controle) via ptrace
/// ou /proc/<pid>/mem, e "no_new_privs" bloqueia ganho de privilégio por
/// setuid a partir daqui (ex.: um binário malicioso invocado por engano).
///
/// Mantemos o padrão do Rust para SIGPIPE (SIG_IGN) para que desconexões de
/// sockets em `_relay`, `panel`, `watchdog` e `run` retornem `EPIPE` em vez
/// de matar o processo.
fn harden_process() {
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        // Marca FDs herdados >= 3 como FD_CLOEXEC via close_range (Linux 5.9+)
        // com fallback para /proc/self/fd, evitando vazar FDs para filhos sem
        // quebrar FDs intencionais do próprio processo.
        let rc = libc::syscall(
            libc::SYS_close_range,
            3u32,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        );
        if rc != 0 {
            if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
                for entry in entries.flatten() {
                    if let Some(fd) = entry.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) {
                        if fd >= 3 {
                            let flags = libc::fcntl(fd, libc::F_GETFD);
                            if flags >= 0 {
                                libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                            }
                        }
                    }
                }
            }
        }
    }
}

fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

fn run(cmd: &Command, cfg: &mut Config) -> Result<()> {
    // Em comandos curtos de stdout (`ghost status | head`), restaura SIGPIPE=SIG_DFL
    // para evitar panic de BrokenPipe; em daemons/relays/TUI/sandbox mantém SIG_IGN.
    if matches!(
        cmd,
        Command::Status
            | Command::Ip
            | Command::Leak { .. }
            | Command::Doctor
            | Command::Service { .. }
            | Command::Persona { .. }
            | Command::Mac { .. }
            | Command::Chain { .. }
            | Command::TimeSync { .. }
    ) {
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
    }
    match cmd {
        Command::EarlyBootBlock => service::early_boot_block(),
        Command::TorForeground => service::tor_foreground(cfg),
        Command::Relay { listen, upstream } => sandbox::relay_listen(cfg, listen, upstream),
        Command::Bridges { action } => cmd_bridges(cfg, action),
        Command::Watchdog { interval, detach, stop, keep_tor, chaff } => {
            if *stop {
                return watchdog::stop();
            }
            if *detach {
                return watchdog::detach(cfg, *interval, *keep_tor, *chaff);
            }
            watchdog::run(cfg, *interval, *keep_tor, *chaff)
        }
        Command::Service { system, allow_lan, chaff, vpn, action } => {
            cmd_service(cfg, *system, *allow_lan, *chaff, vpn.as_deref(), action)
        }
        Command::Start { system, transparent, killswitch, allow_lan } => {
            cmd_start(cfg, *system, *transparent, *killswitch, *allow_lan || cfg.firewall.allow_lan)
        }
        Command::Stop { all } => cmd_stop(cfg, *all),
        Command::Status => cmd_status(cfg),
        Command::Nym { count, interval, show_ip, unblock } => {
            cmd_nym(cfg, *count, *interval, *show_ip, unblock.as_deref())
        }
        Command::Country { code } => {
            let clean = code.trim().to_ascii_lowercase();
            let target: Option<&str> = if matches!(clean.as_str(), "auto" | "any" | "all" | "none") {
                cfg.tor.exit_countries.clear();
                None
            } else {
                if !config::is_valid_country_code(&clean) {
                    return Err(error::GhostError::Config(format!(
                        "código de país inválido: '{code}' (use ISO-2 como nl, ch, de, se, us, br ou 'auto')"
                    )));
                }
                cfg.tor.exit_countries = vec![clean.clone()];
                Some(clean.as_str())
            };
            cfg.save()?;
            if let Ok(mut cc) = connect_control(cfg) {
                cc.set_exit_country(target)?;
                println!(
                    "[+] país de saída atualizado ao vivo: {} (novo circuito aplicado ✓)",
                    target.map(|c| c.to_ascii_uppercase()).unwrap_or_else(|| "AUTO".into())
                );
            } else {
                println!(
                    "[+] país salvo em config.toml: {} (para aplicar ao Tor de sistema ao vivo, rode com sudo)",
                    target.map(|c| c.to_ascii_uppercase()).unwrap_or_else(|| "AUTO".into())
                );
            }
            Ok(())
        }
        Command::Ip => cmd_ip(cfg),
        Command::Leak { dns, ip } => cmd_leak(cfg, *dns, *ip),
        Command::Chain { entries, mode, tor_first, chain_len, out } => {
            cmd_chain(cfg, entries, mode, *tor_first, *chain_len, out.as_deref())
        }
        Command::Proxies { country, exclude, protocol, limit, workers, timeout, top, no_validate } => {
            cmd_proxies(cfg, country, exclude, protocol.as_deref(), *limit, *workers, *timeout, *top, *no_validate)
        }
        Command::Mac { iface, action } => cmd_mac(iface.as_deref(), action),
        Command::Killswitch { allow_lan, action } => {
            cmd_switch(cfg, action, Switch::Kill, *allow_lan || cfg.firewall.allow_lan)
        }
        Command::Transparent { action } => cmd_switch(cfg, action, Switch::Trans, false),
        Command::Vpn { action } => cmd_vpn(cfg, action),
        Command::Doctor => {
            let findings = doctor::run(cfg)?;
            doctor::print_report(&findings);
            Ok(())
        }
        Command::Panel { theme, compact } => panel::run(cfg, theme.as_deref(), *compact),
        Command::Ui { port, no_open } => ui::run(*port, !*no_open),
        Command::On { no_transparent, no_killswitch, allow_lan, chaff } => {
            cmd_on(
                cfg,
                !*no_transparent,
                *no_killswitch,
                *allow_lan || cfg.firewall.allow_lan,
                *chaff || cfg.chaff.enabled,
            )
        }
        Command::Off => cmd_off(cfg),
        Command::Bypass { cmd } => bypass::exec_bypass(cmd),
        Command::TimeSync { apply } => cmd_timesync(cfg, *apply),
        Command::Panic => panic::execute(cfg),
        Command::Tun { action } => match action {
            cli::TunAction::Up => tun::up(cfg),
            cli::TunAction::Down => tun::down(),
            cli::TunAction::Status => {
                let st = tun::status();
                println!(
                    "tun {}: {} (backend: {}, pid: {})",
                    tun::TUN_IFACE,
                    if st.iface_up { "UP" } else { "OFF" },
                    st.backend.as_deref().unwrap_or("não instalado"),
                    st.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into())
                );
                Ok(())
            }
        },
        Command::ExitSetup { host, port, save } => {
            exit_setup::generate(cfg, host, *port, *save)?;
            Ok(())
        }
        Command::Desktop { action } => match action {
            cli::DesktopAction::Install => desktop::install_shortcuts(),
            cli::DesktopAction::Remove => desktop::remove_shortcuts(),
            cli::DesktopAction::Bar { json } => desktop::print_bar(cfg, *json),
        },
        Command::Dns { action } => match action {
            cli::DnsAction::Status => {
                let f = dns_filter::DnsFilter::from_config(&cfg.dns);
                println!("DNS Content Blocker: {} ({} regras carregadas)", if f.is_active() { "ATIVO" } else { "desligado" }, f.rule_count());
                println!(
                    "  ads={}  trackers={}  malware={}  adult={}  gambling={}  social={}",
                    cfg.dns.block_ads,
                    cfg.dns.block_trackers,
                    cfg.dns.block_malware,
                    cfg.dns.block_adult,
                    cfg.dns.block_gambling,
                    cfg.dns.block_social
                );
                Ok(())
            }
            cli::DnsAction::Set {
                block_ads,
                block_trackers,
                block_malware,
                block_adult,
                block_gambling,
                block_social,
                clear,
            } => {
                if *clear {
                    cfg.dns.block_ads = false;
                    cfg.dns.block_trackers = false;
                    cfg.dns.block_malware = false;
                    cfg.dns.block_adult = false;
                    cfg.dns.block_gambling = false;
                    cfg.dns.block_social = false;
                } else {
                    if *block_ads { cfg.dns.block_ads = true; }
                    if *block_trackers { cfg.dns.block_trackers = true; }
                    if *block_malware { cfg.dns.block_malware = true; }
                    if *block_adult { cfg.dns.block_adult = true; }
                    if *block_gambling { cfg.dns.block_gambling = true; }
                    if *block_social { cfg.dns.block_social = true; }
                }
                cfg.save()?;
                let f = dns_filter::DnsFilter::from_config(&cfg.dns);
                println!("[+] DNS Content Blocker salvo ({} regras ativas)", f.rule_count());
                Ok(())
            }
            cli::DnsAction::Update => dns_filter::update_lists(cfg),
        },
        Command::SplitTunnel { action } => match action {
            cli::SplitTunnelAction::Add { pid } => bypass::cgroup_add_pid(*pid),
            cli::SplitTunnelAction::Remove { pid } => bypass::cgroup_remove_pid(*pid),
            cli::SplitTunnelAction::List => {
                let pids = bypass::cgroup_list_pids();
                if pids.is_empty() {
                    println!("split-tunnel (cgroup v2): nenhum PID excluído agora");
                } else {
                    println!("split-tunnel (cgroup v2 '{}' — {} PIDs):", bypass::CGROUP_BYPASS_NAME, pids.len());
                    for p in pids {
                        println!("  {p}");
                    }
                }
                if !cfg.firewall.bypass_apps.is_empty() {
                    println!("auto-bypass apps (config): {}", cfg.firewall.bypass_apps.join(", "));
                }
                if !cfg.firewall.bypass_domains.is_empty() {
                    println!("auto-bypass domínios (nftables @bypass_v4): {}", cfg.firewall.bypass_domains.join(", "));
                }
                Ok(())
            }
            cli::SplitTunnelAction::Clear => bypass::cgroup_clear(),
            cli::SplitTunnelAction::AppAdd { name } => {
                let clean = name.trim().to_ascii_lowercase();
                if clean.is_empty() || clean.contains(char::is_whitespace) {
                    return Err(error::GhostError::Config("nome de app inválido".into()));
                }
                if !cfg.firewall.bypass_apps.iter().any(|a| a.eq_ignore_ascii_case(&clean)) {
                    cfg.firewall.bypass_apps.push(clean.clone());
                    cfg.save()?;
                    if daemon::is_root() {
                        let _ = cfg.sync_system_config(cfg.firewall.allow_lan);
                        let n = bypass::sync_bypass_apps(&cfg.firewall.bypass_apps);
                        println!("[+] '{clean}' salvo no auto-bypass ({n} PID(s) aplicado(s) agora ✓)");
                    } else {
                        println!("[+] '{clean}' salvo em config.toml (sincronize no sistema com `sudo ghost service install --system --allow-lan`)");
                    }
                } else {
                    println!("[i] '{clean}' já está na lista de auto-bypass");
                }
                Ok(())
            }
            cli::SplitTunnelAction::AppRemove { name } => {
                let clean = name.trim().to_ascii_lowercase();
                cfg.firewall.bypass_apps.retain(|a| !a.eq_ignore_ascii_case(&clean));
                cfg.save()?;
                if daemon::is_root() {
                    let _ = cfg.sync_system_config(cfg.firewall.allow_lan);
                }
                println!("[+] '{clean}' removido da lista de auto-bypass");
                Ok(())
            }
            cli::SplitTunnelAction::DomainAdd { domain } => {
                let clean = domain
                    .trim()
                    .trim_start_matches("https://")
                    .trim_start_matches("http://")
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if clean.is_empty() || clean.ends_with(".onion") || !clean.contains('.') {
                    return Err(error::GhostError::Config(format!("domínio inválido: '{domain}'")));
                }
                if !cfg.firewall.bypass_domains.iter().any(|d| d.eq_ignore_ascii_case(&clean)) {
                    cfg.firewall.bypass_domains.push(clean.clone());
                    cfg.validate()?;
                    cfg.save()?;
                    if daemon::is_root() {
                        let _ = cfg.sync_system_config(cfg.firewall.allow_lan);
                        println!("[+] '{clean}' (e subdomínios) adicionado ao auto-bypass por domínio ✓");
                        println!("[i] entra em vigor automaticamente em até 5s no cache DNS + nftables (@bypass_v4)");
                    } else {
                        println!("[+] '{clean}' salvo em config.toml (para aplicar no serviço agora: sudo ghost split-tunnel domain-add {clean})");
                    }
                } else {
                    println!("[i] '{clean}' já está na lista de auto-bypass por domínio");
                }
                Ok(())
            }
            cli::SplitTunnelAction::DomainRemove { domain } => {
                let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
                cfg.firewall.bypass_domains.retain(|d| !d.eq_ignore_ascii_case(&clean));
                cfg.save()?;
                if daemon::is_root() {
                    let _ = cfg.sync_system_config(cfg.firewall.allow_lan);
                }
                println!("[+] '{clean}' removido do auto-bypass por domínio (IPs expiram do @bypass_v4 em até 30m ou no restart)");
                Ok(())
            }
        },
        Command::Lockdown { action } => match action {
            SwitchAction::On => {
                cfg.firewall.lockdown_mode = true;
                cfg.save()?;
                if daemon::is_root() {
                    firewall::panic_lockdown_on()?;
                    println!("[+] lockdown-mode ATIVO (rede bloqueada até `sudo ghost on` ou `sudo ghost lockdown off`)");
                } else {
                    println!("[+] firewall.lockdown_mode = true salvo em config.toml (para travar a rede agora: sudo ghost lockdown on)");
                }
                Ok(())
            }
            SwitchAction::Off => {
                cfg.firewall.lockdown_mode = false;
                cfg.save()?;
                if daemon::is_root() {
                    firewall::panic_lockdown_off()?;
                    println!("[+] lockdown-mode DESATIVADO (rede liberada)");
                } else {
                    println!("[+] firewall.lockdown_mode = false salvo em config.toml (para destravar a rede: sudo ghost lockdown off)");
                }
                Ok(())
            }
            SwitchAction::Status => {
                let fw = firewall::state();
                println!(
                    "lockdown_mode (config): {} · firewall lockdown: {}",
                    if cfg.firewall.lockdown_mode { "ON" } else { "OFF" },
                    if !fw.known { "desconhecido (use sudo)" } else if fw.panic { "ATIVO" } else { "inativo" }
                );
                Ok(())
            }
        },
        Command::Settings { action } => match action {
            cli::SettingsAction::Export { path } => {
                let toml_str = toml::to_string_pretty(cfg)
                    .map_err(|e| error::GhostError::Config(e.to_string()))?;
                std::fs::write(path, toml_str).map_err(error::GhostError::Io)?;
                println!("[+] configurações exportadas para {path}");
                Ok(())
            }
            cli::SettingsAction::Import { path } => {
                let raw = std::fs::read_to_string(path).map_err(error::GhostError::Io)?;
                let parsed: Config = toml::from_str(&raw)
                    .map_err(|e| error::GhostError::Config(format!("arquivo inválido: {e}")))?;
                parsed.validate()?;
                *cfg = parsed;
                let dst = cfg.save()?;
                println!("[+] configurações importadas e validadas em {}", dst.display());
                Ok(())
            }
        },
        Command::Harden { action } => match action {
            cli::HardenAction::Apply => harden::apply(),
            cli::HardenAction::Status => {
                print!("{}", harden::status());
                Ok(())
            }
            cli::HardenAction::Restore => harden::restore(),
        },
        Command::Scrub { file, out, in_place } => {
            let rep = scrub::scrub_file(
                std::path::Path::new(file),
                out.as_deref().map(std::path::Path::new),
                *in_place,
            )?;
            println!(
                "[+] {} limpo → {} ({} B → {} B · {} item(ns) removido(s))",
                rep.format,
                rep.output_path.display(),
                rep.original_bytes,
                rep.cleaned_bytes,
                rep.removed_items.len()
            );
            for item in &rep.removed_items {
                println!("    - {item}");
            }
            Ok(())
        }
        Command::Share { target, public, pow } => share::run(cfg, target, *public, *pow),
        Command::Mode { profile } => cmd_mode(cfg, profile),
        Command::Firefox { persona, clean_exit, exit_proxy, chaff, ublock, args } => {
            let ep = exit_proxy.as_deref().map(chain::Proxy::parse).transpose()?;
            let code = sandbox::run(
                cfg,
                sandbox::RunOpts {
                    persona: persona.clone(),
                    no_gui: args.iter().any(|a| a == "--headless"),
                    tls_only: true,
                    browser: Some(sandbox::BrowserKind::Firefox),
                    ublock: *ublock,
                    rotate: None,
                    hostname: None,
                    keep_home: env_flag_enabled("GHOST_SANDBOX_KEEP_HOME"),
                    clean_exit: *clean_exit,
                    exit_proxy: ep,
                    chaff: *chaff,
                    cmd: args.clone(),
                },
            )?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        Command::Browser { kind, persona, clean_exit, exit_proxy, chaff, ublock, args } => {
            let bk = sandbox::BrowserKind::parse(kind)?;
            let ep = exit_proxy.as_deref().map(chain::Proxy::parse).transpose()?;
            let code = sandbox::run(
                cfg,
                sandbox::RunOpts {
                    persona: persona.clone(),
                    no_gui: args.iter().any(|a| a == "--headless"),
                    tls_only: true,
                    browser: Some(bk),
                    ublock: *ublock,
                    rotate: None,
                    hostname: None,
                    keep_home: env_flag_enabled("GHOST_SANDBOX_KEEP_HOME"),
                    clean_exit: *clean_exit,
                    exit_proxy: ep,
                    chaff: *chaff,
                    cmd: args.clone(),
                },
            )?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        Command::Run {
            persona,
            rotate,
            hostname,
            keep_home,
            no_gui,
            allow_plain,
            clean_exit,
            exit_proxy,
            chaff,
            cmd,
        } => {
            let ep = exit_proxy.as_deref().map(chain::Proxy::parse).transpose()?;
            let code = sandbox::run(
                cfg,
                sandbox::RunOpts {
                    persona: persona.clone(),
                    no_gui: *no_gui,
                    browser: None,
                    ublock: false,
                    tls_only: !*allow_plain,
                    rotate: *rotate,
                    hostname: hostname.clone(),
                    keep_home: *keep_home,
                    clean_exit: *clean_exit,
                    exit_proxy: ep,
                    chaff: *chaff,
                    cmd: cmd.clone(),
                },
            )?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        Command::Persona { action } => {
            use cli::PersonaAction as A;
            let c = match action {
                A::Create { name } => persona::PersonaCmd::Create { name: name.clone() },
                A::List => persona::PersonaCmd::List,
                A::Remove { name } => persona::PersonaCmd::Remove { name: name.clone() },
                A::Start { name } => persona::PersonaCmd::Start { name: name.clone() },
                A::Stop { name } => persona::PersonaCmd::Stop { name: name.clone() },
            };
            persona::handle(cfg, c)
        }
    }
}

/// `ghost on`: um comando pra ficar pronto. Com sudo: tor como debian-tor,
/// kill switch forte + watchdog armado (+ transparente opcional). Sem sudo:
/// tor do usuário e o aviso do que falta root.
fn cmd_on(cfg: &Config, transparent: bool, no_killswitch: bool, allow_lan: bool, chaff: bool) -> Result<()> {
    let profile = default_profile(cfg)?;
    println!("[*] ghost on · modo {}", if profile.privileged { "privilegiado (sudo)" } else { "usuário" });

    if profile.privileged {
        let _ = firewall::panic_lockdown_off();
        let user_profile = Profile::default_user(cfg)?;
        if daemon::is_running(&user_profile) {
            println!("[i] encerrando instância de usuário (portas compartilhadas)...");
            daemon::stop(cfg, &user_profile)?;
        }
    }

    if daemon::is_running(&profile) {
        println!("[+] tor já está rodando");
    } else {
        daemon::start(cfg, &profile)?; // start espera a porta TCP liberar
        println!("[+] tor pronto · bootstrap 100%");
    }
    println!("    bridges: {}", if bridges::enabled(cfg) { "LIGADAS" } else { "desligadas (tor direto)" });

    let mut transparent_active = transparent;
    let mut exit = String::new();
    if profile.privileged {
        if config::sudo_user().is_some() {
            let _ = cfg.sync_system_config(allow_lan);
        }
        let uid = firewall::target_uid(true)?;
        if let Some(ext_vpn) = firewall::detect_conflicting_vpn() {
            println!(
                "[i] VPN externa detectada: {ext_vpn} (o Tor já está saindo por dentro dela: VPN → Tor)"
            );
        }
        // Sobe o relay privilegiado ANTES do firewall para que o cache DNS local
        // (127.0.0.1:dns_port+1 → Tor DNSPort) já esteja escutando p/ o NAT transparente.
        if let Err(e) = sandbox::ensure_priv_relay(cfg) {
            println!("[!] relay pro usuário: {e}");
        }
        let effective_dns_port = if transparent {
            if let Some(cport) = dns_filter::cache_port(cfg.tor.dns_port) {
                if dns_filter::probe_cache_port(cport) {
                    let rules = dns_filter::DnsFilter::from_config(&cfg.dns).rule_count();
                    println!(
                        "[+] cache DNS local + blocker ATIVO (127.0.0.1:{cport} → Tor {} · {rules} regras · AAAA/LAN instantâneo)",
                        cfg.tor.dns_port
                    );
                    cport
                } else {
                    cfg.tor.dns_port
                }
            } else {
                cfg.tor.dns_port
            }
        } else {
            cfg.tor.dns_port
        };
        let use_nft = firewall::use_nftables(cfg);
        if use_nft && (!no_killswitch || transparent) {
            let tr = transparent.then_some((cfg.tor.trans_port, effective_dns_port));
            firewall::nft_tor_on(uid, allow_lan, tr)?;
            if !no_killswitch {
                watchdog::arm(true)?;
            }
            println!(
                "[+] firewall nftables ATIVO (table inet ghost · uid {uid} · LAN {} · transparente {})",
                if allow_lan { "liberada" } else { "bloqueada" },
                if transparent { "ON" } else { "OFF" }
            );
        } else {
            if !no_killswitch {
                firewall::killswitch_on(uid, allow_lan)?;
                watchdog::arm(true)?;
                println!(
                    "[+] kill switch ATIVO (só uid {uid} fala · FORWARD bloqueado · LAN {}) · watchdog ARMADO",
                    if allow_lan { "liberada" } else { "bloqueada" }
                );
            }
            if transparent {
                firewall::transparent_on(uid, cfg.tor.trans_port, effective_dns_port)?;
            }
        }
        if transparent {
            // Auto-teste fim-a-fim: garante que DNS + TCP transparentes estão passando de verdade
            // e já reaproveita o Exit IP retornado (evita 2ª requisição HTTPS na subida).
            if let Some(verified_ip) = firewall::verify_transparent_connectivity() {
                if !verified_ip.is_empty() {
                    exit = verified_ip;
                }
                if !cfg.firewall.bypass_apps.is_empty() {
                    let n = bypass::sync_bypass_apps(&cfg.firewall.bypass_apps);
                    if n > 0 {
                        println!("[+] auto-bypass: {n} processo(s) ({}) fora do Tor", cfg.firewall.bypass_apps.join(", "));
                    }
                }
                println!("[+] proxy transparente ATIVO e VALIDADO ✓ — TODO o sistema sai pelo túnel");
            } else {
                transparent_active = false;
                let _ = firewall::transparent_off();
                let _ = firewall::killswitch_off();
                let _ = watchdog::arm(false);
                println!("[!] AUTO-PROTEÇÃO: o redirecionamento transparente foi bloqueado por outro firewall ativo");
                if let Some(ext_vpn) = firewall::detect_conflicting_vpn() {
                    println!("    Causa provável: firewall nftables do {ext_vpn} bloqueia REDIRECT para 127.0.0.1.");
                    println!("    → Regras iptables revertidas automaticamente para NÃO cortar sua internet!");
                    println!("    → Seu Tor dedicado continua ATIVO por cima do {ext_vpn} (VPN → Tor):");
                    println!("        ghost firefox --clean-exit   ·   ghost run -- <app>");
                    println!("    → Se quiser o ghost sozinho no sistema todo: desconecte o {ext_vpn} e rode `sudo ghost on --allow-lan`.");
                } else {
                    println!("    → Regras revertidas automaticamente para preservar sua internet. O Tor dedicado segue ativo para `ghost firefox` / `ghost run`.");
                }
            }
        } else {
            println!("[!] SEM transparente: só o tor passa; seus apps comuns ficam SEM internet.");
            println!("    Use `ghost run -- <app>` pra apps isolados, ou `sudo ghost on` (com transparente).");
        }
        // Sobe automaticamente o watchdog em background (auto-cura + time-sync + DAITA chaff)
        let keep_tor_only = !transparent_active;
        if (!no_killswitch || chaff || keep_tor_only)
            && !watchdog::is_running()
            && std::env::var_os("INVOCATION_ID").is_none()
        {
            let _ = watchdog::detach(cfg, 5, keep_tor_only, chaff);
        }
    }
    if !profile.privileged {
        // Modo usuário: também mantém watchdog leve (--keep-tor) sempre ativo em background!
        if !watchdog::is_running() && std::env::var_os("INVOCATION_ID").is_none() {
            let _ = watchdog::detach(cfg, 10, true, chaff);
        }
        println!("[i] kill switch / máquina toda exigem root → sudo ghost on --allow-lan");
        println!();
        println!("  ┌─ MODO USUÁRIO ───────────────────────────────────────────────────────┐");
        println!("  │ O túnel está pronto, mas o NAVEGADOR e os apps comuns do sistema    │");
        println!("  │ continuam saindo pelo SEU IP (é o que o meuip.com.br vai mostrar).   │");
        println!("  │                                                                     │");
        println!("  │ App isolado no túnel:    ghost run -- firefox                      │");
        println!("  │ MÁQUINA INTEIRA pelo túnel:  sudo ghost on                           │");
        println!("  └─────────────────────────────────────────────────────────────────────┘");
    }

    if exit.is_empty() {
        match net::exit_ip_via_unix(&profile.socks_sock()) {
            Ok(v) => {
                exit = v;
                println!("[+] exit IP do túnel: {exit}");
            }
            Err(e) => println!("[!] exit IP indisponível: {e}"),
        }
    } else {
        println!("[+] exit IP do túnel: {exit}");
    }
    if profile.privileged {
        let fw_backend = if firewall::use_nftables(cfg) { "nftables" } else { "iptables" };
        firewall::save_public_status(
            fw_backend,
            allow_lan,
            if exit.is_empty() { None } else { Some(exit.as_str()) },
        );
    }
    if profile.privileged && transparent_active {
        if !exit.is_empty() {
            println!("[i] confira no navegador: meuip.com.br deve mostrar {exit} · pra desfazer: sudo ghost off");
        } else {
            println!("[i] proxy transparente ativo · pra desfazer: sudo ghost off");
        }
    } else if profile.privileged && !transparent && !no_killswitch {
        println!("[i] apps comuns bloqueados por design (kill switch sem transparente) · `sudo ghost off` restaura");
    }
    println!("[→] app isolado: ghost run -- <comando>");
    Ok(())
}

/// `ghost off`: remove regras (root), desarma o watchdog, encerra o tor default.
fn cmd_off(cfg: &Config) -> Result<()> {
    let is_root = daemon::is_root();
    if is_root {
        let _ = firewall::panic_lockdown_off();
        let _ = firewall::transparent_off();
        let _ = firewall::killswitch_off();
        if vpn::load_state().is_some() {
            let _ = vpn::down();
        } else {
            let _ = firewall::vpn_killswitch_off();
        }
        let _ = watchdog::arm(false);
        let _ = watchdog::stop();
        println!("[+] regras removidas · watchdog encerrado");
    } else {
        let _ = watchdog::stop();
        println!("[i] regras de sistema e tor privilegiado precisam de root: sudo ghost off");
    }
    stop_any_running(cfg)?;
    if is_root {
        println!("[+] tráfego normal restaurado");
    } else {
        println!("[+] instância de usuário encerrada (se havia firewall/tor privilegiado ativo, rode `sudo ghost off`)");
    }
    Ok(())
}

enum Switch {
    Kill,
    Trans,
}

fn cmd_start(cfg: &Config, system: bool, transparent: bool, killswitch: bool, allow_lan: bool) -> Result<()> {
    if system {
        println!("[*] modo system: usando a instância do sistema (9050/9051)");
        println!("    autenticação: cookie do sistema (precisa estar no grupo debian-tor) ou senha na config");
        let mut cc = connect_system_control(cfg)?;
        let (p, s) = cc.bootstrap()?;
        println!("[+] tor do sistema: bootstrap {p}% ({s})");
        return Ok(());
    }

    if (transparent || killswitch) && !daemon::is_root() {
        let mut flags = Vec::new();
        if transparent {
            flags.push("--transparent");
        }
        if killswitch {
            flags.push("--killswitch");
        }
        return Err(error::GhostError::Privilege(format!("start {}", flags.join(" "))));
    }

    let profile = default_profile(cfg)?;
    let mode = if profile.privileged { Mode::Privileged } else { Mode::User };
    // com sudo, a instância de usuário segura as portas: encerra antes
    if profile.privileged {
        let user_profile = Profile::default_user(cfg)?;
        if daemon::is_running(&user_profile) {
            println!("[i] encerrando instância de usuário (portas compartilhadas)...");
            daemon::stop(cfg, &user_profile)?;
        }
    }
    if daemon::is_running(&profile) {
        // idempotente: já rodando NÃO é erro
        println!("[+] tor já está rodando ({mode:?})");
    } else {
        println!("[*] subindo tor dedicado (modo {mode:?})...");
        daemon::start(cfg, &profile)?;
        println!(
            "[+] tor pronto: socks unix {} · tcp {}",
            profile.socks_sock().display(),
            profile.socks_port.map(|p| p.to_string()).unwrap_or_else(|| "-".into())
        );
    }
    if profile.privileged {
        sandbox::ensure_priv_relay(cfg)?;
    }
    if !profile.privileged {
        println!();
        println!("  ┌─ MODO USUÁRIO: só o túnel está pronto. Navegador/apps comuns ainda    ┐");
        println!("  │ usam seu IP. Máquina toda: sudo ghost on · app isolado: ghost run --  │");
        println!("  │ <comando>                                                                │");
        println!("  └──────────────────────────────────────────────────────────────────┘");
    } else {
        println!("[i] sandbox fail-closed: ghost run -- <comando>");
    }

    if transparent || killswitch {
        let uid = firewall::target_uid(profile.privileged)?;
        if transparent {
            firewall::transparent_on(uid, cfg.tor.trans_port, cfg.tor.dns_port)?;
            println!("[+] proxy transparente ATIVO (tcp→{}, dns→{})", cfg.tor.trans_port, cfg.tor.dns_port);
        }
        if killswitch {
            firewall::killswitch_on(uid, allow_lan)?;
            watchdog::arm(true)?;
            println!("[+] kill switch ATIVO (só uid {uid} fala com a internet · LAN {}) · watchdog ARMADO", if allow_lan { "liberada" } else { "bloqueada" });
            println!("    sudo ghost watchdog --detach   # mantém rearmando se as regras sumirem");
        }
    } else if !profile.privileged {
        println!("[i] dicas de endurecimento (exigem sudo):");
        println!("      sudo ghost killswitch on      # bloqueia tudo que não é tor");
        println!("      sudo ghost transparent on     # força todo TCP/DNS pelo túnel");
    }
    Ok(())
}

fn cmd_stop(cfg: &Config, all: bool) -> Result<()> {
    if all && daemon::is_root() {
        let _ = firewall::transparent_off();
        let _ = firewall::killswitch_off();
        let _ = watchdog::arm(false);
        println!("[+] regras iptables removidas · watchdog desarmado");
    } else if all {
        println!("[i] para remover regras de sistema: sudo ghost stop --all");
    }
    // root: para as duas instâncias (privilegiada e a do usuário, se alguma
    // estiver rodando); usuário: só a sua.
    stop_any_running(cfg)
}

/// Encerra toda instância "default" acessível que esteja rodando.
pub fn stop_any_running(cfg: &Config) -> Result<()> {
    let root = daemon::is_root();
    if root {
        let _ = sandbox::stop_priv_relay();
    }
    let mut stopped = 0;
    for p in [Profile::default_privileged(cfg), Profile::default_user(cfg)] {
        let Ok(p) = p else { continue };
        if (root || !p.privileged) && daemon::is_running(&p) {
            match daemon::stop(cfg, &p) {
                Ok(()) => {
                    stopped += 1;
                    println!("[+] tor dedicado encerrado ({})", p.name);
                }
                Err(e) => println!("[!] {}: {e}", p.name),
            }
        }
    }
    if stopped == 0 {
        println!("[i] nenhuma instância default rodando");
    }
    Ok(())
}

fn cmd_status(cfg: &Config) -> Result<()> {
    let profile = default_profile(cfg)?;
    let running = daemon::is_running(&profile);
    println!("tor dedicado: {}", if running { "rodando" } else { "parado" });
    if !running && cfg.tor.socks_port != 0 && std::net::TcpStream::connect(("127.0.0.1", cfg.tor.socks_port)).is_ok() {
        println!("  (socks TCP {} escutando — instância do outro modo; use sudo p/ detalhes)", cfg.tor.socks_port);
    }

    if running {
        if let Ok(mut cc) = connect_control(cfg) {
            let ver = cc.version().unwrap_or_else(|_| "?".into());
            let (p, s) = cc.bootstrap().unwrap_or((0, "?".into()));
            let circuits = cc.built_circuits().unwrap_or(0);
            println!("  versão:    {ver}");
            println!("  bootstrap: {p}% ({s})");
            println!("  circuits:  {circuits} prontos");
            if let Some(st) = daemon::load_state(&profile) {
                println!("  modo:      {:?}", st.mode);
                println!("  pid:       {}", st.pid);
            }
            println!("  socks:     unix {}", profile.socks_sock().display());
        } else {
            println!("  (control sem auth para este usuário — detalhes com sudo)");
        }
    }

    let fw = firewall::state();
    if fw.known {
        println!("kill switch: {}", if fw.killswitch { "ATIVO" } else if fw.ks4 || fw.ks6 { "PARCIAL ⚠" } else { "inativo" });
        println!("transparente: {}", if fw.transparent { "ATIVO" } else if fw.nat || fw.t6 { "PARCIAL ⚠" } else { "inativo" });
        if fw.panic {
            println!("lockdown:    ATIVO (panic/early-boot)");
        }
        if fw.vpn || vpn::load_state().is_some() {
            println!("vpn wg:      {}", if fw.vpn { "ATIVA + kill switch" } else { "configurada (kill switch inativo ⚠)" });
        }
    } else if let Some(ps) = firewall::load_public_status() {
        let lan = if ps.allow_lan { "LAN liberada" } else { "LAN bloqueada" };
        println!(
            "kill switch: {} (serviço · backend {})",
            if ps.killswitch { "ATIVO" } else { "inativo" },
            ps.backend
        );
        println!(
            "transparente: {} ({lan})",
            if ps.transparent { "ATIVO" } else { "inativo" }
        );
        if ps.panic {
            println!("lockdown:    ATIVO (panic/early-boot)");
        }
        if ps.vpn {
            println!("vpn wg:      ATIVA + kill switch");
        }
        if let Some(ip) = ps.exit_ip {
            println!("exit IP:     {ip}");
        }
    } else {
        println!("kill switch: desconhecido (use sudo)");
        println!("transparente: desconhecido (use sudo)");
    }
    let personas = Profile::list_personas();
    if !personas.is_empty() {
        println!("personas:    {}", personas.join(", "));
    }
    Ok(())
}

fn require_socks_url(cfg: &Config) -> Result<String> {
    if cfg.tor.socks_port == 0 {
        return Err(error::GhostError::Config(
            "tor.socks_port está 0 (TCP SOCKS desativado); defina uma porta > 0 para este comando".into(),
        ));
    }
    Ok(format!("socks5h://127.0.0.1:{}", cfg.tor.socks_port))
}

fn is_blocked_response(status: u16, body: &str) -> bool {
    if matches!(status, 403 | 429 | 503) {
        return true;
    }
    let low = body.to_ascii_lowercase();
    low.contains("sorry, you have been blocked")
        || low.contains("attention required! | cloudflare")
        || low.contains("cf-error-details")
        || low.contains("just a moment...")
        || low.contains("enable javascript and cookies to continue")
}

fn probe_url_via_tor(socks_url: &str, url: &str) -> std::result::Result<(u16, bool), String> {
    let proxy = reqwest::Proxy::all(socks_url).map_err(|e| e.to_string())?;
    let client = reqwest::blocking::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(12))
        .user_agent("Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0")
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client.get(url).send().map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let body = resp.text().unwrap_or_default();
    let snippet = if body.len() > 8192 { &body[..8192] } else { &body };
    Ok((status, is_blocked_response(status, snippet)))
}

fn cmd_nym(cfg: &Config, count: u32, interval: u64, show_ip: bool, unblock: Option<&str>) -> Result<()> {
    let mut cc = connect_control(cfg)?;
    if let Some(target_url) = unblock {
        let socks_url = require_socks_url(cfg)?;
        let max_tries = if count <= 1 { 6 } else { count };
        let wait_secs = interval.max(10);
        println!("[*] buscando exit node limpo para {target_url} (até {max_tries} tentativas)...");

        for attempt in 1..=max_tries {
            if attempt > 1 {
                println!("[*] aguardando {wait_secs}s (rate-limit NEWNYM do Tor) e trocando circuito...");
                thread::sleep(Duration::from_secs(wait_secs));
                cc.signal("NEWNYM")?;
                cc.signal("CLEARDNSCACHE")?;
                thread::sleep(Duration::from_secs(3));
            }
            let ip = net::exit_ip_via_tor(&socks_url)
                .map(|(ip, _)| ip)
                .unwrap_or_else(|_| "?".into());
            match probe_url_via_tor(&socks_url, target_url) {
                Ok((status, false)) => {
                    println!("[+] [{attempt}/{max_tries}] exit {ip} LIBERADO para {target_url} (HTTP {status}) ✓");
                    if daemon::is_root() && ip != "?" {
                        firewall::sync_public_status_auto(Some(&ip));
                    }
                    return Ok(());
                }
                Ok((status, true)) => {
                    println!("[!] [{attempt}/{max_tries}] exit {ip} bloqueado (HTTP {status} / Cloudflare)");
                }
                Err(e) => {
                    println!("[!] [{attempt}/{max_tries}] exit {ip} falhou ao testar ({e})");
                }
            }
        }
        println!("[!] nenhum exit Tor livre após {max_tries} tentativas — esse site provavelmente bloqueia toda a lista de exits do Tor.");
        println!("[→] use saída limpa sobre Tor:  ghost firefox --clean-exit {target_url}");
        println!("[→] ou bypass pontual:          sudo ghost bypass -- firefox {target_url}");
        return Ok(());
    }

    let socks = if show_ip { Some(require_socks_url(cfg)?) } else { None };
    for i in 1..=count {
        if i > 1 {
            thread::sleep(Duration::from_secs(interval));
        }
        cc.signal("NEWNYM")?;
        cc.signal("CLEARDNSCACHE")?;
        let mut line = format!("[{i}/{count}] identidade renovada (NEWNYM + dns cache limpo)");
        if let Some(ref socks_url) = socks {
            // pequena espera para circuits novos ficarem prontos
            thread::sleep(Duration::from_secs(3));
            match net::exit_ip_via_tor(socks_url) {
                Ok((ip, tor)) => {
                    if daemon::is_root() {
                        firewall::sync_public_status_auto(Some(&ip));
                    }
                    line.push_str(&format!(" → exit {ip} (tor={tor})"));
                }
                Err(e) => line.push_str(&format!(" → ip indisponível ({e})")),
            }
        }
        println!("{line}");
    }
    Ok(())
}

fn cmd_ip(cfg: &Config) -> Result<()> {
    let socks = require_socks_url(cfg)?;
    let direct = net::direct_ip().ok();
    let (exit, is_tor) = net::exit_ip_via_tor(&socks)?;
    println!("IP direto : {}", direct.as_deref().unwrap_or("n/d"));
    println!("IP saída  : {exit}  (tor válido: {is_tor})");
    if is_tor && direct.as_deref() != Some(exit.as_str()) {
        println!("veredito  : anônimo ✓ (IP real não aparece na saída)");
    } else {
        println!("veredito  : ATENÇÃO — tráfego não está saindo pelo tor!");
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_leak(cfg: &Config, dns_only: bool, ip_only: bool) -> Result<()> {
    let (dns_only, ip_only) = (dns_only && !ip_only, ip_only && !dns_only);
    if !dns_only && !ip_only {
        let socks = require_socks_url(cfg)?;
        let report = net::audit(&socks);
        print!("{}", net::format_report(&report));
        let dns_leaked = report.resolvers.iter().any(|(_, r)| matches!(r, net::DnsProbeResult::Leaked(_)));
        let ip_bad = !report.is_tor || report.exit.is_none() || (report.direct.is_some() && report.direct == report.exit);
        if dns_leaked || ip_bad {
            std::process::exit(1);
        }
        return Ok(());
    }
    if ip_only {
        let socks = require_socks_url(cfg)?;
        let report = net::audit(&socks);
        let r = net::IdentityReport {
            direct: report.direct.clone(),
            exit: report.exit.clone(),
            is_tor: report.is_tor,
            resolvers: vec![],
        };
        print!("{}", net::format_report(&r));
        let ip_bad = !r.is_tor || r.exit.is_none() || (r.direct.is_some() && r.direct == r.exit);
        if ip_bad {
            std::process::exit(1);
        }
        return Ok(());
    }
    // dns_only
    let mut leaked = false;
    for r in net::system_resolvers() {
        match net::dns_leak_probe(&r) {
            net::DnsProbeResult::Leaked(ip) => {
                leaked = true;
                println!("{r}: vazaria via '{ip}' ⚠");
            }
            net::DnsProbeResult::Blocked => println!("{r}: sem resposta (bloqueado/ok) ✓"),
            net::DnsProbeResult::Error(e) => {
                leaked = true;
                println!("{r}: erro na sonda ({e}) — resultado inconclusivo ⚠");
            }
        }
    }
    if leaked {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_chain(cfg: &Config, entries: &[String], mode: &str, tor_first: bool, chain_len: usize, out: Option<&str>) -> Result<()> {
    let mode = match mode.to_lowercase().as_str() {
        "strict" => chain::ChainMode::Strict,
        "dynamic" => chain::ChainMode::Dynamic,
        "random" => chain::ChainMode::Random,
        "round-robin" | "roundrobin" => chain::ChainMode::RoundRobin,
        other => return Err(error::GhostError::Config(format!("modo de chain inválido: {other} (strict|dynamic|random|round-robin)"))),
    };
    let mut proxies = Vec::new();
    for e in entries {
        proxies.push(chain::Proxy::parse(e)?);
    }
    let opts = chain::ChainOpts { tor_first, mode, chain_len };
    let path = chain::generate(cfg, &proxies, &opts, out.map(std::path::PathBuf::from))?;
    println!("[+] proxychains.conf gerado: {}", path.display());
    println!("[i] uso: proxychains4 -f {} <comando>", path.display());
    println!(
        "    {} proxy(ies) · tor {} · modo {}",
        proxies.len(),
        if tor_first { "primeiro" } else { "por último (exit)" },
        mode_keyword(mode)
    );
    if tor_first {
        println!("    ordem: tor → proxy → alvo  (o proxy só enxerga o exit do tor)");
    }
    Ok(())
}

fn cmd_bridges(cfg: &mut Config, action: &cli::BridgeAction) -> Result<()> {
    use cli::BridgeAction as B;
    match action {
        B::Enable { snowflake, lines } => bridges::install(cfg, lines, *snowflake),
        B::Disable => bridges::disable(cfg),
        B::Status => {
            print!("{}", bridges::status(cfg)?);
            println!("armed (watchdog): {}", if watchdog::is_armed() { "sim" } else { "não" });
            Ok(())
        }
        B::Howto => {
            println!("{}", bridges::howto());
            Ok(())
        }
    }
}

fn cmd_service(
    cfg: &Config,
    system: bool,
    allow_lan: bool,
    chaff: bool,
    vpn_conf: Option<&str>,
    action: &cli::ServiceAction,
) -> Result<()> {
    use cli::ServiceAction as S;
    match action {
        S::Install => service::install(cfg, system, allow_lan, chaff, vpn_conf),
        S::Remove => service::remove(system),
        S::Status => {
            print!("{}", service::status(system)?);
            Ok(())
        }
    }
}

fn cmd_timesync(cfg: &Config, apply: bool) -> Result<()> {
    println!("[*] consultando 5 fontes HTTPS independentes via Tor (consenso mediana)...");
    let rep = timesync::sync(cfg, apply)?;
    for (src, ts) in &rep.samples {
        println!("    {src:<32} → {ts}");
    }
    println!(
        "[+] mediana UTC: {} · relógio local: {} · desvio: {:+}s",
        rep.median_unix, rep.local_unix, rep.skew_secs
    );
    if rep.applied {
        println!("[+] relógio do sistema ajustado via clock_settime ✓");
    } else if rep.skew_secs.abs() > 15 {
        println!("[!] desvio > 15s detectado — para corrigir: sudo ghost time-sync --apply");
    } else {
        println!("[+] relógio preciso ✓");
    }
    Ok(())
}

fn cmd_vpn(cfg: &Config, action: &cli::VpnAction) -> Result<()> {
    use cli::VpnAction as V;
    match action {
        V::Up { conf, allow_lan, exit, pq } => {
            let st = vpn::up_advanced(
                std::path::Path::new(conf),
                *allow_lan || cfg.firewall.allow_lan,
                exit.as_deref().map(std::path::Path::new),
                pq.as_deref().map(std::path::Path::new),
            )?;
            let extra = match (&st.exit_iface, st.rosenpass_pid) {
                (Some(ex), Some(pid)) => format!(" · multihop→{ex} · PQC Rosenpass PID {pid}"),
                (Some(ex), None) => format!(" · multihop→{ex}"),
                (None, Some(pid)) => format!(" · PQC Rosenpass PID {pid}"),
                (None, None) => String::new(),
            };
            println!(
                "[+] VPN {} '{}' ATIVA → {}:{}{extra} · kill switch VPN ATIVO (LAN {})",
                st.driver,
                st.iface,
                st.endpoint_ip,
                st.endpoint_port,
                if st.allow_lan { "liberada" } else { "bloqueada" }
            );
            println!("[i] todo o sistema agora sai pela VPN; para anonimato máximo (VPN → Tor), use `ghost run` ou `ghost firefox`");
            Ok(())
        }
        V::Down => vpn::down(),
        V::RotateKey { conf } => vpn::rotate_key(std::path::Path::new(conf)),
        V::Status => {
            print!("{}", vpn::status());
            Ok(())
        }
    }
}

/// Perfis rápidos OPSEC (`ghost mode daily | balanced | stealth`).
fn cmd_mode(cfg: &mut Config, profile: &str) -> Result<()> {
    match profile.trim().to_ascii_lowercase().as_str() {
        "daily" => {
            cfg.tor.conflux = true;
            cfg.tor.conflux_ux = "throughput".into();
            cfg.firewall.allow_lan = true;
            cfg.chaff.enabled = false;
            cfg.save()?;
            if daemon::is_root() {
                let _ = cmd_off(cfg);
            }
            println!("[+] modo DAILY aplicado:");
            println!("    • internet direta na máquina (velocidade máxima, zero 403)");
            println!("    • use `ghost browser firefox --clean-exit` ou `ghost run -- <app>` quando precisar de Tor");
            Ok(())
        }
        "balanced" => {
            cfg.tor.conflux = true;
            cfg.tor.conflux_ux = "throughput".into();
            cfg.tor.max_circuit_dirtiness = 600;
            cfg.firewall.allow_lan = true;
            cfg.chaff.enabled = false;
            cfg.save()?;
            if daemon::is_root() {
                cmd_on(cfg, true, false, true, false)?;
            } else {
                println!("[+] modo BALANCED salvo (Conflux ON, LAN ON, dirtiness=600s)");
                println!("[i] para ativar na máquina toda agora: sudo ghost mode balanced");
            }
            Ok(())
        }
        "stealth" => {
            cfg.tor.conflux = true;
            cfg.tor.conflux_ux = "minux".into();
            cfg.tor.max_circuit_dirtiness = 300;
            cfg.firewall.allow_lan = false;
            cfg.chaff.enabled = true;
            cfg.save()?;
            if daemon::is_root() {
                let _ = harden::apply();
                if let Some(iface) = mac::default_iface() {
                    if let Ok(info) = mac::rotate_keep_vendor(&iface) {
                        println!("[+] MAC rotacionado em {} → {}", info.iface, info.current);
                    }
                }
                cmd_on(cfg, true, false, false, true)?;
            } else {
                println!("[+] modo STEALTH salvo (Conflux minux, DAITA chaff ON, LAN OFF)");
                println!("[i] para aplicar kernel harden + MAC rotate + kill switch total: sudo ghost mode stealth");
            }
            Ok(())
        }
        other => Err(error::GhostError::Config(format!(
            "modo inválido: '{other}' (use: daily | balanced | stealth)"
        ))),
    }
}

fn mode_keyword(m: chain::ChainMode) -> &'static str {
    match m {
        chain::ChainMode::Strict => "strict",
        chain::ChainMode::Dynamic => "dynamic",
        chain::ChainMode::Random => "random",
        chain::ChainMode::RoundRobin => "round-robin",
    }
}

fn cmd_proxies(
    cfg: &Config,
    country: &[String],
    exclude: &[String],
    protocol: Option<&str>,
    limit: usize,
    workers: usize,
    timeout: u64,
    top: usize,
    no_validate: bool,
) -> Result<()> {
    let tor_up = daemon::is_running(&default_profile(cfg)?)
        || (cfg.tor.socks_port != 0
            && std::net::TcpStream::connect(("127.0.0.1", cfg.tor.socks_port)).is_ok());
    if !tor_up {
        return Err(error::GhostError::Tor("tor dedicado não está rodando — rode `ghost start`".into()));
    }
    let proto = match protocol.map(|p| p.to_lowercase()) {
        Some(p) if p == "socks5" => Some(chain::ProxyKind::Socks5),
        Some(p) if p == "socks4" => Some(chain::ProxyKind::Socks4),
        Some(p) if p == "http" => Some(chain::ProxyKind::Http),
        Some(other) => {
            return Err(error::GhostError::Config(format!("protocolo inválido: {other} (socks5|socks4|http)")))
        }
        None => None,
    };
    let filters = proxy::Filters {
        countries: country.to_vec(),
        exclude: exclude.to_vec(),
        protocol: proto,
        limit,
        workers,
        timeout: Duration::from_secs(timeout),
        ..Default::default()
    };

    println!("[*] baixando lista pública via tor (monosans/proxy-list)...");
    if no_validate {
        let cands = proxy::fetch_candidates(cfg, &filters)?;
        println!("[+] {} candidatos após filtros (sem validar)", cands.len());
        for (i, c) in cands.iter().take(40).enumerate() {
            println!(
                "{:>3}. {:<6} {:>21}  {}  {}",
                i + 1,
                c.proxy.kind.to_string(),
                format!("{}:{}", c.proxy.host, c.proxy.port),
                c.country.clone().unwrap_or_else(|| "--".into()),
                c.org.clone().unwrap_or_default()
            );
        }
        return Ok(());
    }

    println!("[*] validando na cadeia real tor → proxy → api.ipify.org ({} workers, timeout {}s)...", workers, timeout);
    let run = proxy::run(cfg, &filters)?;
    println!();
    println!("[i] exit do tor sozinho: {}   ·   IP direto: {}", run.tor_exit, run.direct.clone().unwrap_or_else(|| "n/d".into()));
    println!("[+] {}/{} proxies válidos (IP de saída mudou em relação ao tor):\n", run.validated.len(), run.tried);
    for (i, v) in run.validated.iter().take(40).enumerate() {
        println!(
            "{:>3}. {:>5} ms  {:<6} {:>21}  {:<3}  exit {:<15}  {}",
            i + 1,
            v.latency_ms,
            v.cand.proxy.kind.to_string(),
            format!("{}:{}", v.cand.proxy.host, v.cand.proxy.port),
            v.cand.country.clone().unwrap_or_else(|| "--".into()),
            v.exit_ip,
            v.cand.org.clone().unwrap_or_default()
        );
    }
    let outputs = proxy::write_outputs(cfg, &run, top)?;
    println!();
    println!("[+] lista validada:      {}", outputs.list.display());
    println!("[+] melhor chain:        {}  (tor + proxy mais rápido)", outputs.best_conf.display());
    println!("[+] confs por proxy:     {}  (top {})", outputs.per_proxy_dir.display(), top);
    println!("[i] uso: proxychains4 -f {} <comando>   ·   confira: proxychains4 -f <conf> curl ifconfig.me", outputs.best_conf.display());
    Ok(())
}

fn cmd_mac(iface: Option<&str>, action: &MacAction) -> Result<()> {
    let target = match iface {
        Some(i) => i.to_string(),
        None => mac::default_iface()
            .ok_or_else(|| error::GhostError::Other("nenhuma interface default encontrada; informe uma".into()))?,
    };
    let info = match action {
        MacAction::Show => mac::show(&target)?,
        MacAction::Rotate => mac::rotate(&target)?,
        MacAction::RotateVendor => mac::rotate_keep_vendor(&target)?,
        MacAction::Restore => mac::restore(&target)?,
    };
    println!(
        "iface: {} · atual: {} · permanente: {}",
        info.iface,
        info.current,
        info.permanent.as_deref().unwrap_or("n/d")
    );
    Ok(())
}

fn cmd_switch(cfg: &Config, action: &SwitchAction, which: Switch, allow_lan: bool) -> Result<()> {
    let profile = default_profile(cfg)?;
    let mode_priv = profile.privileged
        || daemon::load_state(&profile).map(|s| s.mode == Mode::Privileged).unwrap_or(false);
    match (which, action) {
        (Switch::Kill, SwitchAction::On) => {
            let uid = firewall::target_uid(mode_priv)?;
            firewall::killswitch_on(uid, allow_lan)?;
            watchdog::arm(true)?;
            println!(
                "[+] kill switch ATIVO (whitelist uid {uid}; IPv6 e FORWARD bloqueados; LAN {}) · watchdog ARMADO",
                if allow_lan { "liberada" } else { "bloqueada" }
            );
            println!("    sudo ghost watchdog --detach   # rearma sozinho se as regras sumirem");
        }
        (Switch::Kill, SwitchAction::Off) => {
            firewall::killswitch_off()?;
            watchdog::arm(false)?;
            println!("[+] kill switch desativado · watchdog desarmado");
        }
        (Switch::Trans, SwitchAction::On) => {
            let uid = firewall::target_uid(mode_priv)?;
            firewall::transparent_on(uid, cfg.tor.trans_port, cfg.tor.dns_port)?;
            println!("[+] proxy transparente ATIVO (tcp→{} dns→{})", cfg.tor.trans_port, cfg.tor.dns_port);
        }
        (Switch::Trans, SwitchAction::Off) => {
            firewall::transparent_off()?;
            println!("[+] proxy transparente desativado");
        }
        (_, SwitchAction::Status) => {
            let st = firewall::state();
            if st.known {
                println!(
                    "kill switch: {}   transparente: {}",
                    if st.killswitch { "ATIVO" } else if st.ks4 || st.ks6 { "PARCIAL ⚠" } else { "inativo" },
                    if st.transparent { "ATIVO" } else if st.nat || st.t6 { "PARCIAL ⚠" } else { "inativo" }
                );
                print!("{}", firewall::dump());
            } else {
                println!("kill switch: desconhecido (use sudo)   transparente: desconhecido (use sudo)");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_cloudflare_and_http_block_responses() {
        assert!(is_blocked_response(403, "Forbidden"));
        assert!(is_blocked_response(429, "Too Many Requests"));
        assert!(is_blocked_response(200, "<h1>Sorry, you have been blocked</h1>"));
        assert!(is_blocked_response(200, "<title>Attention Required! | Cloudflare</title>"));
        assert!(!is_blocked_response(200, "<html><title>Shodan Search Engine</title></html>"));
    }
}
