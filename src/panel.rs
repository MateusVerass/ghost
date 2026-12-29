//! Painel interativo (TUI ratatui) — ghost.
//!
//! Design: tema selecionável (dark | light | matrix | contrast | retro), header com
//! "pills" de estado, gauge de bootstrap, gráfico real de tráfego com eixos,
//! veredito de anonimato em destaque, log colorido, box de personas, overlay de
//! ajuda (`?`) e layout compacto (automático em terminal pequeno ou `--compact`).
//!
//! Jobs lentos (exit IP, leak test) rodam em threads e chegam por canal; a UI
//! nunca trava.

use std::collections::VecDeque;
use std::io::{stdout, Stdout};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use crossterm::cursor::Show;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::Marker;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Axis, Block, Borders, Chart, Clear, Dataset, Gauge, GraphType, List, ListItem, Padding, Paragraph, Sparkline, Wrap};
use ratatui::Terminal;

use crate::config::Config;
use crate::error::Result;
use crate::net;
use crate::tor::daemon::{self, Profile};

// ---------------------------------------------------------------- tema ---

/// Paleta do painel. `on_accent` é a cor do texto sobre acentos (pills/teclas).
#[derive(Clone)]
pub struct Theme {
    pub name: &'static str,
    pub bg: Color,
    pub surface: Color,
    pub border: Color,
    pub text: Color,
    pub dim: Color,
    pub accent: Color,
    pub ok: Color,
    pub warn: Color,
    pub err: Color,
    pub purple: Color,
    pub up: Color,
    pub on_accent: Color,
    /// Bordas ASCII (+ - |) em vez de traços unicode — visual de terminal antigo.
    pub ascii: bool,
}

const fn rgb(r: u8, g: u8, b: u8) -> Color {
    Color::Rgb(r, g, b)
}

/// Temas disponíveis (nome → paleta). Desconhecido cai em "dark".
pub fn theme_by_name(name: &str) -> Theme {
    match name.to_ascii_lowercase().as_str() {
        "light" => Theme {
            name: "light",
            bg: rgb(246, 247, 249),
            surface: rgb(236, 239, 244),
            border: rgb(190, 196, 206),
            text: rgb(28, 32, 40),
            dim: rgb(112, 120, 134),
            accent: rgb(3, 105, 161),
            ok: rgb(21, 128, 61),
            warn: rgb(200, 100, 6),
            err: rgb(200, 30, 30),
            purple: rgb(120, 50, 220),
            up: rgb(37, 80, 200),
            on_accent: Color::White,
            ascii: false,
        },
        "matrix" => Theme {
            name: "matrix",
            bg: Color::Black,
            surface: rgb(0, 22, 0),
            border: rgb(0, 110, 0),
            text: rgb(130, 255, 130),
            dim: rgb(0, 150, 0),
            accent: rgb(0, 255, 90),
            ok: rgb(0, 255, 0),
            warn: rgb(190, 255, 0),
            err: rgb(255, 90, 90),
            purple: rgb(120, 255, 200),
            up: rgb(0, 210, 130),
            on_accent: Color::Black,
            ascii: false,
        },
        "contrast" => Theme {
            name: "contrast",
            bg: Color::Black,
            surface: rgb(10, 10, 10),
            border: Color::White,
            text: Color::White,
            dim: rgb(175, 175, 175),
            accent: rgb(0, 255, 255),
            ok: rgb(0, 255, 0),
            warn: rgb(255, 255, 0),
            err: rgb(255, 60, 60),
            purple: rgb(255, 80, 255),
            up: rgb(0, 200, 255),
            on_accent: Color::Black,
            ascii: false,
        },
        "retro" => Theme {
            name: "retro",
            // monitor de fósforo âmbar: preto quente, âmbar pro texto, amarelo/laranja pros estados
            bg: rgb(10, 7, 3),
            surface: rgb(34, 22, 8),
            border: rgb(130, 85, 20),
            text: rgb(255, 176, 0),
            dim: rgb(150, 100, 25),
            accent: rgb(255, 205, 80),
            ok: rgb(255, 176, 0),
            warn: rgb(255, 230, 110),
            err: rgb(255, 95, 40),
            purple: rgb(235, 150, 90),
            up: rgb(205, 125, 20),
            on_accent: rgb(20, 12, 4),
            ascii: true,
        },
        _ => Theme {
            name: "dark",
            bg: rgb(13, 15, 20),
            surface: rgb(22, 26, 33),
            border: rgb(60, 68, 82),
            text: rgb(222, 226, 234),
            dim: rgb(128, 138, 155),
            accent: rgb(34, 211, 238),
            ok: rgb(74, 222, 128),
            warn: rgb(251, 191, 36),
            err: rgb(248, 113, 113),
            purple: rgb(167, 139, 250),
            up: rgb(96, 165, 250),
            on_accent: rgb(13, 15, 20),
            ascii: false,
        },
    }
}

impl Default for Theme {
    fn default() -> Self {
        theme_by_name("dark")
    }
}

const WINDOW: usize = 60; // amostras exibidas (≈60s a 1 amostra/s)
const TICK_MS: u64 = 1000;

type JobTx = Sender<JobResult>;

enum JobKind {
    Ips,
    Leak,
    TorAction,
    Nym,
    TimeSync,
}

struct JobResult {
    kind: JobKind,
    gen: u64,
    text: String,
    exit_ip: Option<String>,
    is_tor: Option<bool>,
    direct_ip: Option<String>,
    rtt_ms: Option<u64>,
    clock_skew: Option<i64>,
    dns: Vec<(String, Option<String>)>,
    nym_ok: bool,
}

#[derive(Default)]
struct Data {
    running: bool,
    version: String,
    progress: u8,
    summary: String,
    circuits: usize,
    circuit_path: String,
    mode_label: String,
    bridges: String,
    socks: String,
    // identidade
    direct_ip: Option<String>,
    exit_ip: Option<String>,
    exit_country: Option<String>,
    rtt_ms: Option<u64>,
    is_tor: bool,
    // dns
    dns: Vec<(String, Option<String>)>,
    // tráfego
    total_read: u64,
    total_written: u64,
    prev_traffic: Option<(u64, u64, Instant)>,
    rate_read: f64,
    rate_written: f64,
    hist: VecDeque<(f64, f64)>,
    tick: u64,
    // estado / escudos
    killswitch: bool,
    lockdown_on: bool,
    vpn_label: Option<String>,
    chaff_on: bool,
    dns_rules: usize,
    dns_cats: String,
    split_pids: usize,
    clock_skew: Option<i64>,
    fw_backend: String,
    sparkline_mode: bool,
    nym_count: u32,
    profile: Option<Profile>,
    profile_gen: u64,
    profiles: Vec<(String, bool)>,
    // ui
    theme: Theme,
    compact: bool,
    log: VecDeque<String>,
    busy: String,
    show_help: bool,
    started: Option<Instant>,
    last_refresh: Option<Instant>,
    ip_in_flight: bool,
    leak_in_flight: bool,
    tor_in_flight: bool,
}

impl Data {
    fn elapsed(&self) -> Duration {
        self.started.map(|s| s.elapsed()).unwrap_or_default()
    }

    fn log(&mut self, msg: impl Into<String>) {
        let stamp = self.elapsed().as_secs();
        self.log.push_back(format!("{stamp:03}s {msg}", msg = msg.into()));
        while self.log.len() > 500 {
            self.log.pop_front();
        }
    }

    fn rate_max(&self) -> f64 {
        self.hist.iter().map(|(d, u)| d.max(*u)).fold(0.0, f64::max)
    }

    fn profile_name(&self) -> String {
        self.profile.as_ref().map(|p| p.name.clone()).unwrap_or_default()
    }
}

// ------------------------------------------------------------- helpers ---

fn fmt_bytes(b: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut u = 0usize;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{b} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

fn fmt_rate(bps: f64) -> String {
    format!("{}/s", fmt_bytes(bps.max(0.0) as u64))
}

/// Formato curto pra eixos: "4.8M", "512K", "0".
fn fmt_rate_short(bps: f64) -> String {
    const UNITS: [&str; 4] = ["", "K", "M", "G"];
    let mut v = bps.max(0.0);
    let mut u = 0usize;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{}", v as u64)
    } else if v >= 10.0 {
        format!("{v:.0}{}", UNITS[u])
    } else {
        format!("{v:.1}{}", UNITS[u])
    }
}

/// Teto "redondo" para o eixo Y (1/2/5 × 10^n) — nunca zero.
fn nice_max(m: f64) -> f64 {
    let m = m.max(1.0);
    let exp = 10f64.powf(m.log10().floor());
    for k in [1.0, 2.0, 5.0, 10.0] {
        if k * exp >= m {
            return k * exp;
        }
    }
    m
}

fn pill(text: &str, fg: Color, bg: Color) -> Span<'static> {
    Span::styled(format!(" {text} "), Style::default().fg(fg).bg(bg).add_modifier(Modifier::BOLD))
}

fn base(t: &Theme) -> Style {
    Style::default().fg(t.text).bg(t.bg)
}

fn dim(t: &Theme) -> Style {
    Style::default().fg(t.dim).bg(t.bg)
}

fn txt(t: &Theme, fg: Color) -> Style {
    Style::default().fg(fg).bg(t.bg)
}

/// Quadro de um box: no tema retro desenha bordas ASCII (`+ - |`) na mão (o
/// ratatui 0.29 não tem BorderSet); nos outros usa Block unicode. Devolve a
/// área de conteúdo já com padding de 1 coluna, igual nos dois casos.
fn frame(f: &mut ratatui::Frame, area: Rect, t: &Theme, title: Line<'static>) -> Rect {
    if area.width < 6 || area.height < 3 {
        return area;
    }
    if !t.ascii {
        let b = block(t, title);
        let inner = inner_padded(b.inner(area));
        f.render_widget(b, area);
        return inner;
    }
    let bs = Style::default().fg(t.border).bg(t.bg);
    let inner_w = area.width.saturating_sub(2) as usize; // entre os '+'
    let max_title = inner_w.saturating_sub(4);
    let mut used = 0usize;
    let mut top = vec![Span::styled("+", bs), Span::styled("-- ", bs)];
    for s in title.spans {
        if used >= max_title {
            break;
        }
        let avail = max_title - used;
        let text: String = s.content.chars().take(avail).collect();
        used += text.chars().count();
        top.push(Span::styled(text, s.style.bg(t.bg)));
    }
    let dashes = inner_w.saturating_sub(4 + used);
    top.push(Span::styled(format!(" {}+", "-".repeat(dashes)), bs));
    f.render_widget(Paragraph::new(Line::from(top)).style(base(t)), Rect { x: area.x, y: area.y, width: area.width, height: 1 });
    f.render_widget(
        Paragraph::new(Line::from(Span::styled(format!("+{}+", "-".repeat(inner_w)), bs))).style(base(t)),
        Rect { x: area.x, y: area.y + area.height - 1, width: area.width, height: 1 },
    );
    let h = area.height - 2;
    let side = Line::from(Span::styled(format!("|{}|", " ".repeat(inner_w)), bs));
    f.render_widget(Paragraph::new(vec![side; h as usize]).style(base(t)), Rect { x: area.x, y: area.y + 1, width: area.width, height: h });
    inner_padded(Rect { x: area.x + 1, y: area.y + 1, width: area.width - 2, height: h })
}

/// Encolhe 1 coluna de cada lado (equivale ao Padding::horizontal(1) do Block).
fn inner_padded(r: Rect) -> Rect {
    Rect { x: r.x + 1, y: r.y, width: r.width.saturating_sub(2), height: r.height }
}

fn titled(t: &Theme, title: &str) -> Span<'static> {
    Span::styled(format!(" {title} "), Style::default().fg(t.dim).bg(t.bg).add_modifier(Modifier::BOLD))
}

/// Box unicode padrão (temas não-retro).
fn block<'a>(t: &Theme, title: impl Into<Line<'a>>) -> Block<'a> {
    Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(t.border).bg(t.bg))
        .style(base(t))
        .title(title)
        .padding(Padding::horizontal(1))
}

fn key(t: &Theme, k: &str) -> Span<'static> {
    Span::styled(format!(" {k} "), Style::default().fg(t.on_accent).bg(t.accent).add_modifier(Modifier::BOLD))
}


// --------------------------------------------------------------- setup ---

struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn new() -> Result<Self> {
        enable_raw_mode()?;
        if let Err(e) = execute!(stdout(), EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(e.into());
        }
        let terminal = match Terminal::new(CrosstermBackend::new(stdout())) {
            Ok(t) => t,
            Err(e) => {
                restore_terminal();
                return Err(crate::error::GhostError::Other(format!("terminal: {e}")));
            }
        };
        Ok(Self { terminal })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore_terminal();
    }
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(stdout(), LeaveAlternateScreen, Show);
}

// ----------------------------------------------------------- coleta ------

fn refresh_stats(cfg: &Config, d: &mut Data) {
    let pub_fw = if !daemon::is_root() {
        crate::firewall::load_public_status()
    } else {
        None
    };
    d.killswitch = crate::firewall::is_active()
        || pub_fw.as_ref().is_some_and(|ps| ps.killswitch || ps.transparent || ps.vpn || ps.panic);
    d.vpn_label = crate::vpn::load_state()
        .filter(|st| std::path::Path::new(&format!("/sys/class/net/{}", st.iface)).exists())
        .map(|st| st.iface);
    d.chaff_on = cfg.chaff.enabled;
    d.lockdown_on = cfg.firewall.lockdown_mode;
    d.dns_rules = crate::dns_filter::DnsFilter::from_config(&cfg.dns).rule_count();
    let mut cats = Vec::new();
    if cfg.dns.block_ads { cats.push("ads"); }
    if cfg.dns.block_trackers { cats.push("trk"); }
    if cfg.dns.block_malware { cats.push("mal"); }
    if cfg.dns.block_adult { cats.push("adt"); }
    if cfg.dns.block_gambling { cats.push("gmb"); }
    if cfg.dns.block_social { cats.push("soc"); }
    d.dns_cats = if cats.is_empty() { "off".into() } else { cats.join("/") };
    d.split_pids = crate::bypass::cgroup_list_pids().len();
    d.fw_backend = pub_fw
        .as_ref()
        .map(|ps| ps.backend.clone())
        .unwrap_or_else(|| crate::firewall::backend_label(cfg).to_string());
    d.bridges = if crate::bridges::enabled(cfg) {
        let lines = crate::bridges::effective_lines(cfg);
        let t = crate::bridges::transports_needed(&lines).join("/");
        format!("{} · {}", t, lines.len())
    } else {
        "tor direto".to_string()
    };
    d.profiles = daemon::list_all(cfg);

    let Some(profile) = d.profile.clone() else {
        let candidates: Vec<Profile> = [Profile::current_default(cfg).ok()]
            .into_iter()
            .flatten()
            .chain(Profile::list_personas().into_iter().filter_map(|n| Profile::persona(&n).ok()))
            .collect();
        d.profile = candidates
            .iter()
            .find(|p| daemon::is_running(p))
            .or(candidates.first())
            .cloned();
        return;
    };

    if !daemon::is_running(&profile) {
        // Sem sudo, o Tor privilegiado (ghost.service) fica em /run/ghost/ (0700 root),
        // então `is_running` devolve false mesmo com o túnel 100% ativo na porta SOCKS TCP.
        let sys_socks_up = !daemon::is_root()
            && profile.socks_port.is_some_and(|p| {
                std::net::TcpStream::connect_timeout(
                    &std::net::SocketAddr::from(([127, 0, 0, 1], p)),
                    Duration::from_millis(150),
                )
                .is_ok()
            });
        if sys_socks_up {
            let p = profile.socks_port.unwrap_or(cfg.tor.socks_port);
            d.running = true;
            d.progress = 100;
            d.mode_label = "Sistema".into();
            d.socks = format!("127.0.0.1:{p} (sistema)");
            d.summary = "ativo via ghost.service (tráfego ao vivo · sudo p/ circuitos)".into();
            update_traffic_from_proc_net_dev(d);
            return;
        }
        if d.running {
            d.log(format!("tor parou ({})", profile.name));
        }
        d.running = false;
        d.progress = 0;
        d.summary.clear();
        d.circuits = 0;
        d.prev_traffic = None;
        d.rate_read = 0.0;
        d.rate_written = 0.0;
        push_sample(d, 0.0, 0.0);
        return;
    }
    d.running = true;
    d.socks = match profile.socks_port {
        Some(p) => format!("unix + 127.0.0.1:{p}"),
        None => "unix (persona)".to_string(),
    };

    let ok = (|| -> Result<()> {
        let mut cc = daemon::connect_control(cfg, &profile)?;
        let map = cc.get_info_multi(&["version", "status/bootstrap-phase", "circuit-status", "traffic/read", "traffic/written"])?;
        d.version = map.get("version").cloned().unwrap_or_default();
        let raw = map.get("status/bootstrap-phase").cloned().unwrap_or_default();
        if let Some(i) = raw.find("PROGRESS=") {
            let digits: String = raw[i + 9..].chars().take_while(|c| c.is_ascii_digit()).collect();
            d.progress = digits.parse().unwrap_or(0);
        }
        if let Some(i) = raw.find("SUMMARY=") {
            d.summary = raw[i + 8..].trim().trim_matches('"').to_string();
        }
        let circ_raw = map.get("circuit-status").cloned().unwrap_or_default();
        d.circuits = circ_raw.lines().filter(|l| l.contains(" BUILT ")).count();
        d.circuit_path = parse_active_circuit_path(&circ_raw);
        if let Some(ref ip) = d.exit_ip {
            if d.exit_country.is_none() {
                if let Ok(cc_code) = cc.get_info(&format!("ip-to-country/{ip}")) {
                    let code = cc_code.trim().to_ascii_uppercase();
                    if code.len() == 2 && code != "??" {
                        d.exit_country = Some(code);
                    }
                }
            }
        }
        let tr: u64 = map.get("traffic/read").and_then(|v| v.trim().parse().ok()).unwrap_or(d.total_read);
        let tw: u64 = map.get("traffic/written").and_then(|v| v.trim().parse().ok()).unwrap_or(d.total_written);
        let now = Instant::now();
        if let Some((pr, pw, pt)) = d.prev_traffic {
            let dt = now.duration_since(pt).as_secs_f64().max(0.1);
            d.rate_read = tr.saturating_sub(pr) as f64 / dt;
            d.rate_written = tw.saturating_sub(pw) as f64 / dt;
            push_sample(d, d.rate_read, d.rate_written);
        } else {
            // 1ª leitura apenas registra baseline (sem pico falso no gráfico)
            d.rate_read = 0.0;
            d.rate_written = 0.0;
            push_sample(d, 0.0, 0.0);
        }
        d.prev_traffic = Some((tr, tw, now));
        d.total_read = tr;
        d.total_written = tw;
        if let Some(st) = daemon::load_state(&profile) {
            d.mode_label = format!("{:?}", st.mode);
        }
        Ok(())
    })();
    if ok.is_err() {
        d.summary = "control sem auth (tráfego /proc/net/dev · sudo p/ circuitos)".into();
        update_traffic_from_proc_net_dev(d);
    }
}

/// Soma bytes RX/TX de todas as interfaces de rede físicas/túnel em `/proc/net/dev`
/// (exclui loopback `lo` e pontes virtuais de containers `docker*`/`br-*`/`veth*`).
/// Usado quando `ghost panel` roda sem `sudo` contra o `ghost.service` de sistema.
fn parse_proc_net_dev(raw: &str) -> (u64, u64) {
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

fn update_traffic_from_proc_net_dev(d: &mut Data) {
    let Ok(raw) = std::fs::read_to_string("/proc/net/dev") else {
        push_sample(d, 0.0, 0.0);
        return;
    };
    let (tr, tw) = parse_proc_net_dev(&raw);
    let now = Instant::now();
    if let Some((pr, pw, pt)) = d.prev_traffic {
        let dt = now.duration_since(pt).as_secs_f64().max(0.1);
        let dr = tr.saturating_sub(pr);
        let dw = tw.saturating_sub(pw);
        d.rate_read = dr as f64 / dt;
        d.rate_written = dw as f64 / dt;
        d.total_read = d.total_read.saturating_add(dr);
        d.total_written = d.total_written.saturating_add(dw);
        push_sample(d, d.rate_read, d.rate_written);
    } else {
        d.rate_read = 0.0;
        d.rate_written = 0.0;
        push_sample(d, 0.0, 0.0);
    }
    d.prev_traffic = Some((tr, tw, now));
}

fn push_sample(d: &mut Data, down: f64, up: f64) {
    d.tick += 1;
    d.hist.push_back((down, up));
    while d.hist.len() > WINDOW {
        d.hist.pop_front();
    }
}

/// Extrai a rota `Guard → Middle → Exit` do primeiro circuito `BUILT` de 3 saltos.
fn parse_active_circuit_path(raw: &str) -> String {
    for line in raw.lines() {
        if !line.contains(" BUILT ") || !line.contains("PURPOSE=GENERAL") {
            continue;
        }
        // Formato: `<id> BUILT $FP~Guard,$FP~Middle,$FP~Exit BUILD_FLAGS=...`
        let mut parts = line.split_whitespace();
        let _id = parts.next();
        let _st = parts.next();
        if let Some(path) = parts.next() {
            let hops: Vec<String> = path
                .split(',')
                .map(|h| {
                    if let Some((_, nick)) = h.split_once('~') {
                        nick.chars().take(10).collect()
                    } else if let Some((_, nick)) = h.split_once('=') {
                        nick.chars().take(10).collect()
                    } else {
                        h.trim_start_matches('$').chars().take(6).collect()
                    }
                })
                .collect();
            if hops.len() >= 3 {
                return hops.join(" → ");
            }
        }
    }
    String::new()
}

fn spawn_timesync_job(tx: JobTx, cfg: &Config, gen: u64) {
    let cfg = cfg.clone();
    thread::spawn(move || {
        if let Ok(rep) = crate::timesync::sync(&cfg, false) {
            let _ = tx.send(JobResult {
                kind: JobKind::TimeSync,
                gen,
                text: format!("relógio via Tor: {:+}s ({} fontes)", rep.skew_secs, rep.samples.len()),
                exit_ip: None,
                is_tor: None,
                direct_ip: None,
                rtt_ms: None,
                clock_skew: Some(rep.skew_secs),
                dns: vec![],
                nym_ok: false,
            });
        }
    });
}

fn spawn_ip_job(tx: JobTx, profile: &Profile, gen: u64) {
    let profile = profile.clone();
    thread::spawn(move || {
        let socks = profile.socks_sock();
        let t0 = Instant::now();
        let (exit, is_tor) = match net::exit_ip_via_unix(&socks).ok().filter(|s| !s.is_empty()) {
            Some(ip) => {
                let tor = match profile.socks_port {
                    Some(p) => net::exit_ip_via_tor(&format!("socks5h://127.0.0.1:{p}"))
                        .map(|(_, t)| t)
                        .unwrap_or(true),
                    None => true,
                };
                (Some(ip), tor)
            }
            None => match profile.socks_port {
                Some(p) => match net::exit_ip_via_tor(&format!("socks5h://127.0.0.1:{p}")) {
                    Ok((ip, tor)) => (Some(ip), tor),
                    Err(_) => (None, false),
                },
                None => (None, false),
            },
        };
        let rtt_ms = exit.as_ref().map(|_| t0.elapsed().as_millis() as u64);
        let direct = net::direct_ip().ok();
        let text = match (&exit, rtt_ms) {
            (Some(ip), Some(ms)) => format!("exit {ip} · tor={is_tor} · {ms}ms"),
            (Some(ip), None) => format!("exit {ip} · tor={is_tor}"),
            _ => "exit IP indisponível".to_string(),
        };
        let _ = tx.send(JobResult {
            kind: JobKind::Ips,
            gen,
            text,
            exit_ip: exit,
            is_tor: Some(is_tor),
            direct_ip: direct,
            rtt_ms,
            clock_skew: None,
            dns: vec![],
            nym_ok: false,
        });
    });
}

fn spawn_leak_job(tx: JobTx, gen: u64) {
    thread::spawn(move || {
        let mut dns = Vec::new();
        for r in net::system_resolvers() {
            let leak = match net::dns_leak_probe(&r) {
                net::DnsProbeResult::Leaked(ip) => Some(ip),
                net::DnsProbeResult::Blocked => None,
                net::DnsProbeResult::Error(e) => Some(format!("erro: {e}")),
            };
            dns.push((r, leak));
        }
        let leaks = dns.iter().filter(|(_, l)| l.is_some()).count();
        let text = format!("{leaks}/{} resolvedores vazam", dns.len());
        let _ = tx.send(JobResult {
            kind: JobKind::Leak,
            gen,
            text,
            exit_ip: None,
            is_tor: None,
            direct_ip: None,
            rtt_ms: None,
            clock_skew: None,
            dns,
            nym_ok: false,
        });
    });
}

const COUNTRY_CYCLE: &[Option<&str>] = &[
    None,
    Some("nl"),
    Some("ch"),
    Some("de"),
    Some("se"),
    Some("is"),
    Some("us"),
    Some("gb"),
    Some("jp"),
    Some("br"),
];

fn spawn_country_switch(tx: JobTx, cfg: &Config, profile: &Profile, country: Option<String>, gen: u64) {
    let cfg = cfg.clone();
    let profile = profile.clone();
    thread::spawn(move || {
        let label = country
            .as_deref()
            .map(|c| c.to_ascii_uppercase())
            .unwrap_or_else(|| "AUTO".into());
        let res = (|| -> Result<()> {
            let mut cc = daemon::connect_control(&cfg, &profile)?;
            cc.set_exit_country(country.as_deref())?;
            Ok(())
        })();
        let (nym_ok, text) = match res {
            Ok(()) => (true, format!("país de saída → {label} (novo circuito ✓)")),
            Err(e) => (false, format!("país {label} salvo (controle: {e})")),
        };
        let _ = tx.send(JobResult {
            kind: JobKind::Nym,
            gen,
            text,
            exit_ip: None,
            is_tor: None,
            direct_ip: None,
            rtt_ms: None,
            clock_skew: None,
            dns: vec![],
            nym_ok,
        });
    });
}

fn spawn_newnym(tx: JobTx, cfg: &Config, profile: &Profile, gen: u64) {
    let cfg = cfg.clone();
    let profile = profile.clone();
    thread::spawn(move || {
        let res = (|| -> Result<()> {
            let mut cc = daemon::connect_control(&cfg, &profile)?;
            cc.signal("NEWNYM")?;
            cc.signal("CLEARDNSCACHE")?;
            Ok(())
        })();
        let (nym_ok, text) = match res {
            Ok(()) => (true, format!("identidade renovada ({})", profile.name)),
            Err(e) => (false, format!("NEWNYM falhou: {e}")),
        };
        let _ = tx.send(JobResult {
            kind: JobKind::Nym,
            gen,
            text,
            exit_ip: None,
            is_tor: None,
            direct_ip: None,
            rtt_ms: None,
            clock_skew: None,
            dns: vec![],
            nym_ok,
        });
    });
}

fn spawn_tor_toggle(tx: JobTx, cfg: &Config, profile: &Profile, gen: u64) {
    let cfg = cfg.clone();
    let profile = profile.clone();
    thread::spawn(move || {
        let text = if daemon::is_running(&profile) {
            match daemon::stop(&cfg, &profile) {
                Ok(()) => format!("tor parado ({})", profile.name),
                Err(e) => format!("stop falhou: {e}"),
            }
        } else {
            match daemon::start(&cfg, &profile) {
                Ok(_) => format!("tor iniciado ({})", profile.name),
                Err(e) => format!("start falhou: {e}"),
            }
        };
        let _ = tx.send(JobResult {
            kind: JobKind::TorAction,
            gen,
            text,
            exit_ip: None,
            is_tor: None,
            direct_ip: None,
            rtt_ms: None,
            clock_skew: None,
            dns: vec![],
            nym_ok: false,
        });
    });
}

/// Troca o profile monitorado pro próximo que está rodando (default → personas).
fn cycle_profile(cfg: &Config, d: &mut Data) {
    let running: Vec<String> = d.profiles.iter().filter(|(_, r)| *r).map(|(n, _)| n.clone()).collect();
    if running.len() < 2 {
        d.log("nenhuma outra persona rodando (ghost persona create X)");
        return;
    }
    let cur = d.profile_name();
    let next = running.iter().cycle().skip_while(|n| **n != cur).nth(1).cloned().unwrap_or_else(|| running[0].clone());
    let p = if next == daemon::DEFAULT_PROFILE {
        Profile::current_default(cfg)
    } else {
        Profile::persona(&next)
    };
    match p {
        Ok(p) => {
            d.log(format!("monitorando: {}", p.name));
            d.profile = Some(p);
            d.profile_gen = d.profile_gen.wrapping_add(1);
            d.exit_ip = None;
            d.prev_traffic = None;
            d.total_read = 0;
            d.total_written = 0;
            d.hist.clear();
        }
        Err(e) => d.log(format!("persona: {e}")),
    }
}

// --------------------------------------------------------------- loop ----

pub fn run(cfg: &Config, theme: Option<&str>, compact: bool) -> Result<()> {
    let mut cfg_live = cfg.clone();
    let cfg = &mut cfg_live;
    // Panic hook garante restauração do terminal mesmo em caso de panic
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal();
        prev_hook(info);
    }));

    let mut guard = TerminalGuard::new()?;
    let capture: Option<u64> = std::env::var("GHOST_PANEL_ONCE").ok().and_then(|v| v.parse::<u64>().ok()).map(|n| n.max(1));
    let capture_until = capture.map(|n| Instant::now() + Duration::from_secs(n));

    let theme_name = theme.map(|s| s.to_string()).unwrap_or_else(|| cfg.ui.theme.clone());
    let mut d = Data {
        started: Some(Instant::now()),
        theme: theme_by_name(&theme_name),
        compact: compact || cfg.ui.compact,
        ..Default::default()
    };
    d.log(format!("painel iniciado · tema {}", d.theme.name));
    refresh_stats(cfg, &mut d);

    let (tx, rx): (Sender<JobResult>, Receiver<JobResult>) = mpsc::channel();
    if let Some(p) = d.profile.clone() {
        d.ip_in_flight = true;
        spawn_ip_job(tx.clone(), &p, d.profile_gen);
    }
    d.leak_in_flight = true;
    spawn_leak_job(tx.clone(), d.profile_gen);
    spawn_timesync_job(tx.clone(), cfg, d.profile_gen);

    let headless_err = loop {
        if d.last_refresh.map(|t| t.elapsed() >= Duration::from_millis(TICK_MS)).unwrap_or(true) {
            refresh_stats(cfg, &mut d);
            d.last_refresh = Some(Instant::now());
        }
        while let Ok(job) = rx.try_recv() {
            match job.kind {
                JobKind::Ips => {
                    d.ip_in_flight = false;
                    if job.gen == d.profile_gen {
                        if d.exit_ip != job.exit_ip {
                            d.exit_country = None;
                        }
                        d.exit_ip = job.exit_ip;
                        if let Some(ms) = job.rtt_ms {
                            d.rtt_ms = Some(ms);
                        }
                        if let Some(t) = job.is_tor {
                            d.is_tor = t;
                        }
                        d.direct_ip = job.direct_ip;
                        d.log(job.text);
                    }
                    d.busy.clear();
                }
                JobKind::TimeSync => {
                    d.clock_skew = job.clock_skew;
                    d.log(job.text);
                }
                JobKind::Leak => {
                    d.leak_in_flight = false;
                    for (srv, leak) in &job.dns {
                        d.log(match leak {
                            Some(ip) => format!("DNS {srv} vazaria via {ip}"),
                            None => format!("DNS {srv} bloqueado/ok"),
                        });
                    }
                    d.dns = job.dns;
                    d.busy.clear();
                }
                JobKind::Nym => {
                    d.log(job.text);
                    if job.nym_ok && job.gen == d.profile_gen {
                        d.nym_count += 1;
                        if !d.ip_in_flight {
                            if let Some(p) = d.profile.clone() {
                                d.ip_in_flight = true;
                                d.busy = "novo exit...".into();
                                spawn_ip_job(tx.clone(), &p, d.profile_gen);
                            }
                        }
                    } else {
                        d.busy.clear();
                    }
                }
                JobKind::TorAction => {
                    d.tor_in_flight = false;
                    d.log(job.text);
                    d.busy.clear();
                    d.prev_traffic = None;
                    d.last_refresh = None;
                }
            }
        }

        if let Err(e) = guard.terminal.draw(|f| ui(f, &d)) {
            break format!("falha ao desenhar: {e}");
        }
        if capture_until.map(|t| Instant::now() >= t).unwrap_or(false) {
            break String::new();
        }

        if event::poll(Duration::from_millis(150))? {
            if let Ok(Event::Key(key)) = event::read() {
                if key.kind == KeyEventKind::Press {
                    match key.code {
                        KeyCode::Char('q') | KeyCode::Esc => {
                            if d.show_help {
                                d.show_help = false;
                            } else {
                                break String::new();
                            }
                        }
                        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => break String::new(),
                        KeyCode::Char('?') => d.show_help = !d.show_help,
                        KeyCode::Char('t') => {
                            let order = ["dark", "light", "matrix", "contrast", "retro"];
                            let cur = order.iter().position(|n| *n == d.theme.name).unwrap_or(0);
                            let next = order[(cur + 1) % order.len()];
                            d.theme = theme_by_name(next);
                            d.log(format!("tema: {next} (pra fixar: ghost panel --theme {next})"));
                        }
                        KeyCode::Char('n') => {
                            if let Some(p) = d.profile.clone() {
                                d.busy = "NEWNYM...".into();
                                spawn_newnym(tx.clone(), cfg, &p, d.profile_gen);
                            }
                        }
                        KeyCode::Char('e') => {
                            let cur = cfg.tor.exit_countries.first().map(|s| s.to_ascii_lowercase());
                            let idx = COUNTRY_CYCLE
                                .iter()
                                .position(|c| c.map(|s| s.to_string()) == cur)
                                .unwrap_or(0);
                            let next = COUNTRY_CYCLE[(idx + 1) % COUNTRY_CYCLE.len()];
                            match next {
                                Some(cc) => cfg.tor.exit_countries = vec![cc.to_string()],
                                None => cfg.tor.exit_countries.clear(),
                            }
                            let _ = cfg.save();
                            let label = next.map(|c| c.to_ascii_uppercase()).unwrap_or_else(|| "AUTO".into());
                            d.exit_country = next.map(|c| c.to_ascii_uppercase());
                            if let Some(p) = d.profile.clone() {
                                d.busy = format!("país {label}...");
                                spawn_country_switch(tx.clone(), cfg, &p, next.map(String::from), d.profile_gen);
                            } else {
                                d.log(format!("país de saída: {label} (salvo em config.toml)"));
                            }
                        }
                        KeyCode::Char('p') => cycle_profile(cfg, &mut d),
                        KeyCode::Char('l') => {
                            if !d.leak_in_flight {
                                d.leak_in_flight = true;
                                d.busy = "leak test...".into();
                                spawn_leak_job(tx.clone(), d.profile_gen);
                                d.log("leak test em background");
                            }
                        }
                        KeyCode::Char('i') => {
                            if !d.ip_in_flight {
                                if let Some(p) = d.profile.clone() {
                                    d.ip_in_flight = true;
                                    d.busy = "consultando IPs...".into();
                                    spawn_ip_job(tx.clone(), &p, d.profile_gen);
                                }
                            }
                        }
                        KeyCode::Char('s') => {
                            if !d.tor_in_flight {
                                if let Some(profile) = d.profile.clone() {
                                    d.tor_in_flight = true;
                                    d.busy = if daemon::is_running(&profile) {
                                        "parando tor...".into()
                                    } else {
                                        "iniciando tor...".into()
                                    };
                                    spawn_tor_toggle(tx.clone(), cfg, &profile, d.profile_gen);
                                }
                            }
                        }
                        KeyCode::Char('g') => {
                            d.sparkline_mode = !d.sparkline_mode;
                            d.log(format!(
                                "gráfico: {}",
                                if d.sparkline_mode { "barras sparkline (↓/↑)" } else { "curva Braille + área" }
                            ));
                        }
                        KeyCode::Char('c') => {
                            cfg.chaff.enabled = !cfg.chaff.enabled;
                            match cfg.save() {
                                Ok(_) => {
                                    d.chaff_on = cfg.chaff.enabled;
                                    d.log(format!(
                                        "DAITA chaff: {} (salvo em config.toml)",
                                        if cfg.chaff.enabled { "LIGADO" } else { "DESLIGADO" }
                                    ));
                                }
                                Err(e) => d.log(format!("chaff erro: {e}")),
                            }
                        }
                        KeyCode::Char('b') => {
                            cfg.bridges.enabled = !cfg.bridges.enabled;
                            match cfg.save() {
                                Ok(_) => {
                                    d.last_refresh = None;
                                    d.log(format!(
                                        "bridges: {} (aperte 's' 2x para reiniciar Tor)",
                                        if cfg.bridges.enabled { "LIGADO" } else { "DESLIGADO" }
                                    ));
                                }
                                Err(e) => d.log(format!("bridges erro: {e}")),
                            }
                        }
                        KeyCode::Char('v') => {
                            let vpn_iface = crate::vpn::load_state()
                                .filter(|st| std::path::Path::new(&format!("/sys/class/net/{}", st.iface)).exists())
                                .map(|st| st.iface);
                            let tst = crate::tun::status();
                            d.log(format!(
                                "VPN: {} · TUN ghost0: {}",
                                vpn_iface.unwrap_or_else(|| "desligada (sudo ghost vpn up <conf>)".into()),
                                if tst.iface_up { "UP" } else { "OFF" }
                            ));
                        }
                        _ => {}
                    }
                }
            }
        }
    };

    drop(guard);
    if !headless_err.is_empty() {
        return Err(crate::error::GhostError::Other(headless_err));
    }
    Ok(())
}

// ------------------------------------------------------------------ ui ---

fn ui(f: &mut ratatui::Frame, d: &Data) {
    let area = f.area();
    let t = &d.theme;
    f.render_widget(Block::default().style(base(t)), area);

    if area.width < 80 || area.height < 20 {
        let inner = frame(f, area, t, Line::from(Span::styled("ghost", Style::default().fg(t.accent).bg(t.bg))));
        f.render_widget(Paragraph::new(format!("terminal pequeno demais ({}x{}); mínimo 80x20", area.width, area.height)).style(base(t)), inner);
        return;
    }
    if d.compact || area.width < 100 || area.height < 28 {
        draw_compact(f, d, area);
        return;
    }
    draw_full(f, d, area);
    if d.show_help {
        draw_help(f, d, area);
    }
}

fn header_lines(d: &Data) -> Vec<Line<'static>> {
    let t = &d.theme;
    let mut line1 = vec![Span::styled(" ghost ", Style::default().fg(t.on_accent).bg(t.accent).add_modifier(Modifier::BOLD)), Span::raw(" ")];
    line1.push(if d.running { pill("TÚNEL ATIVO", t.on_accent, t.ok) } else { pill("TÚNEL PARADO", Color::White, t.err) });
    line1.push(Span::raw(" "));
    if d.bridges != "tor direto" {
        line1.push(Span::styled(format!(" {} ", d.bridges), Style::default().fg(t.on_accent).bg(t.purple).add_modifier(Modifier::BOLD)));
    } else {
        pill_into(&mut line1, "TOR DIRETO", t.dim, t.surface);
    }
    if d.killswitch {
        line1.push(Span::raw(" "));
        line1.push(pill("KILLSWITCH", t.on_accent, t.warn));
    }
    if let Some(ref iface) = d.vpn_label {
        line1.push(Span::raw(" "));
        line1.push(Span::styled(
            format!(" VPN:{iface} "),
            Style::default().fg(t.on_accent).bg(t.up).add_modifier(Modifier::BOLD),
        ));
    }
    if d.chaff_on {
        line1.push(Span::raw(" "));
        line1.push(pill("DAITA", t.on_accent, t.accent));
    }
    if d.dns_rules > 0 {
        line1.push(Span::raw(" "));
        line1.push(Span::styled(
            format!(" DNS:{} ", d.dns_rules),
            Style::default().fg(t.on_accent).bg(t.ok).add_modifier(Modifier::BOLD),
        ));
    }
    let up = d.elapsed().as_secs();
    let line2 = Line::from(vec![
        Span::styled(format!(" {} ", d.profile_name()), Style::default().fg(t.text).bg(t.surface).add_modifier(Modifier::BOLD)),
        Span::styled(format!("  modo {} · fw {} · uptime {}m{:02}s · nyms {}", d.mode_label, d.fw_backend, up / 60, up % 60, d.nym_count), dim(t)),
    ]);
    vec![Line::from(line1), line2]
}

fn pill_into(line: &mut Vec<Span<'static>>, text: &str, fg: Color, bg: Color) {
    line.push(pill(text, fg, bg));
}

fn rates_line(d: &Data) -> Line<'static> {
    let t = &d.theme;
    Line::from(vec![
        Span::styled("↑ ", txt(t, t.up)),
        Span::styled(fmt_rate(d.rate_written), txt(t, t.text)),
        Span::styled("   ↓ ", txt(t, t.ok)),
        Span::styled(fmt_rate(d.rate_read), txt(t, t.text)),
    ])
}

/// Header em dois blocos (esquerda: pills+info; direita: taxas agora).
fn draw_header(f: &mut ratatui::Frame, area: Rect, d: &Data) {
    let t = &d.theme;
    let s = Layout::default().direction(Direction::Horizontal).constraints([Constraint::Min(0), Constraint::Length(26)]).split(area);
    let inner = frame(f, s[0], t, Line::from(Span::styled("ghost", Style::default().fg(t.accent).bg(t.bg).add_modifier(Modifier::BOLD))));
    f.render_widget(Paragraph::new(header_lines(d)).style(base(t)).alignment(Alignment::Left), inner);
    let inner2 = frame(f, s[1], t, Line::from(titled(t, "agora")));
    f.render_widget(Paragraph::new(rates_line(d)).style(base(t)).alignment(Alignment::Right), inner2);
}

fn draw_tunnel(f: &mut ratatui::Frame, area: Rect, d: &Data, with_bridges: bool) {
    let t = &d.theme;
    let rows: Vec<Constraint> = if with_bridges {
        vec![Constraint::Length(1), Constraint::Length(1), Constraint::Length(1), Constraint::Min(1)]
    } else {
        vec![Constraint::Length(1), Constraint::Length(1), Constraint::Min(1)]
    };
    let inner = Layout::default().direction(Direction::Vertical).constraints(rows).split(frame(f, area, t, Line::from(titled(t, "TÚNEL"))));
    let pct = d.progress.min(100) as f64 / 100.0;
    let gauge = Gauge::default()
        .ratio(pct)
        .label(if d.progress >= 100 { "100% bootstrapped".to_string() } else { format!("{}% {}", d.progress, d.summary) })
        .gauge_style(Style::default().fg(t.on_accent).bg(if d.progress >= 100 { t.ok } else { t.warn }).add_modifier(Modifier::BOLD))
        .style(Style::default().fg(t.dim).bg(t.surface));
    f.render_widget(gauge, inner[0]);
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("circuits ", dim(t)),
            Span::styled(format!("{}", d.circuits), txt(t, if d.circuits > 0 { t.ok } else { t.warn }).add_modifier(Modifier::BOLD)),
            Span::styled(format!("  ·  tor {}", d.version), dim(t)),
        ]))
        .style(base(t)),
        inner[1],
    );
    if with_bridges {
        f.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled("bridges  ", dim(t)),
                Span::styled(d.bridges.clone(), txt(t, if d.bridges != "tor direto" { t.purple } else { t.dim })),
            ]))
            .style(base(t)),
            inner[2],
        );
        let route_line = if !d.circuit_path.is_empty() {
            Line::from(vec![
                Span::styled("rota     ", dim(t)),
                Span::styled(d.circuit_path.clone(), txt(t, t.accent)),
            ])
        } else {
            Line::from(vec![Span::styled("socks    ", dim(t)), Span::styled(d.socks.clone(), txt(t, t.text))])
        };
        f.render_widget(Paragraph::new(route_line).style(base(t)), inner[3]);
    } else {
        f.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled("bridges ", dim(t)),
                Span::styled(d.bridges.clone(), txt(t, if d.bridges != "tor direto" { t.purple } else { t.dim })),
                Span::styled(format!("  ·  {}", d.mode_label), dim(t)),
            ]))
            .style(base(t)),
            inner[2],
        );
    }
}

fn draw_identity(f: &mut ratatui::Frame, area: Rect, d: &Data, tall: bool) {
    let t = &d.theme;
    let rows = if tall { vec![Constraint::Length(1), Constraint::Length(1), Constraint::Length(2)] } else { vec![Constraint::Length(1), Constraint::Length(1), Constraint::Length(1)] };
    let inner = Layout::default().direction(Direction::Vertical).constraints(rows).split(frame(f, area, t, Line::from(titled(t, "IDENTIDADE"))));
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("IP direto  ", dim(t)),
            Span::styled(d.direct_ip.clone().unwrap_or_else(|| "—".into()), dim(t)),
        ]))
        .style(base(t)),
        inner[0],
    );
    let mut exit_spans = vec![
        Span::styled("IP de saída ", dim(t)),
        Span::styled(d.exit_ip.clone().unwrap_or_else(|| "—".into()), txt(t, t.accent).add_modifier(Modifier::BOLD)),
    ];
    if let Some(ref cc) = d.exit_country {
        exit_spans.push(Span::styled(format!(" [{cc}]"), txt(t, t.purple).add_modifier(Modifier::BOLD)));
    }
    if let Some(ms) = d.rtt_ms {
        let rtt_col = if ms < 800 { t.ok } else if ms < 2000 { t.warn } else { t.err };
        exit_spans.push(Span::styled(format!(" {ms}ms"), txt(t, rtt_col)));
    }
    f.render_widget(
        Paragraph::new(Line::from(exit_spans)).style(base(t)),
        inner[1],
    );
    let (verdict, style) = verdict(d);
    f.render_widget(
        Paragraph::new(Line::from(Span::styled(format!("  {verdict}  "), style))).style(base(t)).alignment(Alignment::Center),
        inner[2],
    );
}

fn verdict(d: &Data) -> (&'static str, Style) {
    let t = &d.theme;
    if !d.running {
        ("SEM TÚNEL", Style::default().fg(Color::White).bg(t.err).add_modifier(Modifier::BOLD))
    } else if d.exit_ip.is_none() {
        ("consultando…", dim(t))
    } else if d.is_tor && d.direct_ip.as_deref() != d.exit_ip.as_deref() {
        ("ANÔNIMO ✓", Style::default().fg(t.on_accent).bg(t.ok).add_modifier(Modifier::BOLD))
    } else {
        ("EXPOSTO ✗", Style::default().fg(Color::White).bg(t.err).add_modifier(Modifier::BOLD))
    }
}

fn dns_lines(d: &Data) -> Vec<Line<'static>> {
    let t = &d.theme;
    if d.dns.is_empty() {
        return vec![Line::from(Span::styled("aguardando leak test…", dim(t)))];
    }
    d.dns
        .iter()
        .map(|(srv, leak)| match leak {
            Some(_) => Line::from(vec![
                Span::styled("⚠ ", txt(t, t.warn)),
                Span::styled(format!("{srv:<16}"), txt(t, t.text)),
                Span::styled("vaza", txt(t, t.warn)),
            ]),
            None => Line::from(vec![
                Span::styled("✓ ", txt(t, t.ok)),
                Span::styled(format!("{srv:<16}"), txt(t, t.text)),
                Span::styled("bloqueado", txt(t, t.ok)),
            ]),
        })
        .collect()
}

fn draw_dns(f: &mut ratatui::Frame, area: Rect, d: &Data) {
    let t = &d.theme;
    let inner = frame(f, area, t, Line::from(titled(t, "DNS LOCAL")));
    f.render_widget(Paragraph::new(dns_lines(d)).style(base(t)).wrap(Wrap { trim: true }), inner);
}

/// Estatísticas (pico e média) da janela de 60s para download e upload.
fn window_stats(hist: &VecDeque<(f64, f64)>) -> (f64, f64, f64, f64) {
    if hist.is_empty() {
        return (0.0, 0.0, 0.0, 0.0);
    }
    let mut dn_max = 0.0f64;
    let mut up_max = 0.0f64;
    let mut dn_sum = 0.0f64;
    let mut up_sum = 0.0f64;
    for &(dn, up) in hist {
        if dn > dn_max { dn_max = dn; }
        if up > up_max { up_max = up; }
        dn_sum += dn;
        up_sum += up;
    }
    let n = hist.len() as f64;
    (dn_max, dn_sum / n, up_max, up_sum / n)
}

/// Gera pontos de preenchimento vertical suave em Braille sob a curva (efeito btop).
fn braille_area_fill(pts: &[(f64, f64)], ymax: f64) -> Vec<(f64, f64)> {
    let mut fill = Vec::with_capacity(pts.len() * 6);
    if ymax <= 0.0 {
        return fill;
    }
    let step = (ymax / 14.0).max(1.0);
    for &(x, y) in pts {
        if y <= 0.0 {
            continue;
        }
        let mut cur = step * 0.5;
        while cur < y {
            fill.push((x, cur));
            cur += step;
        }
    }
    fill
}

fn draw_chart(f: &mut ratatui::Frame, area: Rect, d: &Data, title: Option<&str>, compact: bool) {
    let t = &d.theme;
    let (dn_peak, dn_avg, up_peak, up_avg) = window_stats(&d.hist);
    let mode_tag = if d.sparkline_mode { "barras [G]" } else { "braille [G]" };
    let inner = frame(
        f,
        area,
        t,
        Line::from(vec![
            Span::styled(title.unwrap_or("TRÁFEGO").to_string(), Style::default().fg(t.dim).bg(t.bg).add_modifier(Modifier::BOLD)),
            Span::styled(" ↓ down", txt(t, t.ok)),
            Span::styled(" ↑ up", txt(t, t.up)),
            Span::styled(format!(" · {mode_tag}"), dim(t)),
        ]),
    );

    if inner.height < 4 {
        return;
    }

    // Linha de telemetria no topo do gráfico (pico + média)
    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(3)])
        .split(inner);

    let telemetry = if compact {
        Line::from(vec![
            Span::styled("↓pico ", dim(t)),
            Span::styled(fmt_rate(dn_peak), txt(t, t.ok)),
            Span::styled("  ↑pico ", dim(t)),
            Span::styled(fmt_rate(up_peak), txt(t, t.up)),
        ])
    } else {
        Line::from(vec![
            Span::styled("↓ pico ", dim(t)),
            Span::styled(fmt_rate(dn_peak), txt(t, t.ok).add_modifier(Modifier::BOLD)),
            Span::styled(format!(" (méd {})", fmt_rate(dn_avg)), dim(t)),
            Span::styled("   ↑ pico ", dim(t)),
            Span::styled(fmt_rate(up_peak), txt(t, t.up).add_modifier(Modifier::BOLD)),
            Span::styled(format!(" (méd {})", fmt_rate(up_avg)), dim(t)),
        ])
    };
    f.render_widget(Paragraph::new(telemetry).style(base(t)), split[0]);

    if d.sparkline_mode {
        // Modo 2: Barras Sparkline empilhadas (Download em cima, Upload embaixo)
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(split[1]);
        let dn_vals: Vec<u64> = d.hist.iter().map(|(dn, _)| (*dn).max(0.0) as u64).collect();
        let up_vals: Vec<u64> = d.hist.iter().map(|(_, up)| (*up).max(0.0) as u64).collect();
        let max_v = nice_max(d.rate_max()).max(1024.0) as u64;
        let dn_bar = Sparkline::default()
            .block(Block::default().title(Span::styled(" ↓ download ", txt(t, t.ok))).borders(Borders::TOP).border_style(Style::default().fg(t.border)))
            .data(&dn_vals)
            .max(max_v)
            .style(txt(t, t.ok));
        let up_bar = Sparkline::default()
            .block(Block::default().title(Span::styled(" ↑ upload ", txt(t, t.up))).borders(Borders::TOP).border_style(Style::default().fg(t.border)))
            .data(&up_vals)
            .max(max_v)
            .style(txt(t, t.up));
        f.render_widget(dn_bar, rows[0]);
        f.render_widget(up_bar, rows[1]);
        return;
    }

    // Modo 1 (default): Curva Braille de alta resolução + preenchimento de área suave
    let n = d.hist.len() as f64;
    let x_lo = (d.tick as f64 - WINDOW as f64).max(0.0);
    let x_hi = (d.tick as f64).max(WINDOW as f64);
    let pts_down: Vec<(f64, f64)> = d.hist.iter().enumerate().map(|(i, (dn, _))| (x_hi - n + i as f64, *dn)).collect();
    let pts_up: Vec<(f64, f64)> = d.hist.iter().enumerate().map(|(i, (_, up))| (x_hi - n + i as f64, *up)).collect();
    let ymax = nice_max(d.rate_max());
    let fill_down = braille_area_fill(&pts_down, ymax);
    let datasets = vec![
        Dataset::default().marker(Marker::Dot).graph_type(GraphType::Scatter).style(Style::default().fg(t.dim).bg(t.bg)).data(&fill_down),
        Dataset::default().name("↓ download").marker(Marker::Braille).graph_type(GraphType::Line).style(txt(t, t.ok).add_modifier(Modifier::BOLD)).data(&pts_down),
        Dataset::default().name("↑ upload").marker(Marker::Braille).graph_type(GraphType::Line).style(txt(t, t.up)).data(&pts_up),
    ];
    let lab = |s: String| Span::styled(s, dim(t));
    let chart = Chart::new(datasets)
        .style(base(t))
        .x_axis(Axis::default().style(dim(t)).bounds([x_lo, x_hi]).labels(if compact {
            Line::from(vec![lab("-60".into()), lab("-30".into()), lab("".into())])
        } else {
            Line::from(vec![lab("-60s".into()), lab("-30s".into()), lab("agora".into())])
        }))
        .y_axis(Axis::default().style(dim(t)).bounds([0.0, ymax]).labels(Line::from(vec![
            lab("0".into()),
            lab(fmt_rate_short(ymax / 2.0)),
            lab(fmt_rate_short(ymax)),
        ])));
    f.render_widget(chart, split[1]);
}

fn log_items(d: &Data, rows: usize) -> Vec<ListItem<'static>> {
    let t = &d.theme;
    d.log
        .iter()
        .rev()
        .take(rows)
        .map(|l| {
            let style = if l.contains("vazaria") || l.contains("falhou") || l.contains("FALHOU") {
                txt(t, t.warn)
            } else if l.contains("renovada") || l.contains("bloqueado/ok") {
                txt(t, t.ok)
            } else {
                dim(t)
            };
            ListItem::new(Line::from(Span::styled(l.clone(), style)))
        })
        .collect()
}

fn persona_lines(d: &Data) -> Vec<Line<'static>> {
    let t = &d.theme;
    let cur = d.profile_name();
    let mut lines: Vec<Line> = Vec::new();
    for (name, running) in &d.profiles {
        let active = *name == cur;
        let style = if active { txt(t, t.accent).add_modifier(Modifier::BOLD) } else { dim(t) };
        lines.push(Line::from(vec![
            Span::styled(format!("{} ", if active { "▶" } else { " " }), style),
            Span::styled(format!("{name:<16}"), style),
            Span::styled(if *running { "rodando" } else { "parada" }, txt(t, if *running { t.ok } else { t.dim })),
        ]));
    }
    if lines.is_empty() {
        lines.push(Line::from(Span::styled("nenhuma (ghost persona create X)", dim(t))));
    }
    lines
}

/// Bloco compacto de escudos OPSEC ativos (DNS Blocker, DAITA, Lockdown, Split-Tunnel e Relógio).
fn draw_shields(f: &mut ratatui::Frame, area: Rect, d: &Data) {
    let t = &d.theme;
    let inner = frame(f, area, t, Line::from(titled(t, "ESCUDOS")));
    let clock_span = match d.clock_skew {
        Some(sk) if sk.abs() <= 15 => Span::styled(format!("{sk:+}s ✓"), txt(t, t.ok)),
        Some(sk) => Span::styled(format!("{sk:+}s ⚠"), txt(t, t.warn)),
        None => Span::styled("…", dim(t)),
    };
    let lines = vec![
        Line::from(vec![
            Span::styled("DNS-BLK  ", dim(t)),
            Span::styled(
                if d.dns_rules > 0 { format!("{} ({})", d.dns_cats, d.dns_rules) } else { "off".into() },
                txt(t, if d.dns_rules > 0 { t.ok } else { t.dim }),
            ),
            Span::styled("  · DAITA ", dim(t)),
            Span::styled(if d.chaff_on { "ON" } else { "off" }, txt(t, if d.chaff_on { t.accent } else { t.dim })),
        ]),
        Line::from(vec![
            Span::styled("Lockdown ", dim(t)),
            Span::styled(if d.lockdown_on { "ON" } else { "off" }, txt(t, if d.lockdown_on { t.warn } else { t.dim })),
            Span::styled("  · Split ", dim(t)),
            Span::styled(
                format!("{} PIDs", d.split_pids),
                txt(t, if d.split_pids > 0 { t.warn } else { t.dim }),
            ),
        ]),
        Line::from(vec![
            Span::styled("Relógio  ", dim(t)),
            clock_span,
            Span::styled(format!("  · fw {}", d.fw_backend), dim(t)),
        ]),
    ];
    f.render_widget(Paragraph::new(lines).style(base(t)), inner);
}

fn draw_full(f: &mut ratatui::Frame, d: &Data, area: Rect) {
    let t = &d.theme;
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(4), Constraint::Min(8), Constraint::Length(3), Constraint::Length(1)])
        .split(area);
    draw_header(f, root[0], d);

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(40), Constraint::Min(30), Constraint::Length(42)])
        .split(root[1]);
    let left = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(7), Constraint::Length(7), Constraint::Min(4)])
        .split(cols[0]);
    draw_tunnel(f, left[0], d, true);
    draw_identity(f, left[1], d, true);
    draw_dns(f, left[2], d);

    draw_chart(f, cols[1], d, None, false);

    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(6), Constraint::Length(5), Constraint::Length(6)])
        .split(cols[2]);
    let log_title = if d.busy.is_empty() { "LOG".to_string() } else { format!("LOG · {}", d.busy) };
    let log_inner = frame(f, right[0], t, Line::from(Span::styled(log_title, Style::default().fg(t.dim).bg(t.bg).add_modifier(Modifier::BOLD))));
    f.render_widget(List::new(log_items(d, log_inner.height as usize)).style(base(t)), log_inner);
    draw_shields(f, right[1], d);
    {
        let inner = frame(f, right[2], t, Line::from(titled(t, "PERSONAS")));
        let mut lines = persona_lines(d);
        lines.truncate(inner.height.max(1) as usize);
        f.render_widget(Paragraph::new(lines).style(base(t)), inner);
    }

    draw_stats(f, root[2], d);
    draw_footer(f, root[3], d);
}

/// Layout compacto (≤100 colunas ou altura <28, ou --compact): header de 1 linha,
/// TÚNEL+IDENTIDADE compactos à esquerda, gráfico dominante, log à direita.
fn draw_compact(f: &mut ratatui::Frame, d: &Data, area: Rect) {
    let t = &d.theme;
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(6), Constraint::Length(1), Constraint::Length(1)])
        .split(area);
    // header: pills + nome numa linha só
    let head = header_lines(d);
    let mut line = match head.into_iter().next() {
        Some(l) => l,
        None => Line::from(""),
    };
    line.spans.push(Span::styled(format!("  {} · nyms {}", d.profile_name(), d.nym_count), dim(t)));
    let hin = frame(f, root[0], t, Line::from(Span::styled("ghost", Style::default().fg(t.accent).bg(t.bg).add_modifier(Modifier::BOLD))));
    f.render_widget(Paragraph::new(line).style(base(t)), hin);

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(36), Constraint::Min(26), Constraint::Length(34)])
        .split(root[1]);
    let left = Layout::default().direction(Direction::Vertical).constraints([Constraint::Length(5), Constraint::Length(6), Constraint::Min(1)]).split(cols[0]);
    draw_tunnel(f, left[0], d, false);
    draw_identity(f, left[1], d, false);
    // DNS em uma linha resumida
    let leaks = d.dns.iter().filter(|(_, l)| l.is_some()).count();
    let dns_summary = if d.dns.is_empty() { "DNS …".to_string() } else { format!("DNS {}/{} vazam", leaks, d.dns.len()) };
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(format!("{dns_summary}  "), if leaks > 0 { txt(t, t.warn) } else { txt(t, t.ok) }),
            Span::styled(if d.killswitch { "KILLSWITCH ON" } else { "" }, txt(t, t.warn)),
        ]))
        .style(base(t)),
        left[2],
    );
    draw_chart(f, cols[1], d, Some("TRÁFEGO"), true);
    let log_title = if d.busy.is_empty() { "LOG".to_string() } else { format!("LOG · {}", d.busy) };
    let log_inner = frame(f, cols[2], t, Line::from(Span::styled(log_title, Style::default().fg(t.dim).bg(t.bg).add_modifier(Modifier::BOLD))));
    f.render_widget(List::new(log_items(d, log_inner.height as usize)).style(base(t)), log_inner);

    // barra única: totais + taxas
    let mut bar = Line::from(vec![
        Span::styled("↓ total ", dim(t)),
        Span::styled(fmt_bytes(d.total_read), txt(t, t.ok)),
        Span::styled("  ↑ total ", dim(t)),
        Span::styled(fmt_bytes(d.total_written), txt(t, t.up)),
        Span::styled("   ", base(t)),
    ]);
    bar.spans.extend(rates_line(d).spans);
    f.render_widget(Paragraph::new(bar).style(Style::default().bg(t.surface)), root[2]);
    draw_footer(f, root[3], d);
    if d.show_help {
        draw_help(f, d, area);
    }
}

fn draw_stats(f: &mut ratatui::Frame, area: Rect, d: &Data) {
    let t = &d.theme;
    let cols = Layout::default().direction(Direction::Horizontal).constraints([Constraint::Min(0), Constraint::Length(36), Constraint::Length(38)]).split(area);
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("  total ↓ ", dim(t)),
            Span::styled(fmt_bytes(d.total_read), txt(t, t.ok).add_modifier(Modifier::BOLD)),
            Span::styled("   ↑ ", dim(t)),
            Span::styled(fmt_bytes(d.total_written), txt(t, t.up).add_modifier(Modifier::BOLD)),
        ]))
        .style(Style::default().bg(t.surface)),
        cols[0],
    );
    let leaks = d.dns.iter().any(|(_, l)| l.is_some());
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("kill switch ", dim(t)),
            Span::styled(if d.killswitch { "ATIVO" } else { "inativo" }, txt(t, if d.killswitch { t.warn } else { t.dim }).add_modifier(if d.killswitch { Modifier::BOLD } else { Modifier::empty() })),
            Span::styled("  ·  DNS ", dim(t)),
            Span::styled(if leaks { "VAZA" } else if d.dns.is_empty() { "…" } else { "ok" }, txt(t, if leaks { t.warn } else { t.ok })),
        ]))
        .style(Style::default().bg(t.surface)),
        cols[1],
    );
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("apps anônimos: ", dim(t)),
            Span::styled("ghost run -- <cmd>", txt(t, t.accent)),
        ]))
        .style(Style::default().bg(t.surface)),
        cols[2],
    );
}

fn draw_footer(f: &mut ratatui::Frame, area: Rect, d: &Data) {
    let t = &d.theme;
    let spans = vec![
        key(t, "N"), Span::styled("ym ", base(t)),
        key(t, "E"), Span::styled("xit-país ", base(t)),
        key(t, "L"), Span::styled("eak ", base(t)),
        key(t, "I"), Span::styled("Ps ", base(t)),
        key(t, "G"), Span::styled("ráfico ", base(t)),
        key(t, "C"), Span::styled("haff ", base(t)),
        key(t, "B"), Span::styled("ridges ", base(t)),
        key(t, "V"), Span::styled("PN ", base(t)),
        key(t, "P"), Span::styled("ersona ", base(t)),
        key(t, "S"), Span::styled("tart/stop ", base(t)),
        key(t, "T"), Span::styled("ema ", base(t)),
        key(t, "?"), Span::styled("ajuda ", base(t)),
        key(t, "Q"), Span::styled("sair", base(t)),
    ];
    f.render_widget(Paragraph::new(Line::from(spans)).style(base(t)), area);
}

fn draw_help(f: &mut ratatui::Frame, d: &Data, area: Rect) {
    let t = &d.theme;
    let w = 68u16;
    let h = 21u16;
    let x = area.x + (area.width.saturating_sub(w)) / 2;
    let y = area.y + (area.height.saturating_sub(h)) / 2;
    let popup = Rect { x, y, width: w.min(area.width), height: h.min(area.height) };
    let rows = vec![
        ("N", "nova identidade (NEWNYM) — troca o circuit/exit"),
        ("E", "trocar país de saída ao vivo (AUTO → NL → CH → DE → SE → IS → US → GB → JP → BR)"),
        ("L", "leak test dos resolvedores DNS locais"),
        ("I", "reconsultar IP direto e IP de saída"),
        ("G", "alternar modo do gráfico (Braille + área ↔ barras Sparkline)"),
        ("C", "ligar / desligar ruído anti-IA (DAITA chaff)"),
        ("B", "ligar / desligar bridges (obfs4 / Snowflake)"),
        ("V", "consultar status da VPN WireGuard e interface TUN ghost0"),
        ("P", "trocar a persona monitorada (as que estão rodando)"),
        ("S", "subir / derrubar o tor desta persona"),
        ("T", "alternar tema (dark → light → matrix → contrast → retro)"),
        ("?", "esta ajuda"),
        ("Q", "sair do painel (o tor continua rodando)"),
        ("", ""),
        ("", "tudo pelo túnel: sudo ghost on   ·   só kill switch: sudo ghost on --no-transparent"),
        ("", "fixar tema: ghost panel --theme matrix  ·  compacto: --compact"),
    ];
    let lines: Vec<Line> = rows
        .into_iter()
        .map(|(k, t_)| {
            if k.is_empty() {
                Line::from(Span::styled(t_, Style::default().fg(t.dim).bg(t.surface)))
            } else {
                Line::from(vec![key(t, k), Span::raw("  "), Span::styled(t_, Style::default().fg(t.text).bg(t.surface))])
            }
        })
        .collect();
    f.render_widget(Clear, popup);
    // fundo do popup é a superfície do tema (o quadro pinta com t.bg por cima)
    let inner = frame(f, popup, t, Line::from(Span::styled(" teclas ", Style::default().fg(t.accent).bg(t.surface).add_modifier(Modifier::BOLD))));
    f.render_widget(Paragraph::new(lines).style(Style::default().bg(t.surface)).wrap(Wrap { trim: false }), inner);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_formatting() {
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(2048), "2.0 KB");
        assert_eq!(fmt_bytes(5 * 1024 * 1024), "5.0 MB");
    }

    #[test]
    fn nice_axis_ceiling() {
        assert_eq!(nice_max(0.0), 1.0);
        assert_eq!(nice_max(300.0), 500.0);
        assert_eq!(nice_max(7_000.0), 10_000.0);
        assert_eq!(nice_max(40_000.0), 50_000.0);
        assert_eq!(nice_max(1_500_000.0), 2_000_000.0);
    }

    #[test]
    fn short_axis_labels() {
        assert_eq!(fmt_rate_short(0.0), "0");
        assert_eq!(fmt_rate_short(900.0), "900");
        assert_eq!(fmt_rate_short(512.0 * 1024.0), "512K");
        assert_eq!(fmt_rate_short(4.8 * 1024.0 * 1024.0), "4.8M");
        assert_eq!(fmt_rate_short(48.0 * 1024.0 * 1024.0), "48M");
    }

    #[test]
    fn themes_resolve_and_fallback() {
        assert_eq!(theme_by_name("LIGHT").name, "light");
        assert_eq!(theme_by_name("matrix").name, "matrix");
        assert_eq!(theme_by_name("contrast").name, "contrast");
        assert_eq!(theme_by_name("retro").name, "retro");
        assert!(theme_by_name("retro").ascii, "retro usa bordas ASCII");
        assert!(!theme_by_name("dark").ascii);
        assert_eq!(theme_by_name("qualquer-coisa").name, "dark", "desconhecido cai em dark");
    }

    #[test]
    fn parses_proc_net_dev_excluding_loopback_and_docker() {
        let sample = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 9999999     100    0    0    0     0          0         0  8888888     100    0    0    0     0       0          0
docker0: 555555      10    0    0    0     0          0         0   444444      10    0    0    0     0       0          0
enp3s0:   10000      50    0    0    0     0          0         0     2500      20    0    0    0     0       0          0
 wlan0:    5000      25    0    0    0     0          0         0     1500      10    0    0    0     0       0          0
";
        assert_eq!(parse_proc_net_dev(sample), (15_000, 4_000));
    }
}
