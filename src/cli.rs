//! CLI do ghost (clap derive) — todas as subcommands da suíte.

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "ghost",
    version,
    about = "OPSEC toolkit de anonimato: tor dedicado, kill switch, leak tests, MAC rotate, proxy chain",
    long_about = "ghost — anonimato OPSEC no terminal.\n\n\
        Núcleo sem root: sobe um tor DEDICADO (portas próprias, cookie próprio)\n\
        e opera identidade/verificação sobre ele.\n\
        Recursos de sistema (kill switch, proxy transparente, MAC) pedem sudo\n\
        e o binário imprime o comando exato quando falta privilégio."
)]
pub struct Cli {
    /// Sem argumentos mostra o guia de início (exit 0) em vez de erro de uso.
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand)]
pub enum Command {
    /// Tudo pronto num comando: tor + exit IP. Com sudo: kill switch forte + MÁQUINA INTEIRA pelo túnel + watchdog
    On {
        /// (sudo) NÃO redireciona o sistema — só tor + kill switch (seus apps comuns ficam SEM internet)
        #[arg(long)]
        no_transparent: bool,
        /// Sobe o tor sem armar o kill switch
        #[arg(long)]
        no_killswitch: bool,
        /// (sudo) Libera acesso à rede local (roteador, NAS, impressora, SSH na LAN) com kill switch ativo
        #[arg(long)]
        allow_lan: bool,
        /// Ativa ruído de cobertura anti-IA (estilo Mullvad DAITA) dentro do túnel
        #[arg(long)]
        chaff: bool,
    },
    /// Desfaz tudo: regras, VPN WireGuard, watchdog, tor
    Off,
    /// Sobe o tor dedicado e, com sudo, opcionalmente kill switch + proxy transparente
    Start {
        /// Usa a instância do SISTEMA (9050/9051) em vez da dedicada
        #[arg(long)]
        system: bool,
        /// (sudo) Redireciona TODO o TCP/DNS do sistema pelo tor via iptables
        #[arg(long)]
        transparent: bool,
        /// (sudo) Ativa o kill switch (só o uid do tor fala com a internet)
        #[arg(long)]
        killswitch: bool,
        /// (sudo) Libera rede local (RFC1918) junto com --killswitch
        #[arg(long)]
        allow_lan: bool,
    },
    /// Para o tor dedicado (use `--all` com sudo para remover também regras iptables)
    Stop {
        /// (sudo) Também desativa kill switch e proxy transparente
        #[arg(long)]
        all: bool,
    },
    /// Estado geral: tor, bootstrap, circuits, kill switch e personas
    Status,
    /// Nova identidade: SIGNAL NEWNYM + limpeza de DNS cache do tor
    Nym {
        /// Quantas trocas seguidas
        #[arg(short, long, default_value_t = 1)]
        count: u32,
        /// Intervalo entre trocas em segundos (tor rate-limita)
        #[arg(short, long, default_value_t = 10)]
        interval: u64,
        /// Mostra o novo exit IP após cada troca
        #[arg(long)]
        show_ip: bool,
        /// Rotaciona o exit node automaticamente até encontrar um IP que NÃO seja bloqueado
        /// pelo site alvo (ex.: `sudo ghost nym --unblock https://www.shodan.io`)
        #[arg(long, value_name = "URL", num_args = 0..=1, default_missing_value = "https://www.shodan.io")]
        unblock: Option<String>,
    },
    /// Troca o país do Exit Node ao vivo (ex.: `ghost country nl`, `ch`, `de`, `us` ou `auto`)
    Country {
        /// Código ISO-2 do país (nl, ch, de, se, is, us, gb, jp, br) ou `auto` para automático
        code: String,
    },
    /// Mostra IP direto e IP de saída do tor (com verificação IsTor)
    Ip,
    /// Auditoria de vazamento: DNS local + consistência de IP
    Leak {
        /// Só DNS
        #[arg(long)]
        dns: bool,
        /// Só IP
        #[arg(long)]
        ip: bool,
    },
    /// Gera proxychains.conf encadeando proxies + tor
    Chain {
        /// Entradas: socks5://user:pass@host:port, http://host:port, host:port
        #[arg(long = "entry", value_name = "URL")]
        entries: Vec<String>,
        /// Modo do proxychains: strict | dynamic | random | round-robin
        #[arg(long, default_value = "strict")]
        mode: String,
        /// tor primeiro (proxies públicos só veem o exit do tor, nunca seu IP)
        #[arg(long)]
        tor_first: bool,
        /// Profundidade em random/round-robin
        #[arg(long, default_value_t = 2)]
        chain_len: usize,
        /// Caminho de saída alternativo
        #[arg(long)]
        out: Option<String>,
    },
    /// Baixa lista pública (via tor), valida cada proxy NA CADEIA tor→proxy e gera confs
    Proxies {
        /// Só estes países (ex.: --country US,NL)
        #[arg(long, value_delimiter = ',')]
        country: Vec<String>,
        /// Exclui países (ex.: --exclude CN,RU)
        #[arg(long, value_delimiter = ',')]
        exclude: Vec<String>,
        /// Só este protocolo: socks5 | socks4 | http
        #[arg(long)]
        protocol: Option<String>,
        /// Máx. candidatos a testar
        #[arg(long, default_value_t = 150)]
        limit: usize,
        /// Threads paralelas
        #[arg(long, default_value_t = 32)]
        workers: usize,
        /// Timeout por teste (segundos)
        #[arg(long, default_value_t = 8)]
        timeout: u64,
        /// Quantos confs individuais gerar
        #[arg(long, default_value_t = 10)]
        top: usize,
        /// Só baixa/filtra a lista, sem validar
        #[arg(long)]
        no_validate: bool,
    },
    /// Abre a interface gráfica local do ghost (127.0.0.1) em janela de aplicativo
    Ui {
        /// Porta local em 127.0.0.1 (default: 9159)
        #[arg(long)]
        port: Option<u16>,
        /// Não abre a janela automaticamente (apenas imprime a URL local)
        #[arg(long)]
        no_open: bool,
    },
    /// Gerencia MAC de interface (show | rotate | rotate-vendor | restore)
    Mac {
        /// Interface (default: a da rota default)
        iface: Option<String>,
        #[command(subcommand)]
        action: MacAction,
    },
    /// Kill switch: só o uid do tor pode falar com a internet (requer sudo)
    Killswitch {
        /// Libera acesso à rede local (RFC1918) ao ativar
        #[arg(long)]
        allow_lan: bool,
        #[command(subcommand)]
        action: SwitchAction,
    },
    /// VPN WireGuard integrada com kill switch próprio (+ modo VPN → Tor com `ghost run`)
    Vpn {
        #[command(subcommand)]
        action: VpnAction,
    },
    /// Proxy transparente: TODO TCP/DNS do sistema sai pelo tor (requer sudo)
    Transparent {
        #[command(subcommand)]
        action: SwitchAction,
    },
    /// Auditoria OPSEC completa da máquina
    Doctor,
    /// Painel interativo (TUI): tráfego ao vivo, identidade, ações por tecla
    Panel {
        /// Tema: dark | light | matrix | contrast | retro (default: config ui.theme)
        #[arg(long)]
        theme: Option<String>,
        /// Layout compacto
        #[arg(long)]
        compact: bool,
    },
    /// Firefox no sandbox: perfil efêmero, circuito exclusivo e prefs de anonimato (WebRTC/DoH off)
    Firefox {
        /// Identidade isolada (persona)
        #[arg(long)]
        persona: Option<String>,
        /// Saída limpa automática (`Tor → Proxy Limpo`) para abrir sites que bloqueiam o Tor (sem CAPTCHA)
        #[arg(long)]
        clean_exit: bool,
        /// Proxy de saída limpa explícito (`socks5://host:port` ou `http://host:port`)
        #[arg(long)]
        exit_proxy: Option<String>,
        /// Ativa ruído de cobertura anti-IA (DAITA) durante a navegação
        #[arg(long)]
        chaff: bool,
        /// Carrega uBlock Origin do sistema no perfil efêmero (quando instalado)
        #[arg(long)]
        ublock: bool,
        /// URL inicial e/ou argumentos do Firefox (ex.: https://x --private-window)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Navegador isolado no sandbox (firefox | librewolf | chromium | brave) com perfil efêmero + seccomp + Landlock
    Browser {
        /// Navegador: firefox | librewolf | chromium | brave
        #[arg(default_value = "firefox")]
        kind: String,
        /// Identidade isolada (persona)
        #[arg(long)]
        persona: Option<String>,
        /// Saída limpa automática (`Tor → Proxy Limpo` com auto-failover)
        #[arg(long)]
        clean_exit: bool,
        /// Proxy de saída limpa explícito (`socks5://host:port` ou `http://host:port`)
        #[arg(long)]
        exit_proxy: Option<String>,
        /// Ativa ruído de cobertura anti-IA (DAITA) durante a navegação
        #[arg(long)]
        chaff: bool,
        /// Carrega uBlock Origin do sistema no perfil efêmero (quando instalado)
        #[arg(long)]
        ublock: bool,
        /// URL inicial e/ou argumentos extras do navegador
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Interface virtual L3 TUN (`ghost0`) via tun2socks — roteamento moderno sem TransPort (requer sudo)
    Tun {
        #[command(subcommand)]
        action: TunAction,
    },
    /// Gera script endurecido para montar SUA própria saída limpa SOCKS5 em uma VPS barata (zero CAPTCHA)
    ExitSetup {
        /// IP ou domínio da sua VPS Linux
        host: String,
        /// Porta TCP do servidor SOCKS5 na VPS
        #[arg(short, long, default_value_t = 1080)]
        port: u16,
        /// Já grava a URL gerada como `tor.clean_exit` em `~/.config/ghost/config.toml`
        #[arg(long)]
        save: bool,
    },
    /// Integração com Desktop Linux: atalhos `.desktop` (Browser/Panel/Panic) e indicador de barra (Waybar/Polybar)
    Desktop {
        #[command(subcommand)]
        action: DesktopAction,
    },
    /// DNS Content Blocker integrado (ads, trackers, malware, adult, gambling, social — estilo Mullvad)
    Dns {
        #[command(subcommand)]
        action: DnsAction,
    },
    /// Split-tunneling dinâmico por PID via cgroup v2 (exclui apps JÁ abertos do túnel; estilo Mullvad)
    SplitTunnel {
        #[command(subcommand)]
        action: SplitTunnelAction,
    },
    /// Lockdown persistente (mantém rede travada mesmo se o túnel cair ou reiniciar; sem apagar caches como `panic`)
    Lockdown {
        #[command(subcommand)]
        action: SwitchAction,
    },
    /// Exporta ou importa todas as configurações de privacidade (`config.toml`)
    Settings {
        #[command(subcommand)]
        action: SettingsAction,
    },
    /// Endurecimento reversível de kernel `sysctl` (estilo Whonix security-misc: tcp_timestamps, kptr, bpf, ptrace)
    Harden {
        #[command(subcommand)]
        action: HardenAction,
    },
    /// Limpa metadados EXIF/GPS/XMP/autoria de JPEG, PNG e PDF offline (estilo Tails MAT2)
    Scrub {
        /// Arquivo de entrada (JPEG, PNG ou PDF)
        file: String,
        /// Caminho de saída (padrão: <arquivo>.clean.<ext>)
        #[arg(short, long)]
        out: Option<String>,
        /// Sobrescreve o arquivo original no lugar
        #[arg(long)]
        in_place: bool,
    },
    /// Compartilha um arquivo ou porta TCP local via Onion Service v3 efêmero (estilo OnionShare + PoW anti-DDoS)
    Share {
        /// Caminho do arquivo ou número da porta TCP local (ex.: `./doc.pdf` ou `8080`)
        target: String,
        /// Desativa token aleatório na URL (usa apenas `/<arquivo>`)
        #[arg(long)]
        public: bool,
        /// Ativa Proof-of-Work anti-DDoS do Tor (>= 0.4.8)
        #[arg(long, default_value_t = true)]
        pow: bool,
    },
    /// Perfis rápidos OPSEC: `daily` (rápido + sandbox), `balanced` (Tor global + Conflux + LAN) ou `stealth` (máximo)
    Mode {
        /// Perfil desejado: `daily`, `balanced` ou `stealth`
        profile: String,
    },
    /// Sandbox FAIL-CLOSED por namespaces: app sem rota pra internet, só tor (circuito exclusivo por app)
    Run {
        /// Identidade isolada (persona); default = instância principal
        #[arg(long)]
        persona: Option<String>,
        /// Nova identidade (NEWNYM) a cada N segundos
        #[arg(long)]
        rotate: Option<u64>,
        /// Hostname dentro do sandbox (default: aleatório)
        #[arg(long)]
        hostname: Option<String>,
        /// Usa o HOME real (default: tmpfs efêmero)
        #[arg(long)]
        keep_home: bool,
        /// Sem X11/Wayland: isola ao máximo (sem keylog/screenshot via X, sem sockets abstratos)
        #[arg(long)]
        no_gui: bool,
        /// Permite HTTP puro/portas sem TLS (PADRÃO é só TLS + .onion)
        #[arg(long)]
        allow_plain: bool,
        /// Saída limpa automática (`Tor → Proxy Limpo`) anti-bloqueio Cloudflare/sites
        #[arg(long)]
        clean_exit: bool,
        /// Proxy de saída limpa explícito (`socks5://host:port` ou `http://host:port`)
        #[arg(long)]
        exit_proxy: Option<String>,
        /// Ativa ruído de cobertura anti-IA (DAITA) durante a execução
        #[arg(long)]
        chaff: bool,
        /// Comando e argumentos (use `--` antes)
        #[arg(trailing_var_arg = true, required = true)]
        cmd: Vec<String>,
    },
    /// Split-tunneling: roda UM app fora do Tor/kill switch (jogos UDP, bancos, streaming; requer sudo)
    Bypass {
        /// Comando e argumentos a executar fora do túnel Tor (use `--` antes)
        #[arg(trailing_var_arg = true, required = true)]
        cmd: Vec<String>,
    },
    /// Sincroniza ou audita o relógio via consenso HTTPS sobre Tor (sem NTP UDP; estilo Whonix sdwdate)
    TimeSync {
        /// (sudo) Ajusta o relógio do sistema para a mediana das fontes HTTPS
        #[arg(long)]
        apply: bool,
    },
    /// Botão de emergência OPSEC: trava 100% da rede, mata sandboxes, limpa caches/clipboard e gira MAC (sudo)
    Panic,
    /// Identidades tor isoladas (guards/circuits próprios por persona)
    Persona {
        #[command(subcommand)]
        action: PersonaAction,
    },
    /// Bridges (transportes plugáveis) — contorna DPI/censura do tor direto
    Bridges {
        #[command(subcommand)]
        action: BridgeAction,
    },
    /// Watchdog: rearma o kill switch, sincroniza relógio via Tor e relança o tor se cair
    Watchdog {
        /// Segundos entre verificações
        #[arg(long, default_value_t = 5)]
        interval: u64,
        /// Roda em background (pidfile + log)
        #[arg(long)]
        detach: bool,
        /// Encerra um watchdog em background
        #[arg(long)]
        stop: bool,
        /// Relança o tor mesmo sem kill switch armado
        #[arg(long)]
        keep_tor: bool,
        /// Mantém ruído de cobertura anti-IA (DAITA) ativo em background
        #[arg(long)]
        chaff: bool,
    },
    /// Serviços systemd (usuário ou `--system` com sudo para VPN/kill switch automático no boot)
    Service {
        /// Instala/gerencia serviços de SISTEMA (/etc/systemd/system, requer sudo)
        #[arg(long, global = true)]
        system: bool,
        /// (com --system install) Libera acesso à rede local (RFC1918) no boot
        #[arg(long, global = true)]
        allow_lan: bool,
        /// (com --system install) Ativa ruído anti-IA (DAITA) automaticamente no boot
        #[arg(long, global = true)]
        chaff: bool,
        /// (com --system install) Sobe WireGuard/AmneziaWG (.conf) + Tor no boot (modo VPN → Tor)
        #[arg(long, global = true)]
        vpn: Option<String>,
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// (interno) bloqueio de rede pré-boot invocado por ghost-early-boot.service
    #[command(name = "_early-boot-block", hide = true)]
    EarlyBootBlock,
    /// (interno) roda o tor em foreground para o systemd
    #[command(name = "_tor-foreground", hide = true)]
    TorForeground,
    /// (interno) relay unix→TCP que expõe o tor privilegiado ao usuário
    #[command(name = "_relay", hide = true)]
    Relay {
        /// Caminho do unix socket a criar
        #[arg(long)]
        listen: String,
        /// Endereço TCP do SOCKS do tor
        #[arg(long)]
        upstream: String,
    },
}

#[derive(Subcommand)]
pub enum BridgeAction {
    /// Instala linhas (use --bridge), ativa Snowflake zero-config (--snowflake) ou religa as salvas
    Enable {
        /// Usa Snowflake WebRTC integrado (zero configuração manual; disfarça Tor de chamada de vídeo)
        #[arg(long)]
        snowflake: bool,
        #[arg(long = "bridge", value_name = "LINE")]
        lines: Vec<String>,
    },
    /// Desliga as bridges (mantém salvas) e volta ao tor direto
    Disable,
    /// Mostra bridges, plugin e bootstrap
    Status,
    /// Como obter linhas de bridge
    Howto,
}

#[derive(Subcommand)]
pub enum ServiceAction {
    /// Instala e ativa ghost-tor.service + ghost-watchdog.service (usuário)
    Install,
    Remove,
    Status,
}

#[derive(Subcommand)]
pub enum PersonaAction {
    /// Cria e inicia uma persona
    Create { name: String },
    /// Lista personas com estado e exit IP
    List,
    /// Para e apaga uma persona
    Remove { name: String },
    Start { name: String },
    Stop { name: String },
}

#[derive(Subcommand)]
pub enum MacAction {
    Show,
    /// MAC totalmente aleatório
    Rotate,
    /// Aleatório preservando o OUI do fabricante (menos suspeito)
    RotateVendor,
    /// Restaura o MAC permanente
    Restore,
}

#[derive(Subcommand)]
pub enum VpnAction {
    /// Sobe túnel WireGuard/AmneziaWG a partir de um .conf + arma kill switch VPN (requer sudo)
    Up {
        /// Caminho do arquivo WireGuard (.conf)
        conf: String,
        /// Libera acesso à rede local (roteador, NAS, impressora, SSH na LAN)
        #[arg(long)]
        allow_lan: bool,
        /// Multihop: 2º arquivo WireGuard (.conf) de saída em outro país (entrada → saída)
        #[arg(long)]
        exit: Option<String>,
        /// Criptografia pós-quântica: arquivo Rosenpass (.toml) para rotação contínua de PSK ML-KEM/McEliece
        #[arg(long)]
        pq: Option<String>,
    },
    /// Derruba o túnel WireGuard ativo e remove o kill switch VPN (requer sudo)
    Down,
    /// Rotaciona a PrivateKey de um arquivo WireGuard/AmneziaWG (.conf) e exibe a nova PublicKey
    RotateKey {
        /// Caminho do arquivo WireGuard (.conf)
        conf: String,
    },
    /// Mostra o estado do túnel WireGuard e do kill switch VPN
    Status,
}

#[derive(Subcommand)]
pub enum SwitchAction {
    On,
    Off,
    Status,
}

#[derive(Subcommand)]
pub enum TunAction {
    /// Cria e ativa a interface virtual `ghost0` conectada ao Tor SOCKS5 (requer sudo)
    Up,
    /// Desativa e remove a interface `ghost0` (requer sudo)
    Down,
    /// Mostra estado da interface `ghost0` e backend tun2socks disponível
    Status,
}

#[derive(Subcommand)]
pub enum DesktopAction {
    /// Instala atalhos de menu (`Ghost Browser`, `Ghost Panel`, `Ghost PANIC!`) em ~/.local/share/applications
    Install,
    /// Remove os atalhos instalados
    Remove,
    /// Imprime indicador compacto para Waybar/Polybar/i3bar/XFCE Panel
    Bar {
        /// Formato JSON compatível com Waybar custom module
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum DnsAction {
    /// Mostra categorias e quantidade de regras ativas no DNS Content Blocker
    Status,
    /// Configura categorias de bloqueio DNS (salva em config.toml)
    Set {
        #[arg(long)]
        block_ads: bool,
        #[arg(long)]
        block_trackers: bool,
        #[arg(long)]
        block_malware: bool,
        #[arg(long)]
        block_adult: bool,
        #[arg(long)]
        block_gambling: bool,
        #[arg(long)]
        block_social: bool,
        /// Desliga todas as categorias de bloqueio
        #[arg(long)]
        clear: bool,
    },
    /// Baixa blocklists completas (HaGeZi) através do Tor
    Update,
}

#[derive(Subcommand)]
pub enum SplitTunnelAction {
    /// Exclui um processo JÁ em execução (PID) do túnel via cgroup v2 (requer sudo)
    Add { pid: u32 },
    /// Devolve um processo excluído (PID) para dentro do túnel (requer sudo)
    Remove { pid: u32 },
    /// Lista PIDs atualmente excluídos via cgroup v2 e apps persistentes em config.toml
    List,
    /// Remove todos os processos do split-tunnel (requer sudo)
    Clear,
    /// Adiciona um nome de app (ex.: `opencode`, `agy`) à lista persistente de auto-bypass do watchdog
    AppAdd { name: String },
    /// Remove um nome de app da lista persistente de auto-bypass
    AppRemove { name: String },
    /// Adiciona um domínio (ex.: `shodan.io`) ao auto-bypass por domínio via nftables (@bypass_v4)
    DomainAdd { domain: String },
    /// Remove um domínio do auto-bypass por domínio
    DomainRemove { domain: String },
}

#[derive(Subcommand)]
pub enum SettingsAction {
    /// Exporta `~/.config/ghost/config.toml` para um arquivo (backup/migração)
    Export { path: String },
    /// Valida e importa configurações de um arquivo TOML para `~/.config/ghost/config.toml`
    Import { path: String },
}

#[derive(Subcommand)]
pub enum HardenAction {
    /// Aplica parâmetros sysctl OPSEC no kernel e salva backup dos valores originais (requer sudo)
    Apply,
    /// Mostra o estado atual de todos os parâmetros sysctl OPSEC
    Status,
    /// Restaura os parâmetros sysctl originais salvos antes do apply (requer sudo)
    Restore,
}
