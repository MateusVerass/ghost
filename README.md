<p align="center">
  <img src="assets/banner.jpg" alt="ghost — OPSEC Anonymity Toolkit" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-2021-orange?style=flat-square&logo=rust" alt="Rust" />
  <img src="https://img.shields.io/badge/Platform-Linux-informational?style=flat-square&logo=linux" alt="Linux" />
  <img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="MIT License" />
  <img src="https://github.com/MateusVerass/ghost/actions/workflows/ci.yml/badge.svg" alt="CI" />
</p>

# ghost

**OPSEC toolkit de anonimato para Linux em Rust** — sandbox de aplicações *fail-closed* via **namespaces + Landlock + seccomp-bpf** (circuito Tor exclusivo por execução, multi-navegador e **saída limpa com auto-failover**), backend **Tor (Conflux `latency`) / Arti (Rust)**, **cache DNS local + Content Blocker transparente (`<0,2ms`)**, firewall atômico **`nftables` / `iptables`**, **split-tunneling por app (`cgroup v2`) e por domínio (`nftables @bypass_v4`)**, VPN **WireGuard / AmneziaWG**, bridges **Snowflake WebRTC**, ruído anti-IA (**DAITA chaff**), **interface gráfica embutida (`ghost ui` + ícone no Menu de Aplicativos)** e painel TUI ao vivo.

---

## Instalação

```bash
git clone https://github.com/MateusVerass/ghost.git
cd ghost
./install.sh
```

Opções do instalador:
- `./install.sh --vpn` — instala e **já ativa o `ghost` como VPN padrão da máquina inteira** no boot (IP anônimo imediato).
- `./install.sh --check` — verifica dependências e suporte a namespaces do kernel.
- `./install.sh --skip-deps` — compila e instala sem chamar `apt`/`pacman`/`dnf`.
- `./install.sh --prefix ~/.local` — instala sem root em `~/.local/bin/ghost`.

> Requisito para o sandbox sem root: `kernel.unprivileged_userns_clone=1`.

---

## Início rápido

### Sem root (por aplicação — recomendado)

```bash
ghost on                                 # sobe o Tor dedicado do usuário
ghost firefox                            # Firefox efêmero (circuito próprio, WebRTC/DoH off)
ghost firefox --clean-exit               # Tor → Saída limpa (abre sites que bloqueiam o Tor / sem CAPTCHA)
ghost run -- curl https://ifconfig.me    # roda qualquer app no sandbox fail-closed (só TLS + .onion)
ghost panel                              # painel TUI com tráfego ao vivo, DNS e personas
```

### Com root (VPN principal automática em casa)

```bash
# 1) Opcional: esconde o Tor do seu provedor como chamada WebRTC (zero config!)
ghost bridges enable --snowflake

# 2) Liga na máquina inteira + LAN liberada + ruído anti-IA (DAITA) + watchdog automático
sudo ghost on --allow-lan --chaff
sudo ghost service install --system --allow-lan --chaff   # inicia sozinho em todo boot!

# 3) Precisa abrir UM app fora do Tor (jogo UDP, banco, streaming) sem desligar o resto?
sudo ghost bypass -- <app>

# Alternativa com WireGuard / AmneziaWG no boot + Tor sob demanda (Você → VPN → Tor)
sudo ghost vpn up /caminho/wg0.conf --allow-lan
sudo ghost service install --system --allow-lan --vpn /caminho/wg0.conf

# Emergência (trava 100% da rede, mata sandboxes, limpa caches/clipboard e gira MAC)
sudo ghost panic

# Desfazer tudo (VPN, Tor, lockdown e regras iptables)
sudo ghost off
```

---

## Como funciona

```mermaid
flowchart LR
    subgraph Modo1["1. Por App (sem root)"]
        A["App / Firefox<br/>(ghost run / ghost firefox)"] -->|Namespaces + Landlock<br/>só loopback + TLS/ClientHello| B["Relay 127.0.0.1:9050"]
        B -->|Unix Socket| C["Tor Dedicado / Persona"]
    end

    subgraph Modo2["2. Máquina Inteira (sudo ghost on)"]
        D["Todo o Sistema"] -->|iptables atômico<br/>GHOST_NAT + GHOST_KS + FORWARD| C
    end

    subgraph Modo3["3. VPN → Tor (sudo ghost vpn up)"]
        E["Sistema + ghost run"] -->|GHOST_VPN4/6| F["WireGuard (wg0)"]
        F -->|esconde Tor do ISP| C
    end

    C -->|obfs4 / webtunnel opcional| G(("Rede Tor<br/>3 saltos"))
    G --> H["Internet / .onion"]
```

---

## Painel TUI (`ghost panel`)

Tráfego ao vivo (download/upload nos últimos 60s), bootstrap, exit IP, veredito de DNS e troca de personas:

```text
┌ ghost ─────────────────────────────────────────────────────────────────────────────────┐
│  ghost   TÚNEL ATIVO   obfs4 · 2   default · nyms 0                                    │
└────────────────────────────────────────────────────────────────────────────────────────┘
┌ TÚNEL ─────────────────────┐┌ TRÁFEGO ↓ download ↑ up┐┌ LOG ───────────────────────────┐
│ ████100% bootstrapped ████ ││ 4.8 MB/│               ││ 002s exit 204.8.96.67 · tor=tr │
│ circuits 17  ·  tor 0.4.9. ││        │               ││ 000s DNS 9.9.9.9 bloqueado/ok  │
│ bridges obfs4 · 2  ·  User ││        │               ││ 000s DNS 1.1.1.1 bloqueado/ok  │
└────────────────────────────┘│        │               ││ 000s painel iniciado · tema da │
┌ IDENTIDADE ────────────────┐│        │           ⢰   ││                                │
│ IP direto  203.0.113.42    ││        │           ⢸   ││                                │
│ IP de saída 204.8.96.67    ││ 2.4 MB/│           ⢸   ││                                │
│          ANÔNIMO ✓         ││        │           ⢸   ││                                │
│                            ││        │           ⠘⡄  ││                                │
└────────────────────────────┘│        │            ⡇  ││                                │
DNS 0/2 vazam ✓               │        │           ⢰⡇  ││                                │
                              │        │           ⠘⡄  ││                                │
                              │ 0      │            ⢇⡀ ││                                │
                              │        └────────────── ││                                │
                              │     -60s     -30  gora ││                                │
                              └────────────────────────┘└────────────────────────────────┘
↓ total 3.1 MB  ↑ total 945.3 KB   ↑ 0 B/s   ↓ 0 B/s
 N ova identidade   L eak   I Ps   P ersona   S tart/stop   T ema   ? ajuda   Q sair
```

Teclas: `N` nova identidade · `L` leak test DNS · `I` reconsultar IPs · `P` trocar persona · `S` ligar/parar Tor · `C` alternar DAITA chaff · `B` alternar bridges · `V` status VPN/TUN · `T` tema · `?` ajuda · `Q` sair.

---

## Principais recursos

- **Interface Gráfica Local + Menu de Aplicativos (`ghost ui` / `ghost desktop install`):** dashboard desktop moderno em `127.0.0.1:9159` (protegido contra CSRF e DNS rebinding, zero dependências pesadas) com gráfico de tráfego suavizado ao vivo, telemetria OPSEC (`BBR+FQ`, score `sysctl`), teste de latência Tor, seletor de país, DNS Blocker, Split-Tunnel visual e ícone **Ghost** direto no menu de aplicativos Linux.
- **Cache DNS Transparente + Content Blocker (`<0,2ms`):** proxy DNS em memória na frente do `DNSPort` do Tor (`127.0.0.1:5401 → 5400`) que responde domínios cacheados em `<0,2ms`, bloqueia ads/trackers/malware (HaGeZi) e sufixos locais (`.lan`/`.local`) e corta consultas IPv6 `AAAA` no modo IPv4-only.
- **Sandbox *fail-closed* + Seccomp-BPF (`ghost run` / `ghost browser`):** namespaces + **Landlock** + **seccomp-bpf** (bloqueia `io_uring`, `bpf`, `ptrace`, `userfaultfd`, `unshare`, módulos do kernel) + token `IsolateSOCKSAuth` único por execução. Suporta **Firefox, LibreWolf, Chromium e Brave** com perfil efêmero e `--ublock`.
- **Saída Limpa com Auto-Failover & VPS Própria (`--clean-exit` / `ghost exit-setup`):** encadeia **`App → Tor (3 saltos) → Saída Limpa → Site`** com rotação automática se um proxy cair, ou gera em 1 comando um nó SOCKS5 próprio endurecido (`microsocks`) na sua VPS.
- **Firewall `nftables` Nativo, Interface `TUN` & Backend `Arti`:** suporte a `firewall.backend = "auto" | "nftables" | "iptables"` (`table inet ghost` dual-stack para Tor, VPN e panic), interface L3 `ghost0` (`sudo ghost tun up`) e backend Tor 100% em Rust (`tor.backend = "arti"`).
- **Split-Tunneling por App e por Domínio (`ghost bypass` / `ghost split-tunnel`):** executa processos autorizados fora do Tor via `xt_owner` (`--gid-owner ghost-bypass`, preservando grupos suplementares do usuário), auto-sync de apps via `cgroup v2` validado por `/proc/<pid>/exe` (`bypass_apps`) e **auto-bypass por domínio** via set dinâmico `nftables @bypass_v4` (`bypass_domains`, ex.: `shodan.io`).
- **Rotação Inteligente Anti-Bloqueio (`ghost nym --unblock [URL]`):** rotaciona circuitos Tor automaticamente até encontrar um exit IP livre de bloqueio Cloudflare/HTTP 403, com atualização periódica do Exit IP em `/run/ghost-status.json` (leitura de `ghost status` e `ghost ui` sem `sudo`).
- **Bridges Snowflake Zero-Config (`ghost bridges enable --snowflake`):** disfarça o tráfego Tor de chamada de vídeo WebRTC sem precisar buscar nem colar linhas manuais (além de `obfs4` e `webtunnel` via `lyrebird`).
- **Proteção Anti-IA estilo DAITA (`--chaff`):** injeta rajadas TLS com *padding* RFC 7685 aleatório pelo túnel para embaralhar *Website Fingerprinting* por tempo/volume no ISP.
- **VPN WireGuard & AmneziaWG (`ghost vpn`):** detecta automaticamente configs **AmneziaWG** (`awg-quick`, anti-DPI) ou WireGuard padrão (`wg-quick`) com kill switch dedicado (`nftables` / `iptables` + `FORWARD`).
- **`ghost time-sync`, `sudo ghost panic` & `ghost desktop`:** sincronização de relógio HTTPS sobre Tor, lockdown de emergência, atalhos `.desktop` e módulo JSON para **Waybar / Polybar / XFCE**.
- **CI/CD & Empacotamento `.deb`:** GitHub Actions com `cargo test`, `clippy`, `cargo audit`, releases automáticos e `packaging/build-deb.sh`.

---

## Comandos

| Comando | Descrição |
|---|---|
| `ghost on [--allow-lan] [--chaff]` / `ghost off` | Liga tudo (com watchdog automático sob `sudo`) / desfaz tudo |
| `ghost firefox [--clean-exit] [--chaff] [URL]` | Firefox efêmero isolado (com saída limpa opcional sem CAPTCHA) |
| `ghost browser <firefox\|librewolf\|chromium\|brave> [--clean-exit] [--ublock]` | Navegador isolado com perfil efêmero, Landlock + seccomp-bpf e failover |
| `ghost exit-setup <VPS_IP> [--port 1080] [--save]` | Gera script endurecido para montar sua própria saída limpa SOCKS5 |
| `sudo ghost tun up\|down\|status` | Interface virtual L3 `ghost0` via `tun2socks` |
| `ghost ui [--port 9159] [--no-open]` | Abre a interface gráfica local (dashboard, tráfego ao vivo, split-tunnel e DNS) |
| `ghost desktop install\|remove\|bar [--json]` | Instala ícone **Ghost** + atalhos `.desktop` no menu de aplicativos e indicador Waybar/Polybar |
| `ghost dns set --block-ads --block-trackers --block-malware` · `update` · `status` | Cache DNS transparente + Content Blocker (`<0,2ms` antes do Tor) |
| `sudo ghost split-tunnel add\|remove\|clear <PID>` · `app-add\|app-remove` · `domain-add\|domain-remove` · `list` | Split-tunneling dinâmico por PID/App (`cgroup v2`) e por Domínio (`nftables @bypass_v4`) |
| `sudo ghost lockdown on\|off` · `status` | Lockdown persistente (mantém rede travada sem apagar sessão/caches) |
| `ghost settings export\|import <arquivo.toml>` | Exporta/importa toda a configuração de privacidade |
| `ghost vpn rotate-key <wg.conf>` | Rotaciona a chave privada WireGuard/AmneziaWG (0600) e imprime a pública |
| `ghost run [--clean-exit] [--chaff] [--persona X] [--no-gui] -- <cmd>` | Executa app no sandbox fail-closed com circuito próprio |
| `sudo ghost bypass -- <cmd>` | Roda um app específico fora do Tor sem desligar o kill switch |
| `ghost bridges enable --snowflake` · `--bridge LINE` · `disable` · `status` | Bridges WebRTC zero-config ou `obfs4`/`webtunnel` |
| `sudo ghost vpn up <wg.conf> [--allow-lan]` · `down` · `status` | VPN WireGuard / AmneziaWG + kill switch dedicado |
| `ghost time-sync [--apply]` | Audita/sincroniza relógio via consenso HTTPS sobre Tor (sem NTP) |
| `sudo ghost panic` | Lockdown 100% da rede + encerra sandboxes/Tor + limpa caches + gira MAC |
| `sudo ghost harden apply\|status\|restore` | Aplica/reverte hardening `sysctl` OPSEC + TCP BBR/FQ persistentes (`/etc/sysctl.d`) |
| `ghost scrub <arquivo> [--in-place]` | Limpa metadados (EXIF/GPS/COM/trailers após EOI em JPEG, chunks PNG, Info/XMP em PDF) |
| `ghost share <arquivo\|porta> [--public] [--pow]` | Compartilha arquivo (streaming) ou porta local via Onion Service v3 efêmero |
| `ghost mode <stealth\|speed\|paranoid\|default>` | Perfis rápidos de OPSEC/velocidade |
| `ghost service install\|remove\|status [--system] [--allow-lan] [--chaff] [--vpn CONF]` | Inicialização automática no boot (usuário ou sistema) |
| `ghost persona create\|list\|start\|stop\|remove <nome>` | Gerencia identidades Tor isoladas (guards próprios) |
| `ghost panel [--theme dark\|light\|matrix\|contrast\|retro] [--compact]` | Painel TUI interativo |
| `ghost status` · `ghost ip` · `ghost nym [--unblock URL]` · `ghost leak` · `ghost doctor` | Estado (sem `sudo` via `/run/ghost-status.json`), rotação inteligente de circuito e auditoria OPSEC |
| `sudo ghost mac [iface] show\|rotate\|rotate-vendor\|restore` | Rotação de endereço MAC |
| `ghost proxies` · `ghost chain` | Validação de proxies via Tor e geração de `proxychains.conf` |

---

## Configuração opcional

Arquivo `~/.config/ghost/config.toml` (criado automaticamente quando necessário):

```toml
[tor]
isolate_dest = true
max_circuit_dirtiness = 600
conflux = true             # multipath Tor (mais banda e menor latência)
conflux_ux = "latency"     # latency (menor TTFB p/ web) | throughput
exit_countries = ["nl", "ch"]
exclude_exit_countries = ["cn", "ru"]
# clean_exit = "socks5://198.51.100.10:1080"  # saída limpa fixa opcional (anti-CAPTCHA)

[bridges]
enabled = false
snowflake = false          # true ativa WebRTC Snowflake zero-config

[firewall]
allow_lan = false          # true libera RFC1918 (LAN doméstica) com kill switch
backend = "auto"           # auto (nftables se disponível) | nftables | iptables
bypass_apps = []           # ex.: ["opencode", "agy"] — auto-sync via cgroup v2 (/proc/PID/exe)
bypass_domains = []        # ex.: ["shodan.io"] — auto-bypass via nftables @bypass_v4

[chaff]
enabled = false            # true mantém ruído anti-IA (DAITA) ativo no túnel
min_ms = 4000
max_ms = 18000

[ui]
theme = "dark"             # dark | light | matrix | contrast | retro
compact = false
```

---

## Notas de segurança

- **Kill switch ativo bloqueia a internet comum por design**; use `sudo ghost off` para restaurar.
- **Tor só transporta TCP** (sem UDP/VoIP/jogos) e não protege contra correlação ponta-a-ponta por adversário global; use HTTPS sempre, bridges se o ISP filtrar Tor, ou `ghost vpn` + `ghost run` (`VPN → Tor`).
- **Apps GUI em X11** compartilham o servidor X; para isolamento máximo use `--no-gui` ou Wayland.
- Rode `sudo ghost doctor` antes de operações sensíveis.

## Licença

[MIT](LICENSE)
