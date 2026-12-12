<p align="center">
  <img src="assets/banner.jpg" alt="ghost — OPSEC Anonymity Toolkit" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-2021-orange?style=flat-square&logo=rust" alt="Rust" />
  <img src="https://img.shields.io/badge/Platform-Linux-informational?style=flat-square&logo=linux" alt="Linux" />
  <img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="MIT License" />
  <img src="https://img.shields.io/badge/Tests-40%20passing-brightgreen?style=flat-square" alt="40 Tests Passing" />
</p>

# ghost

**OPSEC toolkit de anonimato para Linux em Rust** — sandbox de aplicações *fail-closed* via namespaces + Landlock, identidades Tor isoladas (personas), kill switch atômico não-destrutivo, VPN WireGuard integrada (`VPN → Tor`), bridges anti-DPI e painel TUI ao vivo.

---

## Instalação

```bash
git clone https://github.com/MateusVerass/ghost.git
cd ghost
./install.sh
```

Opções do instalador:
- `./install.sh --check` — verifica dependências e suporte a namespaces do kernel.
- `./install.sh --skip-deps` — compila e instala sem chamar `apt`/`pacman`/`dnf`.
- `./install.sh --prefix ~/.local` — instala sem root em `~/.local/bin/ghost`.

> Requisito para o sandbox sem root: `kernel.unprivileged_userns_clone=1`.

---

## Início rápido

### Sem root (por aplicação — recomendado)

```bash
ghost on                                 # sobe o Tor dedicado do usuário
ghost run -- curl https://ifconfig.me    # roda qualquer app no sandbox fail-closed (só TLS + .onion)
ghost firefox                            # Firefox efêmero (WebRTC/DoH off, anti-fingerprint)
ghost panel                              # painel TUI com tráfego ao vivo, DNS e personas
```

### Com root (máquina inteira ou VPN)

```bash
# Modo 1 — Máquina inteira pelo Tor + kill switch atômico + watchdog
sudo ghost on --allow-lan                # --allow-lan mantém acesso à rede local (roteador/NAS/SSH)
sudo ghost service install --system --allow-lan   # sobe automaticamente no boot

# Modo 2 — WireGuard no sistema + Tor sob demanda (Você → WireGuard → Tor)
sudo ghost vpn up /caminho/wg0.conf --allow-lan
ghost firefox                            # navega via Tor por cima da VPN

# Desfazer tudo (VPN, Tor e regras iptables)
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

Teclas: `N` nova identidade · `L` leak test DNS · `I` reconsultar IPs · `P` trocar persona · `S` ligar/parar Tor · `T` tema (`dark`, `light`, `matrix`, `contrast`, `retro`) · `?` ajuda · `Q` sair.

---

## Principais recursos

- **Sandbox *fail-closed* (`ghost run` / `ghost firefox`):** namespaces (`user`, `net`, `pid`, `mount`, `uts`, `ipc`) + **Landlock**. Dentro do sandbox só existe `lo` — sem rota para a internet. Por padrão exige **TLS (`ClientHello`) ou `.onion`** (`--allow-plain` libera HTTP puro) e isola `/home`, `/dev/shm`, `/run/dbus`, hostname e `machine-id`.
- **Personas isoladas (`ghost persona`):** cada persona tem `DataDirectory`, entry guards, circuits e sockets próprios, evitando correlação entre atividades diferentes.
- **Kill switch atômico e não-destrutivo (`iptables-restore`):** usa chains dedicadas (`GHOST_*`) sem alterar policies padrão nem tocar em regras do UFW/Docker. Bloqueia IPv4, IPv6 e `FORWARD` (VMs/containers), com `--allow-lan` opcional.
- **VPN WireGuard integrada (`ghost vpn`):** sobe um perfil `.conf` do WireGuard com kill switch dedicado; apps executados com `ghost run` ou `ghost firefox` trafegam automaticamente em `WireGuard → Tor`.
- **Bridges (`ghost bridges`):** suporte a `obfs4` e `webtunnel` via `lyrebird` com validação anti-injeção e rollback automático.
- **Watchdog & systemd (`ghost watchdog` / `ghost service`):** rearma o kill switch caso alguma regra seja removida e relança o Tor automaticamente.
- **Auditoria & utilitários:** `ghost doctor` (checagem OPSEC completa), `ghost leak` (IP + sonda DNS TXT), `ghost mac` (rotação de MAC) e `ghost proxies` / `ghost chain` (proxychains validados na cadeia real).

---

## Comandos

| Comando | Descrição |
|---|---|
| `ghost on [--allow-lan]` / `ghost off` | Liga tudo (usuário ou sistema com `sudo`) / desfaz tudo |
| `ghost run [--persona X] [--rotate S] [--no-gui] [--allow-plain] -- <cmd>` | Executa app no sandbox fail-closed |
| `ghost firefox [URL]` | Firefox isolado com perfil efêmero e prefs de privacidade |
| `sudo ghost vpn up <wg.conf> [--allow-lan]` · `down` · `status` | VPN WireGuard + kill switch dedicado |
| `ghost persona create\|list\|start\|stop\|remove <nome>` | Gerencia identidades Tor isoladas |
| `ghost bridges enable\|disable\|status\|howto` | Configura bridges `obfs4` / `webtunnel` |
| `ghost panel [--theme dark\|light\|matrix\|contrast\|retro] [--compact]` | Painel TUI interativo |
| `ghost status` · `ghost ip` · `ghost nym` · `ghost leak` · `ghost doctor` | Estado, troca de circuito e auditoria |
| `sudo ghost killswitch [--allow-lan] on\|off\|status` | Controla o kill switch manualmente |
| `sudo ghost transparent on\|off\|status` | Controla o proxy transparente manualmente |
| `sudo ghost mac [iface] show\|rotate\|rotate-vendor\|restore` | Rotação de endereço MAC |
| `ghost service install\|remove\|status [--system] [--allow-lan]` | Serviços systemd (usuário ou boot do sistema) |
| `ghost proxies` · `ghost chain` | Validação de proxies via Tor e geração de `proxychains.conf` |

---

## Configuração opcional

Arquivo `~/.config/ghost/config.toml` (criado automaticamente quando necessário):

```toml
[tor]
isolate_dest = true
max_circuit_dirtiness = 120
exit_countries = ["nl", "ch"]
exclude_exit_countries = ["cn", "ru"]
# exclude_nodes = ["xx"]   # exclui de todos os saltos (use com moderação)

[firewall]
allow_lan = false          # true libera RFC1918 (LAN doméstica) com kill switch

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
