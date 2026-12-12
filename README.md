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

**OPSEC toolkit de anonimato em Rust** — sandbox de app *fail-closed* por namespaces + Landlock,
identidades Tor isoladas (personas), kill switch atômico não-destrutivo, VPN WireGuard integrada,
verificação honesta de vazamentos e painel TUI ao vivo.

Não é um clone do anonsurf. O anonsurf liga o tor no sistema inteiro (tudo-ou-nada,
root, uma identidade só, iptables/LD_PRELOAD). O ghost inverte: **identidade por app,
isolamento pelo kernel, sem root, sem VM, sem LD_PRELOAD.**

## Os 3 pilares

### 1. `ghost run` — sandbox fail-closed (sem root)

```bash
ghost run -- curl https://ifconfig.me
ghost run --persona work -- firefox
ghost run --rotate 300 -- python3 scraper.py
ghost run --allow-plain -- some-tool   # opt-in pra HTTP puro (NÃO é o padrão)
```

### `ghost firefox` — navegador anônimo com um comando

```bash
ghost firefox                         # janela nova, perfil efêmero (some ao fechar)
ghost firefox https://exemplo.com     # já abrindo uma página
```

O Firefox **ignora** `http_proxy` do ambiente — dentro do sandbox ele tentaria
conexão direta e bateria no fail-closed. O `ghost firefox` resolve isso criando
um perfil efêmero (no tmpfs do sandbox) com: SOCKS5 do túnel com **DNS remoto**,
WebRTC desligado (sem vazamento de IP local por WebRTC), `resistFingerprinting`,
cookies isolados por site e apagados ao fechar, sem telemetria/atualizações/
senhas. Perfil sempre efêmero: cada execução é uma identidade nova.

**Validado ao vivo**: janela real no display (`xwininfo`: *"Congratulations.
This browser is configured to use Tor. — Mozilla Firefox"*), e screenshot
headless de `check.torproject.org` renderizado de dentro do sandbox com
`This browser is configured to use Tor`. Observação: `meuip.com.br` mostra um
desafio anti-bot para exits do Tor — isso é o site, não o ghost; use
`check.torproject.org` pra confirmar.

Detalhes que o teste do Firefox revelou (e foram corrigidos): o sandbox interno
do Firefox escreve `/proc/self/uid_map` ao criar um userns aninhado (Landlock
precisa permitir escrita em `/proc`); o perfil precisa ficar no tmpfs gravável;
e se quem invocou o ghost morrer, o namespace inteiro é derrubado (nenhum app
órfão fica com rede).

**Padrão do sandbox: só TLS + .onion** (`--allow-plain` desliga). HTTP puro e
portas sem TLS viram falha fechada — o exit node nunca recebe texto claro.

O app roda dentro de namespaces (user + net + pid + mount + uts + ipc) onde:

| Camada | Garantia | Como |
|---|---|---|
| **netns** | **só existe loopback** — sem rota pra internet. Mesmo que o app ignore proxy/env, não há pra onde vazar | kernel |
| **relay** | única "porta": `127.0.0.1:9050` → unix socket → tor; DNS em `:53` → RESOLVE do tor (no exit node) | processo neto, PID 1 do ns |
| **env** | allowlist mínima — sem `SSH_AUTH_SOCK`, `DBUS_*`, `XDG_SESSION*`; `TZ=UTC`, locale neutro | execvpe |
| **uts** | hostname aleatório por execução | `sethostname` |
| **mount** | HOME tmpfs efêmero (descartado ao sair), `resolv.conf` do relay, nada propaga pro host | mount ns privado |
| **userns** | caps confinados ao namespace; root "dentro" = seu usuário fora | uid_map |
| **host oculto** | o app **não vê** `/home` (chaves, perfis de navegador), o estado do tor (cookie de controle, sockets), nem o dbus do host — tmpfs vazia por cima | mount ns própria no filho |
| **/proc e /sys do sandbox** | só os processos do sandbox (antes: 333 do host); só a interface `lo` (antes: eth0, docker0, MAC real) | remount proc + sysfs novo |
| **identidade neutra** | `machine-id` aleatório por execução; `/etc/hostname` = hostname do sandbox | bind mount |
| **Landlock (best-effort, ABI)** | escrita SÓ no HOME/TMP/run do sandbox; `/etc`, `/usr`, `/tmp` do host e o resto são read-only; `/dev/null`, urandom e GPU liberados | LSM do kernel (aqui ABI 10) |
| **run_dir** | `XDG_RUNTIME_DIR` do sandbox só com X11/wayland/pulse bind-mountados — **dbus do host bloqueado** | bind mounts |
| **`--no-gui`** | sem X11/Wayland (X permite keylogger/screenshot de qualquer cliente) e sem sockets abstratos | env + mounts + Landlock scope |

**Prova de fail-closed** (testado): `ghost run -- curl --noproxy '*' http://api.ipify.org` → exit 7 (sem rota).

**Prova do isolamento do host** (testado): dentro do sandbox `ls ~/.ssh` →
inexistente; cookie do tor → inexistente; processos em `/proc` → 4 (host: 333);
`/sys/class/net` → só `lo`; `machine-id` ≠ do host; `echo > /etc/x` e `> /tmp/x`
→ negado; connect no dbus do host → inexistente. `xset q` continua funcionando
(GUI) e com `--no-gui` o X fica inacessível mesmo com `DISPLAY=:0`.

**Modo só-TLS (padrão)**: o relay do sandbox é ciente de SOCKS5 e só repassa `CONNECT`
para portas TLS (443, 8443, 993, 995, 465, 853, 990) ou `.onion` (que tem E2E
próprio do tor mesmo na porta 80 — faixas virtuais 127.192.0.0/16 e fe80::/10).
HTTP puro e portas sem TLS → `BLOQUEADO` no log e falha fechada. Assim o exit
node nunca recebe texto claro, nem por acidente.

| Teste do modo só-TLS | Resultado |
|---|---|
| `https://api.ipify.org` (443) | passa ✓ |
| `http://api.ipify.org` (80) | `BLOQUEADO`, curl exit 97 |
| `telnet://example.com:22` | `BLOQUEADO` |
| `http://<onion-efêmero>:80` (criado via ADD_ONION) | passa, HTTP 200 ✓ |

### 2. Personas — identidades isoladas por construção

```bash
ghost persona create work
ghost persona create shop
ghost persona list
ghost run --persona work -- curl ifconfig.me
```

Cada persona é uma **instância tor completa e independente**: DataDirectory, entry
guards, circuits e cookies próprios. O guard node é o ponto de correlação mais forte
do tor — duas personas nunca compartilham guards, então o observador de rede não
consegue vincular atividades de personas diferentes. Trocar de persona ≠ NEWNYM:
é outra instância, outro history, outro conjunto de relays.

### 3. Kill switch não-destrutivo + transparente (sudo)

```bash
sudo ghost on                    # tor como debian-tor + só o uid dele fala + tudo pelo túnel
sudo ghost off
```

**Transparente validado ao vivo**: `curl` sem proxy, `getent` (DNS) e **Python
puro** (ignora env de proxy) saíram pelo tor (`IsTor:true`); ICMP bloqueado
(tor não carrega) — fail-closed. O kill switch aceita destino LOCAL para não
matar os pacotes que o próprio REDIRECT manda pra 127.0.0.1.

Regras em chains dedicadas (`GHOST_KS`, `GHOST_KS6`, `GHOST_NAT`, `GHOST_T6`) com um
jump no topo de OUTPUT. Ligar/desligar **não toca** em regras do ufw/docker/firewalld
nem em policy padrão. Verificado com `diff` antes/depois.

### 4. Bridges — contorno de DPI/censura

```bash
ghost bridges howto                                   # como obter linhas de bridge
ghost bridges enable --bridge 'obfs4 IP:PORT FP cert=... iat-mode=0' \
                       --bridge 'obfs4 ...'           # instala e reinicia o tor
ghost bridges enable                                  # religa as salvas
ghost bridges status · ghost bridges disable          # desliga mantendo salvas
```

Quando o tor direto é bloqueado por inspeção profunda de pacotes, o ghost
gera o torrc com `UseBridges 1` + `ClientTransportPlugin` (lyrebird, o plugin
oficial do Tor Project) + as linhas `Bridge`. As linhas vêm **de você**: o Tor
Project só as entrega com interação humana (captcha, Telegram, e-mail) — por
design, e o ghost não finge o contrário. Validação estrita anti-injeção de torrc.

Proteções do `enable`: **pré-cheque TCP** em cada bridge (falha em segundos, com
dica IPv4/IPv6, se nenhuma alcançar) e **rollback automático** — se o bootstrap
falhar, restaura o tor direto e deixa as linhas salvas mas desligadas.

**Validado ponta a ponta**: 2 bridges obfs4 → bootstrap em 4s via lyrebird,
exit `IsTor:true`, sandbox trafegando por cima, latência igual ao tor direto.

**Teste de resiliência** (bloqueio do tor direto via `iptables -m owner --uid-owner`,
com o tor privilegiado como debian-tor):

| Cenário | Resultado |
|---|---|
| bridges LIGADAS + bloqueio | exit `IsTor:true` ✓ — tráfego normal |
| bridges DESLIGADAS (direto) + bloqueio | bootstrap travado em 5%, `CONNECTREFUSED COUNT=1628`, sem internet (120s) ✗ |
| bridges RELIGADAS + mesmo bloqueio | **bootstrap em 6s**, exit `IsTor:true` ✓ |

Ou seja: quando o handshake Tor direto é morto, o obfs4 do lyrebird passa — é
exatamente o cenário de DPI em redes censuradas.

**Sob sudo, a config é a do usuário** (`SUDO_USER`), não a do root — senão
`sudo ghost start` perderia bridges e política de exits.

### 5. Watchdog — mantém o estado que você armou

```bash
sudo ghost killswitch on                 # arma o watchdog junto
sudo ghost watchdog --detach             # root: rearma regras E relança o tor
ghost watchdog --interval 5 --keep-tor   # usuário: só relança o tor
ghost watchdog --stop
```

Se as regras do kill switch sumirem (NetworkManager reinicia, outro flush),
o watchdog **rearma em segundos**. Se o tor morrer, nada vaza (fail-closed) e
ele é relançado. Verificado: `kill -9` no tor → relançado em 8s; flush das
regras → rearmado em 3s.

### 6. Serviços systemd (boot)

```bash
ghost service install                              # usuário: ghost-tor.service + ghost-watchdog.service
loginctl enable-linger $USER                       # sobe no boot sem login

sudo ghost service install --system --allow-lan    # sistema: túnel transparente + kill switch + watchdog no boot
sudo ghost service status --system · sudo ghost service remove --system
```

### 7. VPN WireGuard integrada (`ghost vpn` + `VPN → Tor`)

```bash
sudo ghost vpn up /caminho/wg0.conf --allow-lan    # sobe WireGuard + kill switch dedicado (v4/v6/FORWARD)
ghost vpn status
ghost firefox                                      # roda Tor SOBRE a VPN (Você → WireGuard → Tor)
sudo ghost vpn down                                # ou `sudo ghost off` (derruba tudo)
```

Para uso diário em casa com velocidade total, UDP e sem captchas: use `ghost vpn up` no sistema inteiro e `ghost run` / `ghost firefox` para o que exige anonimato forte (o ISP vê apenas WireGuard, nunca Tor; a VPN não vê o destino, pois está cifrado pelo Tor).

## Instalação

```bash
git clone https://github.com/MateusVerass/ghost.git && cd ghost
./install.sh                    # instala dependências (apt/pacman/dnf), compila e instala em /usr/local/bin/ghost
```

Opções do instalador:

```bash
./install.sh --check            # apenas verifica dependências e requisitos do kernel
./install.sh --skip-deps        # só compila e instala (sem rodar apt/pacman/dnf)
./install.sh --prefix ~/.local  # instalação local sem root (~/.local/bin/ghost)
```

Requisito do sandbox: `kernel.unprivileged_userns_clone=1` (padrão em Kali).

## Comandos

**Um comando pra ficar pronto:**

```bash
ghost on            # usuário: sobe o túnel (navegador NÃO muda; apps via `ghost run`)
sudo ghost on       # MÁQUINA INTEIRA pelo túnel + kill switch forte + watchdog (navegador incluso)
sudo ghost off      # desfaz tudo
```

Importante entender os dois níveis: `ghost on` (usuário) só prepara o túnel —
seu navegador continua no seu IP; anonimize apps com `ghost run -- <app>`.
`sudo ghost on` redireciona o sistema inteiro: **qualquer app**, inclusive o
navegador, passa a sair pelo exit do tor (confira em meuip.com.br). Se o tor
cair nesse modo, a internet fica **bloqueada** (fail-closed) até voltar — é o
kill switch fazendo o trabalho; `sudo ghost off` desfaz na hora.

`sudo ghost on --no-transparent` = kill switch sem redirecionar (só o tor
passa; apps comuns ficam sem internet) — modo expert, use sabendo.

| Comando | Descrição |
|---|---|
| `ghost on [--allow-lan]` / `ghost off` | Tudo pronto / tudo desfeito (`--allow-lan` libera rede local em casa) |
| `sudo ghost vpn up <wg.conf> [--allow-lan]` · `down` · `status` | VPN WireGuard com kill switch próprio (+ `VPN → Tor` com `ghost run`) |
| `ghost run [--persona X] [--rotate S] [--no-gui] [--allow-plain] -- <cmd>` | Sandbox fail-closed (**só TLS + ClientHello por padrão**, host oculto, Landlock) |
| `ghost firefox [URL] [args do firefox]` | Firefox no sandbox: perfil **efêmero**, proxy do túnel, WebRTC/DoH off, anti-fingerprint |
| `ghost bridges enable\|disable\|status\|howto` | Transportes plugáveis (obfs4/webtunnel) |
| `ghost watchdog [--detach] [--stop] [--keep-tor]` | Rearma kill switch, relança o tor |
| `ghost service install\|remove\|status [--system] [--allow-lan]` | Serviços systemd (usuário ou sistema no boot) |
| `ghost persona create\|list\|start\|stop\|remove <nome>` | Identidades isoladas |
| `ghost start [--killswitch] [--transparent] [--allow-lan] [--system]` | Sobe o tor dedicado (default) |
| `ghost stop [--all]` · `ghost status` · `ghost nym` · `ghost ip` · `ghost leak` | Ciclo de vida e verificação |
| `ghost proxies [--country US,NL] [--exclude CN,RU] [--protocol socks5]` | Lista validada na cadeia tor→proxy→alvo |
| `ghost chain --entry URL [--tor-first] [--mode strict\|dynamic\|random\|round-robin]` | Gera proxychains.conf |
| `ghost mac <iface> rotate\|rotate-vendor\|restore\|show` | MAC (sudo) |
| `ghost killswitch [--allow-lan] on\|off\|status` · `ghost transparent on\|off\|status` | Firewall atômico (sudo) |
| `ghost doctor` · `ghost panel` | Auditoria OPSEC · painel TUI com tráfego ao vivo |

## Segurança

### Camadas

| Camada | Mecanismo |
|---|---|
| Túnel | tor 0.4.9: células com **AES-128-CTR** + SHA-256 (hop a hop, 3 camadas), handshake `x25519` (ntor v3), identidade `Ed25519`. **Não** é E2E até o site: o exit vê o tráfego — HTTPS é quem fecha a ponta final |
| Ponta final (E2E real) | **TLS do próprio app** (HTTPS). Dentro do sandbox o tráfego vai `app → TLS → tor(3 hops) → exit → TLS → servidor`: o exit só vê bytes cifrados + o hostname (SNI) |
| Bridges obfs4 | camada extra cliente↔bridge: `curve25519`+HKDF, dados AES-128-CTR+HMAC-SHA256 — esconde que é Tor do provedor/DPI |
| Verificações HTTP do ghost | `rustls` (TLS 1.3, sem OpenSSL) via SOCKS5h; os testes de IP usam HTTP puro de propósito (é assim que o exit é revelado) |
| Controle | **unix socket `0600` + cookie** — nada na pilha de rede |
| Segredos | `zeroize` no cookie/senha; senha com escape de spec (anti-injeção de protocolo) |
| Processo | `PR_SET_DUMPABLE=0` + `NO_NEW_PRIVS` — memória ilegível por ptrace/`/proc/mem` |
| Circuits | `MaxCircuitDirtiness 120`, `IsolateDestAddr/Port`, `CircuitPadding`, `ConnectionPadding` |
| Forense | `AvoidDiskWrites 1`; HOME do sandbox é tmpfs efêmero |
| Exits | `ExitNodes`/`ExcludeExitNodes` por país com `StrictNodes` |

### Auditoria de código (corrigido nesta versão)

| Severidade | Problema | Correção |
|---|---|---|
| 🔴 Alta | Command injection via nome de interface (`sh -c` + arg do CLI, rodando como root) | Validação `[A-Za-z0-9._-]{1,15}` + exec por argv, sem shell |
| 🔴 Alta | `iptables -F OUTPUT` + mudança de policy apagava regras do ufw/docker | Chains dedicadas com jump único; policies intocadas |
| 🟠 Média | Injeção no control protocol via senha com `"`/CRLF | Escape `\"`/`\\` conforme spec + rejeição de CR/LF |
| 🟠 Média | host/user/pass sem sanitização → injeção de linhas no `[ProxyList]` | Listas fechadas de caracteres no parse e na lista remota |
| 🟠 Média | Credenciais de proxy em arquivo `0644` | Arquivos gerados com `0600` |
| 🟠 Média | `state.json` dependia de `$HOME` sob sudo → `stop` sem sudo não achava o pid | State dentro do profile, legível por todos |
| 🟡 Baixa | Parser cortava `SUMMARY` com espaços; linha de resposta sem limite; uid do firewall como `&str` | Parser por posição, limite 64KB, uid `u32` |
| 🟡 Baixa | Sandbox: `getuid()` após unshare = overflow 65534; uid não-root perde caps no execve; primeiro filho (init) do pid ns morria | uid capturado antes; mapa pra root do userns; relay como PID 1 |

**Sob sudo, tudo aponta pro SEU usuário**: config (`SUDO_USER`), diretório de
dados, sockets. Sem isso, `sudo ghost stop` olhava `/root/...` e não parava
nada — e o `is_running` caía num falso positivo de porta TCP compartilhada.
Agora: `is_running` = o unix socket daquele profile; `kill` só em pid que é o
tor daquele profile (nunca pid reciclado).

`mac rotate/rotate-vendor/show`: validados ao vivo em interface dummy (mesmo
caminho de código); `restore` exige NIC real (dummy não tem MAC permanente).
Rotação na eth0 real = novo lease DHCP e possivelmente outro IP; faça na máquina.

Testes unitários: `cargo test` (40) — parsers do control protocol, DNS, base64,
validação de proxy/interface/bridge/config/WireGuard, regras de persona, torrc, sandbox.

### Avisos

- **Kill switch ligado = internet normal morta** (por design). Ligue só durante a operação.
- Apps GUI dentro do sandbox: `DISPLAY`/`XAUTHORITY` passam (X11 é um vetor de
  fingerprint; pra máximo isolamento use Wayland ou apps CLI).
- Proxies públicos: operadores desconhecidos veem/logam o tráfego — só HTTPS.
- Anonimato é processo, não estado: rode `ghost doctor` antes de operações sensíveis.

## Arquitetura

```
src/
├── main.rs        CLI, hardening do processo (prctl)
├── cli.rs         comandos (clap derive)
├── config.rs      ~/.config/ghost/config.toml
├── error.rs       GhostError
├── sandbox.rs     ★ namespaces + relay (SOCKS5 RESOLVE p/ DNS) + env allowlist
├── persona.rs     ★ identidades isoladas
├── bridges.rs     ★ bridges: validação anti-injeção, plugins, howto
├── watchdog.rs    ★ rearm/relaunch (foreground ou daemon)
├── service.rs     ★ unidades systemd de usuário + tor foreground
├── tor/
│   ├── control.rs Tor Control Protocol v1 (unix/TCP, multi-linha, escape)
│   └── daemon.rs  Profile = instância tor; torrc endurecido; unix sockets
├── firewall.rs    chains GHOST_* atômicas (iptables-restore), FORWARD block, --allow-lan
├── vpn.rs         ★ WireGuard integrado + kill switch VPN (GHOST_VPN4/6)
├── net.rs         IP direto/exit, probe DNS TXT crua (IPv4/IPv6 + TXID)
├── proxy.rs       validação tor→proxy→alvo (cliente SOCKS5/4a/CONNECT cru)
├── chain.rs       proxychains.conf (tor-first, modos, 0600 atômico)
├── mac.rs         macchanger (iface validada)
├── doctor.rs      auditoria OK/WARN/FAIL (Tor, DNS, KS, ip_forward, MAC, ptrace, mDNS)
└── panel.rs       TUI ratatui (TerminalGuard + workers assíncronos)
```

### Config opcional

```toml
[tor]
isolate_dest = true
max_circuit_dirtiness = 120
exit_countries = ["us", "nl"]
exclude_exit_countries = ["cn", "ru"]
# exclude_nodes = ["xx"]   # opcional: exclui de todos os saltos (use com moderação)

[firewall]
allow_lan = false          # true para liberar rede local (roteador/NAS/SSH) com kill switch

[ui]
theme = "dark"             # dark | light | matrix | contrast | retro
compact = false
```

## Testado em

Kali Linux Rolling · kernel 7.2.15-kali · tor 0.4.9.16 · Rust 1.100

## Painel interativo (TUI)

```bash
ghost panel                              # tema da config (dark)
ghost panel --theme retro                # dark | light | matrix | contrast | retro
ghost panel --compact                    # layout compacto (também automático <100x28)
```

Tema escuro coeso (grafite + ciano/verde/âmbar), header com *pills* de estado,
gauge de bootstrap, **gráfico real** de tráfego (eixos, escala automática 1/2/5·10ⁿ,
download/upload juntos, últimos 60s), veredito de anonimato em destaque, DNS por
resolvedor, log colorido, box de personas e overlay de ajuda.

```text
┌ ghost ───────────────────────────────────────────────────────────────────────────────────────────────────┐┌ agora ─────────────────┐
│  ghost   TÚNEL ATIVO   obfs4 · 2                                                                         ││ ↑ 4.7 KB/s   ↓ 3.7 KB/ │
│  default   modo User · uptime 0m11s · nyms 0                                                             ││                        │
└──────────────────────────────────────────────────────────────────────────────────────────────────────────┘└────────────────────────┘
┌ TÚNEL ───────────────────────────────┐┌ TRÁFEGO ↓ download ↑ upload · últimos 60s ───────┐┌ LOG ───────────────────────────────────┐
│ █████████100% bootstrapped █████████ ││ 4.8M│                                            ││ 002s exit 23.191.200.101 · tor=true    │
│ circuits 15  ·  tor 0.4.9.16         ││     │                                            ││ 000s DNS 9.9.9.9 vazaria via ns 2602:f │
│ bridges  obfs4 · 2                   ││     │                                            ││ 000s DNS 1.1.1.1 vazaria via ecs 198.5 │
│ socks    unix + 127.0.0.1:9150       ││     │                                            ││ 000s painel iniciado · tema dark       │
│                                      ││     │                                            ││                                        │
└──────────────────────────────────────┘│     │                                            ││                                        │
┌ IDENTIDADE ──────────────────────────┐│     │                                            ││                                        │
│ IP direto  203.0.113.42              ││     │                                            ││                                        │
│ IP de saída 23.191.200.101           ││     │                                  ⢠         ││                                        │
│               ANÔNIMO ✓              ││     │                                  ⢸         ││                                        │
│                                      ││     │                                  ⢸         ││                                        │
│                                      ││     │                                  ⢸         ││                                        │
└──────────────────────────────────────┘│     │                                  ⢸         ││                                        │
┌ DNS LOCAL ───────────────────────────┐│ 2.4M│                                  ⢸         ││                                        │
│ ⚠ 1.1.1.1         vaza               ││     │                                  ⢸         ││                                        │
│ ⚠ 9.9.9.9         vaza               ││     │                                  ⢸         ││                                        │
│                                      ││     │                                  ⢸         ││                                        │
│                                      ││     │                                  ⠈⡆        ││                                        │
│                                      ││     │                                   ⡇        ││                                        │
│                                      ││     │                                   ⡇        ││                                        │
│                                      ││     │                                  ⢠⡇        ││                                        │
│                                      ││     │                                  ⢸⡇        ││                                        │
│                                      ││     │                                  ⢸⡇        │└────────────────────────────────────────┘
│                                      ││     │                                  ⠈⡆        │┌ PERSONAS ──────────────────────────────┐
│                                      ││     │                                   ⡇        ││ ▶ default         rodando              │
│                                      ││ 0   │                                   ⠧⠤⠤⠤⠤⠤⠤  ││   shop            parada               │
│                                      ││     └─────────────────────────────────────────── ││   work            parada               │
│                                      ││  -60s                   -30s               agora ││                                        │
└──────────────────────────────────────┘└──────────────────────────────────────────────────┘└────────────────────────────────────────┘
  total ↓ 3.2 MB   ↑ 1017.2 KB                              kill switch inativo  ·  DNS VAZA    apps anônimos: ghost run -- <cmd>
 N ova identidade   L eak   I Ps   P ersona   S tart/stop   T ema   ? ajuda   Q sair

```

Tema **retro** — monitor de fósforo âmbar com bordas ASCII:

```text
+-- ghost ------------------------------------------------------------------------------------------------+ +--  agora  ------------+
|  ghost   TÚNEL ATIVO   obfs4 · 2                                                                         ||    ↑ 536 B/s   ↓ 0 B/s |
|  default   modo User · uptime 0m08s · nyms 0                                                             ||                        |
+----------------------------------------------------------------------------------------------------------++------------------------+
+--  TÚNEL  --------------------------+ +-- TRÁFEGO ↓ download ↑ upload · 60s ------------+ +-- LOG --------------------------------+
| █████████100% bootstrapped █████████ || 4.8M│                                            || 004s DNS 9.9.9.9 bloqueado/ok          |
| circuits 10  ·  tor 0.4.9.16         ||     │                                            || 004s DNS 1.1.1.1 vazaria via ip 198.51 |
| bridges  obfs4 · 2                   ||     │                                            || 002s exit 185.220.101.26 · tor=true    |
| socks    unix + 127.0.0.1:9150       ||     │                                            || 000s painel iniciado · tema retro      |
|                                      ||     │                                            ||                                        |
+--------------------------------------+|     │                                            ||                                        |
+--  IDENTIDADE  ---------------------+ |     │                                            ||                                        |
| IP direto  203.0.113.42              ||     │                                    ⢰       ||                                        |
| IP de saída 185.220.101.26           ||     │                                    ⢸       ||                                        |
|               ANÔNIMO ✓              ||     │                                    ⢸       ||                                        |
|                                      ||     │                                    ⢸       ||                                        |
|                                      ||     │                                    ⢸       ||                                        |
+--------------------------------------+|     │                                     ⡇      ||                                        |
+--  DNS LOCAL  ----------------------+ | 2.4M│                                     ⡇      ||                                        |
| ⚠ 1.1.1.1         vaza               ||     │                                     ⡇      ||                                        |
| ✓ 9.9.9.9         bloqueado          ||     │                                     ⡇      ||                                        |
|                                      ||     │                                     ⡇      ||                                        |
|                                      ||     │                                     ⡇      ||                                        |
|                                      ||     │                                     ⡇      ||                                        |
|                                      ||     │                                    ⢠⡇      ||                                        |
|                                      ||     │                                    ⢸⡇      ||                                        |
|                                      ||     │                                    ⠈⡆      ||                                        |
|                                      ||     │                                     ⡇      |+----------------------------------------+
|                                      ||     │                                     ⡇      |+--  PERSONAS  -------------------------+
|                                      ||     │                                     ⢱      || ▶ default         rodando              |
|                                      || 0   │                                     ⠸⠤⠤⠤⠤  ||   shop            parada               |
|                                      ||     └─────────────────────────────────────────── ||   work            parada               |
|                                      ||  -60s                   -30s               agora ||                                        |
+--------------------------------------++--------------------------------------------------++----------------------------------------+
  total ↓ 3.4 MB   ↑ 1.2 MB                                 kill switch inativo  ·  DNS VAZA    apps anônimos: ghost run -- <cmd>
 N ova identidade   L eak   I Ps   P ersona   S tart/stop   T ema   ? ajuda   Q sair

```

Em terminal pequeno (ou com `--compact`) o layout se reorganiza sozinho:

```text
┌ ghost ─────────────────────────────────────────────────────────────────────────────────┐
│  ghost   TÚNEL ATIVO   obfs4 · 2   default · nyms 0                                    │
└────────────────────────────────────────────────────────────────────────────────────────┘
┌ TÚNEL ─────────────────────┐┌ TRÁFEGO ↓ download ↑ up┐┌ LOG ───────────────────────────┐
│ ████100% bootstrapped ████ ││ 4.8 MB/│               ││ 002s exit 204.8.96.67 · tor=tr │
│ circuits 17  ·  tor 0.4.9. ││        │               ││ 000s DNS 9.9.9.9 vazaria via n │
│ bridges obfs4 · 2  ·  User ││        │               ││ 000s DNS 1.1.1.1 vazaria via e │
└────────────────────────────┘│        │               ││ 000s painel iniciado · tema da │
┌ IDENTIDADE ────────────────┐│        │           ⢰   ││                                │
│ IP direto  203.0.113.42    ││        │           ⢸   ││                                │
│ IP de saída 204.8.96.67    ││ 2.4 MB/│           ⢸   ││                                │
│          ANÔNIMO ✓         ││        │           ⢸   ││                                │
│                            ││        │           ⠘⡄  ││                                │
└────────────────────────────┘│        │            ⡇  ││                                │
DNS 2/2 vazam                 │        │           ⢰⡇  ││                                │
                              │        │           ⠘⡄  ││                                │
                              │ 0      │            ⢇⡀ ││                                │
                              │        └────────────── ││                                │
                              │     -60s     -30  gora ││                                │
                              └────────────────────────┘└────────────────────────────────┘
↓ total 3.1 MB  ↑ total 945.3 KB   ↑ 0 B/s   ↓ 0 B/s
 N ova identidade   L eak   I Ps   P ersona   S tart/stop   T ema   ? ajuda   Q sair

```

| Tecla | Ação |
|---|---|
| `N` | nova identidade (NEWNYM) — vê o exit mudar |
| `L` | leak test de DNS em background |
| `I` | reconsulta IP direto vs exit |
| `P` | troca a persona monitorada |
| `S` | sobe/derruba o tor desta persona |
| `T` | alterna tema (dark → light → matrix → contrast → retro) |
| `?` | ajuda |
| `Q` | sai (o tor continua) |

Config permanente: `[ui] theme = "retro"`, `compact = true`.

