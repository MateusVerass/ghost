#!/usr/bin/env bash
# Instalador do ghost — OPSEC toolkit de anonimato em Rust (Linux)
#
# Uso:
#   ./install.sh                    # instala dependências + compila + instala em /usr/local/bin
#   ./install.sh --vpn              # instala E já ativa como VPN padrão da máquina toda no boot!
#   ./install.sh --skip-deps        # só compila e instala (sem rodar apt/pacman/dnf)
#   ./install.sh --prefix /dir      # instala em /dir/bin/ghost (útil p/ instalação sem root)
#   ./install.sh --check            # apenas verifica dependências e requisitos do sistema

set -euo pipefail

PREFIX="/usr/local"
SKIP_DEPS=0
CHECK_ONLY=0
ENABLE_VPN=0
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

usage() {
    cat <<'EOF'
Uso: ./install.sh [opções]

Opções:
  --vpn            Instala e já ativa o ghost como VPN padrão da máquina inteira (+ boot)
  --prefix <dir>   Diretório de instalação (padrão: /usr/local → /usr/local/bin/ghost)
  --skip-deps      Não instala pacotes de sistema (tor, iptables, etc.)
  --check          Apenas verifica dependências e requisitos do kernel, sem instalar
  -h, --help       Mostra esta ajuda
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --vpn)
            ENABLE_VPN=1
            shift
            ;;
        --prefix)
            [[ $# -ge 2 ]] || { echo "erro: --prefix exige um caminho" >&2; exit 2; }
            PREFIX="$2"
            shift 2
            ;;
        --skip-deps)
            SKIP_DEPS=1
            shift
            ;;
        --check)
            CHECK_ONLY=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "erro: opção desconhecida '$1' (use --help)" >&2
            exit 2
            ;;
    esac
done

info() { printf '\033[1;36m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; }

if [[ "$(uname -s)" != "Linux" ]]; then
    err "ghost suporta apenas Linux (usa namespaces, Landlock e iptables)."
    exit 1
fi

run_root() {
    if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo "$@"
    else
        err "precisa de root ou sudo para: $*"
        exit 1
    fi
}

check_env() {
    info "Verificando ambiente e dependências..."
    local missing=()
    for cmd in tor iptables ip6tables ip; do
        if command -v "$cmd" >/dev/null 2>&1 || [[ -x "/usr/sbin/$cmd" ]] || [[ -x "/sbin/$cmd" ]]; then
            ok "obrigatório: $cmd"
        else
            warn "ausente (obrigatório): $cmd"
            missing+=("$cmd")
        fi
    done

    if command -v lyrebird >/dev/null 2>&1 || [[ -x /usr/bin/lyrebird ]]; then
        ok "opcional:    lyrebird (bridges obfs4/webtunnel)"
    elif command -v obfs4proxy >/dev/null 2>&1 || [[ -x /usr/bin/obfs4proxy ]]; then
        ok "opcional:    obfs4proxy (bridges obfs4)"
    else
        warn "opcional ausente: lyrebird (bridges)"
    fi

    if command -v snowflake-client >/dev/null 2>&1 || [[ -x /usr/bin/snowflake-client ]]; then
        ok "opcional:    snowflake-client (bridges WebRTC zero-config)"
    else
        warn "opcional ausente: snowflake-client (bridges WebRTC zero-config)"
    fi

    for opt in macchanger proxychains4 wg-quick firefox; do
        if command -v "$opt" >/dev/null 2>&1 || [[ -x "/usr/sbin/$opt" ]]; then
            ok "opcional:    $opt"
        else
            warn "opcional ausente: $opt"
        fi
    done
    if command -v awg-quick >/dev/null 2>&1 || [[ -x /usr/bin/awg-quick ]]; then
        ok "opcional:    awg-quick (AmneziaWG anti-DPI)"
    fi

    if [[ -r /proc/sys/kernel/unprivileged_userns_clone ]]; then
        local u
        u="$(cat /proc/sys/kernel/unprivileged_userns_clone)"
        if [[ "$u" == "1" ]]; then
            ok "kernel.unprivileged_userns_clone=1 (sandbox sem root pronto)"
        else
            warn "kernel.unprivileged_userns_clone=$u (ative com: sudo sysctl -w kernel.unprivileged_userns_clone=1)"
        fi
    fi

    if command -v cargo >/dev/null 2>&1; then
        ok "Rust/Cargo:  $(cargo --version)"
    else
        warn "Rust/Cargo ausente (será instalado via rustup ou instale manualmente)"
        missing+=("cargo")
    fi

    if [[ "${#missing[@]}" -gt 0 ]]; then
        return 1
    fi
    return 0
}

install_deps() {
    info "Instalando dependências de sistema..."
    if command -v apt-get >/dev/null 2>&1; then
        run_root apt-get update -qq
        # lyrebird (bridges) e wireguard-tools (ghost vpn) podem variar por versão da distro
        run_root apt-get install -y tor iptables iproute2 macchanger proxychains4 wireguard-tools build-essential pkg-config
        run_root apt-get install -y snowflake-client 2>/dev/null || warn "snowflake-client indisponível no apt desta distro"
        run_root apt-get install -y lyrebird 2>/dev/null || run_root apt-get install -y obfs4proxy 2>/dev/null || warn "nenhum plugin de bridge (lyrebird/obfs4proxy) disponível no apt"
    elif command -v pacman >/dev/null 2>&1; then
        run_root pacman -Sy --needed --noconfirm tor iptables iproute2 macchanger proxychains-ng wireguard-tools base-devel
        run_root pacman -S --needed --noconfirm lyrebird 2>/dev/null || warn "instale lyrebird/obfs4proxy pelo AUR se precisar de bridges"
    elif command -v dnf >/dev/null 2>&1; then
        run_root dnf install -y tor iptables iproute macchanger proxychains-ng wireguard-tools gcc
        run_root dnf install -y lyrebird 2>/dev/null || run_root dnf install -y obfs4 2>/dev/null || true
    else
        warn "gerenciador de pacotes não reconhecido — instale manualmente: tor iptables iproute2 macchanger proxychains4 lyrebird wireguard-tools"
    fi
}

ensure_rust() {
    if command -v cargo >/dev/null 2>&1; then
        return 0
    fi
    if [[ -f "$HOME/.cargo/env" ]]; then
        # shellcheck disable=SC1091
        source "$HOME/.cargo/env"
    fi
    if command -v cargo >/dev/null 2>&1; then
        return 0
    fi
    info "Rust/Cargo não encontrado — instalando via rustup..."
    command -v curl >/dev/null 2>&1 || { err "curl é necessário para instalar rustup"; exit 1; }
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    # shellcheck disable=SC1091
    source "$HOME/.cargo/env"
}

if [[ "$CHECK_ONLY" -eq 1 ]]; then
    if check_env; then
        ok "Tudo pronto para compilar e rodar o ghost!"
        exit 0
    else
        warn "Alguns requisitos obrigatórios estão ausentes. Rode ./install.sh para instalar."
        exit 1
    fi
fi

if [[ "$SKIP_DEPS" -eq 0 ]]; then
    install_deps
fi

ensure_rust

info "Compilando ghost (release com LTO)..."
(cd "$SCRIPT_DIR" && cargo build --release)

BIN_SRC="$SCRIPT_DIR/target/release/ghost"
BIN_DST="$PREFIX/bin/ghost"

if [[ ! -x "$BIN_SRC" ]]; then
    err "binário não encontrado após build: $BIN_SRC"
    exit 1
fi

info "Instalando em $BIN_DST..."
if [[ -w "$(dirname "$BIN_DST")" ]] || { [[ ! -e "$(dirname "$BIN_DST")" ]] && mkdir -p "$(dirname "$BIN_DST")" 2>/dev/null; }; then
    mkdir -p "$(dirname "$BIN_DST")"
    rm -f "$BIN_DST"
    install -m 0755 "$BIN_SRC" "$BIN_DST"
else
    run_root mkdir -p "$(dirname "$BIN_DST")"
    run_root rm -f "$BIN_DST"
    run_root install -m 0755 "$BIN_SRC" "$BIN_DST"
    # Garante que `sudo ghost` funcione mesmo em distros onde secure_path não inclui /usr/local/bin
    if [[ "$BIN_DST" == "/usr/local/bin/ghost" && -d /usr/bin ]]; then
        run_root ln -sf /usr/local/bin/ghost /usr/bin/ghost
    fi
fi

ok "ghost instalado: $("$BIN_DST" --version)"

if [[ "$ENABLE_VPN" -eq 1 ]]; then
    info "Ativando ghost como VPN padrão da máquina inteira (boot automático + LAN liberada)..."
    # Encerra qualquer instância de usuário anterior para liberar as portas 9150/9040/5400
    "$BIN_DST" service remove >/dev/null 2>&1 || true
    "$BIN_DST" off >/dev/null 2>&1 || true
    "$BIN_DST" dns set --block-ads --block-trackers --block-malware >/dev/null 2>&1 || true
    run_root "$BIN_DST" harden apply >/dev/null 2>&1 || true
    run_root "$BIN_DST" service install --system --allow-lan
    ok "ghost ativo como VPN padrão! Teste: curl -s https://check.torproject.org/api/ip"
else
    echo
    echo "Próximos passos:"
    echo "  sudo ghost on --allow-lan             # máquina inteira pelo Tor + kill switch (IP anônimo imediato)"
    echo "  sudo ghost service install --system --allow-lan  # inicia sozinho em todo boot"
    echo "  ghost browser firefox --clean-exit    # navegador anônimo efêmero (sem CAPTCHA)"
    echo "  ghost panel                           # painel TUI ao vivo"
fi
