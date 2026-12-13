//! `ghost exit-setup` — gerador de nó de saída limpa PRÓPRIO em VPS Linux.
//!
//! Proxies públicos são úteis para testes rápidos, mas lentos e operados por
//! terceiros. Com uma VPS barata (US$ 3–5/mês) rodando `microsocks` ou `dante`
//! com credencial forte aleatória gerada localmente, você tem:
//!   App → Tor (anonimato de origem) → Sua VPS (IP limpo residencial/VPS) → Site
//! Zero CAPTCHA, velocidade máxima e nenhum proxy público vendo seu tráfego.

use std::fs;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use rand::Rng;

use crate::config::{self, Config};
use crate::error::{GhostError, Result};

fn random_token(len: usize) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}

/// Gera script endurecido para provisionar um SOCKS5 autenticado (`microsocks`)
/// em qualquer VPS Debian/Ubuntu/Alpine, e opcionalmente já grava a URL em `config.toml`.
pub fn generate(cfg: &mut Config, host: &str, port: u16, save: bool) -> Result<PathBuf> {
    let host = host.trim();
    if host.is_empty() || host.contains(char::is_whitespace) || host.contains('\'') || host.contains('"') {
        return Err(GhostError::Config("host/IP da VPS inválido".into()));
    }
    if port == 0 {
        return Err(GhostError::Config("porta deve ser 1..=65535".into()));
    }

    let user = format!("ghost_{}", random_token(6));
    let pass = random_token(24);
    let url = format!("socks5://{user}:{pass}@{host}:{port}");

    let script = format!(
        r#"#!/usr/bin/env bash
# Script gerado pelo ghost — Provisiona saída limpa SOCKS5 autenticada (microsocks)
# Uso na sua VPS (Debian/Ubuntu): sudo bash ghost-exit-vps.sh
set -euo pipefail

PORT="{port}"
USER="{user}"
PASS="{pass}"

echo "[*] Instalando microsocks..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq microsocks ufw >/dev/null

echo "[*] Criando serviço systemd endurecido..."
cat >/etc/systemd/system/ghost-exit-socks.service <<EOF
[Unit]
Description=Ghost Clean-Exit SOCKS5 (microsocks)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
ExecStart=/usr/bin/microsocks -i 0.0.0.0 -p ${{PORT}} -u ${{USER}} -P ${{PASS}}
Restart=always
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
MemoryDenyWriteExecute=yes
StandardOutput=null
StandardError=null

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now ghost-exit-socks.service

if command -v ufw >/dev/null 2>&1; then
    ufw allow "${{PORT}}/tcp" >/dev/null 2>&1 || true
fi

echo "[+] Saída limpa ativa em {host}:${{PORT}} (logs desativados, DynamicUser, sem escrita em disco)"
"#
    );

    let out_dir = config::config_dir()?;
    config::ensure_dir(&out_dir)?;
    let out_path = out_dir.join("ghost-exit-vps.sh");
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o700)
        .open(&out_path)
        .map_err(GhostError::Io)?;
    use std::io::Write;
    f.write_all(script.as_bytes()).map_err(GhostError::Io)?;

    if save {
        cfg.tor.clean_exit = Some(url.clone());
        cfg.save()?;
        println!("[+] tor.clean_exit salvo em ~/.config/ghost/config.toml");
    }

    println!("[+] script da VPS gerado (0700): {}", out_path.display());
    println!();
    println!("1) Copie e execute na sua VPS:");
    println!("   scp {} root@{host}:/tmp/ && ssh root@{host} 'sudo bash /tmp/ghost-exit-vps.sh && rm -f /tmp/ghost-exit-vps.sh'", out_path.display());
    println!();
    println!("2) Navegue sem CAPTCHA usando sua própria saída limpa:");
    println!("   ghost browser firefox --exit-proxy '{url}'");
    if !save {
        println!("   (ou rode novamente com `--save` para deixar como padrão em config.toml)");
    }
    Ok(out_path)
}
