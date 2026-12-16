//! Split-tunneling por processo (`sudo ghost bypass -- <comando>`).
//!
//! Quando a máquina inteira está sob `sudo ghost on` (Tor transparente + kill switch),
//! alguns apps específicos (jogos UDP, chamadas de voz, bancos ou streaming) precisam
//! sair fora do Tor sem desligar a proteção do resto do sistema.
//!
//! Mecanismo: um grupo dedicado de sistema `ghost-bypass` é whitelistado nas chains
//! `GHOST_NAT`, `GHOST_KS`, `GHOST_KS6`, `GHOST_T4` e `GHOST_T6` via `xt_owner`
//! (`--gid-owner`). O usuário comum NÃO pertence a esse grupo em `/etc/group` (para
//! que nenhum malware do usuário possa usá-lo sozinho). Ao rodar `sudo ghost bypass -- <app>`,
//! o `ghost` define `egid = ghost-bypass`, mantém os grupos suplementares normais do
//! `SUDO_USER`, derruba todo privilégio de root (`setresuid(SUDO_UID)`) + `NO_NEW_PRIVS`
//! e executa `<app>`.

use std::ffi::CString;
use std::path::Path;
use std::process::Command;

use crate::config;
use crate::error::{GhostError, Result};
use crate::tor::daemon;

pub const BYPASS_GROUP: &str = "ghost-bypass";

/// Consulta o GID do grupo `ghost-bypass` via `getgrnam(3)`.
pub fn lookup_bypass_gid() -> Option<u32> {
    let c = CString::new(BYPASS_GROUP).ok()?;
    unsafe {
        let gr = libc::getgrnam(c.as_ptr());
        if gr.is_null() {
            None
        } else {
            Some((*gr).gr_gid)
        }
    }
}

fn groupadd_bin() -> &'static str {
    for c in ["/usr/sbin/groupadd", "/sbin/groupadd"] {
        if Path::new(c).exists() {
            return c;
        }
    }
    "/usr/sbin/groupadd"
}

/// Garante que o grupo de sistema `ghost-bypass` existe e devolve seu GID (requer root).
pub fn ensure_bypass_group() -> Result<u32> {
    if let Some(gid) = lookup_bypass_gid() {
        return Ok(gid);
    }
    if !daemon::is_root() {
        return Err(GhostError::Privilege("bypass".into()));
    }
    let out = Command::new(groupadd_bin())
        .args(["-r", "-f", BYPASS_GROUP])
        .output()
        .map_err(GhostError::Io)?;
    if !out.status.success() {
        return Err(GhostError::Other(format!(
            "groupadd {BYPASS_GROUP} falhou: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    lookup_bypass_gid().ok_or_else(|| {
        GhostError::Other(format!("grupo {BYPASS_GROUP} criado mas não encontrado"))
    })
}

/// Executa `<cmd>` fora do redirecionamento do Tor / kill switch, derrubando root
/// para o `SUDO_USER` com `egid = ghost-bypass`.
pub fn exec_bypass(cmd: &[String]) -> Result<()> {
    if !daemon::is_root() {
        let joined = if cmd.is_empty() { "<comando>".into() } else { cmd.join(" ") };
        return Err(GhostError::Privilege(format!("bypass -- {joined}")));
    }
    if cmd.is_empty() {
        return Err(GhostError::Config(
            "informe o comando: sudo ghost bypass -- <comando> [args...]".into(),
        ));
    }
    let bypass_gid = ensure_bypass_group()?;
    let su = config::sudo_user().ok_or_else(|| {
        GhostError::Config(
            "rode via `sudo ghost bypass -- <cmd>` a partir da sua conta de usuário (SUDO_USER ausente)".into(),
        )
    })?;

    let prog = CString::new(cmd[0].as_str())
        .map_err(|_| GhostError::Config("comando contém byte NUL".into()))?;
    let mut argv = Vec::with_capacity(cmd.len());
    for a in cmd {
        argv.push(
            CString::new(a.as_str())
                .map_err(|_| GhostError::Config("argumento contém byte NUL".into()))?,
        );
    }
    let mut ptrs: Vec<*const libc::c_char> = argv.iter().map(|c| c.as_ptr()).collect();
    ptrs.push(std::ptr::null());

    // Restaura variáveis básicas do usuário antes de dropar privilégio
    if let Ok(user) = std::env::var("SUDO_USER") {
        std::env::set_var("USER", &user);
        std::env::set_var("LOGNAME", &user);
    }
    std::env::set_var("HOME", &su.home);
    if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
        let xrd = format!("/run/user/{}", su.uid);
        if Path::new(&xrd).exists() {
            std::env::set_var("XDG_RUNTIME_DIR", xrd);
        }
    }

    unsafe {
        // Mantém o GID primário original nos grupos suplementares (para acesso a arquivos)
        // e define `bypass_gid` como GID efetivo (usado pelo kernel em `xt_owner --gid-owner`).
        let groups = [su.gid as libc::gid_t, bypass_gid as libc::gid_t];
        if libc::setgroups(groups.len(), groups.as_ptr()) != 0 {
            return Err(GhostError::Io(std::io::Error::last_os_error()));
        }
        if libc::setresgid(bypass_gid, bypass_gid, bypass_gid) != 0 {
            return Err(GhostError::Io(std::io::Error::last_os_error()));
        }
        if libc::setresuid(su.uid, su.uid, su.uid) != 0 {
            return Err(GhostError::Io(std::io::Error::last_os_error()));
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(GhostError::Io(std::io::Error::last_os_error()));
        }
        libc::execvp(prog.as_ptr(), ptrs.as_ptr());
    }
    Err(GhostError::IoContext {
        ctx: format!("exec '{}'", cmd[0]),
        source: std::io::Error::last_os_error(),
    })
}

// ---------- Split-tunneling dinâmico por PID via cgroup v2 (estilo Mullvad) ----------

pub const CGROUP_BYPASS_NAME: &str = "ghost-bypass";
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

fn cgroup_dir() -> std::path::PathBuf {
    Path::new(CGROUP_ROOT).join(CGROUP_BYPASS_NAME)
}

/// Verifica se o host está rodando cgroup v2 unificado (`/sys/fs/cgroup/cgroup.controllers`).
pub fn cgroup_v2_available() -> bool {
    Path::new(CGROUP_ROOT).join("cgroup.controllers").exists()
}

fn ensure_cgroup() -> Result<std::path::PathBuf> {
    if !daemon::is_root() {
        return Err(GhostError::Privilege("split-tunnel".into()));
    }
    if !cgroup_v2_available() {
        return Err(GhostError::Other(
            "cgroup v2 não detectado em /sys/fs/cgroup — use `sudo ghost bypass -- <cmd>`".into(),
        ));
    }
    let dir = cgroup_dir();
    if !dir.exists() {
        std::fs::create_dir(&dir).map_err(GhostError::Io)?;
    }
    Ok(dir)
}

/// Move um processo JÁ EM EXECUÇÃO (`pid`) para o cgroup `ghost-bypass` (fora do túnel).
pub fn cgroup_add_pid(pid: u32) -> Result<()> {
    if pid == 0 || unsafe { libc::kill(pid as i32, 0) } != 0 {
        return Err(GhostError::Config(format!("PID {pid} inválido ou inexistente")));
    }
    let dir = ensure_cgroup()?;
    std::fs::write(dir.join("cgroup.procs"), format!("{pid}\n")).map_err(GhostError::Io)?;
    println!("[+] PID {pid} adicionado ao split-tunnel (cgroup v2 '{CGROUP_BYPASS_NAME}')");
    Ok(())
}

/// Remove um processo do cgroup `ghost-bypass`, devolvendo-o ao cgroup raiz (volta ao túnel).
pub fn cgroup_remove_pid(pid: u32) -> Result<()> {
    if !daemon::is_root() {
        return Err(GhostError::Privilege("split-tunnel".into()));
    }
    std::fs::write(Path::new(CGROUP_ROOT).join("cgroup.procs"), format!("{pid}\n"))
        .map_err(GhostError::Io)?;
    println!("[+] PID {pid} removido do split-tunnel (voltou para o túnel)");
    Ok(())
}

/// Lista todos os PIDs atualmente excluídos via cgroup v2 `ghost-bypass`.
pub fn cgroup_list_pids() -> Vec<u32> {
    let procs = cgroup_dir().join("cgroup.procs");
    std::fs::read_to_string(procs)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().parse::<u32>().ok())
        .collect()
}

/// Remove todos os processos do split-tunnel cgroup v2.
pub fn cgroup_clear() -> Result<()> {
    if !daemon::is_root() {
        return Err(GhostError::Privilege("split-tunnel".into()));
    }
    let pids = cgroup_list_pids();
    for pid in &pids {
        let _ = std::fs::write(Path::new(CGROUP_ROOT).join("cgroup.procs"), format!("{pid}\n"));
    }
    println!("[+] split-tunnel limpo ({} processo(s) restaurado(s) para o túnel)", pids.len());
    Ok(())
}

/// Garante que o diretório cgroup v2 `/sys/fs/cgroup/ghost-bypass` exista (quando root)
/// para que regras `iptables -m cgroup --path /ghost-bypass` e `nftables` funcionem.
pub fn ensure_cgroup_dir_silent() -> bool {
    if !daemon::is_root() || !cgroup_v2_available() {
        return false;
    }
    let dir = cgroup_dir();
    if !dir.exists() {
        let _ = std::fs::create_dir(&dir);
    }
    dir.exists()
}

/// Verifica se um processo (`comm` + argv[0] completo `cmd0`) bate com algum app
/// configurado em `firewall.bypass_apps`.
///
/// Nunca dá match em `ghost` nem `tor` (evita auto-bypass acidental).
/// Verifica:
/// - `comm` (ex.: `agy`, `opencode`, `antigravity`),
/// - nome do binário `cmd_base` (ex.: `agy`),
/// - segmentos de diretório em `cmd0` (ex.: `/snap/antigravity/.../language_server`
///   bate com `"antigravity"`!).
pub fn matches_bypass_app(comm: &str, cmd0: &str, needles: &[String]) -> bool {
    let comm_l = comm.trim().to_ascii_lowercase();
    if comm_l == "ghost" || comm_l == "tor" {
        return false;
    }
    let cmd0_l = cmd0.trim().to_ascii_lowercase();
    let cmd_base = Path::new(&cmd0_l)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if cmd_base == "ghost" || cmd_base == "tor" {
        return false;
    }
    needles.iter().any(|n| {
        if comm_l == *n || cmd_base == *n || comm_l.starts_with(n) || cmd_base.starts_with(n) {
            return true;
        }
        // Também casa binários auxiliares dentro do diretório do app (ex.:
        // `/snap/antigravity/91/opt/antigravity/resources/bin/language_server`)
        cmd0_l
            .split('/')
            .any(|seg| !seg.is_empty() && (seg == *n || seg.starts_with(n)))
    })
}

/// Sincroniza automaticamente todos os processos em execução cujos nomes/binários
/// batem com `apps` (ex.: `["opencode", "agy", "antigravity"]`) para dentro do cgroup
/// `ghost-bypass`. Chamado periodicamente pelo `ghost-watchdog.service` (root) para que
/// apps whitelisted nunca precisem ser adicionados manualmente após reiniciar.
pub fn sync_bypass_apps(apps: &[String]) -> usize {
    if apps.is_empty() || !ensure_cgroup_dir_silent() {
        return 0;
    }
    let needles: Vec<String> = apps
        .iter()
        .map(|a| a.trim().to_ascii_lowercase())
        .filter(|a| !a.is_empty())
        .collect();
    if needles.is_empty() {
        return 0;
    }
    let existing: std::collections::HashSet<u32> = cgroup_list_pids().into_iter().collect();
    let procs_file = cgroup_dir().join("cgroup.procs");
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return 0;
    };
    let mut added = 0usize;
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(pid) = fname.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if pid <= 1 || existing.contains(&pid) {
            continue;
        }
        let comm = std::fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
        let cmd0 = std::fs::read(entry.path().join("cmdline"))
            .ok()
            .and_then(|b| {
                b.split(|&x| x == 0)
                    .next()
                    .map(|s| String::from_utf8_lossy(s).into_owned())
            })
            .unwrap_or_default();

        if matches_bypass_app(&comm, &cmd0, &needles)
            && std::fs::write(&procs_file, format!("{pid}\n")).is_ok()
        {
            added += 1;
        }
    }
    added
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_app_comm_base_and_helper_path() {
        let needles = vec![
            "opencode".to_string(),
            "agy".to_string(),
            "antigravity".to_string(),
        ];
        assert!(matches_bypass_app("agy", "/home/u/.local/bin/agy", &needles));
        assert!(matches_bypass_app("opencode", "opencode", &needles));
        assert!(matches_bypass_app("opencode-pty", "/home/u/.cache/opencode/bin/opencode-pty", &needles));
        assert!(matches_bypass_app(
            "language_server",
            "/snap/antigravity/91/opt/antigravity/resources/bin/language_server",
            &needles
        ));
        assert!(!matches_bypass_app("firefox", "/usr/lib/firefox/firefox", &needles));
        assert!(!matches_bypass_app("ghost", "/usr/local/bin/ghost", &needles));
        assert!(!matches_bypass_app("tor", "/usr/bin/tor", &needles));
    }
}
