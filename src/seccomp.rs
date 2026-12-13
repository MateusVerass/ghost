//! Filtro `seccomp-bpf` enxuto para o sandbox (`ghost run` / `ghost browser`).
//!
//! Complementa `namespaces` + `Landlock`: enquanto Landlock restringe o
//! filesystem/sockets, o `seccomp-bpf` bloqueia syscalls de alta superfície de
//! ataque no kernel (escapes via `io_uring`, `bpf`, `userfaultfd`, `ptrace`,
//! namespaces aninhados `unshare`/`setns`, módulos do kernel, etc.) retornando
//! `EPERM` (sem derrubar apps legítimos que sondam recursos opcionais).
//!
//! Zero dependências externas: monta o programa BPF clássico (`sock_filter`)
//! diretamente e aplica via `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER)`.

use std::mem;

use crate::error::{GhostError, Result};

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

// Constantes BPF clássicas (linux/filter.h & linux/seccomp.h)
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

// Offsets em `struct seccomp_data`
const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64

#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const AUDIT_ARCH: u32 = 0;

/// Syscalls de alta superfície de ataque bloqueadas dentro do sandbox.
/// Todas retornam `EPERM` (seguro para probes de bibliotecas como glibc/Firefox/Chromium).
fn blocked_syscalls() -> Vec<u32> {
    let mut list: Vec<i64> = vec![
        // Escape / inspeção de processos e memória cruzada
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        // Superfície de kernel exploits (historicamente as maiores fontes de CVE Linux)
        libc::SYS_bpf,
        libc::SYS_userfaultfd,
        libc::SYS_perf_event_open,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        // Namespaces aninhados e mounts (app nunca precisa criar novos namespaces)
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        // Módulos, kexec, boot, swap, relógio e keyring do kernel
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_keyctl,
        libc::SYS_acct,
        libc::SYS_settimeofday,
        libc::SYS_clock_settime,
    ];
    list.sort_unstable();
    list.dedup();
    list.into_iter().filter(|&nr| nr >= 0).map(|nr| nr as u32).collect()
}

fn stmt(code: u16, k: u32) -> SockFilter {
    SockFilter { code, jt: 0, jf: 0, k }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// Constrói o programa BPF:
/// 1) Verifica arquitetura (impede bypass via compat/32-bit x86 int 0x80).
/// 2) Carrega `seccomp_data.nr`.
/// 3) Se corresponder a qualquer syscall bloqueada → `SECCOMP_RET_ERRNO | EPERM`.
/// 4) Caso contrário → `SECCOMP_RET_ALLOW`.
fn build_filter(arch: u32, blocked: &[u32]) -> Vec<SockFilter> {
    let mut prog = Vec::with_capacity(blocked.len() + 6);
    // [0] Carrega arch
    prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH));
    // [1] Se arch == esperado, pula 1 (vai p/ [3]); senão executa [2] (KILL)
    prog.push(jump(BPF_JMP | BPF_JEQ | BPF_K, arch, 1, 0));
    // [2] Arquitetura inesperada (ex.: x32/i386 compat) → mata o processo
    prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    // [3] Carrega syscall nr
    prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));

    // Para cada syscall bloqueada: se igual, pula para a instrução DENY no final
    // Layout após [3]:
    //   [4 .. 4+N-1] : N instruções JEQ
    //   [4+N]        : RET ALLOW
    //   [4+N+1]      : RET ERRNO(EPERM)
    let n = blocked.len();
    for (i, &nr) in blocked.iter().enumerate() {
        // Distância da próxima instrução (i+1) até [4+N+1]:
        // faltam (n - 1 - i) JEQs + 1 ALLOW = n - i instruções para pular.
        let skip_to_deny = (n - i) as u8;
        prog.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr, skip_to_deny, 0));
    }
    prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (libc::EPERM as u32)));
    prog
}

/// Aplica o filtro `seccomp-bpf` no processo atual (irreversível após o exec).
/// Retorna o número de syscalls bloqueadas.
pub fn apply_sandbox_seccomp() -> Result<usize> {
    if AUDIT_ARCH == 0 {
        // Arquitetura não-x86_64/aarch64: não quebra o sandbox, apenas informa 0
        return Ok(0);
    }
    let blocked = blocked_syscalls();
    if blocked.len() > 200 {
        return Err(GhostError::Other("lista seccomp excede limite de salto u8".into()));
    }
    let prog = build_filter(AUDIT_ARCH, &blocked);
    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(GhostError::Io(std::io::Error::last_os_error()));
        }
        let rc = libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &fprog as *const SockFprog,
            0,
            0,
        );
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            // Kernel compilado sem CONFIG_SECCOMP_FILTER retorna EINVAL/ENOSYS
            if matches!(err.raw_os_error(), Some(libc::ENOSYS)) {
                return Ok(0);
            }
            return Err(GhostError::Other(format!("seccomp-bpf falhou: {err}")));
        }
    }
    let _ = mem::size_of::<SockFilter>();
    Ok(blocked.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_structure_and_jump_offsets_are_valid() {
        let blocked = blocked_syscalls();
        assert!(blocked.len() >= 20, "deve bloquear ao menos 20 syscalls perigosas");
        assert!(blocked.contains(&(libc::SYS_io_uring_setup as u32)));
        assert!(blocked.contains(&(libc::SYS_bpf as u32)));
        assert!(blocked.contains(&(libc::SYS_ptrace as u32)));
        assert!(blocked.contains(&(libc::SYS_unshare as u32)));

        let prog = build_filter(AUDIT_ARCH, &blocked);
        let deny_idx = prog.len() - 1;
        let allow_idx = prog.len() - 2;
        assert_eq!(prog[allow_idx].k, SECCOMP_RET_ALLOW);
        assert_eq!(prog[deny_idx].k, SECCOMP_RET_ERRNO | (libc::EPERM as u32));

        // Cada JEQ em [4..allow_idx) deve pousar exatamente em deny_idx quando verdadeiro
        for idx in 4..allow_idx {
            let target = idx + 1 + (prog[idx].jt as usize);
            assert_eq!(target, deny_idx, "salto BPF errado no índice {idx}");
            assert_eq!(prog[idx].jf, 0);
        }
    }
}
