//! Personas — identidades tor isoladas por construção.
//!
//! Cada persona é um Profile próprio: DataDirectory, entry guards, circuits
//! e cookies distintos. Como o guard node é o ponto de correlação mais forte
//! do tor, duas personas NUNCA compartilham guards → atividades de personas
//! diferentes não são vinculáveis pelo observador de rede. Trocar de persona
//! = trocar de instância tor (não só NEWNYM).

use std::fs;

use crate::config::Config;
use crate::error::{GhostError, Result};
use crate::tor::daemon::{self, Profile};

pub enum PersonaCmd {
    Create { name: String },
    List,
    Remove { name: String },
    Start { name: String },
    Stop { name: String },
}

fn profile_of(name: &str) -> Result<Profile> {
    if name == daemon::DEFAULT_PROFILE {
        return Err(GhostError::Config(format!(
            "'{name}' é o profile principal; personas usam outro nome"
        )));
    }
    Profile::persona(name)
}

fn reject_root() -> Result<()> {
    if daemon::is_root() {
        return Err(GhostError::Config(
            "personas rodam sem sudo (como seu usuário) para preservar permissões e isolamento".into(),
        ));
    }
    Ok(())
}

pub fn handle(cfg: &Config, cmd: PersonaCmd) -> Result<()> {
    match cmd {
        PersonaCmd::Create { name } => {
            reject_root()?;
            let p = profile_of(&name)?;
            if p.base_dir.exists() {
                return Err(GhostError::Config(format!("persona '{name}' já existe")));
            }
            println!("[*] criando persona '{name}' (guards/circuits próprios)...");
            let h = match daemon::start(cfg, &p) {
                Ok(h) => h,
                Err(e) => {
                    // Limpa diretório parcial para não bloquear próxima tentativa
                    let _ = fs::remove_dir_all(&p.base_dir);
                    return Err(e);
                }
            };
            drop(h);
            println!(
                "[+] persona '{name}' pronta · pid {}",
                daemon::load_state(&p).map(|s| s.pid).unwrap_or(0)
            );
            println!("    use: ghost run --persona {name} -- <comando>");
        }
        PersonaCmd::List => {
            println!("{:<16} {:<9} {}", "PERSONA", "ESTADO", "PID");
            for (name, running) in daemon::list_all(cfg) {
                let p = if name == daemon::DEFAULT_PROFILE {
                    Profile::current_default(cfg)
                } else {
                    Profile::persona(&name)
                };
                let pid = match (running, p) {
                    (true, Ok(p)) => daemon::load_state(&p)
                        .map(|s| s.pid.to_string())
                        .unwrap_or_else(|| "?".into()),
                    _ => "-".into(),
                };
                println!("{:<16} {:<9} {}", name, if running { "rodando" } else { "parada" }, pid);
            }
            println!("(para consultar exit IP sem correlacionar todas as personas, rode `ghost run --persona <nome> -- curl -s https://api.ipify.org`)");
        }
        PersonaCmd::Start { name } => {
            reject_root()?;
            let p = profile_of(&name)?;
            if !p.base_dir.exists() {
                return Err(GhostError::Config(format!(
                    "persona '{name}' não existe (ghost persona create {name})"
                )));
            }
            let h = daemon::start(cfg, &p)?;
            drop(h);
            println!("[+] persona '{name}' iniciada");
        }
        PersonaCmd::Stop { name } => {
            reject_root()?;
            let p = profile_of(&name)?;
            daemon::stop(cfg, &p)?;
            println!("[+] persona '{name}' parada");
        }
        PersonaCmd::Remove { name } => {
            reject_root()?;
            let p = profile_of(&name)?;
            if daemon::is_running(&p) {
                daemon::stop(cfg, &p)?;
            }
            if p.base_dir.exists() {
                daemon::remove_persona(&p)?;
            }
            println!("[+] persona '{name}' removida (guards/circuits apagados)");
        }
    }
    Ok(())
}
