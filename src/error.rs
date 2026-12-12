//! Erros centralizados do ghost.
//!
//! Convenção funcional: todas as funções retornam `Result<T>` e os erros
//! carregam contexto suficiente para o usuário agir (inclusive o comando
//! sudo exato, quando falta privilégio).

use thiserror::Error;

pub type Result<T> = std::result::Result<T, GhostError>;

#[derive(Error, Debug)]
pub enum GhostError {
    #[error("erro de I/O: {0}")]
    Io(#[from] std::io::Error),

    #[error("erro de I/O ({ctx}): {source}")]
    IoContext {
        ctx: String,
        #[source]
        source: std::io::Error,
    },

    #[error("tor: {0}")]
    Tor(String),

    #[error("rede: {0}")]
    Net(String),

    #[error("config: {0}")]
    Config(String),

    #[error("operação privilegiada. Rode:\n  sudo ghost {0}")]
    Privilege(String),

    #[error("json: {0}")]
    Json(#[from] serde_json::Error),

    #[error("{0}")]
    Other(String),
}
