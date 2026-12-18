//! Cliente do Tor Control Protocol v1 (spec: https://spec.torproject.org/control-spec).
//!
//! Implementação mínima e tipada: PROTOCOLINFO → AUTHENTICATE (cookie/senha/NULL),
//! SIGNAL (NEWNYM, HALT, CLEARDNSCACHE) e GETINFO (bootstrap, circuits, versão...).
//! Tudo síncrono e sequencial — o protocolo é request/response.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::error::{GhostError, Result};

/// Uma linha de resposta do Tor: ('-', 'dados...') para linhas de dados,
/// (' ', 'dados...') para a linha final. Código de status acompanha.
#[derive(Debug, Clone)]
struct ReplyLine {
    status: u16,
    data: String,
}

/// Cliente do control port. Transporte abstraído: unix socket (modo
/// dedicado, sem exposição de rede) ou TCP (tor do sistema).
pub struct ControlClient {
    reader: BufReader<Box<dyn Read + Send>>,
    stream: Box<dyn Write + Send>,
}

impl ControlClient {
    /// Conecta ao control port TCP (ex.: tor do sistema em 127.0.0.1:9051).
    pub fn connect(addr: &str) -> Result<Self> {
        let stream = TcpStream::connect(addr)
            .map_err(|e| GhostError::Tor(format!("conexão ao control port {addr}: {e}")))?;
        stream.set_read_timeout(Some(Duration::from_secs(15)))?;
        stream.set_write_timeout(Some(Duration::from_secs(15)))?;
        let reader = stream.try_clone()?;
        Self::from_split(reader, stream)
    }

    /// Conecta ao control port via unix socket (mais forte: nada na pilha de rede).
    pub fn connect_unix(path: &Path) -> Result<Self> {
        let stream = UnixStream::connect(path)
            .map_err(|e| GhostError::Tor(format!("conexão ao socket {}: {e}", path.display())))?;
        stream.set_read_timeout(Some(Duration::from_secs(15)))?;
        stream.set_write_timeout(Some(Duration::from_secs(15)))?;
        let reader = stream.try_clone()?;
        Self::from_split(reader, stream)
    }

    fn from_split(r: impl Read + Send + 'static, w: impl Write + Send + 'static) -> Result<Self> {
        Ok(Self { reader: BufReader::new(Box::new(r)), stream: Box::new(w) })
    }

    fn send(&mut self, cmd: &str) -> Result<()> {
        write!(self.stream, "{cmd}\r\n")
            .and_then(|_| self.stream.flush())
            .map_err(|e| GhostError::Tor(format!("falha ao enviar comando: {e}")))
    }

    fn read_bounded_line(&mut self) -> Result<Option<String>> {
        const MAX_LINE: u64 = 64 * 1024;
        let mut buf = String::new();
        let n = (&mut self.reader)
            .take(MAX_LINE + 1)
            .read_line(&mut buf)
            .map_err(|e| GhostError::Tor(format!("falha ao ler resposta: {e}")))?;
        if n == 0 {
            return Ok(None);
        }
        if buf.len() as u64 > MAX_LINE {
            return Err(GhostError::Tor(format!(
                "linha de resposta excessiva (> {MAX_LINE} bytes)"
            )));
        }
        Ok(Some(buf.trim_end_matches(['\r', '\n']).to_string()))
    }

    /// Lê uma resposta completa. Respostas multi-linha (sep '+') consomem
    /// linhas cruas até um '.' isolado, conforme a spec (GETINFO de valores
    /// com newlines, ex.: circuit-status).
    fn read_reply(&mut self) -> Result<Vec<ReplyLine>> {
        const MAX_BLOCK_BYTES: usize = 2 * 1024 * 1024;
        let mut lines = Vec::new();
        loop {
            let Some(line) = self.read_bounded_line()? else {
                return Err(GhostError::Tor("conexão fechada pelo tor".into()));
            };
            if line.len() < 4 {
                return Err(GhostError::Tor(format!("linha de resposta inválida: '{line}'")));
            }
            let status: u16 = line[..3]
                .parse()
                .map_err(|_| GhostError::Tor(format!("status inválido na linha: '{line}'")))?;
            let sep = line.as_bytes()[3] as char;
            let data = line[4..].to_string();

            if sep == '+' {
                // bloco multi-linha: linhas cruas até um '.' sozinho (dot-unstuffing per spec)
                let mut parts: Vec<String> = Vec::new();
                let mut total = 0usize;
                loop {
                    let Some(raw) = self.read_bounded_line()? else {
                        return Err(GhostError::Tor("conexão fechada no meio de bloco multi-linha".into()));
                    };
                    if raw == "." {
                        break;
                    }
                    let unstuffed = if let Some(rest) = raw.strip_prefix("..") {
                        format!(".{rest}")
                    } else {
                        raw
                    };
                    total = total.saturating_add(unstuffed.len() + 1);
                    if total > MAX_BLOCK_BYTES {
                        return Err(GhostError::Tor("bloco multi-linha excedeu 2 MiB".into()));
                    }
                    parts.push(unstuffed);
                }
                let joined = if parts.is_empty() {
                    data
                } else {
                    format!("{}\n{}", data, parts.join("\n"))
                };
                lines.push(ReplyLine { status, data: joined });
                continue; // a linha final "250 OK" vem depois
            }

            let last = sep == ' ';
            lines.push(ReplyLine { status, data });
            if last {
                break;
            }
        }
        Ok(lines)
    }

    /// Envia comando simples e valida resposta 2xx (usa `label` nos erros p/ não vazar segredos).
    fn command_ok_labeled(&mut self, cmd: &str, label: &str) -> Result<()> {
        self.send(cmd)?;
        let lines = self.read_reply()?;
        if let Some(last) = lines.last() {
            if (200..300).contains(&last.status) {
                return Ok(());
            }
            return Err(GhostError::Tor(format!("{label} → tor respondeu {}: {}", last.status, last.data)));
        }
        Err(GhostError::Tor(format!("{label} → resposta vazia")))
    }

    fn command_ok(&mut self, cmd: &str) -> Result<()> {
        self.command_ok_labeled(cmd, cmd)
    }

    /// Autentica automaticamente: detecta método via PROTOCOLINFO
    /// (COOKIE lendo o cookie file, HASHEDPASSWORD com senha, ou NULL).
    pub fn authenticate(&mut self, password: Option<&str>) -> Result<()> {
        self.send("PROTOCOLINFO 1")?;
        let lines = self.read_reply()?;
        let mut methods = String::new();
        let mut cookie_file: Option<String> = None;
        for l in &lines {
            if l.data.starts_with("AUTH") {
                if let Some(m) = extract_kv_token(&l.data, "METHODS=") {
                    methods = m;
                }
                if let Some(f) = extract_quoted_kv(&l.data, "COOKIEFILE=") {
                    cookie_file = Some(unescape_quoted(&f));
                }
            }
        }

        if methods.split(',').any(|m| m == "NULL") {
            return self.command_ok_labeled("AUTHENTICATE", "AUTHENTICATE (NULL)");
        }
        if methods.split(',').any(|m| m == "COOKIE") {
            let path = cookie_file
                .ok_or_else(|| GhostError::Tor("COOKIE auth mas tor não informou COOKIEFILE".into()))?;
            let cookie = read_cookie(Path::new(&path))?;
            // o segredo vive só dentro deste Zeroizing: zerado ao sair de escopo
            let cmd = Zeroizing::new(format!("AUTHENTICATE {}", cookie.as_str()));
            return self.command_ok_labeled(&cmd, "AUTHENTICATE (COOKIE)");
        }
        if methods.split(',').any(|m| m == "HASHEDPASSWORD") {
            let pwd = password
                .ok_or_else(|| GhostError::Tor("tor exige senha de controle e nenhuma foi fornecida (config.tor.control_password ou env GHOST_TOR_CONTROL_PASSWORD)".into()))?;
            // CR/LF nunca são legítimos numa senha de controle e permitiriam
            // injeção de comandos no protocolo → rejeita antes de escapar.
            if pwd.contains(['\r', '\n']) {
                return Err(GhostError::Tor("senha de controle contém CR/LF (inválida)".into()));
            }
            let escaped = Zeroizing::new(escape_quoted(pwd));
            let cmd = Zeroizing::new(format!("AUTHENTICATE \"{}\"", escaped.as_str()));
            return self.command_ok_labeled(&cmd, "AUTHENTICATE (HASHEDPASSWORD)");
        }
        Err(GhostError::Tor(format!("métodos de auth não suportados: {methods}")))
    }

    /// Envia um comando arbitrário validado (ex.: `ADD_ONION`, `DEL_ONION`, `SETCONF`)
    /// e devolve as linhas de dados da resposta 2xx.
    pub fn cmd(&mut self, command: &str) -> Result<Vec<String>> {
        if command.is_empty() || command.contains(['\r', '\n']) {
            return Err(GhostError::Tor("comando de controle inválido (CR/LF)".into()));
        }
        self.send(command)?;
        let lines = self.read_reply()?;
        if let Some(last) = lines.last() {
            if !(200..300).contains(&last.status) {
                return Err(GhostError::Tor(format!(
                    "tor respondeu {}: {}",
                    last.status, last.data
                )));
            }
        }
        Ok(lines.into_iter().map(|l| l.data).collect())
    }

    /// SIGNAL de acordo com a spec: NEWNYM (nova identidade), HALT, CLEARDNSCACHE...
    pub fn signal(&mut self, sig: &str) -> Result<()> {
        if sig.is_empty() || sig.contains(['\r', '\n', ' ']) {
            return Err(GhostError::Tor(format!("SIGNAL inválido: {sig:?}")));
        }
        self.command_ok(&format!("SIGNAL {sig}"))
    }

    /// GETINFO de uma chave (valor único ou multi-linha com '+' até '.').
    pub fn get_info(&mut self, key: &str) -> Result<String> {
        let map = self.get_info_multi(&[key])?;
        map.get(key).cloned().ok_or_else(|| GhostError::Tor(format!("GETINFO {key} sem resposta")))
    }

    /// GETINFO de várias chaves de uma vez; retorna mapa key → value.
    pub fn get_info_multi(&mut self, keys: &[&str]) -> Result<std::collections::HashMap<String, String>> {
        for k in keys {
            if k.is_empty() || k.contains(['\r', '\n', ' ']) {
                return Err(GhostError::Tor(format!("chave GETINFO inválida: {k:?}")));
            }
        }
        self.send(&format!("GETINFO {}", keys.join(" ")))?;
        let lines = self.read_reply()?;
        let mut map = std::collections::HashMap::new();
        let mut idx = 0usize;
        while idx < lines.len() {
            let l = &lines[idx];
            if l.status < 200 || l.status >= 300 {
                return Err(GhostError::Tor(format!("GETINFO erro {}: {}", l.status, l.data)));
            }
            let data = &l.data;
            if data == "OK" {
                idx += 1;
                continue;
            }
            if let Some(eq) = data.find('=') {
                let key = data[..eq].to_string();
                let value = data[eq + 1..].to_string();
                map.insert(key, value);
            }
            idx += 1;
        }
        Ok(map)
    }

    /// Bootstrap atual: (progresso 0-100, resumo legível).
    /// SUMMARY pode conter espaços entre aspas — não pode ser cortado por
    /// split_whitespace (bug pego pelo teste `parses_bootstrap_progress`).
    pub fn bootstrap(&mut self) -> Result<(u8, String)> {
        let raw = self.get_info("status/bootstrap-phase")?;
        let mut progress = 0u8;
        let mut summary = String::new();
        if let Some(i) = raw.find("PROGRESS=") {
            let digits: String = raw[i + 9..].chars().take_while(|c| c.is_ascii_digit()).collect();
            progress = digits.parse().unwrap_or(0);
        }
        if let Some(s) = extract_quoted_kv(&raw, "SUMMARY=") {
            summary = unescape_quoted(&s);
        }
        Ok((progress, summary))
    }

    /// Quantidade de circuits BUILT (prontos para uso).
    pub fn built_circuits(&mut self) -> Result<usize> {
        let raw = self
            .get_info("circuit-status")
            .unwrap_or_default();
        Ok(raw
            .lines()
            .filter(|l| l.contains(" BUILT "))
            .count())
    }

    /// Versão do daemon tor.
    pub fn version(&mut self) -> Result<String> {
        Ok(self.get_info("version")?.trim().to_string())
    }

    /// Troca o país de saída (ExitNodes) ao vivo via ControlPort sem reiniciar o Tor.
    /// `None` volta ao modo automático (`RESETCONF ExitNodes StrictNodes`).
    pub fn set_exit_country(&mut self, country: Option<&str>) -> Result<()> {
        match country {
            Some(cc) => {
                let cc = cc.trim().to_ascii_lowercase();
                if !crate::config::is_valid_country_code(&cc) {
                    return Err(GhostError::Config(format!(
                        "código de país inválido: '{cc}' (use ISO-2, ex.: nl, ch, de, us)"
                    )));
                }
                self.command_ok(&format!("SETCONF ExitNodes={{{cc}}} StrictNodes=1"))?;
            }
            None => {
                self.command_ok("RESETCONF ExitNodes StrictNodes")?;
            }
        }
        self.signal("NEWNYM")?;
        self.signal("CLEARDNSCACHE")?;
        Ok(())
    }
}

/// Lê o cookie de autenticação (limitado a 33 bytes p/ evitar OOM) e devolve em hex.
/// Bytes e hex são zerados da memória ao sair de escopo (Zeroizing).
fn read_cookie(path: &Path) -> Result<Zeroizing<String>> {
    let f = std::fs::File::open(path).map_err(|e| {
        GhostError::Tor(format!(
            "sem acesso ao cookie {} ({e}). Dica: em modo privilegiado rode com sudo",
            path.display()
        ))
    })?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(33));
    f.take(33).read_to_end(&mut bytes).map_err(|e| {
        GhostError::Tor(format!("falha ao ler cookie {}: {e}", path.display()))
    })?;
    if bytes.len() != 32 {
        return Err(GhostError::Tor(format!(
            "cookie {} tem {} bytes (esperado 32)",
            path.display(),
            bytes.len()
        )));
    }
    Ok(Zeroizing::new(hex_encode(&bytes)))
}

fn extract_kv_token(line: &str, prefix: &str) -> Option<String> {
    let idx = line.find(prefix)?;
    let rest = &line[idx + prefix.len()..];
    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    Some(rest[..end].to_string())
}

/// Extrai valor de `KEY="..."` preservando espaços internos e escapes `\"`/`\\`.
fn extract_quoted_kv(line: &str, prefix: &str) -> Option<String> {
    let idx = line.find(prefix)?;
    let rest = &line[idx + prefix.len()..];
    if !rest.starts_with('"') {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        return Some(rest[..end].to_string());
    }
    let mut escaped = false;
    for (i, ch) in rest.char_indices().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(rest[..=i].to_string());
        }
    }
    Some(rest.to_string())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Remove aspas e sequências de escape de um valor quoted-string da spec.
fn unescape_quoted(s: &str) -> String {
    let inner = s.trim().trim_start_matches('"').trim_end_matches('"');
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('e') => out.push('\x1b'),
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Escapa um valor para QuotedString da spec do control protocol (RFC 2817/2822
/// quoted-string): `\` e `"` viram `\\` e `\"`, evitando injeção de comandos.
pub fn escape_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// Monta um ControlClient cuja "resposta do tor" é pré-gravada.
    fn client_with(reply: &[u8]) -> (ControlClient, std::sync::mpsc::Receiver<Vec<u8>>) {
        let (tx, rx) = std::sync::mpsc::channel();
        struct Writer(std::sync::mpsc::Sender<Vec<u8>>);
        impl Write for Writer {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let _ = self.0.send(buf.to_vec());
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let c = ControlClient::from_split(Cursor::new(reply.to_vec()), Writer(tx)).unwrap();
        (c, rx)
    }

    #[test]
    fn escapes_quotes_and_backslashes() {
        assert_eq!(escape_quoted("a\"b\\c"), "a\\\"b\\\\c");
        assert_eq!(escape_quoted("plain"), "plain");
    }

    #[test]
    fn parses_multiline_block_per_spec() {
        // GETINFO circuit-status real: bloco '+' com linhas cruas até '.'
        let reply = b"250+circuit-status=\r\n39 BUILT $AAA~n1,$BBB~n2\r\n40 BUILT $CCC~n3\r\n.\r\n250 OK\r\n";
        let (mut c, _rx) = client_with(reply);
        let map = c.get_info_multi(&["circuit-status"]).unwrap();
        let v = map.get("circuit-status").unwrap();
        assert_eq!(v.lines().filter(|l| l.contains(" BUILT ")).count(), 2);
        assert!(!v.contains('\r'));
    }

    #[test]
    fn parses_multiple_single_line_keys() {
        let reply = b"250-version=0.4.9.16\r\n250-traffic/read=1234\r\n250-traffic/written=5678\r\n250 OK\r\n";
        let (mut c, _rx) = client_with(reply);
        let map = c.get_info_multi(&["version", "traffic/read", "traffic/written"]).unwrap();
        assert_eq!(map["version"], "0.4.9.16");
        assert_eq!(map["traffic/read"], "1234");
        assert_eq!(map["traffic/written"], "5678");
    }

    #[test]
    fn parses_bootstrap_progress() {
        let reply = b"250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=75 TAG=loading_descriptors SUMMARY=\"Loading relay descriptors\"\r\n250 OK\r\n";
        let (mut c, _rx) = client_with(reply);
        let (p, s) = c.bootstrap().unwrap();
        assert_eq!(p, 75);
        assert!(s.starts_with("Loading"), "{s}");
    }

    #[test]
    fn unescapes_cookiefile_path() {
        // escapes da spec: \\ \" \n \r \t (escape desconhecido é preservado)
        assert_eq!(unescape_quoted("\"/tmp/a\\\\b/cookie\""), "/tmp/a\\b/cookie");
        assert_eq!(unescape_quoted("\"/tmp/a\\\"b\""), "/tmp/a\"b");
        assert_eq!(unescape_quoted("\"/plain/path\""), "/plain/path");
    }

    #[test]
    fn hex_of_cookie_is_lowercase_two_per_byte() {
        assert_eq!(hex_encode(&[0x00, 0x0f, 0xff]), "000fff");
    }
}
