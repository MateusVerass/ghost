//! Limpador de metadados offline estilo Tails MAT2 (`ghost scrub <arquivo>`).
//!
//! Remove EXIF/GPS/câmera/XMP/IPTC/comentários de JPEG e PNG, e redacta
//! metadados de autoria/software/datas/XMP em PDFs — 100% em Rust, sem
//! dependências externas e preservando a integridade visual do arquivo.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{GhostError, Result};

#[derive(Debug, Clone)]
pub struct ScrubReport {
    pub format: &'static str,
    pub output_path: PathBuf,
    pub original_bytes: usize,
    pub cleaned_bytes: usize,
    pub removed_items: Vec<String>,
}

/// Remove segmentos de metadados de um JPEG (APP1..APP15 exceto APP0 JFIF, e COM).
pub fn scrub_jpeg(data: &[u8]) -> Result<(Vec<u8>, Vec<String>)> {
    if data.len() < 4 || data[0] != 0xFF || data[1] != 0xD8 {
        return Err(GhostError::Config("arquivo JPEG inválido (SOI ausente)".into()));
    }
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&[0xFF, 0xD8]);
    let mut removed = Vec::new();
    let mut i = 2usize;

    while i < data.len() {
        if data[i] != 0xFF {
            // Dados brutos inesperados fora de SOS: preserva restante
            out.extend_from_slice(&data[i..]);
            break;
        }
        // Pula bytes de preenchimento 0xFF
        while i < data.len() && data[i] == 0xFF {
            i += 1;
        }
        if i >= data.len() {
            break;
        }
        let marker = data[i];
        i += 1;

        // EOI (fim da imagem) — descarta qualquer dado anexado após EOI (ex.: Motion Photo MP4 / trailer XMP)
        if marker == 0xD9 {
            out.extend_from_slice(&[0xFF, 0xD9]);
            if i < data.len() {
                removed.push(format!("dados após EOI ({} B)", data.len() - i));
            }
            break;
        }
        // Marcadores standalone (RST0..RST7, TEM)
        if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            out.extend_from_slice(&[0xFF, marker]);
            continue;
        }
        if i + 2 > data.len() {
            return Err(GhostError::Config("JPEG truncado ao ler tamanho do segmento".into()));
        }
        let seg_len = u16::from_be_bytes([data[i], data[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > data.len() {
            return Err(GhostError::Config("segmento JPEG com tamanho inválido".into()));
        }
        let seg_end = i + seg_len;

        // SOS (Start of Scan): copia cabeçalho + dados de entropia até o próximo marcador real
        // (respeitando byte-stuffing 0xFF 0x00 e RST0..RST7), suportando JPEGs progressivos
        // com múltiplos scans e permitindo remover COM entre scans e trailers após EOI.
        if marker == 0xDA {
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(&data[i..seg_end]);
            let scan_start = seg_end;
            let mut j = scan_start;
            while j < data.len() {
                if data[j] == 0xFF {
                    if j + 1 >= data.len() {
                        j = data.len();
                        break;
                    }
                    let next = data[j + 1];
                    if next == 0x00 || (0xD0..=0xD7).contains(&next) {
                        j += 2;
                        continue;
                    }
                    if next == 0xFF {
                        j += 1;
                        continue;
                    }
                    // Próximo marcador real encontrado (ex.: EOI, outro SOS, DHT, COM)
                    break;
                }
                j += 1;
            }
            out.extend_from_slice(&data[scan_start..j]);
            i = j;
            continue;
        }

        // Remove APP1..APP13, APP15 (EXIF, XMP, ICC, IPTC, Photoshop) e COM (0xFE).
        // Mantém APP0 (0xE0 = JFIF), APP14 (0xEE = Adobe color space, essencial p/ CMYK/YCCK)
        // e tabelas essenciais (DQT, DHT, SOF*, DRI).
        let is_metadata = ((0xE1..=0xEF).contains(&marker) && marker != 0xEE) || marker == 0xFE;
        if is_metadata {
            let label = match marker {
                0xE1 => "APP1 (EXIF/GPS/XMP)",
                0xE2 => "APP2 (ICC/FPXR)",
                0xEC => "APP12 (Ducky/PictureInfo)",
                0xED => "APP13 (IPTC/Photoshop)",
                0xFE => "COM (comentário)",
                _ => "APPn (metadados)",
            };
            removed.push(format!("{label} ({seg_len} B)"));
        } else {
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(&data[i..seg_end]);
        }
        i = seg_end;
    }

    Ok((out, removed))
}

/// Remove chunks auxiliares de metadados de um PNG (`tEXt`, `zTXt`, `iTXt`, `eXIf`, `tIME`, etc.),
/// preservando estritamente os chunks críticos (`IHDR`, `PLTE`, `IDAT`, `IEND`) + transparência (`tRNS`).
pub fn scrub_png(data: &[u8]) -> Result<(Vec<u8>, Vec<String>)> {
    const PNG_SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
    if data.len() < 8 || data[..8] != PNG_SIG {
        return Err(GhostError::Config("arquivo PNG inválido (assinatura ausente)".into()));
    }
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&PNG_SIG);
    let mut removed = Vec::new();
    let mut i = 8usize;

    while i + 12 <= data.len() {
        let len = u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]) as usize;
        let ctype = &data[i + 4..i + 8];
        let chunk_end = i
            .checked_add(12)
            .and_then(|v| v.checked_add(len))
            .ok_or_else(|| GhostError::Config("chunk PNG com overflow".into()))?;
        if chunk_end > data.len() {
            return Err(GhostError::Config("arquivo PNG truncado".into()));
        }
        let keep = matches!(ctype, b"IHDR" | b"PLTE" | b"IDAT" | b"IEND" | b"tRNS");
        if keep {
            out.extend_from_slice(&data[i..chunk_end]);
        } else {
            let name = String::from_utf8_lossy(ctype);
            removed.push(format!("chunk {name} ({len} B)"));
        }
        i = chunk_end;
        if ctype == b"IEND" {
            if i < data.len() {
                removed.push(format!("dados após IEND ({} B)", data.len() - i));
            }
            break;
        }
    }

    Ok((out, removed))
}

/// Redacta metadados de autoria/software/datas (`/Author`, `/Creator`, `/Producer`,
/// `/Title`, `/Subject`, `/Keywords`, `/CreationDate`, `/ModDate`) e blocos XMP
/// (`<x:xmpmeta ...>...</x:xmpmeta>`) em PDFs preservando o tamanho exato em bytes
/// (mantém a tabela `xref` 100% válida sem corromper o documento).
pub fn scrub_pdf(data: &[u8]) -> Result<(Vec<u8>, Vec<String>)> {
    if !data.starts_with(b"%PDF-") {
        return Err(GhostError::Config("arquivo PDF inválido (%PDF- ausente)".into()));
    }
    let mut out = data.to_vec();
    let mut removed = Vec::new();

    const KEYS: [&[u8]; 8] = [
        b"/Author",
        b"/Creator",
        b"/Producer",
        b"/Title",
        b"/Subject",
        b"/Keywords",
        b"/CreationDate",
        b"/ModDate",
    ];

    for key in KEYS {
        let mut pos = 0usize;
        while let Some(idx) = find_subslice(&out[pos..], key) {
            let start = pos + idx + key.len();
            let mut j = start;
            while j < out.len() && matches!(out[j], b' ' | b'\t' | b'\r' | b'\n') {
                j += 1;
            }
            if j < out.len() && out[j] == b'(' {
                // String literal PDF: `(...)` respeitando escapes `\(` e `\)`
                let val_start = j + 1;
                let mut k = val_start;
                let mut depth = 1usize;
                while k < out.len() && depth > 0 {
                    if out[k] == b'\\' && k + 1 < out.len() {
                        k += 2;
                        continue;
                    }
                    if out[k] == b'(' {
                        depth += 1;
                    } else if out[k] == b')' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    k += 1;
                }
                if depth == 0 && k > val_start {
                    for b in &mut out[val_start..k] {
                        *b = b' ';
                    }
                    removed.push(format!(
                        "PDF {} ({} B)",
                        String::from_utf8_lossy(key),
                        k - val_start
                    ));
                    pos = k + 1;
                    continue;
                }
            } else if j < out.len() && out[j] == b'<' && (j + 1 >= out.len() || out[j + 1] != b'<') {
                // String hex PDF: `<FEFF...>`
                let val_start = j + 1;
                if let Some(rel_end) = out[val_start..].iter().position(|&b| b == b'>') {
                    let val_end = val_start + rel_end;
                    if val_end > val_start {
                        for b in &mut out[val_start..val_end] {
                            *b = b' ';
                        }
                        removed.push(format!(
                            "PDF {} hex ({} B)",
                            String::from_utf8_lossy(key),
                            val_end - val_start
                        ));
                        pos = val_end + 1;
                        continue;
                    }
                }
            }
            pos = start;
        }
    }

    // Redacta stream XMP embutido (`<x:xmpmeta ...>...</x:xmpmeta>`) preservando byte-length
    let open = b"<x:xmpmeta";
    let close = b"</x:xmpmeta>";
    let mut pos = 0usize;
    while let Some(s_rel) = find_subslice(&out[pos..], open) {
        let s = pos + s_rel;
        if let Some(e_rel) = find_subslice(&out[s..], close) {
            let e = s + e_rel + close.len();
            for b in &mut out[s..e] {
                *b = b' ';
            }
            removed.push(format!("PDF XMP packet ({} B)", e - s));
            pos = e;
        } else {
            break;
        }
    }

    Ok((out, removed))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Limpa metadados de um arquivo JPEG, PNG ou PDF.
/// Por padrão grava em `<stem>.clean.<ext>`; com `in_place = true` sobrescreve o original.
pub fn scrub_file(input: &Path, output: Option<&Path>, in_place: bool) -> Result<ScrubReport> {
    let data = fs::read(input).map_err(|e| GhostError::IoContext {
        ctx: format!("ler {}", input.display()),
        source: e,
    })?;
    let (format, cleaned, removed_items) = if data.starts_with(&[0xFF, 0xD8]) {
        let (c, r) = scrub_jpeg(&data)?;
        ("JPEG", c, r)
    } else if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        let (c, r) = scrub_png(&data)?;
        ("PNG", c, r)
    } else if data.starts_with(b"%PDF-") {
        let (c, r) = scrub_pdf(&data)?;
        ("PDF", c, r)
    } else {
        return Err(GhostError::Config(format!(
            "formato não suportado para '{}': use JPEG, PNG ou PDF",
            input.display()
        )));
    };

    let dst: PathBuf = if let Some(o) = output {
        o.to_path_buf()
    } else if in_place {
        input.to_path_buf()
    } else {
        let stem = input
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("file");
        let ext = input.extension().and_then(|e| e.to_str()).unwrap_or("");
        let name = if ext.is_empty() {
            format!("{stem}.clean")
        } else {
            format!("{stem}.clean.{ext}")
        };
        input.with_file_name(name)
    };

    fs::write(&dst, &cleaned).map_err(|e| GhostError::IoContext {
        ctx: format!("gravar {}", dst.display()),
        source: e,
    })?;

    Ok(ScrubReport {
        format,
        output_path: dst,
        original_bytes: data.len(),
        cleaned_bytes: cleaned.len(),
        removed_items,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jpeg_scrub_removes_exif_and_com_keeps_jfif_and_scan() {
        // SOI + APP0(JFIF) + APP1(EXIF) + COM + SOS + data + EOI
        let mut jpg = vec![0xFF, 0xD8];
        jpg.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x04, b'J', b'F']); // APP0
        jpg.extend_from_slice(&[0xFF, 0xE1, 0x00, 0x06, b'E', b'x', b'i', b'f']); // APP1
        jpg.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x05, b'G', b'P', b'S']); // COM
        jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x11, 0x22, 0x33, 0xFF, 0xD9]);
        let (clean, rem) = scrub_jpeg(&jpg).unwrap();
        assert_eq!(rem.len(), 2);
        assert!(clean.windows(2).any(|w| w == [0xFF, 0xE0]));
        assert!(!clean.windows(2).any(|w| w == [0xFF, 0xE1]));
        assert!(!clean.windows(2).any(|w| w == [0xFF, 0xFE]));
        assert!(clean.ends_with(&[0xFF, 0xD9]));
    }

    #[test]
    fn jpeg_scrub_strips_trailing_data_after_eoi_and_mid_scan_com() {
        // SOI + APP14(Adobe, mantido) + SOS1 (com byte-stuffing 0xFF 0x00) + COM + SOS2 + EOI + trailer
        let mut jpg = vec![0xFF, 0xD8];
        jpg.extend_from_slice(&[0xFF, 0xEE, 0x00, 0x04, b'A', b'd']); // APP14
        jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x03, 0x01, 0xFF, 0x00, 0xAA]); // SOS1 + entropy
        jpg.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x04, b'H', b'I']); // COM entre scans
        jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x03, 0x02, 0xBB, 0xFF, 0xD9]); // SOS2 + EOI
        jpg.extend_from_slice(b"MOTION_PHOTO_MP4_SECRET");
        let (clean, rem) = scrub_jpeg(&jpg).unwrap();
        assert!(clean.windows(2).any(|w| w == [0xFF, 0xEE]), "APP14 deve ser preservado");
        assert!(!clean.windows(2).any(|w| w == [0xFF, 0xFE]), "COM entre scans deve ser removido");
        assert!(!clean.windows(6).any(|w| w == b"MOTION"), "trailer após EOI deve ser removido");
        assert!(clean.ends_with(&[0xFF, 0xD9]));
        assert_eq!(rem.len(), 2);
    }

    #[test]
    fn png_scrub_removes_text_and_exif_keeps_critical() {
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        // IHDR (len 2)
        png.extend_from_slice(&[0, 0, 0, 2, b'I', b'H', b'D', b'R', 1, 2, 0, 0, 0, 0]);
        // tEXt (len 4)
        png.extend_from_slice(&[0, 0, 0, 4, b't', b'E', b'X', b't', b'a', b'b', b'c', b'd', 0, 0, 0, 0]);
        // IEND (len 0)
        png.extend_from_slice(&[0, 0, 0, 0, b'I', b'E', b'N', b'D', 0, 0, 0, 0]);
        let (clean, rem) = scrub_png(&png).unwrap();
        assert_eq!(rem.len(), 1);
        assert!(rem[0].contains("tEXt"));
        assert!(!clean.windows(4).any(|w| w == b"tEXt"));
        assert!(clean.windows(4).any(|w| w == b"IHDR"));
        assert!(clean.windows(4).any(|w| w == b"IEND"));
    }

    #[test]
    fn pdf_scrub_redacts_info_and_xmp_preserving_length() {
        let pdf = b"%PDF-1.7\n1 0 obj << /Author (Joao Silva) /Creator (LibreOffice) >> endobj\n<x:xmpmeta>secret</x:xmpmeta>\n%%EOF";
        let (clean, rem) = scrub_pdf(pdf).unwrap();
        assert_eq!(clean.len(), pdf.len(), "byte length deve ser preservado p/ xref");
        assert_eq!(rem.len(), 3);
        assert!(!String::from_utf8_lossy(&clean).contains("Joao Silva"));
        assert!(!String::from_utf8_lossy(&clean).contains("LibreOffice"));
        assert!(!String::from_utf8_lossy(&clean).contains("secret"));
    }
}
