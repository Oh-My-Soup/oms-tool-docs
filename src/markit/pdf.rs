//! Pure-Rust bounded PDF text and metadata extraction via `lopdf` (`#![forbid(unsafe_code)]`).

use lopdf::{DecompressError, Document, Error as LopdfError, LoadOptions, Object};

use crate::{
    bounds::{DocumentFormat, truncate_utf8_bounded},
    error::DocsError,
    markit::{DocumentMetadata, MarkitDocument, MarkitOptions},
};

/// Maximum number of PDF pages extracted in a single invocation (`CS-37`).
pub const MAX_PDF_PAGES_PER_READ: u32 = 256;

fn map_lopdf_error(err: &LopdfError) -> DocsError {
    match err {
        LopdfError::Decompress(DecompressError::MemoryLimitExceeded { .. }) => {
            DocsError::ArchiveBomb("PDF stream exceeded maximum decompressed byte limit".to_owned())
        }
        other => DocsError::Pdf(format!("failed parsing PDF document: {other}")),
    }
}

fn decode_pdf_string(obj: &Object) -> Option<String> {
    match obj {
        Object::String(bytes, _) => {
            if let (Some(&0xfe), Some(&0xff)) = (bytes.first(), bytes.get(1)) {
                let tail = bytes.get(2..).unwrap_or(&[]);
                let units: Vec<u16> = tail
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| u16::from_be_bytes(*pair))
                    .collect();
                let decoded = String::from_utf16_lossy(&units);
                let trimmed = decoded.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                }
            } else {
                let decoded = String::from_utf8_lossy(bytes);
                let trimmed = decoded.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                }
            }
        }
        _ => None,
    }
}

fn extract_info_metadata(doc: &Document, total_pages: u32) -> DocumentMetadata {
    let mut meta = DocumentMetadata {
        pdf_version: Some(doc.version.clone()),
        page_count: Some(total_pages),
        ..DocumentMetadata::default()
    };

    let Ok(info_ref) = doc.trailer.get(b"Info") else {
        return meta;
    };
    let info_dict = match info_ref {
        Object::Reference(obj_id) => doc.get_dictionary(*obj_id).ok(),
        Object::Dictionary(dict) => Some(dict),
        _ => None,
    };
    let Some(dict) = info_dict else {
        return meta;
    };

    if let Ok(val) = dict.get(b"Title") {
        meta.title = decode_pdf_string(val);
    }
    if let Ok(val) = dict.get(b"Author") {
        meta.author = decode_pdf_string(val);
    }
    if let Ok(val) = dict.get(b"Subject") {
        meta.subject = decode_pdf_string(val);
    }
    if let Ok(val) = dict.get(b"Creator") {
        meta.creator = decode_pdf_string(val);
    }
    if let Ok(val) = dict.get(b"Producer") {
        meta.producer = decode_pdf_string(val);
    }

    meta
}

/// Extract bounded text and document metadata from raw PDF bytes.
pub(crate) fn extract_pdf_document(
    bytes: &[u8],
    options: &MarkitOptions,
) -> Result<MarkitDocument, DocsError> {
    if !bytes.starts_with(b"%PDF-") {
        return Err(DocsError::Pdf(
            "input does not start with a `%PDF-` header".to_owned(),
        ));
    }

    let max_stream_bytes = usize::try_from(options.decompression.max_entry_bytes)
        .unwrap_or(usize::MAX)
        .min(16 * 1024 * 1024);

    let load_opts = LoadOptions {
        max_decompressed_size: Some(max_stream_bytes),
        ..LoadOptions::default()
    };
    let doc =
        Document::load_mem_with_options(bytes, load_opts).map_err(|err| map_lopdf_error(&err))?;

    if doc.is_encrypted() {
        return Err(DocsError::Pdf(
            "encrypted PDF documents are not supported".to_owned(),
        ));
    }

    let pages_map = doc.get_pages();
    let total_pages = u32::try_from(pages_map.len()).unwrap_or(u32::MAX);
    let metadata = extract_info_metadata(&doc, total_pages);

    if total_pages == 0 {
        return Ok(MarkitDocument {
            format: DocumentFormat::Pdf,
            markdown: String::new(),
            metadata,
            truncated: false,
            pages_extracted: 0,
            total_pages: Some(0),
        });
    }

    let start_page = options.start_page.unwrap_or(1);
    if start_page == 0 || start_page > total_pages {
        return Err(DocsError::InvalidInput(format!(
            "requested PDF start_page {start_page} is outside valid page range 1..={total_pages}"
        )));
    }
    let requested_end = options.end_page.unwrap_or(total_pages);
    if requested_end < start_page {
        return Err(DocsError::InvalidInput(format!(
            "requested PDF end_page {requested_end} is less than start_page {start_page}"
        )));
    }

    let max_end = start_page
        .saturating_add(MAX_PDF_PAGES_PER_READ)
        .saturating_sub(1);
    let effective_end = requested_end.min(total_pages).min(max_end);
    let mut truncated = effective_end < requested_end.min(total_pages);

    let mut sections = Vec::new();
    let mut pages_extracted = 0_u32;
    let mut approx_bytes = 0_usize;

    for page_num in start_page..=effective_end {
        let page_text = doc
            .extract_text_with_limit(&[page_num], max_stream_bytes)
            .map_err(|err| map_lopdf_error(&err))?;
        let cleaned = normalize_extracted_pdf_text(&page_text);
        let section = if total_pages > 1 {
            format!("<!-- Page {page_num} -->\n{cleaned}")
        } else {
            cleaned
        };
        approx_bytes = approx_bytes.saturating_add(section.len()).saturating_add(2);
        sections.push(section);
        pages_extracted = pages_extracted.saturating_add(1);
        if approx_bytes > options.max_output_bytes {
            truncated = true;
            break;
        }
    }

    let joined = sections.join("\n\n");
    let (markdown, cut) = truncate_utf8_bounded(joined, options.max_output_bytes);
    truncated |= cut;

    Ok(MarkitDocument {
        format: DocumentFormat::Pdf,
        markdown,
        metadata,
        truncated,
        pages_extracted,
        total_pages: Some(total_pages),
    })
}

fn normalize_extracted_pdf_text(raw: &str) -> String {
    let mut lines = Vec::new();
    let mut blank_run = 0_usize;
    for raw_line in raw.replace("\r\n", "\n").replace('\r', "\n").split('\n') {
        let trimmed = raw_line.trim_end();
        if trimmed.trim().is_empty() {
            blank_run = blank_run.saturating_add(1);
            if blank_run <= 1 && !lines.is_empty() {
                lines.push(String::new());
            }
        } else {
            blank_run = 0;
            lines.push(trimmed.to_owned());
        }
    }
    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    lines.join("\n")
}
