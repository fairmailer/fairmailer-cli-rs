use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Serialize;
use std::fs;
use std::path::Path;

pub const MAX_ATTACHMENTS: usize = 5;
pub const MAX_ATTACHMENT_BYTES: usize = 1_572_864; // 1.5 MiB decoded total

const BLOCKED_EXTENSIONS: &[&str] = &[
    "ade", "adp", "bat", "chm", "cmd", "com", "cpl", "dll", "exe", "hta", "ins", "isp", "jar",
    "js", "jse", "lib", "lnk", "mde", "msc", "msi", "msp", "mst", "pif", "ps1", "scr", "sct", "sh",
    "shb", "sys", "vb", "vbe", "vbs", "vxd", "wsc", "wsf", "wsh", "reg",
];

#[derive(Debug, Clone, Serialize)]
pub struct AttachmentPayload {
    pub filename: String,
    pub content: String,
    pub content_type: String,
}

pub fn infer_content_type(filename: &str) -> &'static str {
    let ext = Path::new(filename)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    match ext.as_str() {
        "pdf" => "application/pdf",
        "txt" => "text/plain",
        "csv" => "text/csv",
        "json" => "application/json",
        "html" | "htm" => "text/html",
        "md" => "text/markdown",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "ics" => "text/calendar",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
}

/// Parse `<path>` or `<path>:<mime/type>` safely (preserving Windows drive prefixes like `C:\...`).
pub fn split_attachment_spec(spec: &str) -> Result<(&str, Option<&str>)> {
    let raw = spec.trim();
    if raw.is_empty() {
        bail!("Attachment path cannot be empty.");
    }
    if let Some(colon) = raw.rfind(':')
        && colon > 1
    {
        let maybe_mime = &raw[colon + 1..];
        if let Some((left, right)) = maybe_mime.split_once('/')
            && !left.is_empty()
            && !right.is_empty()
            && left
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b))
            && right
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".+_-".contains(&b))
        {
            return Ok((&raw[..colon], Some(maybe_mime)));
        }
    }
    Ok((raw, None))
}

pub fn load_attachments(specs: &[String]) -> Result<Vec<AttachmentPayload>> {
    if specs.len() > MAX_ATTACHMENTS {
        bail!(
            "Too many attachments ({}). Maximum is {MAX_ATTACHMENTS}.",
            specs.len()
        );
    }
    let mut total_bytes = 0usize;
    let mut out = Vec::with_capacity(specs.len());
    for spec in specs {
        let (file_path, explicit_mime) = split_attachment_spec(spec)?;
        let path = Path::new(file_path);
        let filename = path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .with_context(|| format!("Invalid attachment path \"{file_path}\"."))?
            .to_owned();
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            let low = ext.to_ascii_lowercase();
            if BLOCKED_EXTENSIONS.contains(&low.as_str()) {
                bail!("Blocked attachment extension \".{low}\" for \"{filename}\".");
            }
        }
        let bytes =
            fs::read(path).with_context(|| format!("Failed to read attachment \"{file_path}\""))?;
        if bytes.is_empty() {
            bail!("Attachment \"{file_path}\" is empty.");
        }
        total_bytes = total_bytes.saturating_add(bytes.len());
        if total_bytes > MAX_ATTACHMENT_BYTES {
            bail!(
                "Total decoded attachment size ({total_bytes} bytes) exceeds 1.5 MiB ({MAX_ATTACHMENT_BYTES} bytes)."
            );
        }
        out.push(AttachmentPayload {
            content_type: explicit_mime
                .map(str::to_owned)
                .unwrap_or_else(|| infer_content_type(&filename).to_owned()),
            filename,
            content: STANDARD.encode(&bytes),
        });
    }
    Ok(out)
}
