use serde::Serialize;
use std::io::IsTerminal;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub struct Printer {
    pub json: bool,
    pub quiet: bool,
    color: bool,
}

impl Printer {
    pub fn new(json: bool, quiet: bool, no_color: bool) -> Self {
        let color = !json
            && !no_color
            && std::env::var_os("NO_COLOR").is_none()
            && std::io::stdout().is_terminal();
        Self { json, quiet, color }
    }

    fn wrap(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    pub fn bold(&self, s: &str) -> String {
        self.wrap("1", s)
    }

    pub fn dim(&self, s: &str) -> String {
        self.wrap("2", s)
    }

    pub fn green(&self, s: &str) -> String {
        self.wrap("32", s)
    }

    pub fn yellow(&self, s: &str) -> String {
        self.wrap("33", s)
    }

    pub fn red(&self, s: &str) -> String {
        self.wrap("31", s)
    }

    pub fn status_tone(&self, value: &str) -> String {
        match value.to_ascii_lowercase().as_str() {
            "delivered" | "verified" | "operational" | "pass" | "active" | "confirmed" | "true"
            | "a" | "b" => self.green(value),
            "queued" | "sending" | "sent" | "pending" | "delayed" | "retrying" | "soft_bounced"
            | "warn" | "c" => self.yellow(value),
            "bounced" | "complained" | "failed" | "rejected" | "cancelled" | "suppressed"
            | "lost" | "paused" | "fail" | "d" | "f" | "false" => self.red(value),
            _ => value.to_owned(),
        }
    }

    pub fn out<T: Serialize, F: FnOnce()>(&self, data: &T, render_human: F) {
        if self.json {
            if let Ok(text) = serde_json::to_string_pretty(data) {
                println!("{text}");
            }
            return;
        }
        if self.quiet {
            return;
        }
        render_human();
    }

    pub fn line(&self, text: &str) {
        println!("{text}");
    }

    pub fn kv(&self, rows: &[(&str, String)]) {
        let width = rows
            .iter()
            .map(|(k, _)| k.chars().count())
            .max()
            .unwrap_or(0);
        for (k, v) in rows {
            println!("{}  {}", self.dim(&format!("{k:width$}")), v);
        }
    }

    pub fn table(&self, headers: &[&str], rows: &[Vec<String>]) {
        if rows.is_empty() {
            println!("{}", self.dim("(none)"));
            return;
        }
        let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
        for row in rows {
            for (i, cell) in row.iter().enumerate() {
                if i < widths.len() {
                    widths[i] = widths[i].max(visible_len(cell));
                }
            }
        }
        let hdr_line: Vec<String> = headers
            .iter()
            .enumerate()
            .map(|(i, h)| self.bold(&pad_visible(h, widths[i])))
            .collect();
        println!("{}", hdr_line.join("  "));
        let sep_line: Vec<String> = widths.iter().map(|&w| self.dim(&"-".repeat(w))).collect();
        println!("{}", sep_line.join("  "));
        for row in rows {
            let cells: Vec<String> = row
                .iter()
                .enumerate()
                .map(|(i, cell)| pad_visible(cell, widths.get(i).copied().unwrap_or(0)))
                .collect();
            println!("{}", cells.join("  "));
        }
    }
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if chars.next() == Some('[') {
                for c in chars.by_ref() {
                    if c == 'm' {
                        break;
                    }
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn visible_len(s: &str) -> usize {
    strip_ansi(s).chars().count()
}

fn pad_visible(s: &str, width: usize) -> String {
    let vis = visible_len(s);
    if vis >= width {
        s.to_owned()
    } else {
        format!("{s}{}", " ".repeat(width - vis))
    }
}

pub fn format_time(unix_sec: Option<i64>) -> String {
    let Some(ts) = unix_sec.filter(|&v| v > 0) else {
        return "-".to_owned();
    };
    let Ok(dt) = OffsetDateTime::from_unix_timestamp(ts) else {
        return "-".to_owned();
    };
    dt.format(&Rfc3339).unwrap_or_else(|_| "-".to_owned())
}

pub fn truncate(s: &str, max: usize) -> String {
    let count = s.chars().count();
    if count <= max {
        return s.to_owned();
    }
    let prefix: String = s.chars().take(max.saturating_sub(1)).collect();
    format!("{prefix}…")
}
