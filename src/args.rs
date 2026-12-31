use std::collections::{HashMap, HashSet};
use std::fmt;

#[derive(Debug, Clone)]
pub struct ArgError(pub String);

impl fmt::Display for ArgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ArgError {}

#[derive(Default, Debug, Clone)]
pub struct OptionSpec {
    pub booleans: &'static [&'static str],
    pub strings: &'static [&'static str],
    pub repeatable: &'static [&'static str],
}

#[derive(Default, Debug, Clone)]
pub struct ParsedArgs {
    pub booleans: HashSet<String>,
    pub strings: HashMap<String, String>,
    pub repeatable: HashMap<String, Vec<String>>,
    pub positionals: Vec<String>,
}

impl ParsedArgs {
    pub fn flag(&self, name: &str) -> bool {
        self.booleans.contains(name)
    }

    pub fn str(&self, name: &str) -> Option<&str> {
        self.strings.get(name).map(String::as_str)
    }

    pub fn many(&self, name: &str) -> &[String] {
        self.repeatable.get(name).map(Vec::as_slice).unwrap_or(&[])
    }
}

const GLOBAL_BOOLEANS: &[&str] = &[
    "help", "version", "json", "quiet", "local", "yes", "dry-run", "no-color",
];
const GLOBAL_STRINGS: &[&str] = &["api-key", "origin", "api", "profile", "timeout"];

fn alias_name(short: char) -> Option<&'static str> {
    match short {
        'h' => Some("help"),
        'v' => Some("version"),
        'q' => Some("quiet"),
        'y' => Some("yes"),
        'k' => Some("api-key"),
        'o' => Some("origin"),
        'p' => Some("profile"),
        _ => None,
    }
}

fn long_alias(name: &str) -> &str {
    match name {
        "h" => "help",
        "v" => "version",
        "q" => "quiet",
        "y" => "yes",
        "k" => "api-key",
        "o" => "origin",
        "p" => "profile",
        other => other,
    }
}

fn is_global_bool(name: &str) -> bool {
    GLOBAL_BOOLEANS.contains(&name)
}

fn is_global_str(name: &str) -> bool {
    GLOBAL_STRINGS.contains(&name)
}

#[derive(Default, Debug)]
pub struct ScanResult {
    pub positionals: Vec<String>,
    pub help: bool,
    pub version: bool,
    pub json: bool,
}

/// Scan argv skipping only known global flags so command and subcommand tokens
/// are resolved before full command-specific flag validation.
pub fn scan_invocation(argv: &[String]) -> ScanResult {
    let mut out = ScanResult::default();
    let mut i = 0;
    while i < argv.len() {
        let token = &argv[i];
        if token == "--" {
            break;
        }
        if token == "-" || !token.starts_with('-') {
            out.positionals.push(token.clone());
            i += 1;
            continue;
        }
        if let Some(rest) = token.strip_prefix("--") {
            let (raw_name, eq_val) = match rest.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (rest, None),
            };
            let name = long_alias(raw_name);
            if is_global_bool(name) {
                let on = eq_val.is_none_or(|v| v != "false");
                match name {
                    "help" => out.help = on,
                    "version" => out.version = on,
                    "json" => out.json = on,
                    _ => {}
                }
            } else if is_global_str(name) && eq_val.is_none() && i + 1 < argv.len() {
                i += 1;
            }
            i += 1;
            continue;
        }
        let chars: Vec<char> = token[1..].chars().collect();
        for (idx, &ch) in chars.iter().enumerate() {
            if let Some(name) = alias_name(ch) {
                if is_global_bool(name) {
                    match name {
                        "help" => out.help = true,
                        "version" => out.version = true,
                        "json" => out.json = true,
                        _ => {}
                    }
                } else if is_global_str(name) {
                    if idx + 1 == chars.len() && i + 1 < argv.len() {
                        i += 1;
                    }
                    break;
                }
            }
        }
        i += 1;
    }
    out
}

pub fn parse_args(argv: &[String], spec: &OptionSpec) -> Result<ParsedArgs, ArgError> {
    let mut out = ParsedArgs::default();
    let mut stop_flags = false;
    let mut i = 0;

    let is_bool = |n: &str| is_global_bool(n) || spec.booleans.contains(&n);
    let is_str = |n: &str| is_global_str(n) || spec.strings.contains(&n);
    let is_rep = |n: &str| spec.repeatable.contains(&n);

    while i < argv.len() {
        let token = &argv[i];
        if stop_flags {
            out.positionals.push(token.clone());
            i += 1;
            continue;
        }
        if token == "--" {
            stop_flags = true;
            i += 1;
            continue;
        }
        if token == "-" || !token.starts_with('-') {
            out.positionals.push(token.clone());
            i += 1;
            continue;
        }
        if let Some(rest) = token.strip_prefix("--") {
            let (raw_name, eq_val) = match rest.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (rest, None),
            };
            let name = long_alias(raw_name);
            if is_bool(name) {
                match eq_val {
                    Some("true") | None => {
                        out.booleans.insert(name.to_owned());
                    }
                    Some("false") => {
                        out.booleans.remove(name);
                    }
                    Some(bad) => {
                        return Err(ArgError(format!(
                            "Option --{name} does not take value \"{bad}\"."
                        )));
                    }
                }
            } else if is_rep(name) {
                let val = match eq_val {
                    Some(v) => v.to_owned(),
                    None => {
                        if i + 1 >= argv.len() {
                            return Err(ArgError(format!("Option --{name} requires a value.")));
                        }
                        i += 1;
                        argv[i].clone()
                    }
                };
                out.repeatable.entry(name.to_owned()).or_default().push(val);
            } else if is_str(name) {
                let val = match eq_val {
                    Some(v) => v.to_owned(),
                    None => {
                        if i + 1 >= argv.len() {
                            return Err(ArgError(format!("Option --{name} requires a value.")));
                        }
                        i += 1;
                        argv[i].clone()
                    }
                };
                out.strings.insert(name.to_owned(), val);
            } else {
                return Err(ArgError(format!("Unknown option: --{raw_name}")));
            }
            i += 1;
            continue;
        }

        let chars: Vec<char> = token[1..].chars().collect();
        for (idx, &ch) in chars.iter().enumerate() {
            let Some(name) = alias_name(ch) else {
                return Err(ArgError(format!("Unknown option: -{ch}")));
            };
            if is_bool(name) {
                out.booleans.insert(name.to_owned());
            } else if is_str(name) || is_rep(name) {
                let rest: String = chars[idx + 1..].iter().collect();
                let val = if !rest.is_empty() {
                    rest
                } else {
                    if i + 1 >= argv.len() {
                        return Err(ArgError(format!(
                            "Option -{ch} (--{name}) requires a value."
                        )));
                    }
                    i += 1;
                    argv[i].clone()
                };
                if is_rep(name) {
                    out.repeatable.entry(name.to_owned()).or_default().push(val);
                } else {
                    out.strings.insert(name.to_owned(), val);
                }
                break;
            }
        }
        i += 1;
    }

    Ok(out)
}
