use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use url::Url;

use crate::args::ParsedArgs;

pub const DEFAULT_ORIGIN: &str = "https://fairmailer.com";
pub const LOCAL_ORIGIN: &str = "http://127.0.0.1:8787";
pub const LOCAL_DEFAULT_KEY: &str = "ce_test_local";
const DEFAULT_TIMEOUT_MS: u64 = 10_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileEntry {
    pub api_key: String,
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default = "default_profile")]
    pub active_profile: String,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileEntry>,
}

fn default_version() -> u32 {
    1
}

fn default_profile() -> String {
    "default".to_owned()
}

impl Default for CliConfig {
    fn default() -> Self {
        Self {
            version: 1,
            active_profile: "default".to_owned(),
            profiles: BTreeMap::new(),
        }
    }
}

pub struct Runtime {
    pub config_path: PathBuf,
    pub profile_name: String,
    pub origin: String,
    pub origin_source: String,
    pub api_key: String,
    pub key_source: String,
    pub timeout_ms: u64,
    pub config: CliConfig,
}

pub fn config_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("FAIRMAILER_CONFIG_DIR")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom);
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("fairmailer");
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_owned());
    PathBuf::from(home).join(".config").join("fairmailer")
}

pub fn config_path() -> PathBuf {
    config_dir().join("config.json")
}

pub fn normalize_origin(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("Origin cannot be empty.");
    }
    let parsed = Url::parse(trimmed).with_context(|| {
        format!("Invalid origin URL \"{trimmed}\". Include https:// or http://.")
    })?;
    if !matches!(parsed.scheme(), "https" | "http") {
        bail!(
            "Unsupported origin protocol \"{}: \". Use https:// or http://.",
            parsed.scheme()
        );
    }
    let host = parsed
        .host_str()
        .context("Origin URL must include a host.")?;
    let port = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
    Ok(format!("{}://{host}{port}", parsed.scheme()))
}

pub fn mask_key(key: &str) -> String {
    if key.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = key.chars().collect();
    if chars.len() <= 12 {
        let head: String = chars.iter().take(4).collect();
        let tail: String = chars.iter().skip(chars.len().saturating_sub(2)).collect();
        format!("{head}...{tail}")
    } else {
        let head: String = chars.iter().take(11).collect();
        let tail: String = chars.iter().skip(chars.len() - 4).collect();
        format!("{head}...{tail}")
    }
}

pub fn detect_key_kind(key: &str) -> &'static str {
    if key.starts_with("ce_test_") {
        "test"
    } else if key.starts_with("ce_live_") {
        "live"
    } else if key.starts_with("ce_internal_") {
        "internal"
    } else if key.is_empty() {
        "none"
    } else {
        "custom"
    }
}

pub fn validate_profile_name(raw: &str) -> Result<String> {
    let value = raw.trim();
    let ok = !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !ok {
        bail!("Invalid profile name \"{raw}\". Use 1-64 letters, digits, '.', '_', or '-'.");
    }
    Ok(value.to_owned())
}

pub fn load_config() -> Result<CliConfig> {
    let file = config_path();
    if !file.exists() {
        return Ok(CliConfig::default());
    }
    let raw = fs::read_to_string(&file)
        .with_context(|| format!("Cannot read FairMailer config at {}", file.display()))?;
    let parsed: CliConfig = serde_json::from_str(&raw)
        .with_context(|| format!("Cannot parse FairMailer config at {}", file.display()))?;
    Ok(parsed)
}

pub fn save_config(cfg: &CliConfig) -> Result<PathBuf> {
    let dir = config_dir();
    let file = config_path();
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    let tmp = dir.join(format!("config.json.tmp-{}", std::process::id()));
    let body = serde_json::to_string_pretty(cfg)? + "\n";
    fs::write(&tmp, body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &file)?;
    Ok(file)
}

fn env_nonempty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Resolve credentials and origin; skips reading `config.json` from disk when
/// explicit overrides or no-auth commands do not require stored profiles.
pub fn resolve_runtime(flags: &ParsedArgs, needs_config: bool) -> Result<Runtime> {
    let path = config_path();
    let has_flag_key = flags.str("api-key").is_some();
    let has_flag_origin =
        flags.str("origin").is_some() || flags.str("api").is_some() || flags.flag("local");

    let cfg = if needs_config || !has_flag_key || !has_flag_origin {
        if path.exists() {
            load_config()?
        } else {
            CliConfig::default()
        }
    } else {
        CliConfig::default()
    };

    let raw_profile = flags
        .str("profile")
        .map(str::to_owned)
        .or_else(|| env_nonempty("FAIRMAILER_PROFILE"))
        .unwrap_or_else(|| {
            if cfg.active_profile.is_empty() {
                "default".to_owned()
            } else {
                cfg.active_profile.clone()
            }
        });
    let profile_name = validate_profile_name(&raw_profile)?;
    let saved = cfg.profiles.get(&profile_name);

    let (origin, origin_source) = if let Some(v) = flags.str("origin") {
        (normalize_origin(v)?, "--origin".to_owned())
    } else if let Some(v) = flags.str("api") {
        (normalize_origin(v)?, "--api".to_owned())
    } else if flags.flag("local") {
        (LOCAL_ORIGIN.to_owned(), "--local".to_owned())
    } else if let Some(v) = env_nonempty("FAIRMAILER_API") {
        (normalize_origin(&v)?, "FAIRMAILER_API".to_owned())
    } else if let Some(v) = env_nonempty("EMAIL_API") {
        (normalize_origin(&v)?, "EMAIL_API".to_owned())
    } else if let Some(entry) = saved
        && !entry.origin.is_empty()
    {
        (
            normalize_origin(&entry.origin)?,
            format!("profile:{profile_name}"),
        )
    } else {
        (DEFAULT_ORIGIN.to_owned(), "default".to_owned())
    };

    let (api_key, key_source) = if let Some(v) = flags.str("api-key") {
        (v.trim().to_owned(), "--api-key".to_owned())
    } else if let Some(v) = env_nonempty("FAIRMAILER_API_KEY") {
        (v, "FAIRMAILER_API_KEY".to_owned())
    } else if let Some(v) = env_nonempty("EMAIL_KEY") {
        (v, "EMAIL_KEY".to_owned())
    } else if let Some(entry) = saved
        && !entry.api_key.is_empty()
    {
        (
            entry.api_key.trim().to_owned(),
            format!("profile:{profile_name}"),
        )
    } else if flags.flag("local") {
        (LOCAL_DEFAULT_KEY.to_owned(), "--local default".to_owned())
    } else {
        (String::new(), "none".to_owned())
    };

    let timeout_ms = if let Some(raw) = flags.str("timeout") {
        let parsed: u64 = raw
            .trim()
            .parse()
            .ok()
            .filter(|&n| (1..=300_000).contains(&n))
            .with_context(|| {
                format!("Invalid --timeout \"{raw}\". Expected milliseconds between 1 and 300000.")
            })?;
        parsed
    } else {
        DEFAULT_TIMEOUT_MS
    };

    Ok(Runtime {
        config_path: path,
        profile_name,
        origin,
        origin_source,
        api_key,
        key_source,
        timeout_ms,
        config: cfg,
    })
}
