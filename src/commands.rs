use anyhow::{Context, Result, bail};
use reqwest::Method;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::io::{self, IsTerminal, Read, Write};
use std::pin::Pin;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::args::{ArgError, ParsedArgs, parse_args, scan_invocation};
use crate::client::{ApiError, FairMailerClient, encode_uri_component};
use crate::completion::render_completion;
use crate::config::{
    DEFAULT_ORIGIN, LOCAL_DEFAULT_KEY, LOCAL_ORIGIN, ProfileEntry, Runtime, detect_key_kind,
    load_config, mask_key, normalize_origin, resolve_runtime, save_config, validate_profile_name,
};
use crate::mime::load_attachments;
use crate::output::{Printer, format_time, truncate};
use crate::webhook::{start_webhook_listener, verify_webhook_signature};

pub const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");

const TERMINAL_STATUSES: &[&str] = &[
    "delivered",
    "bounced",
    "complained",
    "rejected",
    "failed",
    "cancelled",
    "suppressed",
    "quarantined",
];

#[derive(Default, Clone, Copy)]
pub struct OptionSpecDef {
    pub booleans: &'static [&'static str],
    pub strings: &'static [&'static str],
    pub repeatable: &'static [&'static str],
}

impl From<OptionSpecDef> for crate::args::OptionSpec {
    fn from(v: OptionSpecDef) -> Self {
        Self {
            booleans: v.booleans,
            strings: v.strings,
            repeatable: v.repeatable,
        }
    }
}

pub struct Ctx {
    pub flags: ParsedArgs,
    pub positionals: Vec<String>,
    pub runtime: Runtime,
    pub printer: Printer,
}

type CmdFuture = Pin<Box<dyn Future<Output = Result<()>> + Send>>;
type CmdFn = fn(Ctx) -> CmdFuture;

pub struct CommandDef {
    pub summary: &'static str,
    pub usage: &'static str,
    pub spec: OptionSpecDef,
    pub examples: &'static [&'static str],
    pub needs_config: bool,
    pub run: CmdFn,
}

pub struct CommandGroup {
    pub summary: &'static str,
    pub commands: &'static [(&'static str, CommandDef)],
}

fn st(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

fn need_arg(positionals: &[String], idx: usize, name: &str) -> Result<String> {
    let val = positionals.get(idx).map(|s| s.trim()).unwrap_or("");
    if val.is_empty() {
        return Err(ArgError(format!("Missing required argument: <{name}>")).into());
    }
    Ok(val.to_owned())
}

fn read_input_text(flags: &ParsedArgs, label: &str) -> Result<Option<String>> {
    let inline = flags.str(label);
    let file_flag = format!("{label}-file");
    let file_path = flags.str(&file_flag);
    if inline.is_some() && file_path.is_some() {
        return Err(ArgError(format!(
            "Pass either --{label} or --{label}-file, not both."
        ))
        .into());
    }
    if let Some(val) = inline {
        return Ok(Some(val.to_owned()));
    }
    let Some(path) = file_path else {
        return Ok(None);
    };
    if path == "-" {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        return Ok(Some(buf));
    }
    Ok(Some(fs::read_to_string(path).with_context(|| {
        format!("Failed to read --{label}-file \"{path}\"")
    })?))
}

fn read_json_input(flags: &ParsedArgs, label: &str) -> Result<Option<Value>> {
    let Some(raw) = read_input_text(flags, label)? else {
        return Ok(None);
    };
    let parsed: Value =
        serde_json::from_str(&raw).with_context(|| format!("Invalid JSON for --{label}"))?;
    Ok(Some(parsed))
}

fn split_comma_addresses(values: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in values {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_owned());
            }
        }
    }
    out
}

fn parse_key_val_list(items: &[String], allow_colon: bool) -> Result<Map<String, Value>> {
    let mut out = Map::new();
    for item in items {
        let eq = item.find('=');
        let colon = if allow_colon { item.find(':') } else { None };
        let idx = match (eq, colon) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let Some(pos) = idx.filter(|&p| p > 0) else {
            return Err(ArgError(format!(
                "Invalid key/value \"{item}\". Expected {}.",
                if allow_colon {
                    "key=value or key:value"
                } else {
                    "key=value"
                }
            ))
            .into());
        };
        let key = item[..pos].trim();
        let val = &item[pos + 1..];
        if key.is_empty() {
            return Err(ArgError(format!("Empty key in \"{item}\".")).into());
        }
        out.insert(key.to_owned(), Value::String(val.to_owned()));
    }
    Ok(out)
}

fn client_from_runtime(rt: &Runtime) -> Result<FairMailerClient> {
    FairMailerClient::new(&rt.origin, &rt.api_key, rt.timeout_ms, CLI_VERSION)
}

struct EchoGuard;

impl Drop for EchoGuard {
    fn drop(&mut self) {
        let _ = Command::new("stty").arg("echo").status();
    }
}

fn prompt_secret(label: &str) -> Result<String> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err(ArgError(
            "Missing --api-key in non-interactive mode (pass --api-key or --api-key-stdin).".into(),
        )
        .into());
    }
    eprint!("{label}");
    let _ = io::stderr().flush();
    let _guard = EchoGuard;
    let _ = Command::new("stty").arg("-echo").status();
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    drop(_guard);
    eprintln!();
    Ok(line.trim().to_owned())
}

enum DestructiveAction {
    DryRun,
    Proceed,
}

fn confirm_destructive(prompt: &str, flags: &ParsedArgs) -> Result<DestructiveAction> {
    if flags.flag("dry-run") {
        return Ok(DestructiveAction::DryRun);
    }
    if flags.flag("yes") {
        return Ok(DestructiveAction::Proceed);
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(ArgError(
            "Refusing destructive action without confirmation. Re-run with --yes (-y) to confirm."
                .into(),
        )
        .into());
    }
    eprint!("{prompt} Continue? [y/N] ");
    let _ = io::stderr().flush();
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    let trimmed = answer.trim();
    if !trimmed.eq_ignore_ascii_case("y") && !trimmed.eq_ignore_ascii_case("yes") {
        bail!("Aborted.");
    }
    Ok(DestructiveAction::Proceed)
}

fn build_send_payload(flags: &ParsedArgs) -> Result<Value> {
    let from = flags.str("from").map(str::trim).unwrap_or("");
    let to = flags.str("to").map(str::trim).unwrap_or("");
    if from.is_empty() {
        return Err(ArgError("Missing required option: --from".into()).into());
    }
    if to.is_empty() {
        return Err(ArgError("Missing required option: --to".into()).into());
    }
    if to.contains(',') {
        return Err(ArgError(
            "FairMailer accepts one --to address. Use --cc/--bcc for extra recipients or `emails send-batch` for separate emails.".into(),
        ).into());
    }

    let mut payload = Map::new();
    payload.insert("from".into(), json!(from));
    payload.insert("to".into(), json!(to));

    let cc = split_comma_addresses(flags.many("cc"));
    let bcc = split_comma_addresses(flags.many("bcc"));
    if !cc.is_empty() {
        payload.insert("cc".into(), json!(cc));
    }
    if !bcc.is_empty() {
        payload.insert("bcc".into(), json!(bcc));
    }
    if let Some(rt) = flags.str("reply-to") {
        payload.insert("reply_to".into(), json!(rt.trim()));
    }
    if let Some(subj) = flags.str("subject") {
        payload.insert("subject".into(), json!(subj));
    }
    if let Some(text) = read_input_text(flags, "text")? {
        payload.insert("text".into(), json!(text));
    }
    if let Some(html) = read_input_text(flags, "html")? {
        payload.insert("html".into(), json!(html));
    }

    let template_id = flags
        .str("template")
        .or_else(|| flags.str("template-id"))
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(tid) = template_id {
        payload.insert("template_id".into(), json!(tid));
        let mut merged = match read_json_input(flags, "vars")? {
            Some(Value::Object(map)) => map,
            Some(_) => return Err(ArgError("--vars must be a JSON object.".into()).into()),
            None => Map::new(),
        };
        let cli_vars = parse_key_val_list(flags.many("var"), false)?;
        for (k, v) in cli_vars {
            merged.insert(k, v);
        }
        if !merged.is_empty() {
            payload.insert("variables".into(), Value::Object(merged));
        }
    } else {
        if !flags.many("var").is_empty()
            || flags.str("vars").is_some()
            || flags.str("vars-file").is_some()
        {
            return Err(
                ArgError("--var, --vars, and --vars-file require --template <id>.".into()).into(),
            );
        }
        if !payload.contains_key("subject") {
            return Err(ArgError(
                "Missing required option: --subject (or use --template <id>).".into(),
            )
            .into());
        }
        if !payload.contains_key("text") && !payload.contains_key("html") {
            return Err(ArgError(
                "Provide --text/--text-file, --html/--html-file, or --template <id>.".into(),
            )
            .into());
        }
    }

    let tags = parse_key_val_list(flags.many("tag"), true)?;
    if !tags.is_empty() {
        payload.insert("tags".into(), Value::Object(tags));
    }

    let attach_specs = flags.many("attach");
    if !attach_specs.is_empty() {
        let attachments = load_attachments(attach_specs)?;
        payload.insert("attachments".into(), serde_json::to_value(attachments)?);
    }

    if let Some(raw_sched) = flags.str("scheduled-at").map(str::trim) {
        if raw_sched.bytes().all(|b| b.is_ascii_digit()) {
            let ts: i64 = raw_sched
                .parse()
                .with_context(|| format!("Invalid --scheduled-at \"{raw_sched}\""))?;
            payload.insert("scheduled_at".into(), json!(ts));
        } else {
            payload.insert("scheduled_at".into(), json!(raw_sched));
        }
    }

    Ok(Value::Object(payload))
}

fn render_email_summary(p: &Printer, email: &Value) {
    let join_arr = |v: &Value| -> String {
        v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "-".to_owned())
    };
    p.kv(&[
        ("ID", st(&email["id"]).to_owned()),
        ("Status", p.status_tone(st(&email["status"]))),
        ("Mode", email["mode"].as_str().unwrap_or("-").to_owned()),
        ("From", st(&email["from"]).to_owned()),
        ("To", st(&email["to"]).to_owned()),
        ("CC", join_arr(&email["cc"])),
        ("BCC", join_arr(&email["bcc"])),
        ("Subject", st(&email["subject"]).to_owned()),
        (
            "Reason",
            email["reason"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("-")
                .to_owned(),
        ),
        ("Created", format_time(email["created"].as_i64())),
    ]);
}

fn render_domain_view(p: &Printer, dom: &Value) {
    let verified = dom["verified"].as_bool().unwrap_or(false);
    let mut rows = vec![
        ("Domain", st(&dom["id"]).to_owned()),
        ("Status", p.status_tone(st(&dom["status"]))),
        ("Verified", p.status_tone(&verified.to_string())),
        ("Checked", format_time(dom["checked"].as_i64())),
    ];
    let check_err = st(&dom["check_error"]);
    if !check_err.is_empty() {
        rows.push(("Check error", p.red(check_err)));
    }
    let help = st(&dom["help"]);
    if !help.is_empty() {
        rows.push(("Help", help.to_owned()));
    }
    p.kv(&rows);
    if let Some(records) = dom["records"].as_array()
        && !records.is_empty()
    {
        p.line("");
        let table_rows: Vec<Vec<String>> = records
            .iter()
            .map(|r| {
                vec![
                    if r["ok"] == true {
                        p.green("yes")
                    } else {
                        p.yellow("no")
                    },
                    r["type"].as_str().unwrap_or("-").to_owned(),
                    r["name"].as_str().unwrap_or("-").to_owned(),
                    r["value"].as_str().unwrap_or("-").to_owned(),
                    r["purpose"].as_str().unwrap_or("-").to_owned(),
                ]
            })
            .collect();
        p.table(&["OK", "Type", "Name", "Value", "Purpose"], &table_rows);
    }
}

async fn poll_email_until_settled(
    client: &FairMailerClient,
    email_id: &str,
    wait_sec: u64,
) -> Result<(Value, Vec<Value>)> {
    let deadline = Instant::now() + Duration::from_secs(wait_sec);
    let encoded = encode_uri_component(email_id);
    let mut email = client
        .request(
            Method::GET,
            &format!("emails/{encoded}"),
            None,
            &[],
            None,
            true,
        )
        .await?;
    let mut delay_ms = 100u64;
    while !TERMINAL_STATUSES.contains(&st(&email["status"])) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        delay_ms = match delay_ms {
            100 => 250,
            _ => 500,
        };
        email = client
            .request(
                Method::GET,
                &format!("emails/{encoded}"),
                None,
                &[],
                None,
                true,
            )
            .await?;
    }
    let events_res = client
        .request(
            Method::GET,
            &format!("emails/{encoded}/events"),
            None,
            &[],
            None,
            true,
        )
        .await?;
    let events = events_res["data"].as_array().cloned().unwrap_or_default();
    Ok((email, events))
}

// ============================================================================
// Command Handlers
// ============================================================================

fn cmd_auth_login(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let flags = &ctx.flags;
        let profile_name = validate_profile_name(
            flags
                .str("profile")
                .map(str::to_owned)
                .or_else(|| std::env::var("FAIRMAILER_PROFILE").ok())
                .as_deref()
                .unwrap_or("default"),
        )?;

        let mut api_key = flags
            .str("api-key")
            .map(|s| s.trim().to_owned())
            .unwrap_or_default();
        if api_key.is_empty() && flags.flag("api-key-stdin") {
            let mut buf = String::new();
            io::stdin().read_to_string(&mut buf)?;
            api_key = buf.trim().to_owned();
        }
        if api_key.is_empty() && flags.flag("local") {
            api_key = LOCAL_DEFAULT_KEY.to_owned();
        }
        if api_key.is_empty() {
            api_key = prompt_secret(&format!(
                "Enter FairMailer API key for profile \"{profile_name}\": "
            ))?;
        }
        if api_key.is_empty() {
            return Err(ArgError("API key cannot be empty.".into()).into());
        }

        let origin = if let Some(v) = flags.str("origin").or_else(|| flags.str("api")) {
            normalize_origin(v)?
        } else if flags.flag("local") {
            LOCAL_ORIGIN.to_owned()
        } else {
            DEFAULT_ORIGIN.to_owned()
        };

        let usage = if flags.flag("verify") {
            let client =
                FairMailerClient::new(&origin, &api_key, ctx.runtime.timeout_ms, CLI_VERSION)?;
            Some(
                client
                    .request(Method::GET, "usage", None, &[], None, true)
                    .await?,
            )
        } else {
            None
        };

        let mut cfg = load_config()?;
        cfg.active_profile = profile_name.clone();
        let now_str = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .ok();
        cfg.profiles.insert(
            profile_name.clone(),
            ProfileEntry {
                api_key: api_key.clone(),
                origin: origin.clone(),
                updated_at: now_str,
            },
        );
        let saved_path = save_config(&cfg)?;

        let mut result = json!({
            "saved": true,
            "profile": profile_name,
            "origin": origin,
            "key_prefix": mask_key(&api_key),
            "key_kind": detect_key_kind(&api_key),
            "config_path": saved_path.to_string_lossy(),
        });
        if let Some(ref u) = usage {
            result["usage"] = u.clone();
        }

        ctx.printer.out(&result, || {
            ctx.printer.line(&ctx.printer.green(&format!(
                "Saved profile \"{}\" ({}) -> {}",
                profile_name,
                mask_key(&api_key),
                origin
            )));
            ctx.printer.line(
                &ctx.printer
                    .dim(&format!("Config: {}", saved_path.display())),
            );
            if let Some(ref u) = usage {
                ctx.printer.line(&format!(
                    "Verified: plan={}, kind={}, scope={}, remaining={}/{}",
                    st(&u["plan"]),
                    st(&u["key_kind"]),
                    st(&u["key_scope"]),
                    u["remaining"],
                    u["limit"]
                ));
            }
        });
        Ok(())
    })
}

fn cmd_auth_status(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let rt = &ctx.runtime;
        let mut usage = None;
        let mut verify_err = None;
        if !ctx.flags.flag("offline") && !rt.api_key.is_empty() {
            match client_from_runtime(rt)?
                .request(Method::GET, "usage", None, &[], None, true)
                .await
            {
                Ok(u) => usage = Some(u),
                Err(e) => verify_err = Some(e.to_string()),
            }
        }
        let mut out = json!({
            "profile": rt.profile_name,
            "origin": rt.origin,
            "origin_source": rt.origin_source,
            "configured": !rt.api_key.is_empty(),
            "key_prefix": mask_key(&rt.api_key),
            "key_kind": detect_key_kind(&rt.api_key),
            "key_source": rt.key_source,
            "config_path": rt.config_path.to_string_lossy(),
        });
        if let Some(ref u) = usage {
            out["usage"] = u.clone();
        }
        if let Some(ref err) = verify_err {
            out["verify_error"] = json!(err);
        }
        ctx.printer.out(&out, || {
            let mut rows = vec![
                ("Profile", rt.profile_name.clone()),
                ("Origin", format!("{} ({})", rt.origin, rt.origin_source)),
                (
                    "API key",
                    if rt.api_key.is_empty() {
                        ctx.printer.yellow("not configured")
                    } else {
                        format!("{} ({})", mask_key(&rt.api_key), rt.key_source)
                    },
                ),
                ("Config file", rt.config_path.to_string_lossy().into_owned()),
            ];
            if let Some(ref u) = usage {
                rows.push(("Plan", st(&u["plan"]).to_owned()));
                rows.push((
                    "Key scope",
                    format!(
                        "{} / {} / app={}",
                        st(&u["key_kind"]),
                        st(&u["key_scope"]),
                        u["key_app"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .unwrap_or("api")
                    ),
                ));
                rows.push(("Remaining", format!("{} / {}", u["remaining"], u["limit"])));
            }
            if let Some(ref err) = verify_err {
                rows.push(("Verify error", ctx.printer.red(err)));
            }
            ctx.printer.kv(&rows);
        });
        Ok(())
    })
}

fn cmd_auth_list(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let cfg = &ctx.runtime.config;
        let list: Vec<Value> = cfg
            .profiles
            .iter()
            .map(|(name, entry)| {
                json!({
                    "profile": name,
                    "active": *name == cfg.active_profile,
                    "origin": if entry.origin.is_empty() { DEFAULT_ORIGIN } else { &entry.origin },
                    "key_prefix": mask_key(&entry.api_key),
                    "key_kind": detect_key_kind(&entry.api_key),
                    "updated_at": entry.updated_at,
                })
            })
            .collect();
        let out = json!({ "active_profile": cfg.active_profile, "profiles": list });
        ctx.printer.out(&out, || {
            let rows: Vec<Vec<String>> = list
                .iter()
                .map(|p| {
                    vec![
                        if p["active"] == true {
                            ctx.printer.green("*")
                        } else {
                            String::new()
                        },
                        st(&p["profile"]).to_owned(),
                        p["key_prefix"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .unwrap_or("-")
                            .to_owned(),
                        st(&p["key_kind"]).to_owned(),
                        st(&p["origin"]).to_owned(),
                    ]
                })
                .collect();
            ctx.printer
                .table(&["Active", "Profile", "Key", "Kind", "Origin"], &rows);
        });
        Ok(())
    })
}

fn cmd_auth_switch(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let name = validate_profile_name(&need_arg(&ctx.positionals, 0, "profile")?)?;
        let mut cfg = load_config()?;
        if !cfg.profiles.contains_key(&name) {
            bail!(
                "Profile \"{name}\" does not exist. Run `fairmailer auth login --profile {name}` first."
            );
        }
        cfg.active_profile = name.clone();
        save_config(&cfg)?;
        let out = json!({ "active_profile": name });
        ctx.printer.out(&out, || {
            ctx.printer.line(
                &ctx.printer
                    .green(&format!("Switched active profile to \"{name}\".")),
            );
        });
        Ok(())
    })
}

fn cmd_auth_logout(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let mut cfg = load_config()?;
        if ctx.flags.flag("all") {
            let count = cfg.profiles.len();
            cfg.profiles.clear();
            cfg.active_profile = "default".into();
            save_config(&cfg)?;
            let out = json!({ "removed_all": true, "count": count });
            ctx.printer.out(&out, || {
                ctx.printer
                    .line(&format!("Removed {count} stored profile(s)."));
            });
            return Ok(());
        }
        let target = validate_profile_name(
            ctx.flags
                .str("profile")
                .unwrap_or(&ctx.runtime.profile_name),
        )?;
        let existed = cfg.profiles.remove(&target).is_some();
        if cfg.active_profile == target {
            cfg.active_profile = cfg
                .profiles
                .keys()
                .next()
                .cloned()
                .unwrap_or_else(|| "default".into());
        }
        save_config(&cfg)?;
        let out = json!({ "removed": existed, "profile": target });
        ctx.printer.out(&out, || {
            ctx.printer.line(&if existed {
                format!("Removed profile \"{target}\".")
            } else {
                format!("Profile \"{target}\" was not stored.")
            });
        });
        Ok(())
    })
}

fn cmd_emails_send(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let payload = build_send_payload(&ctx.flags)?;
        let endpoint = if ctx.flags.flag("test") {
            "emails/test"
        } else {
            "emails"
        };
        let client = client_from_runtime(&ctx.runtime)?;
        let idem = ctx
            .flags
            .str("idempotency-key")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| client.new_idempotency_key());

        if ctx.flags.flag("dry-run") {
            let preview = json!({
                "dry_run": true,
                "endpoint": format!("/v1/{endpoint}"),
                "idempotency_key": idem,
                "body": payload,
            });
            ctx.printer.out(&preview, || {
                ctx.printer
                    .line(&ctx.printer.yellow(&format!("Dry run: POST /v1/{endpoint}")));
                if let Ok(pretty) = serde_json::to_string_pretty(&preview) {
                    ctx.printer.line(&pretty);
                }
            });
            return Ok(());
        }

        let queued = client
            .request(
                Method::POST,
                endpoint,
                Some(&payload),
                &[],
                Some(&idem),
                true,
            )
            .await?;

        if ctx.flags.flag("wait") {
            let wait_sec = if let Some(raw) = ctx.flags.str("wait-timeout") {
                raw.parse::<u64>()
                    .ok()
                    .filter(|&n| n > 0)
                    .with_context(|| format!("Invalid --wait-timeout \"{raw}\"."))?
            } else {
                30
            };
            let email_id = st(&queued["id"]);
            let (email, events) = poll_email_until_settled(&client, email_id, wait_sec).await?;
            if ctx.printer.quiet {
                ctx.printer.line(st(&email["id"]));
                return Ok(());
            }
            let out = json!({ "email": email, "events": events });
            ctx.printer.out(&out, || {
                render_email_summary(&ctx.printer, &out["email"]);
                if let Some(ev_list) = out["events"].as_array()
                    && !ev_list.is_empty()
                {
                    ctx.printer.line("");
                    let rows: Vec<Vec<String>> = ev_list
                        .iter()
                        .map(|e| {
                            vec![
                                format_time(e["created"].as_i64()),
                                ctx.printer.status_tone(st(&e["status"])),
                                e["reason"]
                                    .as_str()
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or("-")
                                    .to_owned(),
                            ]
                        })
                        .collect();
                    ctx.printer.table(&["Time", "Status", "Reason"], &rows);
                }
            });
            return Ok(());
        }

        if ctx.printer.quiet {
            ctx.printer.line(st(&queued["id"]));
            return Ok(());
        }
        let mut out = queued.clone();
        out["idempotency_key"] = json!(idem);
        ctx.printer.out(&out, || {
            ctx.printer.line(&format!(
                "{} {} (status: {}, idempotency-key: {})",
                ctx.printer.green("Queued"),
                st(&queued["id"]),
                st(&queued["status"]),
                idem
            ));
        });
        Ok(())
    })
}

fn cmd_emails_send_batch(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let source = need_arg(&ctx.positionals, 0, "file.json|-")?;
        let raw = if source == "-" {
            let mut buf = String::new();
            io::stdin().read_to_string(&mut buf)?;
            buf
        } else {
            fs::read_to_string(&source)
                .with_context(|| format!("Failed to read batch file \"{source}\""))?
        };
        let parsed: Value =
            serde_json::from_str(&raw).with_context(|| format!("Invalid JSON in {source}"))?;
        let messages = if parsed.is_array() {
            parsed
        } else if parsed.get("messages").is_some_and(Value::is_array) {
            parsed["messages"].clone()
        } else {
            return Err(ArgError(
                "Batch input must be a JSON array (or { messages: [...] }) of 1 to 100 email objects."
                    .into(),
            )
            .into());
        };
        let count = messages.as_array().map(Vec::len).unwrap_or(0);
        if count == 0 || count > 100 {
            return Err(ArgError(
                "Batch input must be a JSON array (or { messages: [...] }) of 1 to 100 email objects."
                    .into(),
            )
            .into());
        }

        let client = client_from_runtime(&ctx.runtime)?;
        let idem = ctx
            .flags
            .str("idempotency-key")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| client.new_idempotency_key());

        if ctx.flags.flag("dry-run") {
            let out = json!({ "dry_run": true, "count": count, "idempotency_key": idem });
            ctx.printer.out(&out, || {
                ctx.printer.line(&ctx.printer.yellow(&format!(
                    "Dry run: POST /v1/emails/batch ({count} messages, Idempotency-Key: {idem})"
                )));
            });
            return Ok(());
        }

        let res = client
            .request(
                Method::POST,
                "emails/batch",
                Some(&messages),
                &[],
                Some(&idem),
                true,
            )
            .await?;

        if ctx.printer.quiet {
            if let Some(arr) = res["data"].as_array() {
                for item in arr {
                    ctx.printer.line(st(&item["id"]));
                }
            }
            return Ok(());
        }
        let mut out = res.clone();
        out["idempotency_key"] = json!(idem);
        ctx.printer.out(&out, || {
            let rows: Vec<Vec<String>> = res["data"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .enumerate()
                        .map(|(i, item)| {
                            vec![
                                (i + 1).to_string(),
                                st(&item["id"]).to_owned(),
                                ctx.printer.status_tone(st(&item["status"])),
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            ctx.printer.table(&["#", "ID", "Status"], &rows);
            ctx.printer
                .line(&ctx.printer.dim(&format!("Idempotency-Key: {idem}")));
        });
        Ok(())
    })
}

fn cmd_emails_list(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let client = client_from_runtime(&ctx.runtime)?;
        let max_pages: usize = ctx
            .flags
            .str("limit")
            .and_then(|s| s.parse::<usize>().ok())
            .map(|n| n.max(1))
            .unwrap_or(20);
        let all = ctx.flags.flag("all");
        let mut after = ctx.flags.str("after").map(str::to_owned);
        let status = ctx.flags.str("status").unwrap_or("");
        let to = ctx.flags.str("to").unwrap_or("");
        let tag = ctx.flags.str("tag").unwrap_or("");

        let mut items: Vec<Value> = Vec::new();
        let mut last_page = json!({ "data": [] });
        for _ in 0..if all { max_pages } else { 1 } {
            let after_ref = after.as_deref().unwrap_or("");
            let res = client
                .request(
                    Method::GET,
                    "emails",
                    None,
                    &[
                        ("after", after_ref),
                        ("status", status),
                        ("to", to),
                        ("tag", tag),
                    ],
                    None,
                    true,
                )
                .await?;
            if let Some(arr) = res["data"].as_array() {
                items.extend(arr.iter().cloned());
            }
            after = res["after"].as_str().map(str::to_owned);
            last_page = res;
            if after.is_none() {
                break;
            }
        }
        let out = if all {
            json!({ "data": items, "after": after })
        } else {
            last_page
        };
        ctx.printer.out(&out, || {
            let rows: Vec<Vec<String>> = out["data"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|e| {
                            vec![
                                st(&e["id"]).to_owned(),
                                ctx.printer.status_tone(st(&e["status"])),
                                truncate(st(&e["to"]), 32),
                                truncate(st(&e["subject"]), 36),
                                e["mode"].as_str().unwrap_or("-").to_owned(),
                                format_time(e["created"].as_i64()),
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            ctx.printer
                .table(&["ID", "Status", "To", "Subject", "Mode", "Created"], &rows);
            if let Some(cur) = out["after"].as_str() {
                ctx.printer
                    .line(&ctx.printer.dim(&format!("Next cursor: --after {cur}")));
            }
        });
        Ok(())
    })
}

fn cmd_emails_get(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let id = need_arg(&ctx.positionals, 0, "email-id")?;
        let email = client_from_runtime(&ctx.runtime)?
            .request(
                Method::GET,
                &format!("emails/{}", encode_uri_component(&id)),
                None,
                &[],
                None,
                true,
            )
            .await?;
        ctx.printer
            .out(&email, || render_email_summary(&ctx.printer, &email));
        Ok(())
    })
}

fn cmd_emails_events(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let id = need_arg(&ctx.positionals, 0, "email-id")?;
        let client = client_from_runtime(&ctx.runtime)?;
        let enc = encode_uri_component(&id);
        let email_path = format!("emails/{enc}");
        let events_path = format!("emails/{enc}/events");
        let (email, events_res) = tokio::try_join!(
            client.request(Method::GET, &email_path, None, &[], None, true),
            client.request(Method::GET, &events_path, None, &[], None, true),
        )?;
        let out = json!({
            "email": email,
            "events": events_res["data"].as_array().cloned().unwrap_or_default(),
        });
        ctx.printer.out(&out, || {
            render_email_summary(&ctx.printer, &out["email"]);
            ctx.printer.line("");
            let rows: Vec<Vec<String>> = out["events"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|ev| {
                            vec![
                                format_time(ev["created"].as_i64()),
                                ctx.printer.status_tone(st(&ev["status"])),
                                ev["reason"]
                                    .as_str()
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or("-")
                                    .to_owned(),
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            ctx.printer.table(&["Time", "Status", "Reason"], &rows);
        });
        Ok(())
    })
}

fn cmd_contacts_import(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let path = need_arg(&ctx.positionals, 0, "file")?;
        let raw = fs::read_to_string(&path)?;
        let mut body = if path.to_lowercase().ends_with(".json") {
            json!({"contacts": serde_json::from_str::<Value>(&raw)?})
        } else {
            json!({"csv":raw})
        };
        body["preview"] = json!(ctx.flags.flag("preview"));
        if ctx.flags.flag("dry-run") {
            ctx.printer
                .out(&json!({"path":path,"preview":body["preview"]}), || {
                    ctx.printer.line("Dry run: POST /v1/contacts/import");
                });
            return Ok(());
        }
        let result = client_from_runtime(&ctx.runtime)?
            .request(
                Method::POST,
                "contacts/import",
                Some(&body),
                &[],
                None,
                true,
            )
            .await?;
        ctx.printer.out(&result, || {
            ctx.printer.line(&format!(
                "{} valid, {} duplicates, {} written",
                result["valid"],
                result["duplicates"].as_array().map_or(0, Vec::len),
                result["written"]
            ));
        });
        if result["invalid"] != json!([]) {
            bail!("Invalid data rows: {}", result["invalid"]);
        }
        Ok(())
    })
}

fn cmd_templates_list(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let res = client_from_runtime(&ctx.runtime)?
            .request(Method::GET, "templates", None, &[], None, true)
            .await?;
        ctx.printer.out(&res, || {
            let rows: Vec<Vec<String>> = res["data"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|t| {
                            let vars = t["variables"]
                                .as_array()
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|x| x.as_str())
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                })
                                .filter(|s| !s.is_empty())
                                .unwrap_or_else(|| "-".into());
                            vec![
                                st(&t["id"]).to_owned(),
                                truncate(st(&t["name"]), 26),
                                truncate(st(&t["subject"]), 34),
                                vars,
                                format_time(t["updated"].as_i64()),
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            ctx.printer
                .table(&["ID", "Name", "Subject", "Variables", "Updated"], &rows);
        });
        Ok(())
    })
}

fn cmd_templates_get(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let id = need_arg(&ctx.positionals, 0, "template-id")?;
        let tpl = client_from_runtime(&ctx.runtime)?
            .request(
                Method::GET,
                &format!("templates/{}", encode_uri_component(&id)),
                None,
                &[],
                None,
                true,
            )
            .await?;
        ctx.printer.out(&tpl, || {
            let vars = tpl["variables"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".into());
            ctx.printer.kv(&[
                ("ID", st(&tpl["id"]).to_owned()),
                ("Name", st(&tpl["name"]).to_owned()),
                ("Subject", st(&tpl["subject"]).to_owned()),
                ("Variables", vars),
                ("Updated", format_time(tpl["updated"].as_i64())),
            ]);
            if let Some(t) = tpl["text"].as_str().filter(|s| !s.is_empty()) {
                ctx.printer.line(&format!("\n--- Text ---\n{t}"));
            }
            if let Some(h) = tpl["html"].as_str().filter(|s| !s.is_empty()) {
                ctx.printer.line(&format!("\n--- HTML ---\n{h}"));
            }
        });
        Ok(())
    })
}

fn cmd_templates_create(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let name = ctx.flags.str("name").map(str::trim).unwrap_or("");
        let subject = ctx.flags.str("subject").map(str::trim).unwrap_or("");
        if name.is_empty() {
            return Err(ArgError("Missing required option: --name".into()).into());
        }
        if subject.is_empty() {
            return Err(ArgError("Missing required option: --subject".into()).into());
        }
        let mut body = Map::new();
        body.insert("name".into(), json!(name));
        body.insert("subject".into(), json!(subject));
        if let Some(id) = ctx.flags.str("id").map(str::trim).filter(|s| !s.is_empty()) {
            body.insert("id".into(), json!(id));
        }
        let text = read_input_text(&ctx.flags, "text")?;
        let html = read_input_text(&ctx.flags, "html")?;
        if text.is_none() && html.is_none() {
            return Err(
                ArgError("Provide --text/--text-file or --html/--html-file.".into()).into(),
            );
        }
        if let Some(t) = text {
            body.insert("text".into(), json!(t));
        }
        if let Some(h) = html {
            body.insert("html".into(), json!(h));
        }
        let created = client_from_runtime(&ctx.runtime)?
            .request(
                Method::POST,
                "templates",
                Some(&Value::Object(body)),
                &[],
                None,
                true,
            )
            .await?;
        ctx.printer.out(&created, || {
            ctx.printer.line(
                &ctx.printer
                    .green(&format!("Created template \"{}\"", st(&created["id"]))),
            );
            let vars = created["variables"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".into());
            ctx.printer.kv(&[
                ("Name", st(&created["name"]).to_owned()),
                ("Subject", st(&created["subject"]).to_owned()),
                ("Variables", vars),
            ]);
        });
        Ok(())
    })
}

fn cmd_templates_update(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let id = need_arg(&ctx.positionals, 0, "template-id")?;
        let mut body = Map::new();
        if let Some(n) = ctx.flags.str("name") {
            body.insert("name".into(), json!(n));
        }
        if let Some(s) = ctx.flags.str("subject") {
            body.insert("subject".into(), json!(s));
        }
        if let Some(t) = read_input_text(&ctx.flags, "text")? {
            body.insert("text".into(), json!(t));
        }
        if let Some(h) = read_input_text(&ctx.flags, "html")? {
            body.insert("html".into(), json!(h));
        }
        if body.is_empty() {
            return Err(ArgError(
                "Specify at least one field to update: --name, --subject, --text/--text-file, --html/--html-file."
                    .into(),
            )
            .into());
        }
        let updated = client_from_runtime(&ctx.runtime)?
            .request(
                Method::PATCH,
                &format!("templates/{}", encode_uri_component(&id)),
                Some(&Value::Object(body)),
                &[],
                None,
                true,
            )
            .await?;
        ctx.printer.out(&updated, || {
            ctx.printer.line(
                &ctx.printer
                    .green(&format!("Updated template \"{}\"", st(&updated["id"]))),
            );
            let vars = updated["variables"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".into());
            ctx.printer.kv(&[
                ("Name", st(&updated["name"]).to_owned()),
                ("Subject", st(&updated["subject"]).to_owned()),
                ("Variables", vars),
            ]);
        });
        Ok(())
    })
}

fn cmd_templates_delete(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let id = need_arg(&ctx.positionals, 0, "template-id")?;
        if matches!(
            confirm_destructive(
                &format!("Delete template \"{id}\"? Emails referencing it will fail."),
                &ctx.flags
            )?,
            DestructiveAction::DryRun
        ) {
            let out = json!({ "dry_run": true, "delete_template": id });
            ctx.printer.out(&out, || {
                ctx.printer.line(
                    &ctx.printer
                        .yellow(&format!("Dry run: DELETE /v1/templates/{id}")),
                );
            });
            return Ok(());
        }
        let res = client_from_runtime(&ctx.runtime)?
            .request(
                Method::DELETE,
                &format!("templates/{}", encode_uri_component(&id)),
                None,
                &[],
                None,
                true,
            )
            .await?;
        ctx.printer.out(&res, || {
            ctx.printer
                .line(&ctx.printer.green(&format!("Deleted template \"{id}\".")));
        });
        Ok(())
    })
}

fn cmd_domains_list(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let res = client_from_runtime(&ctx.runtime)?
            .request(Method::GET, "domains", None, &[], None, true)
            .await?;
        ctx.printer.out(&res, || {
            let rows: Vec<Vec<String>> = res["data"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|d| {
                            vec![
                                st(&d["id"]).to_owned(),
                                ctx.printer.status_tone(st(&d["status"])),
                                ctx.printer.status_tone(
                                    &d["verified"].as_bool().unwrap_or(false).to_string(),
                                ),
                                format_time(d["checked"].as_i64()),
                                d["check_error"]
                                    .as_str()
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or("-")
                                    .to_owned(),
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            ctx.printer
                .table(&["Domain", "Status", "Verified", "Checked", "Error"], &rows);
        });
        Ok(())
    })
}

fn cmd_domains_get(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let id = need_arg(&ctx.positionals, 0, "domain")?;
        let dom = client_from_runtime(&ctx.runtime)?
            .request(
                Method::GET,
                &format!("domains/{}", encode_uri_component(&id)),
                None,
                &[],
                None,
                true,
            )
            .await?;
        ctx.printer
            .out(&dom, || render_domain_view(&ctx.printer, &dom));
        Ok(())
    })
}

fn cmd_domains_add(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let name = need_arg(&ctx.positionals, 0, "domain")?;
        let mut body = json!({ "name": name });
        if let Some(m) = ctx.flags.str("migration") {
            body["migration"] = json!(m.trim().to_ascii_lowercase());
        }
        let dom = client_from_runtime(&ctx.runtime)?
            .request(Method::POST, "domains", Some(&body), &[], None, true)
            .await?;
        ctx.printer
            .out(&dom, || render_domain_view(&ctx.printer, &dom));
        Ok(())
    })
}

fn cmd_domains_verify(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let id = need_arg(&ctx.positionals, 0, "domain")?;
        let client = client_from_runtime(&ctx.runtime)?;
        let path = format!("domains/{}/verify", encode_uri_component(&id));
        let mut dom = client
            .request(Method::POST, &path, None, &[], None, true)
            .await?;
        if ctx.flags.flag("watch")
            && dom["verified"] != true
            && st(&dom["check_error"]) != "owned_elsewhere"
        {
            let wait_sec = ctx
                .flags
                .str("wait-timeout")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(120);
            let deadline = Instant::now() + Duration::from_secs(wait_sec);
            while dom["verified"] != true
                && st(&dom["check_error"]) != "owned_elsewhere"
                && Instant::now() < deadline
            {
                tokio::time::sleep(Duration::from_secs(11)).await;
                dom = client
                    .request(Method::POST, &path, None, &[], None, true)
                    .await?;
            }
        }
        ctx.printer
            .out(&dom, || render_domain_view(&ctx.printer, &dom));
        Ok(())
    })
}

fn cmd_domains_delete(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let id = need_arg(&ctx.positionals, 0, "domain")?;
        if matches!(
            confirm_destructive(
                &format!("Delete domain \"{id}\"? Sending from it will stop immediately."),
                &ctx.flags
            )?,
            DestructiveAction::DryRun
        ) {
            let out = json!({ "dry_run": true, "delete_domain": id });
            ctx.printer.out(&out, || {
                ctx.printer.line(
                    &ctx.printer
                        .yellow(&format!("Dry run: DELETE /v1/domains/{id}")),
                );
            });
            return Ok(());
        }
        let res = client_from_runtime(&ctx.runtime)?
            .request(
                Method::DELETE,
                &format!("domains/{}", encode_uri_component(&id)),
                None,
                &[],
                None,
                true,
            )
            .await?;
        ctx.printer.out(&res, || {
            ctx.printer
                .line(&ctx.printer.green(&format!("Deleted domain \"{id}\".")));
        });
        Ok(())
    })
}

fn cmd_domains_receiving(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let id = need_arg(&ctx.positionals, 0, "domain")?;
        let enable = ctx.flags.flag("enable");
        let disable = ctx.flags.flag("disable");
        if enable == disable {
            return Err(ArgError("Pass exactly one of --enable or --disable.".into()).into());
        }
        let res = client_from_runtime(&ctx.runtime)?
            .request(
                Method::POST,
                &format!("domains/{}/receiving", encode_uri_component(&id)),
                Some(&json!({ "enabled": enable })),
                &[],
                None,
                true,
            )
            .await?;
        ctx.printer.out(&res, || {
            ctx.printer.line(&ctx.printer.green(&format!(
                "Receiving {} for {id}.",
                if enable { "enabled" } else { "disabled" }
            )));
        });
        Ok(())
    })
}

fn cmd_domains_setup(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let raw = need_arg(&ctx.positionals, 0, "setup-url-or-token")?;
        let url = if raw.starts_with("http://") || raw.starts_with("https://") {
            raw
        } else {
            format!(
                "{}/v1/domain-setup/{}",
                ctx.runtime.origin,
                encode_uri_component(&raw)
            )
        };
        let method = if ctx.flags.flag("verify") {
            Method::POST
        } else {
            Method::GET
        };
        let res = client_from_runtime(&ctx.runtime)?
            .request_absolute(method, &url)
            .await?;
        ctx.printer.out(&res, || {
            ctx.printer.kv(&[
                ("Domain", st(&res["domain"]).to_owned()),
                ("Stage", ctx.printer.status_tone(st(&res["stage"]))),
                ("Status", ctx.printer.status_tone(st(&res["status"]))),
                ("Verified", (res["verified"] == true).to_string()),
                (
                    "DNS Provider",
                    res["dns_provider"]["name"]
                        .as_str()
                        .or_else(|| res["dns_provider"]["id"].as_str())
                        .unwrap_or("-")
                        .to_owned(),
                ),
                (
                    "Next step",
                    res["next_step"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("-")
                        .to_owned(),
                ),
            ]);
            if let Some(pending) = res["pending_records"].as_array()
                && !pending.is_empty()
            {
                ctx.printer.line("");
                let rows: Vec<Vec<String>> = pending
                    .iter()
                    .map(|r| {
                        vec![
                            st(&r["type"]).to_owned(),
                            r["relative_name"]
                                .as_str()
                                .or_else(|| r["full_name"].as_str())
                                .unwrap_or("-")
                                .to_owned(),
                            r["provider_value"]
                                .as_str()
                                .or_else(|| r["value"].as_str())
                                .unwrap_or("-")
                                .to_owned(),
                            r["purpose"].as_str().unwrap_or("-").to_owned(),
                        ]
                    })
                    .collect();
                ctx.printer
                    .table(&["Type", "Host / Name", "Value", "Purpose"], &rows);
            }
        });
        Ok(())
    })
}

fn cmd_inbox_list(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let client = client_from_runtime(&ctx.runtime)?;
        let max_pages: usize = ctx
            .flags
            .str("limit")
            .and_then(|s| s.parse::<usize>().ok())
            .map(|n| n.max(1))
            .unwrap_or(20);
        let all = ctx.flags.flag("all");
        let mut after = ctx.flags.str("after").map(str::to_owned);
        let mut items: Vec<Value> = Vec::new();
        let mut last = json!({ "data": [] });

        for _ in 0..if all { max_pages } else { 1 } {
            let res = client
                .request(
                    Method::GET,
                    "inbox",
                    None,
                    &[("after", after.as_deref().unwrap_or(""))],
                    None,
                    true,
                )
                .await?;
            if let Some(arr) = res["data"].as_array() {
                items.extend(arr.iter().cloned());
            }
            after = res["after"].as_str().map(str::to_owned);
            last = res;
            if after.is_none() {
                break;
            }
        }
        let out = if all {
            json!({ "data": items, "after": after })
        } else {
            last
        };
        ctx.printer.out(&out, || {
            let rows: Vec<Vec<String>> = out["data"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|m| {
                            let to_val = match &m["to"] {
                                Value::Array(a) => a
                                    .iter()
                                    .filter_map(|x| x.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", "),
                                Value::String(s) => s.clone(),
                                _ => "-".into(),
                            };
                            vec![
                                st(&m["id"]).to_owned(),
                                truncate(st(&m["from"]), 26),
                                truncate(&to_val, 24),
                                truncate(st(&m["subject"]), 30),
                                format_time(m["received_at"].as_i64()),
                                format_time(m["expires"].as_i64()),
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            ctx.printer.table(
                &["ID", "From", "To", "Subject", "Received", "Expires"],
                &rows,
            );
            if let Some(cur) = out["after"].as_str() {
                ctx.printer
                    .line(&ctx.printer.dim(&format!("Next cursor: --after {cur}")));
            }
        });
        Ok(())
    })
}

fn cmd_inbox_get(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let id = need_arg(&ctx.positionals, 0, "inbox-id")?;
        let client = client_from_runtime(&ctx.runtime)?;
        let msg = client
            .request(
                Method::GET,
                &format!("inbox/{}", encode_uri_component(&id)),
                None,
                &[],
                None,
                true,
            )
            .await?;
        if let Some(dest) = ctx.flags.str("download") {
            let url = msg["download_url"]
                .as_str()
                .filter(|s| !s.is_empty())
                .context("Response did not include a download_url.")?;
            let bytes = client.download_bytes(url).await?;
            fs::write(dest, bytes)?;
        }
        ctx.printer.out(&msg, || {
            let to_val = match &msg["to"] {
                Value::Array(a) => a
                    .iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                Value::String(s) => s.clone(),
                _ => "-".into(),
            };
            let mut rows = vec![
                ("ID", st(&msg["id"]).to_owned()),
                ("From", st(&msg["from"]).to_owned()),
                ("To", to_val),
                (
                    "Subject",
                    msg["subject"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("(no subject)")
                        .to_owned(),
                ),
                ("Spam", msg["spam"].as_str().unwrap_or("-").to_owned()),
                ("Virus", msg["virus"].as_str().unwrap_or("-").to_owned()),
                ("Received", format_time(msg["received_at"].as_i64())),
                ("Expires", format_time(msg["expires"].as_i64())),
            ];
            if let Some(dest) = ctx.flags.str("download") {
                rows.push(("Saved EML", dest.to_owned()));
            } else {
                rows.push((
                    "Download URL",
                    msg["download_url"].as_str().unwrap_or("-").to_owned(),
                ));
            }
            ctx.printer.kv(&rows);
        });
        Ok(())
    })
}

fn cmd_webhooks_list(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let res = client_from_runtime(&ctx.runtime)?
            .request(Method::GET, "webhooks", None, &[], None, true)
            .await?;
        ctx.printer.out(&res, || {
            let rows: Vec<Vec<String>> = res["data"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|w| {
                            vec![
                                st(&w["id"]).to_owned(),
                                truncate(st(&w["url"]), 48),
                                ctx.printer.status_tone(&(w["active"] == true).to_string()),
                                ctx.printer
                                    .status_tone(&(w["confirmed"] == true).to_string()),
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            ctx.printer
                .table(&["ID", "URL", "Active", "Confirmed"], &rows);
        });
        Ok(())
    })
}

fn cmd_webhooks_create(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let url = need_arg(&ctx.positionals, 0, "https-url")?;
        let res = client_from_runtime(&ctx.runtime)?
            .request(
                Method::POST,
                "webhooks",
                Some(&json!({ "url": url })),
                &[],
                None,
                true,
            )
            .await?;
        ctx.printer.out(&res, || {
            let wid = st(&res["id"]);
            ctx.printer
                .line(&ctx.printer.green(&format!("Created webhook {wid}")));
            ctx.printer.kv(&[
                ("URL", st(&res["url"]).to_owned()),
                ("Confirmed", (res["confirmed"] == true).to_string()),
                ("Secret", st(&res["secret"]).to_owned()),
            ]);
            ctx.printer.line(
                &ctx.printer.yellow(
                    "Store this signing secret in your secret manager now; it is shown once.",
                ),
            );
            ctx.printer.line(&ctx.printer.dim(&format!(
                "Next: run `fairmailer webhooks confirm {wid}` once your endpoint returns 2xx."
            )));
        });
        Ok(())
    })
}

fn cmd_webhooks_update(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let id = need_arg(&ctx.positionals, 0, "webhook-id")?;
        let url = need_arg(&ctx.positionals, 1, "https-url")?;
        let res = client_from_runtime(&ctx.runtime)?
            .request(
                Method::PATCH,
                &format!("webhooks/{}", encode_uri_component(&id)),
                Some(&json!({ "url": url })),
                &[],
                None,
                true,
            )
            .await?;
        ctx.printer.out(&res, || {
            let wid = st(&res["id"]);
            ctx.printer.line(
                &ctx.printer
                    .green(&format!("Updated webhook {wid} -> {}", st(&res["url"]))),
            );
            ctx.printer.line(&ctx.printer.dim(&format!(
                "Run `fairmailer webhooks confirm {wid}` to confirm the new URL."
            )));
        });
        Ok(())
    })
}

fn cmd_webhooks_confirm(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let id = need_arg(&ctx.positionals, 0, "webhook-id")?;
        let res = client_from_runtime(&ctx.runtime)?
            .request(
                Method::POST,
                &format!("webhooks/{}/confirm", encode_uri_component(&id)),
                None,
                &[],
                None,
                true,
            )
            .await?;
        ctx.printer.out(&res, || {
            ctx.printer.line(&ctx.printer.green(&format!(
                "Webhook {} confirmed: {}",
                st(&res["id"]),
                res["confirmed"] == true
            )));
        });
        Ok(())
    })
}

fn cmd_webhooks_delete(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let id = need_arg(&ctx.positionals, 0, "webhook-id")?;
        if matches!(
            confirm_destructive(
                &format!("Disable webhook \"{id}\"? It will stop receiving events."),
                &ctx.flags
            )?,
            DestructiveAction::DryRun
        ) {
            let out = json!({ "dry_run": true, "delete_webhook": id });
            ctx.printer.out(&out, || {
                ctx.printer.line(
                    &ctx.printer
                        .yellow(&format!("Dry run: DELETE /v1/webhooks/{id}")),
                );
            });
            return Ok(());
        }
        let res = client_from_runtime(&ctx.runtime)?
            .request(
                Method::DELETE,
                &format!("webhooks/{}", encode_uri_component(&id)),
                None,
                &[],
                None,
                true,
            )
            .await?;
        ctx.printer.out(&res, || {
            ctx.printer
                .line(&ctx.printer.green(&format!("Disabled webhook \"{id}\".")));
        });
        Ok(())
    })
}

fn cmd_webhooks_deliveries(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let id = need_arg(&ctx.positionals, 0, "webhook-id")?;
        let res = client_from_runtime(&ctx.runtime)?
            .request(
                Method::GET,
                &format!("webhooks/{}/deliveries", encode_uri_component(&id)),
                None,
                &[],
                None,
                true,
            )
            .await?;
        ctx.printer.out(&res, || {
            let rows: Vec<Vec<String>> = res["data"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|d| {
                            let resp = match &d["response"] {
                                Value::Null => "-".into(),
                                Value::String(s) if s.is_empty() => "-".into(),
                                Value::String(s) => s.clone(),
                                other => other.to_string(),
                            };
                            vec![
                                st(&d["id"]).to_owned(),
                                d["type"].as_str().unwrap_or("-").to_owned(),
                                ctx.printer.status_tone(st(&d["status"])),
                                d["attempts"]
                                    .as_i64()
                                    .map(|n| n.to_string())
                                    .unwrap_or_else(|| "-".into()),
                                resp,
                                format_time(d["created"].as_i64()),
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            ctx.printer.table(
                &[
                    "Delivery ID",
                    "Type",
                    "Status",
                    "Attempts",
                    "Response",
                    "Created",
                ],
                &rows,
            );
        });
        Ok(())
    })
}

fn cmd_webhooks_replay(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let id = need_arg(&ctx.positionals, 0, "webhook-id")?;
        let delivery = need_arg(&ctx.positionals, 1, "delivery-id")?;
        let res = client_from_runtime(&ctx.runtime)?
            .request(
                Method::POST,
                &format!(
                    "webhooks/{}/deliveries/{}/replay",
                    encode_uri_component(&id),
                    encode_uri_component(&delivery)
                ),
                None,
                &[],
                None,
                true,
            )
            .await?;
        ctx.printer.out(&res, || {
            ctx.printer.line(&ctx.printer.green(&format!(
                "Replayed delivery {delivery}: {}",
                res["status"].as_str().unwrap_or("queued")
            )));
        });
        Ok(())
    })
}

fn cmd_webhooks_verify(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let secret = ctx.flags.str("secret").map(str::trim).unwrap_or("");
        let id = ctx.flags.str("id").map(str::trim).unwrap_or("");
        let ts = ctx.flags.str("timestamp").map(str::trim).unwrap_or("");
        let sig = ctx.flags.str("signature").map(str::trim).unwrap_or("");
        if secret.is_empty() || id.is_empty() || ts.is_empty() || sig.is_empty() {
            return Err(ArgError(
                "Required options: --secret, --id, --timestamp, --signature".into(),
            )
            .into());
        }
        let raw_body = read_input_text(&ctx.flags, "body")?
            .ok_or_else(|| ArgError("Provide --body <json> or --body-file <path|->.".into()))?;
        let now_sec = if let Some(raw) = ctx.flags.str("now") {
            raw.trim()
                .parse::<i64>()
                .with_context(|| format!("Invalid --now \"{raw}\""))?
        } else {
            time::OffsetDateTime::now_utc().unix_timestamp()
        };
        let mut hdrs = BTreeMap::new();
        hdrs.insert("webhook-id".into(), id.to_owned());
        hdrs.insert("webhook-timestamp".into(), ts.to_owned());
        hdrs.insert("webhook-signature".into(), sig.to_owned());
        let res = verify_webhook_signature(secret, &hdrs, raw_body.as_bytes(), now_sec);
        ctx.printer.out(&res, || {
            if res.valid {
                ctx.printer.line(&ctx.printer.green(&format!(
                    "VALID signature for {} (timestamp {})",
                    res.id.as_deref().unwrap_or(""),
                    res.timestamp.unwrap_or_default()
                )));
            } else {
                ctx.printer.line(
                    &ctx.printer
                        .red(&format!("INVALID signature ({})", res.reason)),
                );
            }
        });
        if !res.valid {
            bail!("Webhook signature verification failed ({})", res.reason);
        }
        Ok(())
    })
}

fn cmd_webhooks_listen(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let host = ctx.flags.str("host").unwrap_or("127.0.0.1").to_owned();
        let port = if let Some(raw) = ctx.flags.str("port") {
            raw.trim()
                .parse::<u16>()
                .with_context(|| format!("Invalid --port \"{raw}\"."))?
        } else {
            3456
        };
        let secret = ctx.flags.str("secret").unwrap_or("").to_owned();
        let json_mode = ctx.printer.json;
        let use_color = !ctx.flags.flag("no-color");
        let on_event = Arc::new(move |evt: crate::webhook::WebhookEventRecord| {
            let p = Printer::new(json_mode, false, !use_color);
            if json_mode {
                if let Ok(line) = serde_json::to_string(&evt) {
                    p.line(&line);
                }
                return;
            }
            let badge = match &evt.verification {
                Some(v) if v.valid => p.green("[SIG OK]"),
                Some(v) => p.red(&format!("[SIG FAIL: {}]", v.reason)),
                None => p.dim("[UNVERIFIED]"),
            };
            let ev_type = evt
                .parsed
                .as_ref()
                .and_then(|v| v["type"].as_str())
                .unwrap_or("unknown");
            let ev_id = evt
                .parsed
                .as_ref()
                .and_then(|v| v["id"].as_str())
                .or_else(|| evt.headers.get("webhook-id").map(String::as_str))
                .unwrap_or("-");
            p.line(&format!(
                "{badge} {} {} type={ev_type} id={ev_id}",
                evt.method, evt.url
            ));
            if let Some(ref parsed) = evt.parsed {
                if let Ok(pretty) = serde_json::to_string_pretty(parsed) {
                    p.line(&pretty);
                }
            } else {
                p.line(&evt.raw_body);
            }
        });

        let has_secret = !secret.is_empty();
        let (addr, handle, shutdown_tx) =
            start_webhook_listener(&host, port, secret, on_event).await?;
        ctx.printer.line(&format!(
            "Listening on http://{}:{} ({})",
            addr.ip(),
            addr.port(),
            if has_secret {
                "HMAC verification enabled"
            } else {
                "no --secret set"
            }
        ));
        ctx.printer.line(
            &ctx.printer
                .dim("Tip: expose over HTTPS with a tunnel if testing FairMailer cloud webhooks."),
        );
        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(());
        let _ = handle.await;
        Ok(())
    })
}

fn cmd_suppressions_list(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let res = client_from_runtime(&ctx.runtime)?
            .request(Method::GET, "suppressions", None, &[], None, true)
            .await?;
        ctx.printer.out(&res, || {
            let rows: Vec<Vec<String>> = res["data"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|s| {
                            vec![
                                st(&s["recipient"]).to_owned(),
                                s["reason"].as_str().unwrap_or("-").to_owned(),
                                format_time(s["created"].as_i64()),
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            ctx.printer
                .table(&["Recipient", "Reason", "Created"], &rows);
        });
        Ok(())
    })
}

fn cmd_suppressions_add(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let email = need_arg(&ctx.positionals, 0, "email")?;
        let reason = ctx.flags.str("reason").unwrap_or("manual");
        let res = client_from_runtime(&ctx.runtime)?
            .request(
                Method::POST,
                "suppressions",
                Some(&json!({ "email": email, "reason": reason })),
                &[],
                None,
                true,
            )
            .await?;
        ctx.printer.out(&res, || {
            ctx.printer.line(&ctx.printer.green(&format!(
                "Suppressed {} ({})",
                st(&res["recipient"]),
                st(&res["reason"])
            )));
        });
        Ok(())
    })
}

fn cmd_suppressions_remove(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let email = need_arg(&ctx.positionals, 0, "email")?;
        if matches!(
            confirm_destructive(
                &format!(
                    "Remove \"{email}\" from the suppression list? Only do this if the recipient asked."
                ),
                &ctx.flags
            )?,
            DestructiveAction::DryRun
        ) {
            let out = json!({ "dry_run": true, "remove_suppression": email });
            ctx.printer.out(&out, || {
                ctx.printer.line(&ctx.printer.yellow(&format!(
                    "Dry run: DELETE /v1/suppressions/{}",
                    encode_uri_component(&email)
                )));
            });
            return Ok(());
        }
        let res = client_from_runtime(&ctx.runtime)?
            .request(
                Method::DELETE,
                &format!("suppressions/{}", encode_uri_component(&email)),
                None,
                &[],
                None,
                true,
            )
            .await?;
        ctx.printer.out(&res, || {
            ctx.printer.line(&ctx.printer.green(&format!(
                "Removed {} from suppressions.",
                st(&res["recipient"])
            )));
        });
        Ok(())
    })
}

fn cmd_dns_check(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let domain = need_arg(&ctx.positionals, 0, "domain")?;
        let res = client_from_runtime(&ctx.runtime)?
            .request(
                Method::GET,
                "tools/dns-check",
                None,
                &[("domain", &domain)],
                None,
                false,
            )
            .await?;
        ctx.printer.out(&res, || {
            ctx.printer.kv(&[
                ("Domain", st(&res["domain"]).to_owned()),
                (
                    "Grade",
                    format!(
                        "{} ({}/100)",
                        ctx.printer.status_tone(st(&res["grade"])),
                        res["score"]
                    ),
                ),
                (
                    "DNS Provider",
                    res["provider"].as_str().unwrap_or("-").to_owned(),
                ),
            ]);
            ctx.printer.line("");
            let checks = &res["checks"];
            let rows: Vec<Vec<String>> = [("mx", "MX"), ("spf", "SPF"), ("dmarc", "DMARC")]
                .iter()
                .map(|(k, label)| {
                    vec![
                        (*label).to_owned(),
                        ctx.printer
                            .status_tone(checks[*k]["status"].as_str().unwrap_or("-")),
                        checks[*k]["note"].as_str().unwrap_or("-").to_owned(),
                    ]
                })
                .collect();
            ctx.printer.table(&["Check", "Status", "Note"], &rows);
            if let Some(recs) = res["recommendations"].as_array()
                && !recs.is_empty()
            {
                ctx.printer.line("\nRecommendations:");
                for r in recs {
                    ctx.printer.line(&format!("  - {}", st(r)));
                }
            }
        });
        Ok(())
    })
}

fn cmd_usage(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let u = client_from_runtime(&ctx.runtime)?
            .request(Method::GET, "usage", None, &[], None, true)
            .await?;
        ctx.printer.out(&u, || {
            let mut rows = vec![
                ("Plan", st(&u["plan"]).to_owned()),
                ("Remaining", format!("{} / {}", u["remaining"], u["limit"])),
                ("Consumed", u["consumed"].to_string()),
                ("Reserved", u["reserved"].to_string()),
                ("Period ends", format_time(u["end"].as_i64())),
                ("Key kind", u["key_kind"].as_str().unwrap_or("-").to_owned()),
                (
                    "Key scope",
                    u["key_scope"].as_str().unwrap_or("-").to_owned(),
                ),
                (
                    "Key app",
                    u["key_app"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("api")
                        .to_owned(),
                ),
            ];
            if let Some(dom) = u["key_domain"].as_str().filter(|s| !s.is_empty()) {
                rows.push(("Key domain", dom.to_owned()));
            }
            if let Some(ends) = u["free_ends_at"].as_i64() {
                rows.push(("Free tier ends", format_time(Some(ends))));
            }
            if let Some(exp) = u["expired"].as_bool() {
                rows.push(("Free expired", exp.to_string()));
            }
            ctx.printer.kv(&rows);
        });
        Ok(())
    })
}

fn cmd_status(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let s = client_from_runtime(&ctx.runtime)?
            .request(Method::GET, "status", None, &[], None, false)
            .await?;
        ctx.printer.out(&s, || {
            let rate = if s["delivery_rate_7d"].is_null() {
                "-".to_owned()
            } else {
                format!("{}%", s["delivery_rate_7d"])
            };
            let mut rows = vec![
                ("Status", ctx.printer.status_tone(st(&s["status"]))),
                ("Updated", format_time(s["updated_at"].as_i64())),
                ("7d Delivery Rate", rate),
            ];
            if !s["delivered_7d"].is_null() {
                rows.push(("7d Delivered", s["delivered_7d"].to_string()));
            }
            if !s["bounced_7d"].is_null() {
                rows.push(("7d Bounced", s["bounced_7d"].to_string()));
            }
            if !s["complained_7d"].is_null() {
                rows.push(("7d Complained", s["complained_7d"].to_string()));
            }
            ctx.printer.kv(&rows);
        });
        Ok(())
    })
}

fn cmd_whoami(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let rt = &ctx.runtime;
        let u = client_from_runtime(rt)?
            .request(Method::GET, "usage", None, &[], None, true)
            .await?;
        let mut out = match u {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        out.insert("profile".into(), json!(rt.profile_name));
        out.insert("origin".into(), json!(rt.origin));
        out.insert("key_prefix".into(), json!(mask_key(&rt.api_key)));
        out.insert("key_source".into(), json!(rt.key_source));
        let out_val = Value::Object(out);
        ctx.printer.out(&out_val, || {
            ctx.printer.kv(&[
                ("Profile", rt.profile_name.clone()),
                ("Origin", rt.origin.clone()),
                (
                    "Key",
                    format!(
                        "{} ({} / {} / app={})",
                        mask_key(&rt.api_key),
                        st(&out_val["key_kind"]),
                        st(&out_val["key_scope"]),
                        out_val["key_app"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .unwrap_or("api")
                    ),
                ),
                ("Plan", st(&out_val["plan"]).to_owned()),
                (
                    "Remaining",
                    format!("{} / {}", out_val["remaining"], out_val["limit"]),
                ),
            ]);
        });
        Ok(())
    })
}

fn cmd_completion(ctx: Ctx) -> CmdFuture {
    Box::pin(async move {
        let shell = need_arg(&ctx.positionals, 0, "bash|zsh|fish")?.to_ascii_lowercase();
        print!("{}", render_completion(&shell)?);
        Ok(())
    })
}

// ============================================================================
// Command Registry
// ============================================================================

const SEND_SPEC: OptionSpecDef = OptionSpecDef {
    booleans: &["test", "wait"],
    strings: &[
        "from",
        "to",
        "reply-to",
        "subject",
        "text",
        "text-file",
        "html",
        "html-file",
        "template",
        "template-id",
        "vars",
        "vars-file",
        "scheduled-at",
        "idempotency-key",
        "wait-timeout",
    ],
    repeatable: &["cc", "bcc", "var", "tag", "attach"],
};

const EMPTY_SPEC: OptionSpecDef = OptionSpecDef {
    booleans: &[],
    strings: &[],
    repeatable: &[],
};

const SEND_DEF: CommandDef = CommandDef {
    summary: "Queue one transactional email (alias: `fairmailer send`)",
    usage: "fairmailer emails send --from ADDR --to ADDR [--subject S] [--text T | --html H | --template ID] [options]",
    spec: SEND_SPEC,
    examples: &[
        "fairmailer emails send --from hi@yourdomain.com --to user@example.com --subject 'Welcome' --text 'Hello!' --idempotency-key welcome-1",
        "fairmailer send --local --from hello@example.com --to dev@example.org --subject 'Local test' --text 'Hi' --wait",
        "fairmailer send --from orders@yourdomain.com --to user@example.com --template receipt --var order_id=42 --attach ./receipt.pdf",
    ],
    needs_config: true,
    run: cmd_emails_send,
};

pub const COMMAND_GROUPS: &[(&str, CommandGroup)] = &[
    (
        "auth",
        CommandGroup {
            summary: "Manage saved FairMailer API key profiles",
            commands: &[
                (
                    "login",
                    CommandDef {
                        summary: "Save an API key and origin into a local profile (0600 permissions)",
                        usage: "fairmailer auth login [--api-key KEY | --api-key-stdin] [--origin URL | --local] [--profile NAME] [--verify]",
                        spec: OptionSpecDef {
                            booleans: &["verify", "api-key-stdin"],
                            strings: &[],
                            repeatable: &[],
                        },
                        examples: &[],
                        needs_config: true,
                        run: cmd_auth_login,
                    },
                ),
                (
                    "status",
                    CommandDef {
                        summary: "Show active credentials, origin, and optional live usage verification",
                        usage: "fairmailer auth status [--offline] [--profile NAME]",
                        spec: OptionSpecDef {
                            booleans: &["offline"],
                            strings: &[],
                            repeatable: &[],
                        },
                        examples: &[],
                        needs_config: true,
                        run: cmd_auth_status,
                    },
                ),
                (
                    "list",
                    CommandDef {
                        summary: "List saved CLI profiles",
                        usage: "fairmailer auth list",
                        spec: EMPTY_SPEC,
                        examples: &[],
                        needs_config: true,
                        run: cmd_auth_list,
                    },
                ),
                (
                    "switch",
                    CommandDef {
                        summary: "Switch active default profile",
                        usage: "fairmailer auth switch <profile>",
                        spec: EMPTY_SPEC,
                        examples: &[],
                        needs_config: true,
                        run: cmd_auth_switch,
                    },
                ),
                (
                    "logout",
                    CommandDef {
                        summary: "Remove a stored profile (or --all)",
                        usage: "fairmailer auth logout [--profile NAME | --all]",
                        spec: OptionSpecDef {
                            booleans: &["all"],
                            strings: &[],
                            repeatable: &[],
                        },
                        examples: &[],
                        needs_config: true,
                        run: cmd_auth_logout,
                    },
                ),
            ],
        },
    ),
    (
        "emails",
        CommandGroup {
            summary: "Send, batch, list, and inspect transactional emails",
            commands: &[
                ("send", SEND_DEF),
                (
                    "send-batch",
                    CommandDef {
                        summary: "Queue 1-100 emails from a JSON file or stdin (`-`)",
                        usage: "fairmailer emails send-batch <file.json|-> [--idempotency-key KEY]",
                        spec: OptionSpecDef {
                            booleans: &[],
                            strings: &["idempotency-key"],
                            repeatable: &[],
                        },
                        examples: &[],
                        needs_config: true,
                        run: cmd_emails_send_batch,
                    },
                ),
                (
                    "list",
                    CommandDef {
                        summary: "List recent emails with optional filters and cursor pagination",
                        usage: "fairmailer emails list [--status S] [--to ADDR] [--tag K:V] [--after CURSOR] [--all]",
                        spec: OptionSpecDef {
                            booleans: &["all"],
                            strings: &["status", "to", "tag", "after", "limit"],
                            repeatable: &[],
                        },
                        examples: &[],
                        needs_config: true,
                        run: cmd_emails_list,
                    },
                ),
                (
                    "get",
                    CommandDef {
                        summary: "Fetch one email by ID",
                        usage: "fairmailer emails get <email-id>",
                        spec: EMPTY_SPEC,
                        examples: &[],
                        needs_config: true,
                        run: cmd_emails_get,
                    },
                ),
                (
                    "events",
                    CommandDef {
                        summary: "Show an email and its full delivery timeline",
                        usage: "fairmailer emails events <email-id>",
                        spec: EMPTY_SPEC,
                        examples: &[],
                        needs_config: true,
                        run: cmd_emails_events,
                    },
                ),
            ],
        },
    ),
    (
        "contacts",
        CommandGroup {
            summary: "Import contacts and accounts",
            commands: &[(
                "import",
                CommandDef {
                    summary: "Upload CSV or a JSON array. Preview validates without writing.",
                    usage: "fairmailer contacts import <file.csv|file.json> [--preview]",
                    spec: OptionSpecDef {
                        booleans: &["preview"],
                        strings: &[],
                        repeatable: &[],
                    },
                    examples: &[],
                    needs_config: true,
                    run: cmd_contacts_import,
                },
            )],
        },
    ),
    (
        "templates",
        CommandGroup {
            summary: "Create and manage hosted {{variable}} templates",
            commands: &[
                (
                    "list",
                    CommandDef {
                        summary: "List hosted templates",
                        usage: "fairmailer templates list",
                        spec: EMPTY_SPEC,
                        examples: &[],
                        needs_config: true,
                        run: cmd_templates_list,
                    },
                ),
                (
                    "get",
                    CommandDef {
                        summary: "Read a template and its variables",
                        usage: "fairmailer templates get <template-id>",
                        spec: EMPTY_SPEC,
                        examples: &[],
                        needs_config: true,
                        run: cmd_templates_get,
                    },
                ),
                (
                    "create",
                    CommandDef {
                        summary: "Create a hosted template",
                        usage: "fairmailer templates create --name NAME --subject SUBJ [--id SLUG] [--text T | --text-file F] [--html H | --html-file F]",
                        spec: OptionSpecDef {
                            booleans: &[],
                            strings: &[
                                "id",
                                "name",
                                "subject",
                                "text",
                                "text-file",
                                "html",
                                "html-file",
                            ],
                            repeatable: &[],
                        },
                        examples: &[],
                        needs_config: true,
                        run: cmd_templates_create,
                    },
                ),
                (
                    "update",
                    CommandDef {
                        summary: "Update fields on a hosted template",
                        usage: "fairmailer templates update <template-id> [--name NAME] [--subject SUBJ] [--text T | --html H]",
                        spec: OptionSpecDef {
                            booleans: &[],
                            strings: &["name", "subject", "text", "text-file", "html", "html-file"],
                            repeatable: &[],
                        },
                        examples: &[],
                        needs_config: true,
                        run: cmd_templates_update,
                    },
                ),
                (
                    "delete",
                    CommandDef {
                        summary: "Delete a hosted template",
                        usage: "fairmailer templates delete <template-id> [--yes]",
                        spec: EMPTY_SPEC,
                        examples: &[],
                        needs_config: true,
                        run: cmd_templates_delete,
                    },
                ),
            ],
        },
    ),
    (
        "domains",
        CommandGroup {
            summary: "Manage verified sender domains and opt-in receiving",
            commands: &[
                (
                    "list",
                    CommandDef {
                        summary: "List sender domains",
                        usage: "fairmailer domains list",
                        spec: EMPTY_SPEC,
                        examples: &[],
                        needs_config: true,
                        run: cmd_domains_list,
                    },
                ),
                (
                    "get",
                    CommandDef {
                        summary: "Inspect domain verification state and DNS records",
                        usage: "fairmailer domains get <domain>",
                        spec: EMPTY_SPEC,
                        examples: &[],
                        needs_config: true,
                        run: cmd_domains_get,
                    },
                ),
                (
                    "add",
                    CommandDef {
                        summary: "Add a sender domain",
                        usage: "fairmailer domains add <domain> [--migration resend|sendgrid|mailgun]",
                        spec: OptionSpecDef {
                            booleans: &[],
                            strings: &["migration"],
                            repeatable: &[],
                        },
                        examples: &[],
                        needs_config: true,
                        run: cmd_domains_add,
                    },
                ),
                (
                    "verify",
                    CommandDef {
                        summary: "Run DNS verification now (or --watch until verified)",
                        usage: "fairmailer domains verify <domain> [--watch] [--wait-timeout SEC]",
                        spec: OptionSpecDef {
                            booleans: &["watch"],
                            strings: &["wait-timeout"],
                            repeatable: &[],
                        },
                        examples: &[],
                        needs_config: true,
                        run: cmd_domains_verify,
                    },
                ),
                (
                    "delete",
                    CommandDef {
                        summary: "Stop sending from a domain and remove it",
                        usage: "fairmailer domains delete <domain> [--yes]",
                        spec: EMPTY_SPEC,
                        examples: &[],
                        needs_config: true,
                        run: cmd_domains_delete,
                    },
                ),
                (
                    "receiving",
                    CommandDef {
                        summary: "Enable or disable inbound email receiving for a verified domain",
                        usage: "fairmailer domains receiving <domain> --enable | --disable",
                        spec: OptionSpecDef {
                            booleans: &["enable", "disable"],
                            strings: &[],
                            repeatable: &[],
                        },
                        examples: &[],
                        needs_config: true,
                        run: cmd_domains_receiving,
                    },
                ),
                (
                    "setup",
                    CommandDef {
                        summary: "Read or verify a temporary domain-setup link (no API key needed)",
                        usage: "fairmailer domains setup <setup-url-or-token> [--verify]",
                        spec: OptionSpecDef {
                            booleans: &["verify"],
                            strings: &[],
                            repeatable: &[],
                        },
                        examples: &[],
                        needs_config: false,
                        run: cmd_domains_setup,
                    },
                ),
            ],
        },
    ),
    (
        "inbox",
        CommandGroup {
            summary: "Read inbound messages on opt-in receiving domains",
            commands: &[
                (
                    "list",
                    CommandDef {
                        summary: "List received emails in the workspace inbox",
                        usage: "fairmailer inbox list [--after CURSOR] [--all]",
                        spec: OptionSpecDef {
                            booleans: &["all"],
                            strings: &["after", "limit"],
                            repeatable: &[],
                        },
                        examples: &[],
                        needs_config: true,
                        run: cmd_inbox_list,
                    },
                ),
                (
                    "get",
                    CommandDef {
                        summary: "Read inbound message metadata and optionally download the .eml file",
                        usage: "fairmailer inbox get <inbox-id> [--download path/to/message.eml]",
                        spec: OptionSpecDef {
                            booleans: &[],
                            strings: &["download"],
                            repeatable: &[],
                        },
                        examples: &[],
                        needs_config: true,
                        run: cmd_inbox_get,
                    },
                ),
            ],
        },
    ),
    (
        "webhooks",
        CommandGroup {
            summary: "Manage webhook endpoints, inspect deliveries, verify HMAC signatures, or listen locally",
            commands: &[
                (
                    "list",
                    CommandDef {
                        summary: "List webhook endpoints",
                        usage: "fairmailer webhooks list",
                        spec: EMPTY_SPEC,
                        examples: &[],
                        needs_config: true,
                        run: cmd_webhooks_list,
                    },
                ),
                (
                    "create",
                    CommandDef {
                        summary: "Create an HTTPS webhook endpoint (prints secret once)",
                        usage: "fairmailer webhooks create <https-url>",
                        spec: EMPTY_SPEC,
                        examples: &[],
                        needs_config: true,
                        run: cmd_webhooks_create,
                    },
                ),
                (
                    "update",
                    CommandDef {
                        summary: "Update a webhook URL (requires re-confirmation)",
                        usage: "fairmailer webhooks update <webhook-id> <https-url>",
                        spec: EMPTY_SPEC,
                        examples: &[],
                        needs_config: true,
                        run: cmd_webhooks_update,
                    },
                ),
                (
                    "confirm",
                    CommandDef {
                        summary: "Send endpoint.verification to confirm a webhook",
                        usage: "fairmailer webhooks confirm <webhook-id>",
                        spec: EMPTY_SPEC,
                        examples: &[],
                        needs_config: true,
                        run: cmd_webhooks_confirm,
                    },
                ),
                (
                    "delete",
                    CommandDef {
                        summary: "Disable a webhook endpoint",
                        usage: "fairmailer webhooks delete <webhook-id> [--yes]",
                        spec: EMPTY_SPEC,
                        examples: &[],
                        needs_config: true,
                        run: cmd_webhooks_delete,
                    },
                ),
                (
                    "deliveries",
                    CommandDef {
                        summary: "List delivery attempts for a webhook",
                        usage: "fairmailer webhooks deliveries <webhook-id>",
                        spec: EMPTY_SPEC,
                        examples: &[],
                        needs_config: true,
                        run: cmd_webhooks_deliveries,
                    },
                ),
                (
                    "replay",
                    CommandDef {
                        summary: "Replay a stored webhook delivery",
                        usage: "fairmailer webhooks replay <webhook-id> <delivery-id>",
                        spec: EMPTY_SPEC,
                        examples: &[],
                        needs_config: true,
                        run: cmd_webhooks_replay,
                    },
                ),
                (
                    "verify",
                    CommandDef {
                        summary: "Verify a webhook HMAC-SHA256 signature locally",
                        usage: "fairmailer webhooks verify --secret S --id ID --timestamp TS --signature HEX (--body JSON | --body-file PATH)",
                        spec: OptionSpecDef {
                            booleans: &[],
                            strings: &[
                                "secret",
                                "id",
                                "timestamp",
                                "signature",
                                "body",
                                "body-file",
                                "now",
                            ],
                            repeatable: &[],
                        },
                        examples: &[],
                        needs_config: false,
                        run: cmd_webhooks_verify,
                    },
                ),
                (
                    "listen",
                    CommandDef {
                        summary: "Start a local HTTP webhook receiver for development",
                        usage: "fairmailer webhooks listen [--host 127.0.0.1] [--port 3456] [--secret SECRET]",
                        spec: OptionSpecDef {
                            booleans: &[],
                            strings: &["host", "port", "secret"],
                            repeatable: &[],
                        },
                        examples: &[],
                        needs_config: false,
                        run: cmd_webhooks_listen,
                    },
                ),
            ],
        },
    ),
    (
        "suppressions",
        CommandGroup {
            summary: "Manage suppressed recipient addresses",
            commands: &[
                (
                    "list",
                    CommandDef {
                        summary: "List suppressed recipients",
                        usage: "fairmailer suppressions list",
                        spec: EMPTY_SPEC,
                        examples: &[],
                        needs_config: true,
                        run: cmd_suppressions_list,
                    },
                ),
                (
                    "add",
                    CommandDef {
                        summary: "Suppress an email address",
                        usage: "fairmailer suppressions add <email> [--reason manual|bounced|complained]",
                        spec: OptionSpecDef {
                            booleans: &[],
                            strings: &["reason"],
                            repeatable: &[],
                        },
                        examples: &[],
                        needs_config: true,
                        run: cmd_suppressions_add,
                    },
                ),
                (
                    "remove",
                    CommandDef {
                        summary: "Remove an email address from suppressions",
                        usage: "fairmailer suppressions remove <email> [--yes]",
                        spec: EMPTY_SPEC,
                        examples: &[],
                        needs_config: true,
                        run: cmd_suppressions_remove,
                    },
                ),
            ],
        },
    ),
    (
        "dns",
        CommandGroup {
            summary: "Public DNS / MX / SPF / DMARC deliverability diagnostics (no API key needed)",
            commands: &[(
                "check",
                CommandDef {
                    summary: "Grade any domain's MX, SPF, and DMARC configuration",
                    usage: "fairmailer dns check <domain>",
                    spec: EMPTY_SPEC,
                    examples: &[],
                    needs_config: false,
                    run: cmd_dns_check,
                },
            )],
        },
    ),
];

pub const TOP_LEVEL_COMMANDS: &[(&str, CommandDef)] = &[
    ("send", SEND_DEF),
    (
        "usage",
        CommandDef {
            summary: "Show current plan, allowance, and remaining quota",
            usage: "fairmailer usage",
            spec: EMPTY_SPEC,
            examples: &[],
            needs_config: true,
            run: cmd_usage,
        },
    ),
    (
        "status",
        CommandDef {
            summary: "Show FairMailer service status and 7-day delivery metrics (no API key needed)",
            usage: "fairmailer status",
            spec: EMPTY_SPEC,
            examples: &[],
            needs_config: false,
            run: cmd_status,
        },
    ),
    (
        "whoami",
        CommandDef {
            summary: "Show active profile, key scope, and workspace usage",
            usage: "fairmailer whoami",
            spec: EMPTY_SPEC,
            examples: &[],
            needs_config: true,
            run: cmd_whoami,
        },
    ),
    (
        "completion",
        CommandDef {
            summary: "Generate shell completion script (bash, zsh, fish)",
            usage: "fairmailer completion <bash|zsh|fish>",
            spec: EMPTY_SPEC,
            examples: &[],
            needs_config: false,
            run: cmd_completion,
        },
    ),
];

pub fn render_top_help() -> String {
    format!(
        "fairmailer {CLI_VERSION} — Official FairMailer transactional email CLI (Rust)

Usage:
  fairmailer <command> [subcommand] [options]

Commands:
  send                     Queue a transactional email (shortcut for `emails send`)
  emails <subcommand>      Send, batch, list, get, or inspect delivery events
  contacts import         Upload contacts and accounts
  templates <subcommand>   Manage hosted {{{{variable}}}} templates
  domains <subcommand>     Add, verify, list, delete, or enable receiving on domains
  inbox <subcommand>       List or download inbound emails
  webhooks <subcommand>    Manage endpoints, deliveries, replay, verify, or listen
  suppressions <subcmd>    List, add, or remove suppressed addresses
  dns check <domain>       Check MX/SPF/DMARC deliverability (no API key needed)
  usage                    Show workspace plan and monthly quota
  status                   Show FairMailer public API status (no API key needed)
  whoami                   Show active profile, key details, and quota
  auth <subcommand>        Save, switch, inspect, or remove API key profiles
  completion <shell>       Generate bash, zsh, or fish completions

Global options:
  --api-key, -k KEY        Override FAIRMAILER_API_KEY
  --origin, -o URL         Override FAIRMAILER_API (default https://fairmailer.com)
  --local                  Target local simulator (http://127.0.0.1:8787, key ce_test_local)
  --profile, -p NAME       Use named auth profile
  --json                   Print machine-readable JSON output
  --quiet, -q              Minimal output (IDs only where applicable)
  --yes, -y                Skip confirmation on destructive commands
  --dry-run                Preview mutating requests without calling the API
  --timeout MS             HTTP timeout in milliseconds (default 10000)
  --no-color               Disable ANSI colors
  --version, -v            Show CLI version
  --help, -h               Show help

Run `fairmailer <command> --help` for subcommands and examples.
"
    )
}

pub fn render_group_help(group_name: &str, group: &CommandGroup) -> String {
    let rows: String = group
        .commands
        .iter()
        .map(|(name, def)| format!("  {name:<14} {}", def.summary))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "fairmailer {group_name} — {}\n\nUsage: fairmailer {group_name} <subcommand> [options]\n\nSubcommands:\n{rows}\n\nRun `fairmailer {group_name} <subcommand> --help` for options.\n",
        group.summary
    )
}

pub fn render_command_help(label: &str, def: &CommandDef) -> String {
    let mut out = format!(
        "fairmailer {label} — {}\n\nUsage: {}\n",
        def.summary, def.usage
    );
    if !def.examples.is_empty() {
        out.push_str("\nExamples:\n");
        for ex in def.examples {
            out.push_str(&format!("  {ex}\n"));
        }
    }
    out
}

pub async fn run_cli(argv: &[String]) -> Result<()> {
    let scan = scan_invocation(argv);

    if scan.version && scan.positionals.is_empty() {
        println!("fairmailer {CLI_VERSION}");
        return Ok(());
    }
    if scan.positionals.is_empty() || (scan.positionals[0] == "help" && scan.positionals.len() == 1)
    {
        print!("{}", render_top_help());
        return Ok(());
    }

    let mut force_help = scan.help;
    let cmd_tokens: &[String] = if scan.positionals[0] == "help" {
        force_help = true;
        &scan.positionals[1..]
    } else {
        &scan.positionals[..]
    };

    let head = cmd_tokens[0].as_str();
    let (def, label, consume_count): (&CommandDef, String, usize) =
        if let Some((_, found)) = TOP_LEVEL_COMMANDS.iter().find(|(n, _)| *n == head) {
            (found, head.to_owned(), 1)
        } else if let Some((_, group)) = COMMAND_GROUPS.iter().find(|(n, _)| *n == head) {
            let Some(sub) = cmd_tokens.get(1).map(String::as_str) else {
                if force_help {
                    print!("{}", render_group_help(head, group));
                    return Ok(());
                }
                return Err(ArgError(format!(
                    "Missing subcommand for \"{head}\".\n\n{}",
                    render_group_help(head, group)
                ))
                .into());
            };
            let Some((_, found)) = group.commands.iter().find(|(n, _)| *n == sub) else {
                return Err(ArgError(format!(
                    "Unknown subcommand \"{head} {sub}\".\n\n{}",
                    render_group_help(head, group)
                ))
                .into());
            };
            (found, format!("{head} {sub}"), 2)
        } else {
            return Err(ArgError(format!(
                "Unknown command \"{head}\". Run `fairmailer --help` for usage."
            ))
            .into());
        };

    if force_help {
        print!("{}", render_command_help(&label, def));
        return Ok(());
    }

    let spec: crate::args::OptionSpec = def.spec.into();
    let parsed = parse_args(argv, &spec)?;
    if parsed.flag("help") {
        print!("{}", render_command_help(&label, def));
        return Ok(());
    }

    let positionals = parsed.positionals[consume_count.min(parsed.positionals.len())..].to_vec();
    let runtime = resolve_runtime(&parsed, def.needs_config)?;
    let printer = Printer::new(
        parsed.flag("json"),
        parsed.flag("quiet"),
        parsed.flag("no-color"),
    );

    (def.run)(Ctx {
        flags: parsed,
        positionals,
        runtime,
        printer,
    })
    .await
}

pub fn format_cli_error(err: &anyhow::Error, json_mode: bool) -> String {
    if let Some(api) = err.downcast_ref::<ApiError>() {
        if json_mode {
            return serde_json::to_string_pretty(&json!({
                "error": {
                    "status": api.status,
                    "code": api.code,
                    "message": api.message,
                    "request_id": api.request_id,
                    "retry_after": api.retry_after,
                }
            }))
            .unwrap_or_default();
        }
        let req_part = api
            .request_id
            .as_deref()
            .map(|id| format!(" (request_id: {id})"))
            .unwrap_or_default();
        let retry_part = api
            .retry_after
            .map(|s| format!(" [retry after {s}s]"))
            .unwrap_or_default();
        return format!(
            "Error {} ({}): {}{req_part}{retry_part}",
            api.status, api.code, api.message
        );
    }
    if json_mode {
        return serde_json::to_string_pretty(&json!({
            "error": {
                "code": "cli_error",
                "message": err.to_string(),
            }
        }))
        .unwrap_or_default();
    }
    format!("Error: {err}")
}
