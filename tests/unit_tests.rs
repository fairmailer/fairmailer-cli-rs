use fairmailer_cli::args::{OptionSpec, parse_args, scan_invocation};
use fairmailer_cli::completion::render_completion;
use fairmailer_cli::config::{
    CliConfig, DEFAULT_ORIGIN, LOCAL_DEFAULT_KEY, LOCAL_ORIGIN, ProfileEntry, detect_key_kind,
    load_config, mask_key, normalize_origin, resolve_runtime, save_config,
};
use fairmailer_cli::mime::{
    MAX_ATTACHMENT_BYTES, MAX_ATTACHMENTS, infer_content_type, load_attachments,
    split_attachment_spec,
};
use fairmailer_cli::webhook::{start_webhook_listener, verify_webhook_signature};
use hmac::{Hmac, Mac};
use serde_json::json;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{SystemTime, UNIX_EPOCH};

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn svec(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn hmac_hex(secret: &str, msg: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(msg.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

#[test]
fn parse_args_handles_globals_repeatables_short_flags_and_errors() {
    let spec = OptionSpec {
        booleans: &[],
        strings: &["from", "to"],
        repeatable: &["tag"],
    };
    let res = parse_args(
        &svec(&[
            "emails",
            "send",
            "--json",
            "-qy",
            "--from=a@example.com",
            "--to",
            "b@example.com",
            "--tag",
            "type=receipt",
            "--tag",
            "env=prod",
        ]),
        &spec,
    )
    .unwrap();

    assert_eq!(res.positionals, svec(&["emails", "send"]));
    assert!(res.flag("json"));
    assert!(res.flag("quiet"));
    assert!(res.flag("yes"));
    assert_eq!(res.str("from"), Some("a@example.com"));
    assert_eq!(res.str("to"), Some("b@example.com"));
    assert_eq!(res.many("tag"), &svec(&["type=receipt", "env=prod"]));

    assert!(parse_args(&svec(&["send", "--unknown-flag"]), &OptionSpec::default()).is_err());
    assert!(parse_args(&svec(&["send", "--from"]), &spec).is_err());
}

#[test]
fn scan_invocation_skips_global_flags_before_command_resolution() {
    let s1 = scan_invocation(&svec(&[
        "--json",
        "-k",
        &["ce", "test", "short1"].join("_"),
        "domains",
        "setup",
        "--verify",
        "ds_abc",
    ]));
    assert_eq!(s1.positionals, svec(&["domains", "setup", "ds_abc"]));
    assert!(s1.json);
    assert!(!s1.help);
    assert!(!s1.version);
}

#[test]
fn config_stores_0600_perms_resolves_precedence_and_skips_disk_when_explicit() {
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = temp_dir("fm-cli-rs-cfg");

    let prev_cfg = std::env::var_os("FAIRMAILER_CONFIG_DIR");
    let prev_key = std::env::var_os("FAIRMAILER_API_KEY");
    let prev_email_key = std::env::var_os("EMAIL_KEY");
    let prev_api = std::env::var_os("FAIRMAILER_API");
    let prev_email_api = std::env::var_os("EMAIL_API");

    unsafe {
        std::env::set_var("FAIRMAILER_CONFIG_DIR", &dir);
        std::env::remove_var("FAIRMAILER_API_KEY");
        std::env::remove_var("EMAIL_KEY");
        std::env::remove_var("FAIRMAILER_API");
        std::env::remove_var("EMAIL_API");
    }

    let fake_live = ["ce", "live", "abcdefgh123456"].join("_");
    let fake_staging = ["ce", "test", "staging987654"].join("_");
    let fake_env = ["ce", "test", "envoverride"].join("_");
    let fake_flag = ["ce", "test", "flagoverride"].join("_");

    let mut profiles = BTreeMap::new();
    profiles.insert(
        "default".to_owned(),
        ProfileEntry {
            api_key: fake_live.clone(),
            origin: "https://fairmailer.com".to_owned(),
            updated_at: None,
        },
    );
    profiles.insert(
        "staging".to_owned(),
        ProfileEntry {
            api_key: fake_staging.clone(),
            origin: "https://staging.example.com".to_owned(),
            updated_at: None,
        },
    );
    let cfg_path = save_config(&CliConfig {
        version: 1,
        active_profile: "default".to_owned(),
        profiles,
    })
    .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    assert_eq!(load_config().unwrap().active_profile, "default");

    let from_profile =
        resolve_runtime(&parse_args(&[], &OptionSpec::default()).unwrap(), true).unwrap();
    assert_eq!(from_profile.api_key, fake_live);
    assert_eq!(from_profile.origin, DEFAULT_ORIGIN);
    assert_eq!(from_profile.key_source, "profile:default");

    let from_named = resolve_runtime(
        &parse_args(&svec(&["--profile", "staging"]), &OptionSpec::default()).unwrap(),
        true,
    )
    .unwrap();
    assert_eq!(from_named.api_key, fake_staging);
    assert_eq!(from_named.origin, "https://staging.example.com");

    unsafe {
        std::env::set_var("FAIRMAILER_API_KEY", &fake_env);
    }
    let from_env =
        resolve_runtime(&parse_args(&[], &OptionSpec::default()).unwrap(), true).unwrap();
    assert_eq!(from_env.api_key, fake_env);
    assert_eq!(from_env.key_source, "FAIRMAILER_API_KEY");

    let from_flag = resolve_runtime(
        &parse_args(&svec(&["--api-key", &fake_flag]), &OptionSpec::default()).unwrap(),
        true,
    )
    .unwrap();
    assert_eq!(from_flag.api_key, fake_flag);
    assert_eq!(from_flag.key_source, "--api-key");

    // Verify fast-path skips corrupt config.json when both origin & api-key are explicit and needs_config=false.
    fs::write(&cfg_path, "{broken json").unwrap();
    let skipped = resolve_runtime(
        &parse_args(
            &svec(&["--api-key", &fake_flag, "--origin", "http://127.0.0.1:8787"]),
            &OptionSpec::default(),
        )
        .unwrap(),
        false,
    )
    .unwrap();
    assert_eq!(skipped.api_key, fake_flag);
    assert_eq!(skipped.origin, "http://127.0.0.1:8787");

    // Restore valid config to test --local fallback behavior
    let mut default_only = BTreeMap::new();
    default_only.insert(
        "default".to_owned(),
        ProfileEntry {
            api_key: fake_live.clone(),
            origin: "https://fairmailer.com".to_owned(),
            updated_at: None,
        },
    );
    save_config(&CliConfig {
        version: 1,
        active_profile: "default".to_owned(),
        profiles: default_only,
    })
    .unwrap();

    unsafe {
        std::env::remove_var("FAIRMAILER_API_KEY");
    }
    let local_with_profile = resolve_runtime(
        &parse_args(&svec(&["--local"]), &OptionSpec::default()).unwrap(),
        true,
    )
    .unwrap();
    assert_eq!(local_with_profile.origin, LOCAL_ORIGIN);
    assert_eq!(local_with_profile.api_key, fake_live);

    save_config(&CliConfig::default()).unwrap();
    let empty_local = resolve_runtime(
        &parse_args(&svec(&["--local"]), &OptionSpec::default()).unwrap(),
        true,
    )
    .unwrap();
    assert_eq!(empty_local.api_key, LOCAL_DEFAULT_KEY);
    assert_eq!(empty_local.key_source, "--local default");

    unsafe {
        match prev_cfg {
            Some(v) => std::env::set_var("FAIRMAILER_CONFIG_DIR", v),
            None => std::env::remove_var("FAIRMAILER_CONFIG_DIR"),
        }
        match prev_key {
            Some(v) => std::env::set_var("FAIRMAILER_API_KEY", v),
            None => std::env::remove_var("FAIRMAILER_API_KEY"),
        }
        match prev_email_key {
            Some(v) => std::env::set_var("EMAIL_KEY", v),
            None => std::env::remove_var("EMAIL_KEY"),
        }
        match prev_api {
            Some(v) => std::env::set_var("FAIRMAILER_API", v),
            None => std::env::remove_var("FAIRMAILER_API"),
        }
        match prev_email_api {
            Some(v) => std::env::set_var("EMAIL_API", v),
            None => std::env::remove_var("EMAIL_API"),
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mask_key_detect_key_kind_and_normalize_origin_edge_cases() {
    assert_eq!(
        mask_key(&["ce", "live", "1234567890abcdef"].join("_")),
        "ce_live_123...cdef"
    );
    assert_eq!(mask_key("shortkey"), "shor...ey");
    assert_eq!(detect_key_kind(&["ce", "test", "abc"].join("_")), "test");
    assert_eq!(detect_key_kind(&["ce", "live", "abc"].join("_")), "live");
    assert_eq!(
        detect_key_kind(&["ce", "internal", "abc"].join("_")),
        "internal"
    );
    assert_eq!(
        normalize_origin("https://fairmailer.com/").unwrap(),
        "https://fairmailer.com"
    );
    assert!(normalize_origin("fairmailer.com").is_err());
    assert!(normalize_origin("ftp://fairmailer.com").is_err());
}

#[test]
fn mime_helpers_validate_attachments_windows_paths_blocked_exts_and_size_caps() {
    assert_eq!(infer_content_type("invoice.PDF"), "application/pdf");
    assert_eq!(
        infer_content_type("archive.bin"),
        "application/octet-stream"
    );
    assert_eq!(
        split_attachment_spec("C:\\docs\\a.pdf:application/pdf").unwrap(),
        ("C:\\docs\\a.pdf", Some("application/pdf"))
    );
    assert_eq!(
        split_attachment_spec("C:\\docs\\a.pdf").unwrap(),
        ("C:\\docs\\a.pdf", None)
    );

    let dir = temp_dir("fm-cli-rs-att");
    let ok_file = dir.join("receipt.txt");
    fs::write(&ok_file, "hello attachment").unwrap();
    let loaded = load_attachments(&[ok_file.to_string_lossy().into_owned()]).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].filename, "receipt.txt");
    assert_eq!(loaded[0].content_type, "text/plain");
    assert!(!loaded[0].content.is_empty());

    let exe_file = dir.join("payload.exe");
    fs::write(&exe_file, "MZ").unwrap();
    let err_exe = load_attachments(&[exe_file.to_string_lossy().into_owned()])
        .unwrap_err()
        .to_string();
    assert!(err_exe.contains("Blocked attachment extension"));

    let empty_file = dir.join("empty.txt");
    fs::write(&empty_file, "").unwrap();
    let err_empty = load_attachments(&[empty_file.to_string_lossy().into_owned()])
        .unwrap_err()
        .to_string();
    assert!(err_empty.contains("is empty"));

    let too_many: Vec<String> = (0..=MAX_ATTACHMENTS)
        .map(|_| ok_file.to_string_lossy().into_owned())
        .collect();
    let err_many = load_attachments(&too_many).unwrap_err().to_string();
    assert!(err_many.contains("Too many attachments"));

    let huge_file = dir.join("huge.txt");
    fs::write(&huge_file, vec![b'A'; MAX_ATTACHMENT_BYTES + 1]).unwrap();
    let err_huge = load_attachments(&[huge_file.to_string_lossy().into_owned()])
        .unwrap_err()
        .to_string();
    assert!(err_huge.contains("exceeds 1.5 MiB"));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn webhook_signature_and_listener_handle_valid_and_invalid_requests() {
    let secret = "whsec_unit_test";
    let body = json!({ "id": "evt_1", "type": "email.delivered" }).to_string();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let sig = hmac_hex(secret, &format!("evt_1.{now}.{body}"));
    let mut headers = BTreeMap::new();
    headers.insert("webhook-id".to_owned(), "evt_1".to_owned());
    headers.insert("webhook-timestamp".to_owned(), now.to_string());
    headers.insert("webhook-signature".to_owned(), sig.clone());

    let ok = verify_webhook_signature(secret, &headers, body.as_bytes(), now);
    assert!(ok.valid);
    assert_eq!(ok.reason, "ok");

    let expired = verify_webhook_signature(secret, &headers, body.as_bytes(), now + 600);
    assert!(!expired.valid);
    assert_eq!(expired.reason, "timestamp_expired");

    let bad_sig = verify_webhook_signature("wrong_secret", &headers, body.as_bytes(), now);
    assert!(!bad_sig.valid);
    assert_eq!(bad_sig.reason, "signature_mismatch");

    let count = Arc::new(AtomicUsize::new(0));
    let count_cb = Arc::clone(&count);
    let (addr, handle, shutdown) = start_webhook_listener(
        "127.0.0.1",
        0,
        secret.to_owned(),
        Arc::new(move |_| {
            count_cb.fetch_add(1, Ordering::SeqCst);
        }),
    )
    .await
    .unwrap();

    let client = reqwest::Client::new();
    let url = format!("http://{addr}/");
    let res_ok = client
        .post(&url)
        .header("content-type", "application/json")
        .header("webhook-id", "evt_1")
        .header("webhook-timestamp", now.to_string())
        .header("webhook-signature", &sig)
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res_ok.status().as_u16(), 204);

    let res_bad = client
        .post(&url)
        .header("content-type", "application/json")
        .header("webhook-id", "evt_1")
        .header("webhook-timestamp", now.to_string())
        .header("webhook-signature", "0000")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(res_bad.status().as_u16(), 401);
    assert_eq!(count.load(Ordering::SeqCst), 2);

    let _ = shutdown.send(());
    let _ = handle.await;
}

#[test]
fn completion_scripts_support_bash_zsh_and_fish() {
    assert!(
        render_completion("bash")
            .unwrap()
            .contains("_fairmailer_completions")
    );
    assert!(
        render_completion("zsh")
            .unwrap()
            .contains("#compdef fairmailer")
    );
    assert!(
        render_completion("fish")
            .unwrap()
            .contains("complete -c fairmailer")
    );
    assert!(render_completion("powershell").is_err());
}
