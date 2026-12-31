use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::IntoResponse,
    routing::any,
};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;

#[derive(Clone, Debug)]
struct RecordedReq {
    method: String,
    path: String,
    query: String,
    headers: BTreeMap<String, String>,
    body: Option<Value>,
}

#[derive(Clone)]
struct MockState {
    origin: String,
    requests: Arc<Mutex<Vec<RecordedReq>>>,
    retry_attempt: Arc<AtomicUsize>,
    poll_count: Arc<AtomicUsize>,
}

async fn mock_handler(
    State(state): State<MockState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let raw = String::from_utf8_lossy(&body).into_owned();
    let parsed_body: Option<Value> = if raw.is_empty() {
        None
    } else {
        serde_json::from_str(&raw).ok()
    };
    let mut hdrs = BTreeMap::new();
    for (k, v) in &headers {
        if let Ok(val) = v.to_str() {
            hdrs.insert(k.as_str().to_ascii_lowercase(), val.to_owned());
        }
    }
    let path = uri.path().to_owned();
    let query = uri.query().map(|q| format!("?{q}")).unwrap_or_default();

    state.requests.lock().unwrap().push(RecordedReq {
        method: method.to_string(),
        path: path.clone(),
        query: query.clone(),
        headers: hdrs,
        body: parsed_body.clone(),
    });

    if path == "/s3/msg.eml" {
        return (
            StatusCode::OK,
            [("content-type", "message/rfc822")],
            "From: sender@example.com\r\nSubject: Inbound\r\n\r\nHello\r\n",
        )
            .into_response();
    }

    if path == "/v1/tools/dns-check" {
        let domain = uri
            .query()
            .and_then(|q| q.split('&').find_map(|p| p.strip_prefix("domain=")))
            .unwrap_or("fairmailer.com");
        return (
            StatusCode::OK,
            axum::Json(json!({
                "domain": domain,
                "score": 85,
                "grade": "B",
                "provider": "cloudflare",
                "checks": {
                    "mx": { "status": "pass", "note": "MX records found.", "records": ["10 mx.example.com"] },
                    "spf": { "status": "pass", "note": "Valid SPF.", "records": ["v=spf1 ~all"] },
                    "dmarc": { "status": "warn", "note": "p=none", "records": ["v=DMARC1; p=none;"] }
                },
                "recommendations": ["Move to p=quarantine"]
            })),
        )
            .into_response();
    }

    if path == "/v1/status" {
        return (
            StatusCode::OK,
            axum::Json(json!({
                "status": "operational",
                "updated_at": 1_800_000_000i64,
                "delivery_rate_7d": 99.8,
                "delivered_7d": 1000,
                "bounced_7d": 2,
                "complained_7d": 0
            })),
        )
            .into_response();
    }

    if path == "/v1/domain-setup/ds_testtok" {
        let verified = method == Method::POST;
        let stage = if verified {
            "verified"
        } else {
            "needs_ownership_txt"
        };
        let pending = if verified {
            json!([])
        } else {
            json!([{ "type": "TXT", "relative_name": "_ce", "value": "tok", "purpose": "Prove ownership" }])
        };
        return (
            StatusCode::OK,
            axum::Json(json!({
                "domain": "example.com",
                "status": "pending",
                "stage": stage,
                "verified": verified,
                "dns_provider": { "id": "cloudflare", "name": "Cloudflare" },
                "pending_records": pending,
                "next_step": "Next step info"
            })),
        )
            .into_response();
    }

    if (path == "/v1/emails" || path == "/v1/emails/test") && method == Method::POST {
        let b = parsed_body.unwrap_or_else(|| json!({}));
        if b["subject"] == "RetryMe" && state.retry_attempt.fetch_add(1, Ordering::SeqCst) == 0 {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [("x-request-id", "req_503")],
                axum::Json(
                    json!({ "error": { "code": "service_unavailable", "message": "Try again" } }),
                ),
            )
                .into_response();
        }
        if b["subject"] == "Conflict" {
            return (
                StatusCode::CONFLICT,
                [("x-request-id", "req_409")],
                axum::Json(json!({
                    "error": { "code": "idempotency_conflict", "message": "Payload differs", "request_id": "req_409" }
                })),
            )
                .into_response();
        }
        return (
            StatusCode::ACCEPTED,
            axum::Json(json!({ "id": "em_123", "status": "queued" })),
        )
            .into_response();
    }

    if path == "/v1/emails/batch" && method == Method::POST {
        let items = parsed_body
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        let data: Vec<Value> = (0..items.len())
            .map(|i| json!({ "id": format!("em_b{}", i + 1), "status": "queued" }))
            .collect();
        return (StatusCode::ACCEPTED, axum::Json(json!({ "data": data }))).into_response();
    }

    if path == "/v1/emails" && method == Method::GET {
        let has_after = uri.query().is_some_and(|q| q.contains("after="));
        if !has_after {
            return (
                StatusCode::OK,
                axum::Json(json!({
                    "data": [{ "id": "em_1", "status": "delivered", "to": "a@x.com", "subject": "One", "created": 1_800_000_000i64 }],
                    "after": "cur_2"
                })),
            )
                .into_response();
        }
        return (
            StatusCode::OK,
            axum::Json(json!({
                "data": [{ "id": "em_2", "status": "delivered", "to": "b@x.com", "subject": "Two", "created": 1_800_000_001i64 }],
                "after": null
            })),
        )
            .into_response();
    }

    if path == "/v1/emails/em_123" && method == Method::GET {
        let n = state.poll_count.fetch_add(1, Ordering::SeqCst) + 1;
        let status = if n >= 2 { "delivered" } else { "queued" };
        return (
            StatusCode::OK,
            axum::Json(json!({
                "id": "em_123",
                "status": status,
                "mode": "mock",
                "from": "a@example.com",
                "to": "b@example.com",
                "subject": "Hi",
                "created": 1_800_000_000i64
            })),
        )
            .into_response();
    }

    if path == "/v1/emails/em_123/events" {
        return (
            StatusCode::OK,
            axum::Json(json!({
                "data": [
                    { "id": "ev_1", "status": "queued", "reason": "", "created": 1_800_000_000i64 },
                    { "id": "ev_2", "status": "delivered", "reason": "", "created": 1_800_000_001i64 }
                ]
            })),
        )
            .into_response();
    }

    if path == "/v1/inbox/in_1" {
        return (
            StatusCode::OK,
            axum::Json(json!({
                "id": "in_1",
                "from": "sender@example.com",
                "to": ["replies@example.com"],
                "subject": "Inbound",
                "received_at": 1_800_000_000i64,
                "expires": 1_800_086_400i64,
                "download_url": format!("{}/s3/msg.eml", state.origin)
            })),
        )
            .into_response();
    }

    if path == "/v1/usage" {
        return (
            StatusCode::OK,
            axum::Json(json!({
                "plan": "Starter",
                "limit": 10000,
                "consumed": 50,
                "reserved": 0,
                "remaining": 9950,
                "end": 1_802_592_000i64,
                "key_kind": "live",
                "key_scope": "manage",
                "key_app": "api"
            })),
        )
            .into_response();
    }

    if path == "/v1/webhooks" && method == Method::POST {
        let hook_url = parsed_body
            .as_ref()
            .and_then(|v| v["url"].as_str())
            .unwrap_or("https://app.example.com/hook");
        return (
            StatusCode::OK,
            axum::Json(json!({
                "id": "wh_1",
                "url": hook_url,
                "active": true,
                "confirmed": false,
                "secret": "whsec_secret_once"
            })),
        )
            .into_response();
    }

    if path.starts_with("/v1/templates") {
        let payload = if path == "/v1/templates" && method == Method::GET {
            json!({ "data": [{ "id": "welcome", "name": "Welcome", "subject": "Hi {{name}}", "variables": ["name"], "updated": 1_800_000_000i64 }] })
        } else {
            json!({ "id": "welcome", "name": "Welcome", "subject": "Hi {{name}}", "variables": ["name"], "deleted": true, "updated": 1_800_000_000i64 })
        };
        return (StatusCode::OK, axum::Json(payload)).into_response();
    }

    if path.starts_with("/v1/domains") {
        let payload = if path == "/v1/domains" && method == Method::GET {
            json!({ "data": [{ "id": "example.com", "status": "verified", "verified": true, "checked": 1_800_000_000i64 }] })
        } else {
            json!({ "id": "example.com", "status": "verified", "verified": true, "enabled": true, "deleted": true, "records": [] })
        };
        return (StatusCode::OK, axum::Json(payload)).into_response();
    }

    (
        StatusCode::OK,
        axum::Json(
            json!({ "ok": true, "data": [], "removed": true, "recipient": "x+tag@example.com" }),
        ),
    )
        .into_response()
}

struct ProcOut {
    status: i32,
    stdout: String,
    stderr: String,
}

fn run_cli(args: &[&str], cfg_dir: &Path, stdin_input: Option<&str>) -> ProcOut {
    let bin = env!("CARGO_BIN_EXE_fairmailer");
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env("FAIRMAILER_CONFIG_DIR", cfg_dir)
        .env("NO_COLOR", "1")
        .stdin(if stdin_input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn fairmailer binary");
    if let Some(input) = stdin_input
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin.write_all(input.as_bytes()).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    ProcOut {
        status: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn fairmailer_cli_exercises_all_endpoints_retries_profiles_and_safety() {
    let requests = Arc::new(Mutex::new(Vec::<RecordedReq>::new()));
    let requests_srv = Arc::clone(&requests);
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

    let server_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let origin = format!("http://{addr}");
            ready_tx.send(origin.clone()).unwrap();

            let state = MockState {
                origin,
                requests: requests_srv,
                retry_attempt: Arc::new(AtomicUsize::new(0)),
                poll_count: Arc::new(AtomicUsize::new(0)),
            };
            let app = Router::new().fallback(any(mock_handler)).with_state(state);
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = stop_rx.await;
                })
                .await;
        });
    });
    let origin = ready_rx.recv().unwrap();

    let work_dir = temp_dir("fm-cli-rs-int");
    let cfg_dir = work_dir.join("cfg");

    // 1. Help & version
    let v_out = run_cli(&["--version"], &cfg_dir, None);
    assert_eq!(v_out.status, 0);
    assert!(v_out.stdout.starts_with("fairmailer "));

    let h_out = run_cli(&["--help"], &cfg_dir, None);
    assert!(
        h_out
            .stdout
            .contains("Official FairMailer transactional email CLI")
    );

    let e_help = run_cli(&["emails", "--help"], &cfg_dir, None);
    assert!(e_help.stdout.contains("Subcommands:"));

    let es_help = run_cli(&["help", "emails", "send"], &cfg_dir, None);
    assert!(es_help.stdout.contains("fairmailer emails send"));

    // 2. Public no-auth commands work without stored key
    let dns_out = run_cli(
        &[
            "dns",
            "check",
            "fairmailer.com",
            "--origin",
            &origin,
            "--json",
        ],
        &cfg_dir,
        None,
    );
    assert_eq!(dns_out.status, 0, "stderr: {}", dns_out.stderr);
    let dns_json: Value = serde_json::from_str(&dns_out.stdout).unwrap();
    assert_eq!(dns_json["grade"], "B");
    assert!(
        !requests
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .headers
            .contains_key("authorization")
    );

    let status_out = run_cli(&["status", "--origin", &origin, "--json"], &cfg_dir, None);
    assert_eq!(status_out.status, 0, "stderr: {}", status_out.stderr);
    let status_json: Value = serde_json::from_str(&status_out.stdout).unwrap();
    assert_eq!(status_json["status"], "operational");

    let setup_out = run_cli(
        &[
            "domains",
            "setup",
            "ds_testtok",
            "--origin",
            &origin,
            "--verify",
            "--json",
        ],
        &cfg_dir,
        None,
    );
    assert_eq!(setup_out.status, 0, "stderr: {}", setup_out.stderr);
    let setup_json: Value = serde_json::from_str(&setup_out.stdout).unwrap();
    assert_eq!(setup_json["verified"], true);

    // 3. Auth login via stdin & whoami
    let fake_login_key = ["ce", "live", "abcdefgh123456"].join("_");
    let login_res = run_cli(
        &[
            "auth",
            "login",
            "--api-key-stdin",
            "--origin",
            &origin,
            "--verify",
            "--json",
        ],
        &cfg_dir,
        Some(&format!("{fake_login_key}\n")),
    );
    assert_eq!(login_res.status, 0, "stderr: {}", login_res.stderr);
    let login_json: Value = serde_json::from_str(&login_res.stdout).unwrap();
    assert_eq!(login_json["key_prefix"], "ce_live_abc...3456");
    assert_eq!(login_json["usage"]["plan"], "Starter");

    let whoami_res = run_cli(&["whoami", "--json"], &cfg_dir, None);
    assert_eq!(whoami_res.status, 0, "stderr: {}", whoami_res.stderr);
    let whoami_json: Value = serde_json::from_str(&whoami_res.stdout).unwrap();
    assert_eq!(whoami_json["remaining"], 9950);

    // 4. Send with retry on 503 preserves Idempotency-Key + attachments + tags + cc
    let att_path = work_dir.join("note.txt");
    fs::write(&att_path, "receipt bytes").unwrap();
    let att_str = att_path.to_string_lossy().into_owned();
    let retry_send = run_cli(
        &[
            "send",
            "--from",
            "a@example.com",
            "--to",
            "b@example.com",
            "--cc",
            "c1@example.com,c2@example.com",
            "--subject",
            "RetryMe",
            "--text",
            "Hello",
            "--tag",
            "type=receipt",
            "--attach",
            &att_str,
            "--idempotency-key",
            "idem-retry-1",
            "--json",
        ],
        &cfg_dir,
        None,
    );
    assert_eq!(retry_send.status, 0, "stderr: {}", retry_send.stderr);
    {
        let log = requests.lock().unwrap();
        let retry_posts: Vec<&RecordedReq> = log
            .iter()
            .filter(|r| {
                r.method == "POST"
                    && r.path == "/v1/emails"
                    && r.body.as_ref().and_then(|b| b["subject"].as_str()) == Some("RetryMe")
            })
            .collect();
        assert_eq!(retry_posts.len(), 2);
        assert_eq!(
            retry_posts[0]
                .headers
                .get("idempotency-key")
                .map(String::as_str),
            Some("idem-retry-1")
        );
        assert_eq!(
            retry_posts[1]
                .headers
                .get("idempotency-key")
                .map(String::as_str),
            Some("idem-retry-1")
        );
        let b1 = retry_posts[1].body.as_ref().unwrap();
        assert_eq!(b1["cc"], json!(["c1@example.com", "c2@example.com"]));
        assert_eq!(b1["tags"], json!({ "type": "receipt" }));
        assert_eq!(b1["attachments"][0]["content_type"], "text/plain");
    }

    // 5. Send with --wait polls until delivered
    let wait_send = run_cli(
        &[
            "emails",
            "send",
            "--from",
            "a@example.com",
            "--to",
            "b@example.com",
            "--template",
            "welcome",
            "--var",
            "name=Ada",
            "--wait",
            "--json",
        ],
        &cfg_dir,
        None,
    );
    assert_eq!(wait_send.status, 0, "stderr: {}", wait_send.stderr);
    let wait_json: Value = serde_json::from_str(&wait_send.stdout).unwrap();
    assert_eq!(wait_json["email"]["status"], "delivered");

    // 6. --dry-run hits nothing; --test hits /v1/emails/test
    let dry_res = run_cli(
        &[
            "send",
            "--from",
            "a@example.com",
            "--to",
            "b@example.com",
            "--subject",
            "Dry",
            "--text",
            "X",
            "--dry-run",
            "--json",
        ],
        &cfg_dir,
        None,
    );
    assert_eq!(dry_res.status, 0);
    let dry_json: Value = serde_json::from_str(&dry_res.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert!(
        !requests
            .lock()
            .unwrap()
            .iter()
            .any(|r| { r.body.as_ref().and_then(|b| b["subject"].as_str()) == Some("Dry") })
    );

    let test_res = run_cli(
        &[
            "send",
            "--from",
            "a@example.com",
            "--to",
            "b@example.com",
            "--subject",
            "Sim",
            "--text",
            "X",
            "--test",
            "--quiet",
        ],
        &cfg_dir,
        None,
    );
    assert_eq!(test_res.status, 0);
    assert_eq!(test_res.stdout.trim(), "em_123");
    assert_eq!(
        requests.lock().unwrap().last().unwrap().path,
        "/v1/emails/test"
    );

    // 7. 409 conflict does NOT retry and writes structured JSON error to stderr
    let conflict_res = run_cli(
        &[
            "send",
            "--from",
            "a@example.com",
            "--to",
            "b@example.com",
            "--subject",
            "Conflict",
            "--text",
            "X",
            "--json",
        ],
        &cfg_dir,
        None,
    );
    assert_eq!(conflict_res.status, 1);
    let err_json: Value = serde_json::from_str(&conflict_res.stderr).unwrap();
    assert_eq!(err_json["error"]["code"], "idempotency_conflict");
    assert_eq!(err_json["error"]["request_id"], "req_409");

    // 8. Batch send via stdin and emails list --all pagination
    let batch_input = json!([
        { "from": "a@example.com", "to": "u1@example.com", "subject": "A", "text": "A" },
        { "from": "a@example.com", "to": "u2@example.com", "subject": "B", "text": "B" }
    ])
    .to_string();
    let batch_res = run_cli(
        &[
            "emails",
            "send-batch",
            "-",
            "--idempotency-key",
            "b1",
            "--json",
        ],
        &cfg_dir,
        Some(&batch_input),
    );
    assert_eq!(batch_res.status, 0, "stderr: {}", batch_res.stderr);
    let batch_json: Value = serde_json::from_str(&batch_res.stdout).unwrap();
    assert_eq!(batch_json["data"].as_array().unwrap().len(), 2);

    let list_all = run_cli(&["emails", "list", "--all", "--json"], &cfg_dir, None);
    assert_eq!(list_all.status, 0, "stderr: {}", list_all.stderr);
    let list_json: Value = serde_json::from_str(&list_all.stdout).unwrap();
    assert_eq!(list_json["data"].as_array().unwrap().len(), 2);
    assert!(requests.lock().unwrap().iter().any(|r| {
        r.method == "GET" && r.path == "/v1/emails" && r.query.contains("after=cur_2")
    }));

    // 9. Templates, Domains, Receiving, Inbox download, Webhooks, Suppressions
    assert_eq!(
        run_cli(
            &[
                "templates",
                "create",
                "--name",
                "Welcome",
                "--subject",
                "Hi {{name}}",
                "--text",
                "Hi {{name}}",
                "--json"
            ],
            &cfg_dir,
            None
        )
        .status,
        0
    );
    assert_eq!(
        run_cli(
            &[
                "templates",
                "update",
                "welcome",
                "--subject",
                "Hello {{name}}",
                "--json"
            ],
            &cfg_dir,
            None
        )
        .status,
        0
    );
    assert_eq!(
        run_cli(&["templates", "delete", "welcome"], &cfg_dir, None).status,
        1
    );
    assert_eq!(
        run_cli(
            &["templates", "delete", "welcome", "--yes", "--json"],
            &cfg_dir,
            None
        )
        .status,
        0
    );

    assert_eq!(
        run_cli(
            &[
                "domains",
                "add",
                "example.com",
                "--migration",
                "resend",
                "--json"
            ],
            &cfg_dir,
            None
        )
        .status,
        0
    );
    assert_eq!(
        run_cli(
            &["domains", "verify", "example.com", "--json"],
            &cfg_dir,
            None
        )
        .status,
        0
    );
    assert_eq!(
        run_cli(
            &["domains", "receiving", "example.com", "--enable", "--json"],
            &cfg_dir,
            None
        )
        .status,
        0
    );
    assert_eq!(
        run_cli(
            &["domains", "delete", "example.com", "--yes", "--json"],
            &cfg_dir,
            None
        )
        .status,
        0
    );

    let eml_out = work_dir.join("msg.eml");
    let eml_str = eml_out.to_string_lossy().into_owned();
    let inbox_res = run_cli(
        &["inbox", "get", "in_1", "--download", &eml_str, "--json"],
        &cfg_dir,
        None,
    );
    assert_eq!(inbox_res.status, 0, "stderr: {}", inbox_res.stderr);
    assert!(
        fs::read_to_string(&eml_out)
            .unwrap()
            .contains("Subject: Inbound")
    );
    {
        let log = requests.lock().unwrap();
        let s3_req = log.iter().find(|r| r.path == "/s3/msg.eml").unwrap();
        assert!(!s3_req.headers.contains_key("authorization"));
    }

    let wh_create = run_cli(
        &[
            "webhooks",
            "create",
            "https://app.example.com/hook",
            "--json",
        ],
        &cfg_dir,
        None,
    );
    assert_eq!(wh_create.status, 0, "stderr: {}", wh_create.stderr);
    let wh_json: Value = serde_json::from_str(&wh_create.stdout).unwrap();
    assert_eq!(wh_json["secret"], "whsec_secret_once");
    assert_eq!(
        run_cli(&["webhooks", "confirm", "wh_1", "--json"], &cfg_dir, None).status,
        0
    );
    assert_eq!(
        run_cli(
            &[
                "webhooks",
                "update",
                "wh_1",
                "https://app.example.com/v2",
                "--json"
            ],
            &cfg_dir,
            None
        )
        .status,
        0
    );
    assert_eq!(
        run_cli(
            &["webhooks", "deliveries", "wh_1", "--json"],
            &cfg_dir,
            None
        )
        .status,
        0
    );
    assert_eq!(
        run_cli(
            &["webhooks", "replay", "wh_1", "dl_1", "--json"],
            &cfg_dir,
            None
        )
        .status,
        0
    );
    assert_eq!(
        run_cli(
            &["webhooks", "delete", "wh_1", "--yes", "--json"],
            &cfg_dir,
            None
        )
        .status,
        0
    );

    // 10. Local webhook verify command
    let wh_body = json!({ "id": "evt_cli", "type": "email.delivered" }).to_string();
    let wh_ts = "1800000000";
    let mut mac = Hmac::<Sha256>::new_from_slice(b"sec").unwrap();
    mac.update(format!("evt_cli.{wh_ts}.{wh_body}").as_bytes());
    let wh_sig = hex::encode(mac.finalize().into_bytes());

    let verify_ok = run_cli(
        &[
            "webhooks",
            "verify",
            "--secret",
            "sec",
            "--id",
            "evt_cli",
            "--timestamp",
            wh_ts,
            "--signature",
            &wh_sig,
            "--now",
            wh_ts,
            "--body",
            &wh_body,
            "--json",
        ],
        &cfg_dir,
        None,
    );
    assert_eq!(verify_ok.status, 0, "stderr: {}", verify_ok.stderr);
    let verify_json: Value = serde_json::from_str(&verify_ok.stdout).unwrap();
    assert_eq!(verify_json["valid"], true);

    let verify_bad = run_cli(
        &[
            "webhooks",
            "verify",
            "--secret",
            "wrong",
            "--id",
            "evt_cli",
            "--timestamp",
            wh_ts,
            "--signature",
            &wh_sig,
            "--now",
            wh_ts,
            "--body",
            &wh_body,
        ],
        &cfg_dir,
        None,
    );
    assert_eq!(verify_bad.status, 1);

    // 11. Suppressions percent-encoding & logout
    assert_eq!(
        run_cli(
            &["suppressions", "add", "x+tag@example.com", "--json"],
            &cfg_dir,
            None
        )
        .status,
        0
    );
    assert_eq!(
        run_cli(
            &[
                "suppressions",
                "remove",
                "x+tag@example.com",
                "--yes",
                "--json"
            ],
            &cfg_dir,
            None
        )
        .status,
        0
    );
    assert!(
        requests.lock().unwrap().iter().any(|r| {
            r.method == "DELETE" && r.path == "/v1/suppressions/x%2Btag%40example.com"
        })
    );

    assert_eq!(
        run_cli(&["auth", "logout", "--all", "--json"], &cfg_dir, None).status,
        0
    );

    let _ = stop_tx.send(());
    let _ = server_thread.join();
    let _ = fs::remove_dir_all(&work_dir);
}
