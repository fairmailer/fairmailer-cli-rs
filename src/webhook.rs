use anyhow::Result;
use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::IntoResponse,
    routing::any,
};
use hmac::{Hmac, Mac};
use serde::Serialize;
use serde_json::Value;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

#[derive(Debug, Clone, Serialize)]
pub struct VerificationResult {
    pub valid: bool,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<i64>,
}

pub fn verify_webhook_signature(
    secret: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
    now_seconds: i64,
) -> VerificationResult {
    if secret.is_empty() {
        return VerificationResult {
            valid: false,
            reason: "missing_secret".into(),
            id: None,
            timestamp: None,
        };
    }
    let get = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    };
    let id = get("webhook-id");
    let ts_raw = get("webhook-timestamp");
    let sig_hex = get("webhook-signature");

    if id.is_empty() {
        return VerificationResult {
            valid: false,
            reason: "missing_webhook_id".into(),
            id: None,
            timestamp: None,
        };
    }
    let Ok(ts) = ts_raw.parse::<i64>() else {
        return VerificationResult {
            valid: false,
            reason: "invalid_timestamp".into(),
            id: None,
            timestamp: None,
        };
    };
    if !ts_raw.bytes().all(|b| b.is_ascii_digit()) {
        return VerificationResult {
            valid: false,
            reason: "invalid_timestamp".into(),
            id: None,
            timestamp: None,
        };
    }
    if (now_seconds - ts).abs() > 300 {
        return VerificationResult {
            valid: false,
            reason: "timestamp_expired".into(),
            id: None,
            timestamp: None,
        };
    }
    let Ok(given) = hex::decode(sig_hex) else {
        return VerificationResult {
            valid: false,
            reason: "signature_mismatch".into(),
            id: None,
            timestamp: None,
        };
    };

    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key");
    mac.update(format!("{id}.{ts_raw}.").as_bytes());
    mac.update(body);
    if mac.verify_slice(&given).is_err() {
        return VerificationResult {
            valid: false,
            reason: "signature_mismatch".into(),
            id: None,
            timestamp: None,
        };
    }

    VerificationResult {
        valid: true,
        reason: "ok".into(),
        id: Some(id.to_owned()),
        timestamp: Some(ts),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WebhookEventRecord {
    pub method: String,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub raw_body: String,
    pub parsed: Option<Value>,
    pub verification: Option<VerificationResult>,
}

type EventCallback = Arc<dyn Fn(WebhookEventRecord) + Send + Sync>;

#[derive(Clone)]
struct ListenerState {
    secret: String,
    on_event: EventCallback,
}

async fn handle_webhook_request(
    State(state): State<ListenerState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if method != Method::POST {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [("allow", "POST")],
            "Method Not Allowed\n",
        )
            .into_response();
    }
    if body.len() > 2 * 1024 * 1024 {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let mut hdr_map = BTreeMap::new();
    for (k, v) in &headers {
        if let Ok(val) = v.to_str() {
            hdr_map.insert(k.as_str().to_ascii_lowercase(), val.to_owned());
        }
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let verification = if state.secret.is_empty() {
        None
    } else {
        Some(verify_webhook_signature(
            &state.secret,
            &hdr_map,
            &body,
            now,
        ))
    };
    let raw_body = String::from_utf8_lossy(&body).into_owned();
    let parsed: Option<Value> = serde_json::from_slice(&body).ok();

    if let Some(ref v) = verification
        && !v.valid
    {
        (state.on_event)(WebhookEventRecord {
            method: method.to_string(),
            url: uri.to_string(),
            headers: hdr_map,
            raw_body,
            parsed: None,
            verification: Some(v.clone()),
        });
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(serde_json::json!({ "ok": false, "reason": v.reason })),
        )
            .into_response();
    }

    (state.on_event)(WebhookEventRecord {
        method: method.to_string(),
        url: uri.to_string(),
        headers: hdr_map,
        raw_body,
        parsed,
        verification,
    });
    StatusCode::NO_CONTENT.into_response()
}

pub async fn start_webhook_listener(
    host: &str,
    port: u16,
    secret: String,
    on_event: EventCallback,
) -> Result<(
    SocketAddr,
    tokio::task::JoinHandle<()>,
    tokio::sync::oneshot::Sender<()>,
)> {
    let addr: SocketAddr = format!("{host}:{port}").parse()?;
    let listener = TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    let app = Router::new()
        .fallback(any(handle_webhook_request))
        .with_state(ListenerState { secret, on_event });
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });
    Ok((bound, handle, tx))
}
