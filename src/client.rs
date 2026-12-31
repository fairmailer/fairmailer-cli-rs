use reqwest::Method;
use reqwest::header::{
    AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, USER_AGENT,
};
use serde_json::Value;
use std::fmt;
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: u16,
    pub code: String,
    pub message: String,
    pub request_id: Option<String>,
    pub retry_after: Option<u64>,
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ApiError {}

pub struct FairMailerClient {
    http: reqwest::Client,
    origin: String,
    api_key: String,
    user_agent: String,
}

pub fn encode_uri_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

impl FairMailerClient {
    pub fn new(
        origin: &str,
        api_key: &str,
        timeout_ms: u64,
        version: &str,
    ) -> Result<Self, anyhow::Error> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(timeout_ms))
            .build()?;
        Ok(Self {
            http,
            origin: origin.trim_end_matches('/').to_owned(),
            api_key: api_key.to_owned(),
            user_agent: format!("fairmailer-cli-rs/{version}"),
        })
    }

    pub fn new_idempotency_key(&self) -> String {
        Uuid::new_v4().to_string()
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        query: &[(&str, &str)],
        idempotency_key: Option<&str>,
        require_auth: bool,
    ) -> Result<Value, anyhow::Error> {
        if require_auth && self.api_key.is_empty() {
            return Err(ApiError {
                status: 401,
                code: "missing_api_key".into(),
                message: "Missing API key. Run `fairmailer auth login` or set FAIRMAILER_API_KEY (use --local for local simulator).".into(),
                request_id: None,
                retry_after: None,
            }
            .into());
        }

        let mut url = format!("{}/v1/{}", self.origin, path.trim_start_matches('/'));
        let filtered: Vec<(&str, &str)> = query
            .iter()
            .copied()
            .filter(|(_, v)| !v.is_empty())
            .collect();
        if !filtered.is_empty() {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in filtered {
                ser.append_pair(k, v);
            }
            url.push('?');
            url.push_str(&ser.finish());
        }

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(USER_AGENT, HeaderValue::from_str(&self.user_agent)?);
        if require_auth {
            headers.insert(
                AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {}", self.api_key))?,
            );
        }
        if let Some(idem) = idempotency_key
            && !idem.is_empty()
        {
            headers.insert(
                HeaderName::from_static("idempotency-key"),
                HeaderValue::from_str(idem)?,
            );
        }

        self.send_with_retry(method, &url, headers, body).await
    }

    pub async fn request_absolute(
        &self,
        method: Method,
        url: &str,
    ) -> Result<Value, anyhow::Error> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(USER_AGENT, HeaderValue::from_str(&self.user_agent)?);
        self.send_with_retry(method, url, headers, None).await
    }

    pub async fn download_bytes(&self, url: &str) -> Result<Vec<u8>, anyhow::Error> {
        // Presigned S3 URLs may redirect; never forward FairMailer auth headers.
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()?;
        let res = client.get(url).send().await?;
        let status = res.status().as_u16();
        if !res.status().is_success() {
            return Err(ApiError {
                status,
                code: "download_failed".into(),
                message: format!("Failed to download attachment/message (HTTP {status})."),
                request_id: None,
                retry_after: None,
            }
            .into());
        }
        Ok(res.bytes().await?.to_vec())
    }

    async fn send_with_retry(
        &self,
        method: Method,
        url: &str,
        headers: HeaderMap,
        body: Option<&Value>,
    ) -> Result<Value, anyhow::Error> {
        let raw_body = body.map(serde_json::to_string).transpose()?;

        for attempt in 0..3u32 {
            let mut req = self
                .http
                .request(method.clone(), url)
                .headers(headers.clone());
            if let Some(ref b) = raw_body {
                req = req.body(b.clone());
            }
            match req.send().await {
                Ok(res) => {
                    let status = res.status().as_u16();
                    let retry_after = res
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok());
                    let req_id_hdr = res
                        .headers()
                        .get("x-request-id")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let text = res.text().await.unwrap_or_default();
                    let data: Value = if text.trim().is_empty() {
                        serde_json::json!({})
                    } else {
                        serde_json::from_str(&text).unwrap_or_else(|_| {
                            serde_json::json!({ "error": { "message": text.chars().take(200).collect::<String>() } })
                        })
                    };
                    if (200..300).contains(&status) {
                        return Ok(data);
                    }
                    let err_obj = &data["error"];
                    let api_err = ApiError {
                        status,
                        code: err_obj["code"].as_str().unwrap_or("api_error").to_owned(),
                        message: err_obj["message"]
                            .as_str()
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("API request failed (HTTP {status})")),
                        request_id: err_obj["request_id"]
                            .as_str()
                            .map(str::to_owned)
                            .or(req_id_hdr),
                        retry_after,
                    };
                    let retryable =
                        status >= 500 || (status == 429 && retry_after.is_some_and(|s| s <= 5));
                    if attempt == 2 || !retryable {
                        return Err(api_err.into());
                    }
                    let wait_ms = retry_after
                        .map(|s| s * 1000)
                        .unwrap_or_else(|| 200 * 2u64.pow(attempt));
                    tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                }
                Err(err) => {
                    if attempt == 2 {
                        return Err(err.into());
                    }
                    tokio::time::sleep(Duration::from_millis(200 * 2u64.pow(attempt))).await;
                }
            }
        }
        unreachable!("retry loop always returns")
    }
}
