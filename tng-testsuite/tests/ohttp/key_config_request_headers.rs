use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
    response::{IntoResponse as _, Response},
    Router,
};
use reqwest::Client;
use serial_test::serial;
use tng_testsuite::{
    run_test,
    task::{app::AppType, tng::TngInstance, NodeType, Task},
};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

/// One request observed by the gateway, recorded before authentication so
/// rejected control-plane attempts are visible to the test as well.
#[derive(Debug, Clone)]
struct ObservedRequest {
    api: String,
    token: Option<String>,
    allowed: bool,
}

impl ObservedRequest {
    fn format(&self) -> String {
        format!(
            "{}|{}|{}",
            self.api,
            self.token.as_deref().unwrap_or("-"),
            self.allowed
        )
    }
}

#[derive(Clone)]
struct GatewayShared {
    accepted_token: Arc<Mutex<String>>,
    observed: Arc<Mutex<Vec<ObservedRequest>>>,
}

impl GatewayShared {
    fn new(accepted_token: &str) -> Self {
        Self {
            accepted_token: Arc::new(Mutex::new(accepted_token.to_string())),
            observed: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn observed(&self) -> Vec<ObservedRequest> {
        self.observed.lock().expect("observed lock").clone()
    }
}

/// Minimal HTTP gateway placed between the OHTTP ingress and egress. Every
/// request, including the control-plane `/tng/key-config`, must carry the
/// currently accepted `X-Access-Token`; otherwise it gets 401. Valid requests
/// are forwarded to the egress.
///
/// Two test-only control paths on the same listener let the client script
/// change the accepted token and inspect what the gateway saw:
///   POST /__gateway/accept   body: new accepted token
///   GET  /__gateway/observed lines: `<api>|<token>|<allowed>`
struct AuthGatewayTask {
    listen_port: u16,
    upstream_host: &'static str,
    upstream_port: u16,
    shared: GatewayShared,
}

#[async_trait]
impl Task for AuthGatewayTask {
    fn name(&self) -> String {
        "auth_gateway".to_string()
    }

    fn node_type(&self) -> NodeType {
        NodeType::Middleware
    }

    #[allow(clippy::disallowed_methods)]
    async fn launch(&self, token: CancellationToken) -> Result<JoinHandle<Result<()>>> {
        let addr = SocketAddr::from(([0, 0, 0, 0], self.listen_port));
        let listener = TcpListener::bind(addr).await?;
        let upstream = format!("{}:{}", self.upstream_host, self.upstream_port);
        let shared = self.shared.clone();
        let client = Client::builder()
            .tcp_keepalive(Some(Duration::from_secs(60)))
            .pool_max_idle_per_host(16)
            .build()?;

        let parent_span = tracing::Span::current();
        let app = Router::new().fallback(move |request: Request<Body>| {
            let shared = shared.clone();
            let client = client.clone();
            let upstream = upstream.clone();
            async move { handle_gateway_request(request, shared, client, upstream).await }
        });
        let enter_span_layer = {
            let span = parent_span.clone();
            axum::middleware::from_fn(
                move |request: Request<Body>, next: axum::middleware::Next| {
                    let span = span.clone();
                    async move { next.run(request).await }.instrument(span)
                },
            )
        };
        let app = app.layer(enter_span_layer);
        let server = axum::serve(listener, app);

        Ok(tokio::task::spawn(
            async move {
                tokio::select! {
                    _ = token.cancelled() => {}
                    result = server => result?,
                }
                Ok(())
            }
            .instrument(parent_span),
        ))
    }
}

async fn handle_gateway_request(
    request: Request<Body>,
    shared: GatewayShared,
    client: Client,
    upstream: String,
) -> Response<Body> {
    let path = request.uri().path();
    if path == "/__gateway/accept" && request.method() == Method::POST {
        let body = axum::body::to_bytes(request.into_body(), 1024)
            .await
            .unwrap_or_default();
        *shared.accepted_token.lock().expect("accepted token lock") =
            String::from_utf8_lossy(&body).trim().to_string();
        return (StatusCode::OK, "ok").into_response();
    }
    if path == "/__gateway/observed" {
        let lines = shared
            .observed
            .lock()
            .expect("observed lock")
            .iter()
            .map(ObservedRequest::format)
            .collect::<Vec<_>>()
            .join("\n");
        return (StatusCode::OK, lines).into_response();
    }

    let api = request
        .headers()
        .get("x-tng-ohttp-api")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("-")
        .to_string();
    let request_token = request
        .headers()
        .get("x-access-token")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let allowed = {
        let accepted = shared.accepted_token.lock().expect("accepted token lock");
        request_token.as_deref() == Some(accepted.as_str())
    };
    shared
        .observed
        .lock()
        .expect("observed lock")
        .push(ObservedRequest {
            api,
            token: request_token,
            allowed,
        });

    if !allowed {
        return (StatusCode::UNAUTHORIZED, "invalid X-Access-Token").into_response();
    }

    let path_and_query = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let upstream_url = format!("http://{upstream}{path_and_query}");
    let upstream_uri = match upstream_url.parse() {
        Ok(uri) => uri,
        Err(error) => {
            tracing::error!(?error, %upstream_url, "invalid gateway upstream URL");
            return (StatusCode::BAD_GATEWAY, "Bad Gateway").into_response();
        }
    };

    let mut upstream_request = reqwest::Request::new(request.method().clone(), upstream_uri);
    *upstream_request.headers_mut() = request.headers().clone();
    *upstream_request.body_mut() = Some(reqwest::Body::wrap_stream(
        request.into_body().into_data_stream(),
    ));

    let upstream_response = match client.execute(upstream_request).await {
        Ok(response) => response,
        Err(error) => {
            tracing::warn!(?error, "gateway failed to reach egress");
            return (StatusCode::BAD_GATEWAY, "Bad Gateway").into_response();
        }
    };

    let mut response_builder = Response::builder().status(upstream_response.status());
    *response_builder
        .headers_mut()
        .expect("response builder has headers") = upstream_response.headers().clone();
    response_builder
        .body(Body::from_stream(upstream_response.bytes_stream()))
        .unwrap_or_else(|error| {
            tracing::debug!(?error, "failed to build gateway response");
            (StatusCode::INTERNAL_SERVER_ERROR, "Response build failed").into_response()
        })
}

/// With `header_passthrough.request_headers: ["x-access-token"]`, a gateway
/// that demands the header on every request (including `/tng/key-config`)
/// lets the flow complete. Because the gateway rejects the key-config request
/// without the header, reaching the backend proves both the control-plane and
/// tunnel requests carried it.
#[serial]
#[tokio::test(flavor = "multi_thread", worker_threads = 10)]
async fn test_key_config_and_tunnel_carry_access_token() -> Result<()> {
    let gateway = GatewayShared::new("access-token");
    run_test!(vec![
        TngInstance::TngServer(
            r#"
            {
                "add_egress": [
                    {
                        "mapping": {
                            "in": { "host": "0.0.0.0", "port": 20001 },
                            "out": { "host": "127.0.0.1", "port": 30001 }
                        },
                        "ohttp": {},
                        "no_ra": true
                    }
                ]
            }
            "#,
        )
        .boxed(),
        TngInstance::TngClient(
            r#"
            {
                "add_ingress": [
                    {
                        "mapping": {
                            "in": { "host": "0.0.0.0", "port": 10001 },
                            "out": { "host": "192.168.1.252", "port": 20001 }
                        },
                        "ohttp": {
                            "header_passthrough": {
                                "request_headers": ["x-access-token"]
                            }
                        },
                        "no_ra": true
                    }
                ]
            }
            "#,
        )
        .boxed(),
        AppType::HttpServer {
            port: 30001,
            expected_host_header: "example.com",
            expected_path_and_query: "/headers/basic",
        }
        .boxed(),
        AuthGatewayTask {
            listen_port: 20001,
            upstream_host: "192.168.1.1",
            upstream_port: 20001,
            shared: gateway.clone(),
        }
        .boxed(),
        tng_testsuite::task::shell::ShellTask {
            name: "send_authorized_request".to_string(),
            node_type: NodeType::Client,
            mode: tng_testsuite::task::shell::ShellMode::ForegroundStop,
            script: r#"
set -eu
body=$(curl -sS --fail --max-time 30 \
    -H 'Host: example.com' \
    -H 'X-Access-Token: access-token' \
    http://127.0.0.1:10001/headers/basic)
[ "$body" = "Hello World HTTP!" ] || { echo "FAIL: unexpected body '$body'"; exit 1; }
echo "PASS: request reached backend through authenticated gateway"
"#
            .to_string(),
        }
        .boxed(),
    ])
    .await?;

    let observed = gateway.observed();
    let key_config_allow = observed
        .iter()
        .position(|entry| {
            entry.api == "/tng/key-config"
                && entry.token.as_deref() == Some("access-token")
                && entry.allowed
        })
        .expect("gateway must have accepted a key-config request carrying the token");
    let tunnel_allow = observed
        .iter()
        .position(|entry| {
            entry.api == "/tng/tunnel"
                && entry.token.as_deref() == Some("access-token")
                && entry.allowed
        })
        .expect("gateway must have accepted a tunnel request carrying the token");
    assert!(
        key_config_allow < tunnel_allow,
        "key-config must precede the tunnel POST: {observed:?}"
    );

    Ok(())
}

/// A missing or wrong token fails at the gateway during the key-config request.
/// The failed initialization must not poison the ingress cache: a later request
/// with the valid token initializes and succeeds.
#[serial]
#[tokio::test(flavor = "multi_thread", worker_threads = 10)]
async fn test_missing_or_wrong_token_fails_then_valid_token_recovers() -> Result<()> {
    let gateway = GatewayShared::new("valid-token");
    run_test!(vec![
        TngInstance::TngServer(
            r#"
            {
                "add_egress": [
                    {
                        "mapping": {
                            "in": { "host": "0.0.0.0", "port": 20001 },
                            "out": { "host": "127.0.0.1", "port": 30001 }
                        },
                        "ohttp": {},
                        "no_ra": true
                    }
                ]
            }
            "#,
        )
        .boxed(),
        TngInstance::TngClient(
            r#"
            {
                "add_ingress": [
                    {
                        "mapping": {
                            "in": { "host": "0.0.0.0", "port": 10001 },
                            "out": { "host": "192.168.1.252", "port": 20001 }
                        },
                        "ohttp": {
                            "header_passthrough": {
                                "request_headers": ["x-access-token"]
                            }
                        },
                        "no_ra": true
                    }
                ]
            }
            "#,
        )
        .boxed(),
        AppType::HttpServer {
            port: 30001,
            expected_host_header: "example.com",
            expected_path_and_query: "/headers/recover",
        }
        .boxed(),
        AuthGatewayTask {
            listen_port: 20001,
            upstream_host: "192.168.1.1",
            upstream_port: 20001,
            shared: gateway.clone(),
        }
        .boxed(),
        tng_testsuite::task::shell::ShellTask {
            name: "send_invalid_then_valid_request".to_string(),
            node_type: NodeType::Client,
            mode: tng_testsuite::task::shell::ShellMode::ForegroundStop,
            script: r#"
set -eu
BASE="http://127.0.0.1:10001"

code=$(curl -sS -o /tmp/missing-token-body -w '%{http_code}' --max-time 30 \
    -H 'Host: example.com' "$BASE/headers/recover" || true)
[ -n "$code" ] && [ "$code" != "200" ] && [ "$code" != "000" ] || {
    echo "FAIL: missing token status '$code'"; exit 1;
}
echo "PASS: missing token rejected (status $code)"

code=$(curl -sS -o /tmp/wrong-token-body -w '%{http_code}' --max-time 30 \
    -H 'Host: example.com' -H 'X-Access-Token: wrong-token' \
    "$BASE/headers/recover" || true)
[ -n "$code" ] && [ "$code" != "200" ] && [ "$code" != "000" ] || {
    echo "FAIL: wrong token status '$code'"; exit 1;
}
echo "PASS: wrong token rejected (status $code)"

body=$(curl -sS --fail --max-time 30 \
    -H 'Host: example.com' -H 'X-Access-Token: valid-token' \
    "$BASE/headers/recover")
[ "$body" = "Hello World HTTP!" ] || { echo "FAIL: recovery body '$body'"; exit 1; }
echo "PASS: valid token initialized the tunnel and reached the backend"
"#
            .to_string(),
        }
        .boxed(),
    ])
    .await?;

    let observed = gateway.observed();
    let key_configs: Vec<_> = observed
        .iter()
        .filter(|entry| entry.api == "/tng/key-config")
        .collect();
    assert!(
        key_configs
            .iter()
            .any(|entry| !entry.allowed && entry.token.is_none()),
        "expected a rejected key-config without token: {observed:?}"
    );
    assert!(
        key_configs
            .iter()
            .any(|entry| !entry.allowed && entry.token.as_deref() == Some("wrong-token")),
        "expected a rejected key-config with the wrong token: {observed:?}"
    );
    assert!(
        key_configs
            .iter()
            .any(|entry| entry.allowed && entry.token.as_deref() == Some("valid-token")),
        "expected an accepted key-config with the valid token: {observed:?}"
    );
    assert!(
        observed
            .iter()
            .any(|entry| entry.api == "/tng/tunnel" && entry.allowed),
        "expected an accepted tunnel request: {observed:?}"
    );

    Ok(())
}

/// Token rotation: the first request initializes with token A. A later request
/// with token B updates the control-plane header snapshot before forwarding.
/// Replacing the egress key file makes the cached key config stale, so the
/// next B request gets a real egress 422 and invalidates the cache. The
/// background key-config refetch must carry B (the gateway now accepts only B)
/// and the following request must succeed.
#[serial]
#[tokio::test(flavor = "multi_thread", worker_threads = 10)]
async fn test_key_config_refresh_after_rotation_carries_new_token() -> Result<()> {
    // Fixed test key pairs copied from the existing ohttp rotation test.
    const KEY_INITIAL: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VuBCIEIOixlJE0Ykdc4ePwmaf2LLAea8Lfkfb+SARsKYmCBRpR
-----END PRIVATE KEY-----";
    const KEY_ROTATED: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VuBCIEIGA/SyKnQ6JfKjKrxdNxTzf0YaiaSDehWBG73u09kCFp
-----END PRIVATE KEY-----";

    let key_dir = tempfile::tempdir()?;
    let key_path = key_dir.path().join("ohttp-key.pem");
    tokio::fs::write(&key_path, KEY_INITIAL).await?;
    let key_path_str = key_path.to_string_lossy().to_string();

    let gateway = GatewayShared::new("token-a");
    let server_config = r#"
        {
            "add_egress": [
                {
                    "mapping": {
                        "in": { "host": "0.0.0.0", "port": 20001 },
                        "out": { "host": "127.0.0.1", "port": 30001 }
                    },
                    "ohttp": {
                        "key": {
                            "source": "file",
                            "path": "{key_path}"
                        }
                    },
                    "no_ra": true
                }
            ]
        }
        "#
    .replace("{key_path}", &key_path_str);
    // `TngInstance` borrows a &'static str; leak the per-test config string so
    // it can be owned by the task list for the duration of this process.
    let server_config: &'static str = Box::leak(server_config.into_boxed_str());

    let script = r#"
set -eu
BASE="http://127.0.0.1:10001"
GATEWAY="http://192.168.1.252:20001"

body=$(curl -sS --fail --max-time 30 \
    -H 'Host: example.com' -H 'X-Access-Token: token-a' \
    "$BASE/headers/rotate")
[ "$body" = "Hello World HTTP!" ] || { echo "FAIL: initial body '$body'"; exit 1; }
echo "PASS: initial request with token-a succeeded"

cat > "{key_path}" <<'EOF'
{rotated_key}
EOF

curl -sS --fail --max-time 10 -X POST --data 'token-b' "$GATEWAY/__gateway/accept" >/dev/null
echo "PASS: gateway now accepts only token-b"

failed=0
attempt=0
while [ "$attempt" -lt 50 ]; do
    code=$(curl -sS -o /tmp/rotation-body -w '%{http_code}' --max-time 30 \
        -H 'Host: example.com' -H 'X-Access-Token: token-b' \
        "$BASE/headers/rotate" || true)
    if [ -n "$code" ] && [ "$code" != "200" ] && [ "$code" != "000" ]; then
        if ! grep -q 'ShouldRequestNewKeyConfigFromServerError' /tmp/rotation-body; then
            echo "FAIL: unexpected rotation failure (status $code)"
            cat /tmp/rotation-body
            exit 1
        fi
        failed=1
        echo "PASS: stale cached key rejected with 422 after rotation"
        break
    fi
    attempt=$((attempt + 1))
    sleep 0.2
done
[ "$failed" = "1" ] || { echo "FAIL: rotation never produced a stale-key rejection"; exit 1; }

observed=""
attempt=0
while [ "$attempt" -lt 100 ]; do
    observed=$(curl -sS --max-time 10 "$GATEWAY/__gateway/observed" || true)
    if echo "$observed" | grep -q '/tng/key-config|token-b|true'; then
        break
    fi
    attempt=$((attempt + 1))
    sleep 0.1
done
if ! echo "$observed" | grep -q '/tng/key-config|token-b|true'; then
    echo "FAIL: refreshed key-config did not carry token-b"
    echo "$observed"
    exit 1
fi
echo "PASS: refreshed key-config carried token-b"

body=""
attempt=0
while [ "$attempt" -lt 50 ]; do
    if body=$(curl -sS --fail --max-time 30 \
        -H 'Host: example.com' -H 'X-Access-Token: token-b' \
        "$BASE/headers/rotate"); then
        [ "$body" = "Hello World HTTP!" ] && break
    fi
    attempt=$((attempt + 1))
    sleep 0.2
done
[ "$body" = "Hello World HTTP!" ] || { echo "FAIL: post-rotation body '$body'"; exit 1; }
echo "PASS: post-rotation request with token-b succeeded"
"#
    .replace("{key_path}", &key_path_str)
    .replace("{rotated_key}", KEY_ROTATED);

    run_test!(vec![
        TngInstance::TngServer(server_config).boxed(),
        TngInstance::TngClient(
            r#"
            {
                "add_ingress": [
                    {
                        "mapping": {
                            "in": { "host": "0.0.0.0", "port": 10001 },
                            "out": { "host": "192.168.1.252", "port": 20001 }
                        },
                        "ohttp": {
                            "header_passthrough": {
                                "request_headers": ["x-access-token"]
                            }
                        },
                        "no_ra": true
                    }
                ]
            }
            "#,
        )
        .boxed(),
        AppType::HttpServer {
            port: 30001,
            expected_host_header: "example.com",
            expected_path_and_query: "/headers/rotate",
        }
        .boxed(),
        AuthGatewayTask {
            listen_port: 20001,
            upstream_host: "192.168.1.1",
            upstream_port: 20001,
            shared: gateway.clone(),
        }
        .boxed(),
        tng_testsuite::task::shell::ShellTask {
            name: "rotate_token_and_refresh_key_config".to_string(),
            node_type: NodeType::Client,
            mode: tng_testsuite::task::shell::ShellMode::ForegroundStop,
            script,
        }
        .boxed(),
    ])
    .await?;

    let observed = gateway.observed();
    let initial_key_config = observed
        .iter()
        .position(|entry| {
            entry.api == "/tng/key-config"
                && entry.token.as_deref() == Some("token-a")
                && entry.allowed
        })
        .expect("expected initial key-config with token-a");
    let refreshed_key_config = observed
        .iter()
        .position(|entry| {
            entry.api == "/tng/key-config"
                && entry.token.as_deref() == Some("token-b")
                && entry.allowed
        })
        .expect("expected refreshed key-config with token-b");
    assert!(
        initial_key_config < refreshed_key_config,
        "refreshed key-config must follow the initial one: {observed:?}"
    );
    assert!(
        observed
            .iter()
            .any(|entry| entry.api == "/tng/tunnel" && entry.allowed),
        "expected accepted tunnel request after rotation: {observed:?}"
    );

    Ok(())
}
