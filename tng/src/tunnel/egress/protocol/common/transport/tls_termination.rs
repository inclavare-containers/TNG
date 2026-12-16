use std::sync::Arc;

use anyhow::{bail, Context as _, Result};
use rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

use crate::config::egress::OHttpTlsArgs;

/// Load the PEM server certificate chain and private key from `tls` and build
/// a `tokio_rustls::TlsAcceptor` for the egress OHTTP listener.
pub(super) async fn build_tls_acceptor(tls: &OHttpTlsArgs) -> Result<TlsAcceptor> {
    if tls.cert_file.trim().is_empty() {
        bail!("Egress OHTTP TLS `cert_file` must not be empty");
    }
    if tls.key_file.trim().is_empty() {
        bail!("Egress OHTTP TLS `key_file` must not be empty");
    }

    let cert_bytes = tokio::fs::read(&tls.cert_file).await.with_context(|| {
        format!(
            "Failed to read egress OHTTP TLS cert file: {}",
            tls.cert_file
        )
    })?;
    let certs = rustls_pemfile::certs(&mut cert_bytes.as_slice())
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| {
            format!(
                "Failed to parse egress OHTTP TLS cert PEM: {}",
                tls.cert_file
            )
        })?;
    if certs.is_empty() {
        bail!(
            "No certificates found in egress OHTTP TLS cert file: {}",
            tls.cert_file
        );
    }

    let key_bytes = tokio::fs::read(&tls.key_file)
        .await
        .with_context(|| format!("Failed to read egress OHTTP TLS key file: {}", tls.key_file))?;
    let key = rustls_pemfile::private_key(&mut key_bytes.as_slice())
        .with_context(|| format!("Failed to parse egress OHTTP TLS key PEM: {}", tls.key_file))?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "No private key found in egress OHTTP TLS key file: {}",
                tls.key_file
            )
        })?;

    let mut server_config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| {
            anyhow::Error::from(e).context(format!(
                "Failed to build egress OHTTP TLS ServerConfig from {} and {}",
                tls.cert_file, tls.key_file
            ))
        })?;
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

#[cfg(test)]
mod tests {
    use super::super::TransportLayer;
    use super::*;
    use crate::config::{egress::OHttpArgs, ra::RaArgs};
    use crate::tunnel::access_log::{AccessAccepted, EgressAccessMode};
    use crate::tunnel::egress::protocol::ohttp::security::OHttpSecurityLayer;
    use crate::tunnel::endpoint::TngEndpoint;
    use crate::tunnel::ra_context::RaContext;
    use crate::tunnel::service_metrics::ServiceMetricsCreator;
    use crate::tunnel::upstream::UpstreamConnector;
    use http::{Method, StatusCode};
    use hyper_util::{rt::TokioIo, server::conn::auto::Builder as HyperAutoBuilder};
    use indexmap::IndexMap;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    // Self-signed CA + server cert (SANs include 127.0.0.1 and localhost) + PKCS#8 private key.
    // Shared with the tng-testsuite OHTTP TLS integration tests.
    const TEST_CA_PEM: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/ohttp_tls/ca.pem"
    ));
    const TEST_SERVER_CERT_PEM: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/ohttp_tls/server_cert.pem"
    ));
    const TEST_SERVER_KEY_PEM: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/ohttp_tls/server_key.pem"
    ));

    #[tokio::test]
    async fn build_tls_acceptor_valid_pem_succeeds() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cert_path = dir.path().join("egress.crt");
        let key_path = dir.path().join("egress.key");
        std::fs::write(&cert_path, TEST_SERVER_CERT_PEM)?;
        std::fs::write(&key_path, TEST_SERVER_KEY_PEM)?;

        let tls = OHttpTlsArgs {
            cert_file: cert_path.to_string_lossy().to_string(),
            key_file: key_path.to_string_lossy().to_string(),
        };
        build_tls_acceptor(&tls).await?;
        Ok(())
    }

    #[tokio::test]
    async fn build_tls_acceptor_rejects_empty_or_missing_or_invalid_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cert_path = dir.path().join("egress.crt");
        let key_path = dir.path().join("egress.key");
        std::fs::write(&cert_path, TEST_SERVER_CERT_PEM)?;
        std::fs::write(&key_path, TEST_SERVER_KEY_PEM)?;

        // Empty paths
        assert!(build_tls_acceptor(&OHttpTlsArgs {
            cert_file: "  ".to_string(),
            key_file: key_path.to_string_lossy().to_string(),
        })
        .await
        .is_err());
        assert!(build_tls_acceptor(&OHttpTlsArgs {
            cert_file: cert_path.to_string_lossy().to_string(),
            key_file: "".to_string(),
        })
        .await
        .is_err());

        // Non-existent cert file
        let err = build_tls_acceptor(&OHttpTlsArgs {
            cert_file: "/definitely/missing/egress.crt".to_string(),
            key_file: key_path.to_string_lossy().to_string(),
        })
        .await
        .err()
        .unwrap();
        assert!(format!("{err:#}").contains("/definitely/missing/egress.crt"));

        // Non-existent key file
        let err = build_tls_acceptor(&OHttpTlsArgs {
            cert_file: cert_path.to_string_lossy().to_string(),
            key_file: "/definitely/missing/egress.key".to_string(),
        })
        .await
        .err()
        .unwrap();
        assert!(format!("{err:#}").contains("/definitely/missing/egress.key"));

        // Empty cert PEM
        let empty_cert = dir.path().join("empty.crt");
        std::fs::write(
            &empty_cert,
            "not a certificate
",
        )?;
        assert!(build_tls_acceptor(&OHttpTlsArgs {
            cert_file: empty_cert.to_string_lossy().to_string(),
            key_file: key_path.to_string_lossy().to_string(),
        })
        .await
        .is_err());

        // Empty key PEM
        let empty_key = dir.path().join("empty.key");
        std::fs::write(
            &empty_key,
            "not a private key
",
        )?;
        assert!(build_tls_acceptor(&OHttpTlsArgs {
            cert_file: cert_path.to_string_lossy().to_string(),
            key_file: empty_key.to_string_lossy().to_string(),
        })
        .await
        .is_err());

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn egress_native_tls_serves_ohttp_and_forwards_direct_peer_ip() -> Result<()> {
        crate::tests::run_test_with_tokio_runtime(|runtime| async move {
            let dir = tempfile::tempdir()?;
            let cert_path = dir.path().join("egress.crt");
            let key_path = dir.path().join("egress.key");
            let ca_path = dir.path().join("ca.pem");
            std::fs::write(&cert_path, TEST_SERVER_CERT_PEM)?;
            std::fs::write(&key_path, TEST_SERVER_KEY_PEM)?;
            std::fs::write(&ca_path, TEST_CA_PEM)?;

            // Start an upstream HTTP server recording X-Real-IP and X-Forwarded-For headers.
            let backend_listener = TcpListener::bind("127.0.0.1:0").await?;
            let backend_addr = backend_listener.local_addr()?;
            let (seen_tx, seen_rx) = tokio::sync::oneshot::channel::<(String, String)>();
            let seen_tx = Arc::new(tokio::sync::Mutex::new(Some(seen_tx)));
            let backend_rt = runtime.clone();
            runtime.spawn_supervised_task(async move {
                if let Ok((stream, _)) = backend_listener.accept().await {
                    let seen_tx = Arc::clone(&seen_tx);
                    let svc = hyper::service::service_fn(
                        move |req: http::Request<hyper::body::Incoming>| {
                            let seen_tx = Arc::clone(&seen_tx);
                            async move {
                                let real_ip = req
                                    .headers()
                                    .get("x-real-ip")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_string();
                                let xff = req
                                    .headers()
                                    .get("x-forwarded-for")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_string();
                                if let Some(tx) = seen_tx.lock().await.take() {
                                    let _ = tx.send((real_ip, xff));
                                }
                                Ok::<_, std::convert::Infallible>(
                                    http::Response::builder()
                                        .status(StatusCode::OK)
                                        .body(http_body_util::Full::new(bytes::Bytes::from_static(
                                            b"ok",
                                        )))
                                        .unwrap(),
                                )
                            }
                        },
                    );
                    let _ = HyperAutoBuilder::new(backend_rt)
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                }
            });

            // Build egress OHttpSecurityLayer with native TLS enabled.
            let egress_ra = Arc::new(RaContext::from_ra_args(&RaArgs::NoRa).await?);
            let egress_ohttp_args: OHttpArgs = serde_json::from_value(serde_json::json!({
                "tls": {
                    "cert_file": cert_path.to_string_lossy().as_ref(),
                    "key_file": key_path.to_string_lossy().as_ref(),
                }
            }))?;
            let transport_layer =
                Arc::new(TransportLayer::new(None, &Some(egress_ohttp_args.clone())).await?);
            let egress_layer = Arc::new(
                OHttpSecurityLayer::new(egress_ra, egress_ohttp_args, runtime.clone()).await?,
            );

            let egress_listener = TcpListener::bind("127.0.0.1:0").await?;
            let egress_addr = egress_listener.local_addr()?;
            let metrics = ServiceMetricsCreator::new_creator(Arc::new(
                opentelemetry::metrics::noop::NoopMeterProvider::new(),
            ))
            .new_service_metrics(IndexMap::new());
            let egress_layer_srv = Arc::clone(&egress_layer);
            let srv_rt = runtime.clone();
            let (tls_reject_tx, tls_reject_rx) = tokio::sync::oneshot::channel::<anyhow::Error>();
            let tls_reject_tx = Arc::new(tokio::sync::Mutex::new(Some(tls_reject_tx)));
            runtime.spawn_supervised_task(async move {
                loop {
                    let Ok((tcp, peer)) = egress_listener.accept().await else {
                        break;
                    };
                    let layer = Arc::clone(&egress_layer_srv);
                    let transport = Arc::clone(&transport_layer);
                    let tls_reject_tx = Arc::clone(&tls_reject_tx);
                    let connector = Arc::new(UpstreamConnector::new(
                        Arc::new(TngEndpoint::new(
                            backend_addr.ip().to_string(),
                            backend_addr.port(),
                        )),
                        metrics.clone(),
                        AccessAccepted::new_egress(peer, egress_addr, EgressAccessMode::Mapping),
                        #[cfg(any(
                            target_os = "android",
                            target_os = "fuchsia",
                            target_os = "linux"
                        ))]
                        None,
                    ));
                    srv_rt.spawn_supervised_task(async move {
                        match transport.accept_tls_if_configured(Box::new(tcp)).await {
                            Ok(tls_stream) => {
                                layer
                                    .handle_http_stream(tls_stream, connector, Some(peer))
                                    .await
                            }
                            Err(error) => {
                                if let Some(tx) = tls_reject_tx.lock().await.take() {
                                    let _ = tx.send(error);
                                }
                                Ok(())
                            }
                        }
                    });
                }
            });

            // Plain HTTP to the TLS-enabled egress must fail cleanly at TLS accept.
            let mut plain_conn = tokio::net::TcpStream::connect(egress_addr).await?;
            plain_conn
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await?;
            let reported_error = tokio::time::timeout(Duration::from_secs(5), tls_reject_rx)
                .await
                .context("timed out waiting for TLS accept to reject plaintext HTTP")?;
            let error =
                reported_error.context("TLS accept task ended without reporting an error")?;
            assert!(
                format!("{error:#}").contains("Failed to accept egress OHTTP TLS connection"),
                "unexpected TLS accept error: {error:#}"
            );
            assert!(
                crate::tunnel::connection_fault::DownstreamSetupError::find(&error).is_some(),
                "TLS accept error lost its downstream setup classification: {error:#}"
            );
            drop(plain_conn);

            // Build ingress OHttpSecurityLayer with tls=true and tls_ca_certs=[ca_path].
            let ingress_ra = Arc::new(RaContext::from_ra_args(&RaArgs::NoRa).await?);
            let ingress_ohttp_args = crate::config::ingress::OHttpArgs {
                tls: Some(true),
                tls_ca_certs: vec![ca_path.to_string_lossy().to_string()],
                ..Default::default()
            };
            let ingress_layer =
                crate::tunnel::ingress::protocol::ohttp::security::OHttpSecurityLayer::new(
                    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
                    None,
                    &ingress_ohttp_args,
                    ingress_ra,
                    runtime.clone(),
                )
                .await?;

            let req = http::Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "http://127.0.0.1:{}/native-tls",
                    egress_addr.port()
                ))
                .header(http::header::HOST, "example.com")
                .body(axum::body::Body::empty())?;

            let resp = ingress_layer
                .forward_http_request(&TngEndpoint::new("127.0.0.1", egress_addr.port()), req)
                .await?;
            assert_eq!(resp.0.status(), StatusCode::OK);

            let (real_ip, xff) = seen_rx.await?;
            assert_eq!(real_ip, "127.0.0.1");
            assert_eq!(xff, "127.0.0.1");
            Ok(())
        })
        .await
    }
}
