use std::time::Duration;

use crate::{
    config::egress::{DirectForwardRules, OHttpArgs},
    tunnel::{
        connection_fault::DownstreamSetupError,
        stream::{CommonStreamTrait, FirstByteReadTimeoutStream},
        utils::{
            http_inspector::{HttpRequestInspector, InspectionResult},
            runtime::TokioRuntime,
        },
    },
};

use anyhow::{bail, Context as _, Result};
use direct_forward::DirectForwardTrafficDetector;
use tokio_rustls::TlsAcceptor;
use tracing::Instrument;

mod direct_forward;
mod tls_termination;

/// Timeout before we receive first byte from peer, This is essential to make it fasts fail quickly when a none tng client is connected to tng server unexpectedly.
const TRANSPORT_LAYER_READ_FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(5);

pub struct TransportLayer {
    direct_forward_traffic_detector: Option<DirectForwardTrafficDetector>,
    tls_acceptor: Option<TlsAcceptor>,
}

impl TransportLayer {
    pub async fn new(
        direct_forward: Option<DirectForwardRules>,
        ohttp: &Option<OHttpArgs>,
    ) -> Result<Self> {
        // For compatibility with older versions
        let direct_forward = if let Some(ohttp_args) = ohttp {
            match (
                direct_forward,
                ohttp_args.allow_non_tng_traffic_regexes.clone(),
            ) {
                (Some(_), Some(_)) => {
                    bail!("Cannot specify both `direct_forward` and `allow_non_tng_traffic_regexes`. The later is deprecated, please use `direct_forward` instead.");
                }
                (None, Some(allow_non_tng_traffic_regexes)) => {
                    tracing::warn!("`allow_non_tng_traffic_regexes` is deprecated, please use `direct_forward` instead.");
                    Some(DirectForwardRules::from(allow_non_tng_traffic_regexes))
                }
                (direct_forward, None) => direct_forward,
            }
        } else {
            direct_forward
        };

        let direct_forward_traffic_detector = match direct_forward {
            Some(direct_forward) => Some(DirectForwardTrafficDetector::new(direct_forward)?),
            None => None,
        };

        let tls_acceptor = match ohttp.as_ref().and_then(|ohttp| ohttp.tls.as_ref()) {
            Some(tls) => {
                let tls_acceptor = tls_termination::build_tls_acceptor(tls).await?;

                tracing::info!(
                    cert_file = %tls.cert_file,
                    "Egress OHTTP TLS listener enabled"
                );

                Some(tls_acceptor)
            }
            None => None,
        };

        Ok(Self {
            direct_forward_traffic_detector,
            tls_acceptor,
        })
    }
}

impl TransportLayer {
    pub fn wrap_first_byte_read_timeout(
        &self,
        in_stream: Box<dyn CommonStreamTrait + Sync>,
    ) -> Box<dyn CommonStreamTrait + Sync> {
        // Set timeout for reading the first byte from stream
        Box::new(FirstByteReadTimeoutStream::new(
            in_stream,
            TRANSPORT_LAYER_READ_FIRST_BYTE_TIMEOUT,
        ))
    }

    /// Terminate TLS on the accepted TCP stream if native TLS is configured.
    pub(crate) async fn accept_tls_if_configured(
        &self,
        stream: Box<dyn CommonStreamTrait + Sync>,
    ) -> Result<Box<dyn CommonStreamTrait + Sync>> {
        let Some(acceptor) = &self.tls_acceptor else {
            return Ok(stream);
        };
        let tls_stream = acceptor.accept(stream).await.map_err(|e| {
            DownstreamSetupError::tag(
                anyhow::Error::from(e).context("Failed to accept egress OHTTP TLS connection"),
            )
        })?;
        Ok(Box::new(tls_stream))
    }

    pub async fn check_direct_forward(
        &self,
        in_stream: Box<dyn CommonStreamTrait + Sync>,
        _runtime: TokioRuntime,
    ) -> Result<MaybeDirectlyForward> {
        let span = tracing::info_span!("transport");

        async {
            tracing::debug!(
                direct_forward_detect_enabled = self.direct_forward_traffic_detector.is_some(),
                "Decoding the underlying connection from downstream"
            );

            let state = if let Some(direct_forward_traffic_detector) =
                &self.direct_forward_traffic_detector
            {
                // First, we need to detect if it is a HTTP connection or a HTTP/2 connection.
                let InspectionResult {
                    inspected_stream,
                    result,
                } = HttpRequestInspector::inspect_stream(in_stream).await;
                let request_info = result
                    .context("Failed during inspecting http request from downstream")
                    .map_err(DownstreamSetupError::tag)?;

                let inspected_stream =
                    Box::new(inspected_stream) as Box<dyn CommonStreamTrait + Sync>;

                // If it should be forwarded directly, we just do that.
                if direct_forward_traffic_detector.should_forward_directly(&request_info) {
                    // Bypass the security layer and wrapping layer, forward the stream to upstream directly.
                    tracing::debug!("Forwarding directly");
                    MaybeDirectlyForward::DirectlyForward(inspected_stream)
                } else {
                    tracing::debug!("Try to decode as TNG traffic");
                    // If not, we try to treat it as tng traffic, it is determined by the configuration of transport layer.
                    MaybeDirectlyForward::ContinueAsTngTraffic(inspected_stream)
                }
            } else {
                // Treat it as a valid tng traffic and try to decode from it.
                MaybeDirectlyForward::ContinueAsTngTraffic(
                    Box::new(in_stream) as Box<dyn CommonStreamTrait + Sync>
                )
            };

            Ok(state)
        }
        .instrument(span)
        .await
    }
}

pub enum MaybeDirectlyForward {
    DirectlyForward(Box<dyn CommonStreamTrait + Sync>),
    ContinueAsTngTraffic(Box<dyn CommonStreamTrait + Sync>),
}
