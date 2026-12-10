use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use len_core::{
    CompletionOutcome, Http400Kind, ProviderError, ReasoningHistoryPolicy, SseLineDecoder,
    StreamAccumulator, StreamDelta, classify_http_400, parse_non_streaming_response,
};
use reqwest::dns::Resolve;
use tokio_util::sync::CancellationToken;

use super::network::{
    ResolvedEndpoint, build_reqwest_client, extract_policy_transport_error, validate_endpoint,
};
use super::wire::{
    build_chat_completion_payload, clamp_duration, emit_non_streaming_deltas,
    extract_error_summary, parse_health_response, parse_models_response, parse_props_response,
    parse_retry_after_header,
};
use super::{
    BoxFuture, CompletionRequest, DeltaSink, HealthInfo, LlmTransport, ModelInfo, ProbeReport,
    PropsInfo, ProviderConfig, ProviderTransportError, ServerCapabilities,
};

const MAX_503_RETRIES: u32 = 64;

pub struct LocalHttpProvider {
    config: ProviderConfig,
    endpoint: ResolvedEndpoint,
    client: reqwest::Client,
    session_id: RwLock<String>,
    discovered_model: RwLock<Option<String>>,
    capabilities: RwLock<ServerCapabilities>,
    has_completed_once: AtomicBool,
}

impl fmt::Debug for LocalHttpProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalHttpProvider")
            .field("config", &self.config)
            .field("endpoint", &self.endpoint)
            .field(
                "has_completed_once",
                &self.has_completed_once.load(Ordering::SeqCst),
            )
            .finish()
    }
}

impl LocalHttpProvider {
    pub fn new(config: ProviderConfig) -> Result<Self, ProviderTransportError> {
        Self::build_internal(config, None)
    }

    pub fn with_dns_resolver(
        config: ProviderConfig,
        resolver: Arc<dyn Resolve>,
    ) -> Result<Self, ProviderTransportError> {
        Self::build_internal(config, Some(resolver))
    }

    fn build_internal(
        config: ProviderConfig,
        custom_resolver: Option<Arc<dyn Resolve>>,
    ) -> Result<Self, ProviderTransportError> {
        let endpoint = validate_endpoint(&config)?;
        let client = build_reqwest_client(&endpoint, &config, &config.timeouts, custom_resolver)?;
        let initial_caps = ServerCapabilities {
            effective_reasoning_history: config.reasoning_history_policy,
            ..Default::default()
        };
        let session_id = RwLock::new(config.session_id.clone());
        Ok(Self {
            config,
            endpoint,
            client,
            session_id,
            discovered_model: RwLock::new(None),
            capabilities: RwLock::new(initial_caps),
            has_completed_once: AtomicBool::new(false),
        })
    }

    fn apply_headers(
        &self,
        mut builder: reqwest::RequestBuilder,
        session_override: Option<&str>,
    ) -> reqwest::RequestBuilder {
        let owned_sid = if session_override.is_none() {
            self.session_id
                .read()
                .expect("session_id lock poisoned")
                .clone()
        } else {
            String::new()
        };
        let sid = session_override.unwrap_or(&owned_sid).trim();
        if !sid.is_empty() {
            builder = builder.header("x-session-id", sid);
        }
        if let Some(ref key) = self.config.api_key {
            builder = builder.bearer_auth(key.expose());
        }
        builder
    }

    async fn send_with_timeout(
        &self,
        builder: reqwest::RequestBuilder,
        timeout: Duration,
        timeout_err: ProviderTransportError,
        cancel: &CancellationToken,
    ) -> Result<reqwest::Response, ProviderTransportError> {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ProviderTransportError::Cancelled),
            _ = tokio::time::sleep(timeout) => Err(timeout_err),
            res = builder.send() => res.map_err(|e| map_reqwest_error("sending HTTP request", e)),
        }
    }

    async fn fetch_models(
        &self,
        cancel: &CancellationToken,
    ) -> Result<Vec<ModelInfo>, ProviderTransportError> {
        let url = self.endpoint.v1_url("models");
        let req = self.apply_headers(
            self.client
                .get(url)
                .header(reqwest::header::ACCEPT, "application/json"),
            None,
        );
        let timeout = self.config.timeouts.metadata_probe;
        let deadline = tokio::time::Instant::now() + timeout;
        let mut resp = self
            .send_with_timeout(
                req,
                timeout,
                ProviderTransportError::Transport("timed out requesting /v1/models".to_string()),
                cancel,
            )
            .await?;

        let status = resp.status().as_u16();
        let limit = self.config.caps.max_metadata_body_bytes;
        if !(200..300).contains(&status) {
            return Err(self.read_http_status_error(&mut resp, status, cancel).await);
        }

        let bytes = read_bounded_body(
            &mut resp,
            limit,
            true,
            deadline,
            ProviderTransportError::Transport("timed out reading /v1/models body".to_string()),
            cancel,
        )
        .await?;
        let text = String::from_utf8_lossy(&bytes);
        parse_models_response(&text)
    }

    async fn fetch_health_nonblocking(&self, cancel: &CancellationToken) -> HealthInfo {
        let url = self.endpoint.root_url("health");
        let req = self.apply_headers(
            self.client
                .get(url)
                .header(reqwest::header::ACCEPT, "application/json"),
            None,
        );
        let timeout = self.config.timeouts.health_probe;
        let deadline = tokio::time::Instant::now() + timeout;

        let mut resp = match self
            .send_with_timeout(
                req,
                timeout,
                ProviderTransportError::Transport("health probe timed out".to_string()),
                cancel,
            )
            .await
        {
            Ok(r) => r,
            Err(ProviderTransportError::Cancelled) => {
                return HealthInfo {
                    available: false,
                    error: Some("cancelled".to_string()),
                    ..Default::default()
                };
            }
            Err(err) => {
                return HealthInfo {
                    available: false,
                    error: Some(err.to_string()),
                    ..Default::default()
                };
            }
        };

        let status = resp.status().as_u16();
        if status == 404 {
            return parse_health_response(404, "");
        }
        if (300..400).contains(&status) {
            return HealthInfo {
                available: false,
                supported: false,
                error: Some(format!(
                    "health endpoint returned redirect HTTP {status} (refused)"
                )),
                ..Default::default()
            };
        }

        let limit = self.config.caps.max_metadata_body_bytes;
        match read_bounded_body(
            &mut resp,
            limit,
            true,
            deadline,
            ProviderTransportError::Transport("health body timed out".to_string()),
            cancel,
        )
        .await
        {
            Ok(bytes) => {
                let body = String::from_utf8_lossy(&bytes);
                parse_health_response(status, &body)
            }
            Err(err) => HealthInfo {
                available: false,
                error: Some(err.to_string()),
                ..Default::default()
            },
        }
    }

    async fn fetch_props_optional(
        &self,
        cancel: &CancellationToken,
    ) -> Result<Option<PropsInfo>, ProviderTransportError> {
        let url = self.endpoint.root_url("props");
        let req = self.apply_headers(
            self.client
                .get(url)
                .header(reqwest::header::ACCEPT, "application/json"),
            None,
        );
        let timeout = self.config.timeouts.metadata_probe;
        let deadline = tokio::time::Instant::now() + timeout;

        let mut resp = self
            .send_with_timeout(
                req,
                timeout,
                ProviderTransportError::Transport("timed out requesting /props".to_string()),
                cancel,
            )
            .await?;

        let status = resp.status().as_u16();
        if matches!(status, 404 | 405 | 501) {
            return Ok(None);
        }
        let limit = self.config.caps.max_metadata_body_bytes;
        if !(200..300).contains(&status) {
            return Err(self.read_http_status_error(&mut resp, status, cancel).await);
        }

        let bytes = read_bounded_body(
            &mut resp,
            limit,
            true,
            deadline,
            ProviderTransportError::Transport("timed out reading /props body".to_string()),
            cancel,
        )
        .await?;
        let body = String::from_utf8_lossy(&bytes);
        let props = parse_props_response(&body)?;
        self.capabilities
            .write()
            .expect("capabilities lock poisoned")
            .apply_props(&props);
        Ok(Some(props))
    }

    async fn read_sse_completion<F>(
        &self,
        resp: &mut reqwest::Response,
        request_seq: u64,
        started: Instant,
        on_delta: &mut F,
        cancel: &CancellationToken,
    ) -> Result<CompletionOutcome, ProviderTransportError>
    where
        F: FnMut(StreamDelta),
    {
        let caps = self.config.caps;
        if let Some(cl) = resp.content_length()
            && cl > caps.max_completion_bytes as u64
        {
            return Err(ProviderTransportError::Protocol(
                ProviderError::CompletionTooLarge {
                    bytes: usize::try_from(cl).unwrap_or(usize::MAX),
                    limit: caps.max_completion_bytes,
                },
            ));
        }

        let mut decoder =
            SseLineDecoder::with_limits(caps.max_sse_line_bytes, caps.max_completion_bytes);
        let mut acc = StreamAccumulator::with_limits(
            request_seq,
            self.config.think_mode,
            caps.max_tool_calls_per_round,
            caps.max_tool_args_bytes,
        )
        .with_sse_byte_limits(caps.max_sse_line_bytes, caps.max_completion_bytes);

        let mut in_phase_2 = false;
        let mut deadline = tokio::time::Instant::now() + self.config.timeouts.first_event;

        loop {
            if acc.done {
                break;
            }

            let chunk_opt = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(ProviderTransportError::Cancelled),
                _ = tokio::time::sleep_until(deadline) => {
                    return Err(if in_phase_2 {
                        ProviderTransportError::StreamIdleTimeout
                    } else {
                        ProviderTransportError::FirstEventTimeout
                    });
                }
                chunk_res = resp.chunk() => {
                    match chunk_res {
                        Ok(opt) => opt,
                        Err(err) => {
                            if !acc.done && (err.is_body() || err.is_decode()) {
                                return Err(ProviderTransportError::Protocol(
                                    ProviderError::PrematureEof,
                                ));
                            }
                            return Err(map_reqwest_error("reading SSE stream", err));
                        }
                    }
                }
            };

            let Some(chunk) = chunk_opt else {
                break;
            };

            if in_phase_2 {
                deadline = tokio::time::Instant::now() + self.config.timeouts.stream_idle;
            }

            let lines = decoder.push_bytes(&chunk)?;
            for line in lines {
                let trimmed = line.trim();
                if trimmed.starts_with(':') {
                    if !in_phase_2 {
                        deadline = tokio::time::Instant::now() + self.config.timeouts.first_event;
                    }
                    acc.feed_sse_line(&line, on_delta)?;
                    continue;
                }

                let mut saw_progress = false;
                let mut saw_substantive = false;
                acc.feed_sse_line(&line, &mut |delta| {
                    match &delta {
                        StreamDelta::PromptProgress { .. } => {
                            saw_progress = true;
                        }
                        StreamDelta::Content(_)
                        | StreamDelta::Reasoning(_)
                        | StreamDelta::ToolCallStarted { .. } => {
                            saw_substantive = true;
                        }
                    }
                    on_delta(delta);
                })?;

                if saw_substantive || acc.done {
                    in_phase_2 = true;
                    deadline = tokio::time::Instant::now() + self.config.timeouts.stream_idle;
                } else if saw_progress && !in_phase_2 {
                    deadline = tokio::time::Instant::now() + self.config.timeouts.first_event;
                }

                if acc.done {
                    break;
                }
            }
        }

        if !acc.done {
            for line in decoder.finish()? {
                acc.feed_sse_line(&line, on_delta)?;
                if acc.done {
                    break;
                }
            }
        }

        let wall_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(acc.finish(wall_ms, on_delta)?)
    }

    async fn read_non_streaming_completion<F>(
        &self,
        resp: &mut reqwest::Response,
        request_seq: u64,
        started: Instant,
        on_delta: &mut F,
        cancel: &CancellationToken,
    ) -> Result<CompletionOutcome, ProviderTransportError>
    where
        F: FnMut(StreamDelta),
    {
        let limit = self.config.caps.max_completion_bytes;
        let deadline = tokio::time::Instant::now() + self.config.timeouts.stream_idle;
        let bytes = read_bounded_body(
            resp,
            limit,
            false,
            deadline,
            ProviderTransportError::StreamIdleTimeout,
            cancel,
        )
        .await?;

        let body = String::from_utf8_lossy(&bytes);
        let mut outcome = parse_non_streaming_response(&body, request_seq, self.config.think_mode)?;
        emit_non_streaming_deltas(&outcome, on_delta);
        outcome.wall_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(outcome)
    }

    async fn read_http_status_error(
        &self,
        resp: &mut reqwest::Response,
        status: u16,
        cancel: &CancellationToken,
    ) -> ProviderTransportError {
        let deadline = tokio::time::Instant::now() + self.config.timeouts.metadata_probe;
        let body = read_error_body_prefix(
            resp,
            self.config.caps.max_metadata_body_bytes,
            deadline,
            cancel,
        )
        .await;
        http_status_error(status, body)
    }

    fn compute_503_delay(&self, retry_after_raw: Option<&str>, attempt: u32) -> Duration {
        let raw = retry_after_raw
            .and_then(|raw| {
                parse_retry_after_header(
                    raw,
                    SystemTime::now(),
                    self.config.timeouts.retry_after_min,
                    self.config.timeouts.retry_after_max,
                )
            })
            .unwrap_or_else(|| {
                default_503_backoff(
                    attempt,
                    self.config.timeouts.retry_after_min,
                    self.config.timeouts.retry_after_max,
                )
            });
        raw.max(Duration::from_millis(1))
    }

    async fn wait_503_retry(
        &self,
        mut resp: reqwest::Response,
        retry_started: &mut Option<Instant>,
        attempt: &mut u32,
        cancel: &CancellationToken,
    ) -> Result<(), ProviderTransportError> {
        let retry_begin = *retry_started.get_or_insert_with(Instant::now);
        let elapsed = retry_begin.elapsed();
        let total_wait = self.config.timeouts.retry_total_wait;

        if *attempt >= MAX_503_RETRIES || elapsed >= total_wait {
            return Err(self.read_http_status_error(&mut resp, 503, cancel).await);
        }

        let retry_after_raw = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let delay = self.compute_503_delay(retry_after_raw.as_deref(), *attempt);

        drop(resp);
        let sleep_dur = delay.min(total_wait.saturating_sub(elapsed));
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(ProviderTransportError::Cancelled),
            _ = tokio::time::sleep(sleep_dur) => {}
        }
        *attempt = attempt.saturating_add(1);
        Ok(())
    }

    async fn try_handle_unsupported_field(
        &self,
        resp: &mut reqwest::Response,
        status: u16,
        unsupported_retries: &mut u8,
        cancel: &CancellationToken,
    ) -> Result<(), ProviderTransportError> {
        let deadline = tokio::time::Instant::now() + self.config.timeouts.metadata_probe;
        let body = read_error_body_prefix(
            resp,
            self.config.caps.max_metadata_body_bytes,
            deadline,
            cancel,
        )
        .await;
        if let Http400Kind::UnsupportedField {
            field: Some(field_name),
            ..
        } = classify_http_400(status, &body)
        {
            let mut changed = false;
            {
                let mut caps = self
                    .capabilities
                    .write()
                    .expect("capabilities lock poisoned");
                if caps.disabled_fields.insert(field_name.clone()) {
                    changed = true;
                }
                if matches!(field_name.as_str(), "reasoning_content" | "reasoning")
                    && caps.effective_reasoning_history != ReasoningHistoryPolicy::Omit
                {
                    caps.effective_reasoning_history = ReasoningHistoryPolicy::Omit;
                    changed = true;
                }
            }
            if changed && *unsupported_retries < 2 {
                *unsupported_retries += 1;
                return Ok(());
            }
        }
        Err(http_status_error(status, body))
    }

    async fn dispatch_completion_response<F>(
        &self,
        resp: &mut reqwest::Response,
        stream: bool,
        request_seq: u64,
        started: Instant,
        on_delta: &mut F,
        cancel: &CancellationToken,
    ) -> Result<CompletionOutcome, ProviderTransportError>
    where
        F: FnMut(StreamDelta),
    {
        let is_json_content = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("application/json"));

        if !stream || is_json_content {
            self.read_non_streaming_completion(resp, request_seq, started, on_delta, cancel)
                .await
        } else {
            self.read_sse_completion(resp, request_seq, started, on_delta, cancel)
                .await
        }
    }
}

impl LlmTransport for LocalHttpProvider {
    fn probe<'a>(
        &'a self,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<ProbeReport, ProviderTransportError>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(ProviderTransportError::Cancelled);
            }

            let models = self.fetch_models(cancel).await?;

            let configured_model = self
                .config
                .model
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let (selected_model, auto_selected, matched_info) =
                if let Some(configured) = configured_model {
                    let found = models.iter().find(|m| m.id == configured);
                    (Some(configured.to_string()), false, found)
                } else if models.len() == 1 {
                    (Some(models[0].id.clone()), true, Some(&models[0]))
                } else {
                    (None, false, None)
                };

            let selected_model_loaded = matched_info.is_some_and(|m| m.loaded == Some(true));
            let mut context_length = matched_info.and_then(|m| m.context_length);

            if auto_selected && let Some(ref id) = selected_model {
                *self
                    .discovered_model
                    .write()
                    .expect("discovered_model lock poisoned") = Some(id.clone());
            }
            if let Some(model) = matched_info {
                self.capabilities
                    .write()
                    .expect("capabilities lock poisoned")
                    .apply_model(model);
            }

            // Optional 2s /health probe: never fails probe() or gates chat_completion().
            let health = self.fetch_health_nonblocking(cancel).await;
            if cancel.is_cancelled() {
                return Err(ProviderTransportError::Cancelled);
            }

            // Lazy /props: ONLY when model is already loaded or first completion already succeeded.
            let ready_for_props =
                selected_model_loaded || self.has_completed_once.load(Ordering::SeqCst);
            let props = if ready_for_props {
                let fetched = self.fetch_props_optional(cancel).await?;
                if let Some(ref p) = fetched
                    && let Some(ctx) = p.context_length
                {
                    context_length = Some(ctx);
                }
                fetched
            } else {
                None
            };

            let capabilities = self
                .capabilities
                .read()
                .expect("capabilities lock poisoned")
                .clone();

            Ok(ProbeReport {
                models,
                selected_model,
                auto_selected,
                selected_model_loaded,
                context_length,
                health,
                props,
                capabilities,
            })
        })
    }

    fn probe_props_if_ready<'a>(
        &'a self,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Option<PropsInfo>, ProviderTransportError>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(ProviderTransportError::Cancelled);
            }
            let model_loaded = self
                .capabilities
                .read()
                .expect("capabilities lock poisoned")
                .model_loaded
                == Some(true);
            if !model_loaded && !self.has_completed_once.load(Ordering::SeqCst) {
                return Ok(None);
            }
            self.fetch_props_optional(cancel).await
        })
    }

    fn chat_completion<'a>(
        &'a self,
        request: CompletionRequest,
        on_delta: DeltaSink<'a>,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<CompletionOutcome, ProviderTransportError>> {
        Box::pin(async move {
            let started = Instant::now();
            let mut retry_started: Option<Instant> = None;
            let mut retry_503_attempt = 0u32;
            let mut unsupported_retries = 0u8;
            let mut forward = |delta: StreamDelta| on_delta(delta);

            loop {
                if cancel.is_cancelled() {
                    return Err(ProviderTransportError::Cancelled);
                }

                let caps_snapshot = self
                    .capabilities
                    .read()
                    .expect("capabilities lock poisoned")
                    .clone();
                let discovered_snapshot = self
                    .discovered_model
                    .read()
                    .expect("discovered_model lock poisoned")
                    .clone();

                let stream = request.stream.unwrap_or(self.config.stream);
                let payload = build_chat_completion_payload(
                    &self.config,
                    &request,
                    &caps_snapshot,
                    discovered_snapshot.as_deref(),
                );
                let accept = if stream {
                    "text/event-stream"
                } else {
                    "application/json"
                };

                let url = self.endpoint.v1_url("chat/completions");
                let req = self.apply_headers(
                    self.client
                        .post(url)
                        .header(reqwest::header::ACCEPT, accept)
                        .json(&payload),
                    request.session_id.as_deref(),
                );

                let mut resp = self
                    .send_with_timeout(
                        req,
                        self.config.timeouts.first_event,
                        ProviderTransportError::FirstEventTimeout,
                        cancel,
                    )
                    .await?;

                let status = resp.status().as_u16();
                if status == 503 {
                    self.wait_503_retry(resp, &mut retry_started, &mut retry_503_attempt, cancel)
                        .await?;
                    continue;
                }

                if status == 400 || status == 422 {
                    self.try_handle_unsupported_field(
                        &mut resp,
                        status,
                        &mut unsupported_retries,
                        cancel,
                    )
                    .await?;
                    continue;
                }

                if !(200..300).contains(&status) {
                    return Err(self.read_http_status_error(&mut resp, status, cancel).await);
                }

                let outcome = self
                    .dispatch_completion_response(
                        &mut resp,
                        stream,
                        request.request_seq,
                        started,
                        &mut forward,
                        cancel,
                    )
                    .await?;

                self.has_completed_once.store(true, Ordering::SeqCst);
                return Ok(outcome);
            }
        })
    }

    fn capabilities(&self) -> ServerCapabilities {
        self.capabilities
            .read()
            .expect("capabilities lock poisoned")
            .clone()
    }

    fn session_id(&self) -> String {
        self.session_id
            .read()
            .expect("session_id lock poisoned")
            .clone()
    }

    fn set_session_id(&self, session_id: String) {
        *self.session_id.write().expect("session_id lock poisoned") = session_id;
    }
}

async fn read_bounded_body(
    resp: &mut reqwest::Response,
    limit: usize,
    is_metadata: bool,
    deadline: tokio::time::Instant,
    timeout_err: ProviderTransportError,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, ProviderTransportError> {
    if let Some(cl) = resp.content_length()
        && cl > limit as u64
    {
        let bytes = usize::try_from(cl).unwrap_or(usize::MAX);
        return Err(if is_metadata {
            ProviderTransportError::MetadataTooLarge { bytes, limit }
        } else {
            ProviderTransportError::Protocol(ProviderError::CompletionTooLarge { bytes, limit })
        });
    }

    let initial_cap = resp
        .content_length()
        .map_or(0, |n| usize::try_from(n).unwrap_or(limit).min(8192));
    let mut buf = Vec::with_capacity(initial_cap);

    loop {
        let chunk_opt = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(ProviderTransportError::Cancelled),
            _ = tokio::time::sleep_until(deadline) => return Err(timeout_err),
            res = resp.chunk() => {
                res.map_err(|e| map_reqwest_error("reading HTTP body", e))?
            }
        };

        let Some(chunk) = chunk_opt else {
            break;
        };

        let next_len = buf.len().saturating_add(chunk.len());
        if next_len > limit {
            return Err(if is_metadata {
                ProviderTransportError::MetadataTooLarge {
                    bytes: next_len,
                    limit,
                }
            } else {
                ProviderTransportError::Protocol(ProviderError::CompletionTooLarge {
                    bytes: next_len,
                    limit,
                })
            });
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(buf)
}

async fn read_error_body_prefix(
    resp: &mut reqwest::Response,
    limit: usize,
    deadline: tokio::time::Instant,
    cancel: &CancellationToken,
) -> String {
    let mut buf = Vec::new();
    while buf.len() < limit {
        let chunk_opt = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep_until(deadline) => break,
            res = resp.chunk() => match res {
                Ok(opt) => opt,
                Err(_) => break,
            },
        };
        let Some(chunk) = chunk_opt else {
            break;
        };
        let remaining = limit - buf.len();
        let take = chunk.len().min(remaining);
        buf.extend_from_slice(&chunk[..take]);
        if chunk.len() > remaining {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn default_503_backoff(attempt: u32, min: Duration, max: Duration) -> Duration {
    let shift = attempt.min(6);
    let raw = min.saturating_mul(1u32 << shift);
    clamp_duration(raw, min, max)
}

fn http_status_error(status: u16, body: String) -> ProviderTransportError {
    let message = extract_error_summary(status, &body);
    ProviderTransportError::Protocol(ProviderError::HttpStatus {
        status,
        message,
        body,
    })
}

fn map_reqwest_error(context: &str, err: reqwest::Error) -> ProviderTransportError {
    if let Some(policy_err) = extract_policy_transport_error(&err) {
        return policy_err;
    }
    if err.is_timeout() {
        return ProviderTransportError::Transport(format!("{context}: request timed out"));
    }
    ProviderTransportError::Transport(format!("{context}: {err}"))
}
