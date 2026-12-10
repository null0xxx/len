use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use len_core::{
    CompletionOutcome, SseLineDecoder, StreamAccumulator, StreamDelta, ThinkMode,
    parse_non_streaming_response,
};
use tokio_util::sync::CancellationToken;

use super::wire::emit_non_streaming_deltas;
use super::{
    BoxFuture, CompletionRequest, DeltaSink, LlmTransport, ProbeReport, PropsInfo,
    ProviderTransportError, ServerCapabilities,
};

#[derive(Debug, Clone)]
pub enum ReplayTurn {
    StreamSseLines {
        lines: Vec<String>,
        think_mode: ThinkMode,
    },
    DeltasAndOutcome {
        deltas: Vec<StreamDelta>,
        outcome: CompletionOutcome,
    },
    NonStreamingJson {
        body: String,
        think_mode: ThinkMode,
    },
    Error(ProviderTransportError),
}

#[derive(Debug)]
pub struct ReplayMockProvider {
    session_id: Mutex<String>,
    probe_report: Mutex<ProbeReport>,
    props_info: Mutex<Option<PropsInfo>>,
    capabilities: Mutex<ServerCapabilities>,
    turns: Mutex<VecDeque<ReplayTurn>>,
    recorded_requests: Mutex<Vec<CompletionRequest>>,
    has_completed_once: AtomicBool,
}

impl ReplayMockProvider {
    #[must_use]
    pub fn new(session_id: impl Into<String>) -> Self {
        Self {
            session_id: Mutex::new(session_id.into()),
            probe_report: Mutex::new(ProbeReport::default()),
            props_info: Mutex::new(None),
            capabilities: Mutex::new(ServerCapabilities::default()),
            turns: Mutex::new(VecDeque::new()),
            recorded_requests: Mutex::new(Vec::new()),
            has_completed_once: AtomicBool::new(false),
        }
    }

    #[must_use]
    pub fn with_probe(self, report: ProbeReport) -> Self {
        {
            let mut caps = self
                .capabilities
                .lock()
                .expect("capabilities mutex poisoned");
            *caps = report.capabilities.clone();
            if let Some(selected_id) = report.selected_model.as_deref()
                && let Some(model) = report.models.iter().find(|m| m.id == selected_id)
            {
                caps.apply_model(model);
            }
            if caps.context_length.is_none() {
                caps.context_length = report.context_length.or(report.capabilities.context_length);
            }
            if caps.model_loaded.is_none() && report.selected_model_loaded {
                caps.model_loaded = Some(true);
            }
        }
        *self.probe_report.lock().expect("probe mutex poisoned") = report;
        self
    }

    #[must_use]
    pub fn with_props(self, props: PropsInfo) -> Self {
        *self.props_info.lock().expect("props mutex poisoned") = Some(props);
        self
    }

    #[must_use]
    pub fn push_turn(self, turn: ReplayTurn) -> Self {
        self.turns
            .lock()
            .expect("turns mutex poisoned")
            .push_back(turn);
        self
    }

    pub fn enqueue_turn(&self, turn: ReplayTurn) {
        self.turns
            .lock()
            .expect("turns mutex poisoned")
            .push_back(turn);
    }

    #[must_use]
    pub fn recorded_requests(&self) -> Vec<CompletionRequest> {
        self.recorded_requests
            .lock()
            .expect("recorded_requests mutex poisoned")
            .clone()
    }
}

impl LlmTransport for ReplayMockProvider {
    fn probe<'a>(
        &'a self,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<ProbeReport, ProviderTransportError>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(ProviderTransportError::Cancelled);
            }
            let mut report = self
                .probe_report
                .lock()
                .expect("probe mutex poisoned")
                .clone();

            let ready_for_props =
                report.selected_model_loaded || self.has_completed_once.load(Ordering::SeqCst);
            if ready_for_props
                && let Some(props) = self
                    .props_info
                    .lock()
                    .expect("props mutex poisoned")
                    .clone()
            {
                self.capabilities
                    .lock()
                    .expect("capabilities mutex poisoned")
                    .apply_props(&props);
                if let Some(ctx) = props.context_length {
                    report.context_length = Some(ctx);
                }
                report.props = Some(props);
            }
            report.capabilities = self
                .capabilities
                .lock()
                .expect("capabilities mutex poisoned")
                .clone();
            Ok(report)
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
            let loaded = self
                .probe_report
                .lock()
                .expect("probe mutex poisoned")
                .selected_model_loaded;
            if !loaded && !self.has_completed_once.load(Ordering::SeqCst) {
                return Ok(None);
            }
            let props = self
                .props_info
                .lock()
                .expect("props mutex poisoned")
                .clone();
            if let Some(ref p) = props {
                self.capabilities
                    .lock()
                    .expect("capabilities mutex poisoned")
                    .apply_props(p);
            }
            Ok(props)
        })
    }

    fn chat_completion<'a>(
        &'a self,
        request: CompletionRequest,
        on_delta: DeltaSink<'a>,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<CompletionOutcome, ProviderTransportError>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(ProviderTransportError::Cancelled);
            }
            let seq = request.request_seq;
            self.recorded_requests
                .lock()
                .expect("recorded_requests mutex poisoned")
                .push(request);

            let turn = self
                .turns
                .lock()
                .expect("turns mutex poisoned")
                .pop_front()
                .ok_or(ProviderTransportError::ReplayExhausted)?;

            let started = Instant::now();
            match turn {
                ReplayTurn::Error(err) => Err(err),
                ReplayTurn::DeltasAndOutcome { deltas, outcome } => {
                    for delta in deltas {
                        if cancel.is_cancelled() {
                            return Err(ProviderTransportError::Cancelled);
                        }
                        on_delta(delta);
                    }
                    self.has_completed_once.store(true, Ordering::SeqCst);
                    Ok(outcome)
                }
                ReplayTurn::NonStreamingJson { body, think_mode } => {
                    let mut outcome = parse_non_streaming_response(&body, seq, think_mode)?;
                    emit_non_streaming_deltas(&outcome, on_delta);
                    outcome.wall_ms =
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    self.has_completed_once.store(true, Ordering::SeqCst);
                    Ok(outcome)
                }
                ReplayTurn::StreamSseLines { lines, think_mode } => {
                    let mut forward = |delta: StreamDelta| on_delta(delta);
                    let mut decoder = SseLineDecoder::new();
                    let mut acc = StreamAccumulator::new(seq, think_mode);
                    for raw_line in lines {
                        if cancel.is_cancelled() {
                            return Err(ProviderTransportError::Cancelled);
                        }
                        let with_nl = if raw_line.ends_with('\n') {
                            raw_line
                        } else {
                            format!("{raw_line}\n")
                        };
                        let decoded_lines = decoder.push_bytes(with_nl.as_bytes())?;
                        for line in decoded_lines {
                            acc.feed_sse_line(&line, &mut forward)?;
                        }
                    }
                    for line in decoder.finish()? {
                        acc.feed_sse_line(&line, &mut forward)?;
                    }
                    let wall_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let outcome = acc.finish(wall_ms, &mut forward)?;
                    self.has_completed_once.store(true, Ordering::SeqCst);
                    Ok(outcome)
                }
            }
        })
    }

    fn capabilities(&self) -> ServerCapabilities {
        self.capabilities
            .lock()
            .expect("capabilities mutex poisoned")
            .clone()
    }

    fn session_id(&self) -> String {
        self.session_id
            .lock()
            .expect("session_id mutex poisoned")
            .clone()
    }

    fn set_session_id(&self, session_id: String) {
        *self.session_id.lock().expect("session_id mutex poisoned") = session_id;
    }
}
