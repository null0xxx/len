use std::collections::BTreeSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use len_core::{ApiMessage, CompletionOutcome, ReasoningHistoryPolicy, StreamDelta, ThinkMode};
use serde_json::{Map, Value};

use super::{
    CompletionRequest, HealthInfo, ModelInfo, ModelLoadStatus, PropsInfo, ProviderConfig,
    ProviderTransportError, ServerCapabilities,
};

pub(crate) const EXTRA_BODY_RESERVED_KEYS: &[&str] = &["messages", "tools", "stream", "model"];

#[must_use]
pub(crate) fn is_reserved_extra_body_key(key: &str) -> bool {
    EXTRA_BODY_RESERVED_KEYS.contains(&key)
}

#[must_use]
pub fn build_chat_completion_payload(
    config: &ProviderConfig,
    request: &CompletionRequest,
    capabilities: &ServerCapabilities,
    discovered_model: Option<&str>,
) -> Value {
    let mut disabled: BTreeSet<&str> = capabilities
        .disabled_fields
        .iter()
        .map(String::as_str)
        .collect();
    for field in &request.disabled_fields {
        disabled.insert(field.as_str());
    }

    let effective_policy = if disabled.contains("reasoning_content")
        || disabled.contains("reasoning")
        || capabilities.effective_reasoning_history == ReasoningHistoryPolicy::Omit
    {
        ReasoningHistoryPolicy::Omit
    } else {
        request
            .reasoning_history_policy
            .unwrap_or(capabilities.effective_reasoning_history)
    };

    let projected_messages = apply_reasoning_history_policy(&request.messages, effective_policy);
    let stream = request.stream.unwrap_or(config.stream);

    let mut root = Map::new();

    let model = [
        request.model.as_deref(),
        config.model.as_deref(),
        discovered_model,
    ]
    .into_iter()
    .flatten()
    .map(str::trim)
    .find(|s| !s.is_empty());
    if let Some(m) = model {
        root.insert("model".to_string(), Value::String(m.to_string()));
    }

    root.insert(
        "messages".to_string(),
        serde_json::to_value(&projected_messages).unwrap_or(Value::Array(Vec::new())),
    );
    root.insert("stream".to_string(), Value::Bool(stream));

    if stream
        && !disabled.contains("stream_options")
        && config.sampling.stream_options_include_usage != Some(false)
    {
        let mut opts = Map::new();
        opts.insert("include_usage".to_string(), Value::Bool(true));
        root.insert("stream_options".to_string(), Value::Object(opts));
    }

    if !request.tools.is_empty() {
        root.insert("tools".to_string(), Value::Array(request.tools.clone()));
    }

    if !disabled.contains("max_tokens")
        && let Some(max_tokens) = request.max_tokens.or(config.max_tokens)
    {
        root.insert("max_tokens".to_string(), Value::from(max_tokens));
    }

    for (name, value) in [
        ("temperature", config.sampling.temperature),
        ("top_p", config.sampling.top_p),
        ("min_p", config.sampling.min_p),
        ("repetition_penalty", config.sampling.repetition_penalty),
        ("presence_penalty", config.sampling.presence_penalty),
        ("frequency_penalty", config.sampling.frequency_penalty),
    ] {
        if !disabled.contains(name)
            && let Some(val) = value
            && let Some(num) = serde_json::Number::from_f64(val)
        {
            root.insert(name.to_string(), Value::Number(num));
        }
    }

    // Non-standard capability-gated optional fields:
    // omitted unless explicitly user-configured or capability-detected.
    if !disabled.contains("top_k")
        && let Some(top_k) = config.sampling.top_k
    {
        root.insert("top_k".to_string(), Value::from(top_k));
    }

    if !disabled.contains("seed")
        && let Some(seed) = config.sampling.seed
    {
        root.insert("seed".to_string(), Value::from(seed));
    }

    if !disabled.contains("reasoning_effort")
        && let Some(effort) = config
            .sampling
            .reasoning_effort
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        root.insert(
            "reasoning_effort".to_string(),
            Value::String(effort.to_string()),
        );
    }

    if !disabled.contains("enable_thinking") {
        if let Some(enabled) = config.sampling.enable_thinking {
            root.insert("enable_thinking".to_string(), Value::Bool(enabled));
        } else if capabilities.supports_enable_thinking {
            root.insert(
                "enable_thinking".to_string(),
                Value::Bool(config.think_mode != ThinkMode::Off),
            );
        }
    }

    if !disabled.contains("return_progress") {
        if let Some(enabled) = config.sampling.return_progress {
            root.insert("return_progress".to_string(), Value::Bool(enabled));
        } else if capabilities.supports_return_progress {
            root.insert("return_progress".to_string(), Value::Bool(true));
        }
    }

    for (key, value) in &config.extra_body {
        if is_reserved_extra_body_key(key) || disabled.contains(key.as_str()) {
            continue;
        }
        root.insert(key.clone(), value.clone());
    }

    Value::Object(root)
}

fn apply_reasoning_history_policy(
    messages: &[ApiMessage],
    policy: ReasoningHistoryPolicy,
) -> Vec<ApiMessage> {
    let mut out = messages.to_vec();
    match policy {
        ReasoningHistoryPolicy::PreserveAll => {}
        ReasoningHistoryPolicy::Omit => {
            for msg in &mut out {
                msg.reasoning_content = None;
            }
        }
        ReasoningHistoryPolicy::CurrentTurn => {
            let last_user_idx = out.iter().rposition(|m| m.role == "user");
            if let Some(cutoff) = last_user_idx {
                for msg in &mut out[..cutoff] {
                    msg.reasoning_content = None;
                }
            } else {
                for msg in &mut out {
                    msg.reasoning_content = None;
                }
            }
        }
    }
    out
}

pub(crate) fn parse_models_response(body: &str) -> Result<Vec<ModelInfo>, ProviderTransportError> {
    let val: Value = serde_json::from_str(body).map_err(|e| {
        ProviderTransportError::Protocol(len_core::ProviderError::DecodeError(format!(
            "invalid /v1/models JSON: {e}"
        )))
    })?;

    let mut entries_by_id: Vec<ModelInfo> = Vec::new();

    if let Some(data) = val.get("data").and_then(Value::as_array) {
        for item in data {
            if let Some(info) = parse_single_model_item(item) {
                entries_by_id.push(info);
            }
        }
    }

    if let Some(models_arr) = val.get("models").and_then(Value::as_array) {
        for item in models_arr {
            if let Some(extra) = parse_single_model_item(item) {
                if let Some(existing) = entries_by_id.iter_mut().find(|m| m.id == extra.id) {
                    if existing.context_length.is_none() {
                        existing.context_length = extra.context_length;
                    }
                    if existing.status == ModelLoadStatus::Unknown {
                        existing.status = extra.status;
                        existing.loaded = extra.loaded;
                    }
                    if existing.supports_tools.is_none() {
                        existing.supports_tools = extra.supports_tools;
                    }
                    if existing.supports_reasoning.is_none() {
                        existing.supports_reasoning = extra.supports_reasoning;
                    }
                    if existing.preserve_thinking.is_none() {
                        existing.preserve_thinking = extra.preserve_thinking;
                    }
                    if existing.supports_return_progress.is_none() {
                        existing.supports_return_progress = extra.supports_return_progress;
                    }
                } else {
                    entries_by_id.push(extra);
                }
            }
        }
    }

    Ok(entries_by_id)
}

fn parse_single_model_item(item: &Value) -> Option<ModelInfo> {
    let id = item
        .get("id")
        .or_else(|| item.get("model"))
        .or_else(|| item.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();

    let meta = item.get("meta");
    let context_length = nonzero_u32(
        meta.and_then(|m| m.get("n_ctx"))
            .and_then(Value::as_u64)
            .filter(|&n| n > 0),
    )
    .or_else(|| nonzero_u32(item.get("max_model_len").and_then(Value::as_u64)))
    .or_else(|| nonzero_u32(item.get("context_length").and_then(Value::as_u64)))
    .or_else(|| nonzero_u32(item.get("n_ctx").and_then(Value::as_u64)))
    .or_else(|| {
        nonzero_u32(
            meta.and_then(|m| m.get("n_ctx_train"))
                .and_then(Value::as_u64),
        )
    });

    let status_str = item
        .get("status")
        .and_then(|s| s.get("value").or(Some(s)))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase());

    let (status, loaded) = match status_str.as_deref() {
        Some("loaded") => (ModelLoadStatus::Loaded, Some(true)),
        Some("loading") => (ModelLoadStatus::Loading, Some(false)),
        Some("unloaded") => (ModelLoadStatus::Unloaded, Some(false)),
        _ => match item.get("loaded").and_then(Value::as_bool) {
            Some(true) => (ModelLoadStatus::Loaded, Some(true)),
            Some(false) => (ModelLoadStatus::Unloaded, Some(false)),
            None => (ModelLoadStatus::Unknown, None),
        },
    };

    let caps = item.get("capabilities");
    let supports_tools = caps
        .and_then(|c| c.get("tools").and_then(Value::as_bool))
        .or_else(|| {
            item.get("supported_parameters")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().any(|v| v.as_str() == Some("tools")))
        });
    let supports_reasoning = caps.and_then(|c| {
        c.get("reasoning")
            .or_else(|| c.get("thinking"))
            .and_then(Value::as_bool)
    });
    let preserve_thinking = caps
        .and_then(|c| c.get("preserve_thinking").and_then(Value::as_bool))
        .or_else(|| item.get("preserve_thinking").and_then(Value::as_bool));
    let supports_return_progress = caps
        .and_then(|c| c.get("return_progress").and_then(Value::as_bool))
        .or_else(|| {
            item.get("supports_return_progress")
                .and_then(Value::as_bool)
        });

    Some(ModelInfo {
        id,
        context_length,
        status,
        loaded,
        supports_tools,
        supports_reasoning,
        preserve_thinking,
        supports_return_progress,
    })
}

pub(crate) fn parse_health_response(status: u16, body: &str) -> HealthInfo {
    if status == 404 {
        return HealthInfo {
            available: false,
            supported: false,
            loading: false,
            status_text: None,
            slots_idle: None,
            slots_processing: None,
            error: None,
        };
    }

    let trimmed = body.trim();
    if status == 200 && trimmed.is_empty() {
        return HealthInfo {
            available: true,
            supported: false,
            loading: false,
            status_text: None,
            slots_idle: None,
            slots_processing: None,
            error: None,
        };
    }

    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        let status_text = val
            .get("status")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| {
                val.get("error")
                    .and_then(|e| e.get("message").or(Some(e)))
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
            });
        let slots_idle = val
            .get("slots_idle")
            .and_then(Value::as_u64)
            .map(|n| u32::try_from(n).unwrap_or(u32::MAX));
        let slots_processing = val
            .get("slots_processing")
            .and_then(Value::as_u64)
            .map(|n| u32::try_from(n).unwrap_or(u32::MAX));
        let loading = status == 503
            || status_text
                .as_deref()
                .is_some_and(|s| s.to_ascii_lowercase().contains("loading"));
        return HealthInfo {
            available: (200..300).contains(&status),
            supported: true,
            loading,
            status_text,
            slots_idle,
            slots_processing,
            error: None,
        };
    }

    HealthInfo {
        available: (200..300).contains(&status),
        supported: true,
        loading: status == 503,
        status_text: if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.chars().take(200).collect())
        },
        slots_idle: None,
        slots_processing: None,
        error: None,
    }
}

pub(crate) fn parse_props_response(body: &str) -> Result<PropsInfo, ProviderTransportError> {
    let val: Value = serde_json::from_str(body).map_err(|e| {
        ProviderTransportError::Protocol(len_core::ProviderError::DecodeError(format!(
            "invalid /props JSON: {e}"
        )))
    })?;

    let dgs = val.get("default_generation_settings");
    let context_length = nonzero_u32(dgs.and_then(|d| d.get("n_ctx")).and_then(Value::as_u64))
        .or_else(|| nonzero_u32(val.get("n_ctx").and_then(Value::as_u64)))
        .or_else(|| nonzero_u32(val.get("max_model_len").and_then(Value::as_u64)))
        .or_else(|| nonzero_u32(val.get("context_length").and_then(Value::as_u64)));

    let total_slots = nonzero_u32(val.get("total_slots").and_then(Value::as_u64));

    let template_caps = val
        .get("chat_template_caps")
        .or_else(|| val.get("capabilities"));

    let preserve_thinking = template_caps
        .and_then(|c| c.get("preserve_thinking").and_then(Value::as_bool))
        .or_else(|| val.get("preserve_thinking").and_then(Value::as_bool));
    let supports_tools = template_caps.and_then(|c| {
        c.get("supports_tools")
            .or_else(|| c.get("tools"))
            .and_then(Value::as_bool)
    });
    let supports_return_progress = template_caps
        .and_then(|c| {
            c.get("supports_return_progress")
                .or_else(|| c.get("return_progress"))
                .and_then(Value::as_bool)
        })
        .or_else(|| val.get("supports_return_progress").and_then(Value::as_bool));
    let supports_enable_thinking = template_caps
        .and_then(|c| {
            c.get("supports_enable_thinking")
                .or_else(|| c.get("enable_thinking"))
                .and_then(Value::as_bool)
        })
        .or_else(|| val.get("supports_enable_thinking").and_then(Value::as_bool));

    Ok(PropsInfo {
        context_length,
        total_slots,
        preserve_thinking,
        supports_tools,
        supports_return_progress,
        supports_enable_thinking,
    })
}

const fn nonzero_u32(raw: Option<u64>) -> Option<u32> {
    match raw {
        Some(0) | None => None,
        Some(n) => {
            if n > u32::MAX as u64 {
                Some(u32::MAX)
            } else {
                Some(n as u32)
            }
        }
    }
}

/// Parse an HTTP `Retry-After` header value (delta-seconds or RFC 9110 HTTP-date),
/// clamping the resulting delay to `[min, max]`.
#[must_use]
pub fn parse_retry_after_header(
    raw: &str,
    now: SystemTime,
    min: Duration,
    max: Duration,
) -> Option<Duration> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let secs = trimmed.parse::<u64>().ok()?;
        let dur = Duration::from_secs(secs);
        return Some(clamp_duration(dur, min, max));
    }

    let target = parse_http_date_to_system_time(trimmed)?;
    let delta = target.duration_since(now).unwrap_or(Duration::ZERO);
    Some(clamp_duration(delta, min, max))
}

pub(crate) fn emit_non_streaming_deltas<F>(outcome: &CompletionOutcome, on_delta: &mut F)
where
    F: FnMut(StreamDelta) + ?Sized,
{
    if !outcome.reasoning_content.is_empty() {
        on_delta(StreamDelta::Reasoning(outcome.reasoning_content.clone()));
    }
    if !outcome.content.is_empty() {
        on_delta(StreamDelta::Content(outcome.content.clone()));
    }
    for tc in &outcome.tool_calls {
        on_delta(StreamDelta::ToolCallStarted {
            name: tc.function.name.clone(),
        });
    }
}

pub(crate) fn extract_error_summary(status: u16, body: &str) -> String {
    if let Ok(val) = serde_json::from_str::<Value>(body) {
        if let Some(msg) = val
            .get("error")
            .and_then(|e| e.get("message").or(Some(e)))
            .and_then(Value::as_str)
        {
            return msg.to_string();
        }
        if let Some(msg) = val.get("message").and_then(Value::as_str) {
            return msg.to_string();
        }
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        format!("HTTP {status}")
    } else {
        trimmed.chars().take(240).collect()
    }
}

pub(crate) fn clamp_duration(dur: Duration, min: Duration, max: Duration) -> Duration {
    let hi = max.max(min);
    if dur < min {
        min
    } else if dur > hi {
        hi
    } else {
        dur
    }
}

fn parse_http_date_to_system_time(input: &str) -> Option<SystemTime> {
    // 1. IMF-fixdate: "Wed, 21 Oct 2015 07:28:00 GMT"
    if let Some((_dow, rest)) = input.split_once(", ") {
        let parts: Vec<&str> = rest.split_ascii_whitespace().collect();
        if parts.len() == 5 && parts[4].eq_ignore_ascii_case("GMT") {
            let day: i64 = parts[0].parse().ok()?;
            let month = parse_month(parts[1])?;
            let year: i64 = parts[2].parse().ok()?;
            let (hour, min, sec) = parse_hms(parts[3])?;
            return civil_to_system_time(year, month, day, hour, min, sec);
        }
        // 2. RFC 850: "Wednesday, 21-Oct-15 07:28:00 GMT"
        if parts.len() == 3 && parts[2].eq_ignore_ascii_case("GMT") {
            let dmy: Vec<&str> = parts[0].split('-').collect();
            if dmy.len() == 3 {
                let day: i64 = dmy[0].parse().ok()?;
                let month = parse_month(dmy[1])?;
                let yy: i64 = dmy[2].parse().ok()?;
                let year = if (0..100).contains(&yy) {
                    if yy >= 70 { 1900 + yy } else { 2000 + yy }
                } else {
                    return None;
                };
                let (hour, min, sec) = parse_hms(parts[1])?;
                return civil_to_system_time(year, month, day, hour, min, sec);
            }
        }
        return None;
    }

    // 3. ANSI C asctime(): "Wed Oct 21 07:28:00 2015"
    let parts: Vec<&str> = input.split_ascii_whitespace().collect();
    if parts.len() == 5 {
        let month = parse_month(parts[1])?;
        let day: i64 = parts[2].parse().ok()?;
        let (hour, min, sec) = parse_hms(parts[3])?;
        let year: i64 = parts[4].parse().ok()?;
        return civil_to_system_time(year, month, day, hour, min, sec);
    }

    None
}

fn parse_month(s: &str) -> Option<i64> {
    match s.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

fn parse_hms(s: &str) -> Option<(i64, i64, i64)> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 3 {
        return None;
    }
    let h: i64 = parts[0].parse().ok()?;
    let m: i64 = parts[1].parse().ok()?;
    let sec: i64 = parts[2].parse().ok()?;
    if (0..=23).contains(&h) && (0..=59).contains(&m) && (0..=60).contains(&sec) {
        Some((h, m, sec.min(59)))
    } else {
        None
    }
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    let y = year.checked_sub(i64::from(month <= 2))?;
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m_adj = month.checked_add(if month > 2 { -3 } else { 9 })?;
    let doy = m_adj
        .checked_mul(153)?
        .checked_add(2)?
        .checked_div(5)?
        .checked_add(day)?
        .checked_sub(1)?;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe / 4)?
        .checked_sub(yoe / 100)?
        .checked_add(doy)?;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

fn civil_to_system_time(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    min: i64,
    sec: i64,
) -> Option<SystemTime> {
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month);
    if !(1..=max_day).contains(&day) {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    let hms_secs = hour
        .checked_mul(3_600)?
        .checked_add(min.checked_mul(60)?)?
        .checked_add(sec)?;
    let total_secs = days.checked_mul(86_400)?.checked_add(hms_secs)?;
    if total_secs <= 0 {
        Some(UNIX_EPOCH)
    } else {
        Some(UNIX_EPOCH + Duration::from_secs(u64::try_from(total_secs).ok()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_serializes_signed_top_k_penalties_and_seed() {
        let mut cfg = ProviderConfig::default();
        cfg.sampling.top_k = Some(-1);
        cfg.sampling.presence_penalty = Some(0.25);
        cfg.sampling.frequency_penalty = Some(0.5);
        cfg.sampling.seed = Some(42);
        let req = CompletionRequest::new(Vec::new(), Vec::new());
        let val = build_chat_completion_payload(&cfg, &req, &ServerCapabilities::default(), None);
        assert_eq!(val["top_k"], serde_json::json!(-1));
        assert_eq!(val["presence_penalty"], serde_json::json!(0.25));
        assert_eq!(val["frequency_penalty"], serde_json::json!(0.5));
        assert_eq!(val["seed"], serde_json::json!(42));
    }
}
