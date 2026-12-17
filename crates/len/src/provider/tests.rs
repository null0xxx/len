use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};

use len_core::{
    ApiMessage, CompletionOutcome, MAX_COMPLETION_BYTES, MAX_METADATA_BODY_BYTES,
    MAX_SSE_LINE_BYTES, NetworkPolicy, ProviderError, ReasoningHistoryPolicy, StreamDelta,
    ThinkMode,
};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener};
use tokio_util::sync::CancellationToken;

use super::network::{
    PolicyDnsResolver, ResolvedEndpoint, extract_policy_transport_error, is_ip_allowed,
    validate_endpoint,
};
use super::{
    CompletionRequest, LlmTransport, LocalHttpProvider, ModelInfo, ModelLoadStatus, ProbeReport,
    PropsInfo, ProviderConfig, ProviderTransportError, ReplayMockProvider, ReplayTurn, SecretKey,
    ServerCapabilities, TimeoutConfig, WireByteCaps, api_key_from_env,
    build_chat_completion_payload, parse_retry_after_header,
};

#[derive(Debug)]
struct SequenceResolver {
    responses: Vec<Vec<SocketAddr>>,
    calls: AtomicUsize,
}

impl SequenceResolver {
    fn new(responses: Vec<Vec<SocketAddr>>) -> Self {
        Self {
            responses,
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Resolve for SequenceResolver {
    fn resolve(&self, _name: Name) -> Resolving {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        let addrs = self
            .responses
            .get(idx)
            .cloned()
            .unwrap_or_else(|| self.responses.last().cloned().unwrap_or_default());
        Box::pin(async move { Ok(Box::new(addrs.into_iter()) as Addrs) })
    }
}

#[test]
fn secret_key_is_redacted_in_debug_display_and_config() {
    let secret = SecretKey::new("sk-local-super-secret-token-999");
    let dbg = format!("{secret:?}");
    let disp = format!("{secret}");
    assert!(!dbg.contains("super-secret"));
    assert!(!disp.contains("super-secret"));
    assert!(dbg.contains("REDACTED"));
    assert_eq!(disp, "[REDACTED]");
    assert_eq!(secret.expose(), "sk-local-super-secret-token-999");

    let cfg = ProviderConfig {
        api_key: Some(secret),
        ..Default::default()
    };
    let cfg_dbg = format!("{cfg:?}");
    assert!(!cfg_dbg.contains("super-secret"));
    assert!(cfg_dbg.contains("REDACTED"));

    assert_eq!(api_key_from_env(), None);
}

#[test]
fn network_policy_ip_classification_enforces_law_i() {
    // Loopback permits 127.0.0.0/8, ::1, and IPv4-mapped ::ffff:127.0.0.0/104.
    assert!(is_ip_allowed(
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        NetworkPolicy::Loopback
    ));
    assert!(is_ip_allowed(
        IpAddr::V4(Ipv4Addr::new(127, 255, 0, 1)),
        NetworkPolicy::Loopback
    ));
    assert!(is_ip_allowed(
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        NetworkPolicy::Loopback
    ));
    assert!(is_ip_allowed(
        IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
        NetworkPolicy::Loopback
    ));
    assert!(is_ip_allowed(
        IpAddr::V6("::ffff:127.10.20.30".parse().unwrap()),
        NetworkPolicy::Loopback
    ));

    // Loopback denies private, link-local, unspecified, deprecated v4-compat, and public.
    for denied in [
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "169.254.169.254",
        "0.0.0.0",
        "8.8.8.8",
        "::",
        "::127.0.0.1",
        "fc00::1",
        "fe80::1",
        "::ffff:10.0.0.1",
        "::ffff:8.8.8.8",
        "2001:4860:4860::8888",
    ] {
        let ip: IpAddr = denied.parse().unwrap();
        assert!(
            !is_ip_allowed(ip, NetworkPolicy::Loopback),
            "Loopback should deny {denied}"
        );
    }

    // Private permits loopback + RFC1918 + RFC6598 + IPv6 ULA + IPv6 link-local.
    for allowed in [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.0.10",
        "100.64.0.1",
        "100.127.255.254",
        "::ffff:10.0.0.1",
        "::ffff:100.64.1.2",
        "fc00::1",
        "fd12:3456:789a::1",
        "fe80::1",
    ] {
        let ip: IpAddr = allowed.parse().unwrap();
        assert!(
            is_ip_allowed(ip, NetworkPolicy::Private),
            "Private should allow {allowed}"
        );
    }

    // Private unconditionally blocks public routable IPs, cloud metadata, unspecified, and out-of-range blocks.
    for denied in [
        "8.8.8.8",
        "1.1.1.1",
        "169.254.169.254",
        "172.15.255.255",
        "172.32.0.1",
        "100.63.255.255",
        "100.128.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "::",
        "::ffff:8.8.8.8",
        "::ffff:169.254.169.254",
        "fec0::1",
        "2001:4860:4860::8888",
    ] {
        let ip: IpAddr = denied.parse().unwrap();
        assert!(
            !is_ip_allowed(ip, NetworkPolicy::Private),
            "Private should deny {denied}"
        );
    }
}

#[test]
fn endpoint_validation_rejects_public_ips_bad_schemes_embedded_creds_and_plaintext_auth() {
    // Default loopback config succeeds
    let ok_cfg = ProviderConfig::default();
    assert!(matches!(
        validate_endpoint(&ok_cfg).unwrap(),
        ResolvedEndpoint::Tcp { .. }
    ));

    // Public IP rejected even under Private policy
    let pub_cfg = ProviderConfig {
        base_url: "http://8.8.8.8:8080/v1".to_string(),
        network_policy: NetworkPolicy::Private,
        ..Default::default()
    };
    assert!(matches!(
        validate_endpoint(&pub_cfg).unwrap_err(),
        ProviderTransportError::NetworkPolicyDenied { .. }
    ));

    // Cloud metadata IP rejected under Private policy
    let meta_cfg = ProviderConfig {
        base_url: "http://169.254.169.254/latest".to_string(),
        network_policy: NetworkPolicy::Private,
        ..Default::default()
    };
    assert!(matches!(
        validate_endpoint(&meta_cfg).unwrap_err(),
        ProviderTransportError::NetworkPolicyDenied { .. }
    ));

    // Embedded credentials rejected
    let cred_cfg = ProviderConfig {
        base_url: "http://user:pass@127.0.0.1:8080/v1".to_string(),
        ..Default::default()
    };
    assert!(matches!(
        validate_endpoint(&cred_cfg).unwrap_err(),
        ProviderTransportError::InvalidEndpoint(_)
    ));

    // Non-loopback plaintext HTTP auth refused unless allow_plaintext_auth = true
    let priv_auth_refused = ProviderConfig {
        base_url: "http://192.168.1.50:8080/v1".to_string(),
        network_policy: NetworkPolicy::Private,
        api_key: Some(SecretKey::new("local-token")),
        allow_plaintext_auth: false,
        ..Default::default()
    };
    assert!(matches!(
        validate_endpoint(&priv_auth_refused).unwrap_err(),
        ProviderTransportError::PlaintextAuthRefused(_)
    ));

    // Opt-in allow_plaintext_auth permits private HTTP + key
    let priv_auth_allowed = ProviderConfig {
        allow_plaintext_auth: true,
        ..priv_auth_refused
    };
    assert!(validate_endpoint(&priv_auth_allowed).is_ok());

    // Loopback plaintext HTTP + key is permitted without allow_plaintext_auth
    let loopback_auth = ProviderConfig {
        base_url: "http://127.0.0.1:8080/v1".to_string(),
        api_key: Some(SecretKey::new("local-token")),
        allow_plaintext_auth: false,
        ..Default::default()
    };
    assert!(validate_endpoint(&loopback_auth).is_ok());

    // UDS via unix:// and explicit unix_socket work under both policies and allow API key
    let uds_url_cfg = ProviderConfig {
        base_url: "unix:///tmp/len-provider-test.sock".to_string(),
        api_key: Some(SecretKey::new("local-token")),
        ..Default::default()
    };
    assert!(matches!(
        validate_endpoint(&uds_url_cfg).unwrap(),
        ResolvedEndpoint::Unix { socket_path, .. } if socket_path.as_path() == Path::new("/tmp/len-provider-test.sock")
    ));

    let uds_field_cfg = ProviderConfig {
        base_url: "http://localhost/v1".to_string(),
        unix_socket: Some(PathBuf::from("/tmp/len-explicit.sock")),
        api_key: Some(SecretKey::new("local-token")),
        ..Default::default()
    };
    assert!(matches!(
        validate_endpoint(&uds_field_cfg).unwrap(),
        ResolvedEndpoint::Unix { socket_path, .. } if socket_path.as_path() == Path::new("/tmp/len-explicit.sock")
    ));

    // HTTPS behavior depends on `tls` feature
    let https_cfg = ProviderConfig {
        base_url: "https://192.168.1.50:8443/v1".to_string(),
        network_policy: NetworkPolicy::Private,
        api_key: Some(SecretKey::new("local-token")),
        allow_plaintext_auth: false,
        ..Default::default()
    };
    #[cfg(not(feature = "tls"))]
    assert!(matches!(
        validate_endpoint(&https_cfg).unwrap_err(),
        ProviderTransportError::TlsFeatureDisabled(_)
    ));
    #[cfg(feature = "tls")]
    assert!(validate_endpoint(&https_cfg).is_ok());
}

#[tokio::test]
async fn policy_dns_resolver_blocks_mixed_addrs_rebinding_and_non_loopback_plaintext_auth() {
    // 1. Mixed [127.0.0.1, 8.8.8.8] must fail closed ("only when every resolved IP is loopback")
    let mixed = Arc::new(SequenceResolver::new(vec![vec![
        "127.0.0.1:8080".parse().unwrap(),
        "8.8.8.8:8080".parse().unwrap(),
    ]]));
    let resolver = PolicyDnsResolver::with_inner(NetworkPolicy::Loopback, false, mixed);
    let err = resolver
        .resolve("localhost".parse().unwrap())
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("network policy"));

    // 2. Empty DNS resolution fails closed
    let empty = Arc::new(SequenceResolver::new(vec![vec![]]));
    let empty_resolver = PolicyDnsResolver::with_inner(NetworkPolicy::Private, false, empty);
    assert!(
        empty_resolver
            .resolve("empty.local".parse().unwrap())
            .await
            .is_err()
    );

    // 3. DNS rebinding: 1st lookup returns 127.0.0.1 (ok), 2nd returns 93.184.216.34 (blocked)
    let rebind_inner = Arc::new(SequenceResolver::new(vec![
        vec!["127.0.0.1:8080".parse().unwrap()],
        vec!["93.184.216.34:8080".parse().unwrap()],
    ]));
    let rebind_resolver =
        PolicyDnsResolver::with_inner(NetworkPolicy::Loopback, false, rebind_inner.clone());
    let first: Vec<SocketAddr> = rebind_resolver
        .resolve("rebind.localhost".parse().unwrap())
        .await
        .unwrap()
        .collect();
    assert_eq!(first, vec!["127.0.0.1:8080".parse::<SocketAddr>().unwrap()]);
    let second_err = rebind_resolver
        .resolve("rebind.localhost".parse().unwrap())
        .await
        .err()
        .unwrap();
    assert!(second_err.to_string().contains("network policy"));
    assert_eq!(rebind_inner.call_count(), 2);

    // 4. Plaintext HTTP auth over DNS-resolved private IP is refused when require_loopback_only=true
    let priv_dns = Arc::new(SequenceResolver::new(vec![vec![
        "192.168.1.50:8080".parse().unwrap(),
    ]]));
    let auth_guard_resolver = PolicyDnsResolver::with_inner(NetworkPolicy::Private, true, priv_dns);
    assert!(
        auth_guard_resolver
            .resolve("lan.local".parse().unwrap())
            .await
            .is_err()
    );

    // 5. Production GaiResolver under Loopback rejects non-localhost hostnames without DNS egress
    let prod_loopback = PolicyDnsResolver::new(NetworkPolicy::Loopback, false);
    let egress_err = prod_loopback
        .resolve("external.example.com".parse().unwrap())
        .await
        .err()
        .unwrap();
    assert!(egress_err.to_string().contains("localhost"));
}

#[tokio::test]
async fn effective_loopback_policy_blocks_non_localhost_upfront_in_dns_and_http_unix_rejects_query_fragment()
 {
    // 1. PolicyDnsResolver under Private + plaintext_auth_requires_loopback=true enforces effective Loopback
    //    without triggering SystemDnsResolver and maps to PlaintextAuthRefused.
    let auth_prod = PolicyDnsResolver::new(NetworkPolicy::Private, true);
    let dns_err = auth_prod
        .resolve("external.example.com".parse().unwrap())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(
            extract_policy_transport_error(dns_err.as_ref()),
            Some(ProviderTransportError::PlaintextAuthRefused(_))
        ),
        "expected PlaintextAuthRefused, got: {dns_err}"
    );

    let loopback_auth_prod = PolicyDnsResolver::new(NetworkPolicy::Loopback, true);
    let loopback_dns_err = loopback_auth_prod
        .resolve("external.example.com".parse().unwrap())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(
            extract_policy_transport_error(loopback_dns_err.as_ref()),
            Some(ProviderTransportError::NetworkPolicyDenied { .. })
        ),
        "expected NetworkPolicyDenied under Loopback policy, got: {loopback_dns_err}"
    );

    // 2. validate_endpoint rejects !is_localhost_domain upfront when effective_policy == Loopback.
    let loopback_domain = ProviderConfig {
        base_url: "http://example.com:8080/v1".to_string(),
        network_policy: NetworkPolicy::Loopback,
        ..Default::default()
    };
    assert!(matches!(
        validate_endpoint(&loopback_domain).unwrap_err(),
        ProviderTransportError::NetworkPolicyDenied { .. }
    ));

    let plaintext_domain = ProviderConfig {
        base_url: "http://lan-box.local:8080/v1".to_string(),
        network_policy: NetworkPolicy::Private,
        api_key: Some(SecretKey::new("secret-token")),
        allow_plaintext_auth: false,
        ..Default::default()
    };
    assert!(matches!(
        validate_endpoint(&plaintext_domain).unwrap_err(),
        ProviderTransportError::PlaintextAuthRefused(_)
    ));

    // Localhost domains remain permitted upfront (subject to PolicyDnsResolver at connect time).
    let ok_localhost = ProviderConfig {
        base_url: "http://sub.localhost:8080/v1".to_string(),
        network_policy: NetworkPolicy::Loopback,
        api_key: Some(SecretKey::new("secret-token")),
        allow_plaintext_auth: false,
        ..Default::default()
    };
    assert!(validate_endpoint(&ok_localhost).is_ok());

    // 3. http+unix:// rejects query parameters and fragments just like TCP URLs.
    for bad_http_unix in [
        "http+unix://%2Ftmp%2Flen.sock/v1?foo=bar",
        "http+unix://%2Ftmp%2Flen.sock/v1#frag",
        "http+unix://%2Ftmp%2Flen.sock?foo=bar",
        "http+unix://%2Ftmp%2Flen.sock#frag",
    ] {
        let err = validate_endpoint(&ProviderConfig {
            base_url: bad_http_unix.to_string(),
            ..Default::default()
        })
        .unwrap_err();
        assert!(
            matches!(err, ProviderTransportError::InvalidEndpoint(_)),
            "expected InvalidEndpoint for {bad_http_unix}, got {err:?}"
        );
    }
}

#[test]
fn chat_completion_payload_gates_optional_fields_and_applies_reasoning_history_policy() {
    let messages = vec![
        ApiMessage::system("You are a local assistant."),
        ApiMessage::user("Turn 1 prompt"),
        ApiMessage::assistant(
            Some("Turn 1 reply".to_string()),
            Some("Turn 1 thinking".to_string()),
            None,
        ),
        ApiMessage::user("Turn 2 prompt"),
        ApiMessage::assistant(
            Some("Turn 2 partial".to_string()),
            Some("Turn 2 thinking".to_string()),
            None,
        ),
    ];

    // Default config: omits all non-standard fields and strips prior-turn reasoning under CurrentTurn.
    let cfg = ProviderConfig {
        model: Some("local-model".to_string()),
        ..Default::default()
    };
    let req = CompletionRequest::new(messages.clone(), vec![]);
    let caps = ServerCapabilities::default();

    let payload = build_chat_completion_payload(&cfg, &req, &caps, None);
    let obj = payload.as_object().unwrap();
    for omitted in [
        "return_progress",
        "top_k",
        "min_p",
        "repetition_penalty",
        "reasoning_effort",
        "enable_thinking",
        "tools",
        "max_tokens",
    ] {
        assert!(
            !obj.contains_key(omitted),
            "default payload must omit unconfigured '{omitted}'"
        );
    }
    assert_eq!(obj["model"], "local-model");
    assert_eq!(obj["stream"], true);
    assert_eq!(obj["stream_options"]["include_usage"], true);

    let wire_msgs = obj["messages"].as_array().unwrap();
    assert!(wire_msgs[2].get("reasoning_content").is_none());
    assert_eq!(wire_msgs[4]["reasoning_content"], "Turn 2 thinking");

    // PreserveAll keeps both turns' reasoning_content; disabled_fields strips specific rejected fields.
    let mut preserve_cfg = cfg.clone();
    preserve_cfg.reasoning_history_policy = ReasoningHistoryPolicy::PreserveAll;
    preserve_cfg.sampling.top_k = Some(40);
    preserve_cfg.sampling.min_p = Some(0.05);
    preserve_cfg.sampling.repetition_penalty = Some(1.1);
    preserve_cfg.sampling.reasoning_effort = Some("medium".to_string());
    preserve_cfg.sampling.enable_thinking = Some(true);
    preserve_cfg.sampling.return_progress = Some(true);

    let mut preserve_caps = ServerCapabilities {
        effective_reasoning_history: ReasoningHistoryPolicy::PreserveAll,
        ..Default::default()
    };
    preserve_caps.disabled_fields.insert("top_k".to_string());

    let p2 = build_chat_completion_payload(&preserve_cfg, &req, &preserve_caps, None);
    let obj2 = p2.as_object().unwrap();
    assert!(!obj2.contains_key("top_k"));
    assert_eq!(obj2["min_p"], 0.05);
    assert_eq!(obj2["repetition_penalty"], 1.1);
    assert_eq!(obj2["reasoning_effort"], "medium");
    assert_eq!(obj2["enable_thinking"], true);
    assert_eq!(obj2["return_progress"], true);
    assert_eq!(obj2["messages"][2]["reasoning_content"], "Turn 1 thinking");
    assert_eq!(obj2["messages"][4]["reasoning_content"], "Turn 2 thinking");

    // Omit policy strips all reasoning_content.
    let mut omit_req = req;
    omit_req.reasoning_history_policy = Some(ReasoningHistoryPolicy::Omit);
    let p3 = build_chat_completion_payload(&preserve_cfg, &omit_req, &preserve_caps, None);
    assert!(p3["messages"][2].get("reasoning_content").is_none());
    assert!(p3["messages"][4].get("reasoning_content").is_none());

    // Capability-detected return_progress & enable_thinking are included even when sampling fields are None.
    let cap_detected = ServerCapabilities {
        supports_return_progress: true,
        supports_enable_thinking: true,
        ..Default::default()
    };
    let p4 = build_chat_completion_payload(
        &cfg,
        &CompletionRequest::new(messages, vec![]),
        &cap_detected,
        None,
    );
    assert_eq!(p4["return_progress"], true);
    assert_eq!(p4["enable_thinking"], true);
}

#[tokio::test]
async fn empty_or_whitespace_model_falls_back_to_config_and_discovered_model() {
    let caps = ServerCapabilities::default();

    // 1. Empty/whitespace request.model falls back to config.model.
    let cfg_with_model = ProviderConfig {
        model: Some("cfg-model".to_string()),
        ..Default::default()
    };
    let mut req_blank = CompletionRequest::new(vec![ApiMessage::user("hi")], vec![]);
    req_blank.model = Some("   \t ".to_string());
    let p1 = build_chat_completion_payload(&cfg_with_model, &req_blank, &caps, Some("disc-model"));
    assert_eq!(p1["model"], "cfg-model");

    // 2. Empty/whitespace request.model and config.model fall back to discovered_model.
    let cfg_blank = ProviderConfig {
        model: Some("   ".to_string()),
        ..Default::default()
    };
    let p2 = build_chat_completion_payload(&cfg_blank, &req_blank, &caps, Some("disc-model"));
    assert_eq!(p2["model"], "disc-model");

    // 3. LocalHttpProvider::probe treats Some("   ") config.model as unset so auto-discovery works.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured_chat_body = Arc::new(tokio::sync::Mutex::new(String::new()));
    let captured_srv = captured_chat_body.clone();

    let srv = tokio::spawn(async move {
        for _ in 0..3 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut sock).await;
            let path = req.request_line.split_whitespace().nth(1).unwrap_or("");
            let resp = match path {
                "/v1/models" => {
                    let body =
                        r#"{"data":[{"id":"auto-discovered","status":{"value":"unloaded"}}]}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                }
                "/health" => {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                }
                "/v1/chat/completions" => {
                    *captured_srv.lock().await = req.body;
                    let body = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                }
                other => panic!("unexpected path {other}"),
            };
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let cfg = ProviderConfig {
        base_url: format!("http://{addr}/v1"),
        model: Some("   ".to_string()),
        ..Default::default()
    };
    let provider = LocalHttpProvider::new(cfg).unwrap();
    let cancel = CancellationToken::new();

    let report = provider.probe(&cancel).await.unwrap();
    assert!(report.auto_selected);
    assert_eq!(report.selected_model.as_deref(), Some("auto-discovered"));

    let out = provider
        .chat_completion(req_blank, &mut |_| {}, &cancel)
        .await
        .unwrap();
    assert_eq!(out.content, "ok");

    srv.await.unwrap();
    let sent: serde_json::Value = serde_json::from_str(&captured_chat_body.lock().await).unwrap();
    assert_eq!(sent["model"], "auto-discovered");
}

#[test]
fn retry_after_parser_handles_delta_seconds_http_dates_and_clamping() {
    let min = Duration::from_millis(250);
    let max = Duration::from_secs(30);
    let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000); // 2023-11-14T22:13:20Z

    assert_eq!(parse_retry_after_header("0", now, min, max), Some(min));
    assert_eq!(
        parse_retry_after_header("5", now, min, max),
        Some(Duration::from_secs(5))
    );
    assert_eq!(parse_retry_after_header("120", now, min, max), Some(max));
    assert_eq!(parse_retry_after_header("-1", now, min, max), None);
    assert_eq!(parse_retry_after_header("bogus", now, min, max), None);

    // IMF-fixdate 12 seconds in future from 2023-11-14 22:13:20 GMT -> 22:13:32 GMT
    assert_eq!(
        parse_retry_after_header("Tue, 14 Nov 2023 22:13:32 GMT", now, min, max),
        Some(Duration::from_secs(12))
    );
    // Past HTTP-date clamps up to min (250ms)
    assert_eq!(
        parse_retry_after_header("Wed, 21 Oct 2015 07:28:00 GMT", now, min, max),
        Some(min)
    );
    // Far future HTTP-date clamps down to max (30s)
    assert_eq!(
        parse_retry_after_header("Tue, 14 Nov 2023 22:20:00 GMT", now, min, max),
        Some(max)
    );
}

#[test]
fn retry_after_parser_rejects_extreme_overflow_and_out_of_range_years() {
    let min = Duration::from_millis(250);
    let max = Duration::from_secs(30);
    let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);

    // Hostile extreme years that previously panicked on i64 overflow in days_from_civil.
    assert_eq!(
        parse_retry_after_header("Wed, 21 Oct 999999999999999999 07:28:00 GMT", now, min, max),
        None
    );
    assert_eq!(
        parse_retry_after_header(
            "Wed, 21 Jan -9223372036854775808 07:28:00 GMT",
            now,
            min,
            max
        ),
        None
    );
    assert_eq!(
        parse_retry_after_header("Wed Oct 21 07:28:00 999999999999999999", now, min, max),
        None
    );
    assert_eq!(
        parse_retry_after_header("Wed Jan 21 07:28:00 -9223372036854775808", now, min, max),
        None
    );
    // Out-of-bounds years per RFC 9110 4-digit years
    assert_eq!(
        parse_retry_after_header("Wed, 21 Oct 0000 07:28:00 GMT", now, min, max),
        None
    );
    assert_eq!(
        parse_retry_after_header("Wed, 21 Oct 10000 07:28:00 GMT", now, min, max),
        None
    );
    // Valid boundary years (0001..=9999) behave deterministically without panic
    assert_eq!(
        parse_retry_after_header("Wed, 21 Oct 1960 07:28:00 GMT", now, min, max),
        Some(min)
    );
    assert_eq!(
        parse_retry_after_header("Fri, 31 Dec 9999 23:59:59 GMT", now, min, max),
        Some(max)
    );
}

#[tokio::test]
async fn replay_mock_provider_implements_llm_transport_probes_sse_errors_and_recording() {
    let probe_report = ProbeReport {
        models: vec![ModelInfo {
            id: "replay-model".to_string(),
            context_length: Some(32768),
            status: ModelLoadStatus::Unloaded,
            loaded: Some(false),
            ..Default::default()
        }],
        selected_model: Some("replay-model".to_string()),
        auto_selected: true,
        selected_model_loaded: false,
        context_length: Some(32768),
        ..Default::default()
    };
    let props = PropsInfo {
        context_length: Some(65536),
        total_slots: Some(2),
        preserve_thinking: Some(true),
        supports_tools: Some(true),
        supports_return_progress: Some(true),
        supports_enable_thinking: Some(false),
    };

    let mock = Arc::new(
        ReplayMockProvider::new("sess-1")
            .with_probe(probe_report)
            .with_props(props)
            .push_turn(ReplayTurn::StreamSseLines {
                lines: vec![
                    r#"data: {"choices":[{"delta":{"content":"<think>plan</think>hello"}}]}"#
                        .to_string(),
                    "data: [DONE]".to_string(),
                ],
                think_mode: ThinkMode::Tagged,
            })
            .push_turn(ReplayTurn::StreamSseLines {
                lines: vec![r#"data: {"choices":[{"delta":{"content":"partial"}}]}"#.to_string()],
                think_mode: ThinkMode::Off,
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![StreamDelta::Content("scripted".to_string())],
                outcome: CompletionOutcome {
                    content: "scripted".to_string(),
                    reasoning_content: String::new(),
                    tool_calls: vec![],
                    finish_reason: "stop".to_string(),
                    usage: None,
                    timings: None,
                    wall_ms: 5,
                },
            }),
    );
    let transport: Arc<dyn LlmTransport> = mock.clone();

    let cancel = CancellationToken::new();
    assert_eq!(transport.session_id(), "sess-1");

    // Lazy props gating: unloaded before completion -> probe_props_if_ready returns None
    let p1 = transport.probe(&cancel).await.unwrap();
    assert!(p1.props.is_none());
    assert!(
        transport
            .probe_props_if_ready(&cancel)
            .await
            .unwrap()
            .is_none()
    );

    // Turn 1: SSE stream with <think> and [DONE]
    let mut deltas = Vec::new();
    let out1 = transport
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("hi")], vec![]),
            &mut |d| deltas.push(d),
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(out1.reasoning_content, "plan");
    assert_eq!(out1.content, "hello");
    assert!(deltas.contains(&StreamDelta::Reasoning("plan".to_string())));
    assert!(deltas.contains(&StreamDelta::Content("hello".to_string())));

    // After first completion, lazy props becomes available and promotes preserve_thinking
    let lazy_props = transport
        .probe_props_if_ready(&cancel)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(lazy_props.context_length, Some(65536));
    assert!(transport.capabilities().preserve_thinking);
    assert_eq!(
        transport.capabilities().effective_reasoning_history,
        ReasoningHistoryPolicy::PreserveAll
    );

    // Turn 2: Missing [DONE] strictly yields PrematureEof
    let err2 = transport
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("drop")], vec![]),
            &mut |_| {},
            &cancel,
        )
        .await
        .unwrap_err();
    assert_eq!(
        err2,
        ProviderTransportError::Protocol(ProviderError::PrematureEof)
    );

    // Turn 3: Direct outcome
    let out3 = transport
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("next")], vec![]),
            &mut |_| {},
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(out3.content, "scripted");

    // Turn 4: Queue exhausted -> ReplayExhausted
    let err4 = transport
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("exhaust")], vec![]),
            &mut |_| {},
            &cancel,
        )
        .await
        .unwrap_err();
    assert_eq!(err4, ProviderTransportError::ReplayExhausted);
    assert_eq!(mock.recorded_requests().len(), 4);
    assert_eq!(
        mock.recorded_requests()[0].messages[0].content.as_deref(),
        Some("hi")
    );

    // Cancellation fails before consuming turns
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert_eq!(
        transport
            .chat_completion(
                CompletionRequest::new(vec![ApiMessage::user("cancel")], vec![]),
                &mut |_| {},
                &cancelled,
            )
            .await
            .unwrap_err(),
        ProviderTransportError::Cancelled
    );
}

#[tokio::test]
async fn replay_mock_respects_disabled_reasoning_fields_on_props_merge() {
    for disabled_field in ["reasoning_content", "reasoning"] {
        let mut initial_caps = ServerCapabilities::default();
        initial_caps
            .disabled_fields
            .insert(disabled_field.to_string());
        let report = ProbeReport {
            models: vec![ModelInfo {
                id: "m".to_string(),
                status: ModelLoadStatus::Loaded,
                loaded: Some(true),
                preserve_thinking: Some(true),
                ..Default::default()
            }],
            selected_model: Some("m".to_string()),
            selected_model_loaded: true,
            capabilities: initial_caps,
            ..Default::default()
        };
        let props = PropsInfo {
            preserve_thinking: Some(true),
            ..Default::default()
        };
        let mock = ReplayMockProvider::new("s-guard")
            .with_probe(report)
            .with_props(props);
        let cancel = CancellationToken::new();
        let probed = mock.probe(&cancel).await.unwrap();
        assert!(probed.capabilities.preserve_thinking);
        assert_eq!(
            probed.capabilities.effective_reasoning_history,
            ReasoningHistoryPolicy::CurrentTurn,
            "disabled field '{disabled_field}' must block promotion to PreserveAll"
        );
    }
}

#[tokio::test]
async fn replay_mock_non_streaming_json_emits_reasoning_content_and_tool_call_started_deltas() {
    let body = r#"{
        "choices": [{
            "message": {
                "role": "assistant",
                "reasoning_content": "inspecting tree",
                "content": "Running tools",
                "tool_calls": [
                    {"id": "call_1", "type": "function", "function": {"name": "read_file", "arguments": "{\"path\":\"a.rs\"}"}},
                    {"id": "call_2", "type": "function", "function": {"name": "grep_search", "arguments": "{\"query\":\"foo\"}"}}
                ]
            },
            "finish_reason": "tool_calls"
        }]
    }"#;
    let mock = ReplayMockProvider::new("s-ns").push_turn(ReplayTurn::NonStreamingJson {
        body: body.to_string(),
        think_mode: ThinkMode::Tagged,
    });
    let cancel = CancellationToken::new();
    let mut deltas = Vec::new();
    let outcome = mock
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("check")], vec![]),
            &mut |d| deltas.push(d),
            &cancel,
        )
        .await
        .unwrap();

    assert_eq!(outcome.reasoning_content, "inspecting tree");
    assert_eq!(outcome.content, "Running tools");
    assert_eq!(outcome.finish_reason, "tool_calls");
    assert_eq!(outcome.tool_calls.len(), 2);
    assert_eq!(
        deltas,
        vec![
            StreamDelta::Reasoning("inspecting tree".to_string()),
            StreamDelta::Content("Running tools".to_string()),
            StreamDelta::ToolCallStarted {
                name: "read_file".to_string(),
            },
            StreamDelta::ToolCallStarted {
                name: "grep_search".to_string(),
            },
        ]
    );
}

#[derive(Debug)]
struct CapturedHttpRequest {
    request_line: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl CapturedHttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        let target = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == target)
            .map(|(_, v)| v.as_str())
    }
}

async fn read_http_request<S>(stream: &mut S) -> CapturedHttpRequest
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    reader.read_line(&mut request_line).await.unwrap();

    let mut headers = Vec::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let val = v.trim().to_string();
            if k.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().unwrap_or(0);
            }
            headers.push((k.trim().to_string(), val));
        }
    }

    let mut body_bytes = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body_bytes).await.unwrap();
    }
    CapturedHttpRequest {
        request_line: request_line.trim().to_string(),
        headers,
        body: String::from_utf8_lossy(&body_bytes).into_owned(),
    }
}

#[tokio::test]
async fn ssrf_redirect_refusal_never_contacts_redirect_target() {
    let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_addr = trap.local_addr().unwrap();
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_hits_srv = trap_hits.clone();
    let trap_task = tokio::spawn(async move {
        while let Ok((_sock, _)) = trap.accept().await {
            trap_hits_srv.fetch_add(1, Ordering::SeqCst);
        }
    });

    let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary_addr = primary.local_addr().unwrap();
    let primary_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = primary.accept().await.unwrap();
            let _req = read_http_request(&mut sock).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{trap_addr}/secret\r\nContent-Length: 8\r\nConnection: close\r\n\r\nredirect"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let cfg = ProviderConfig {
        base_url: format!("http://{primary_addr}/v1"),
        model: Some("test-model".to_string()),
        ..Default::default()
    };
    let provider = LocalHttpProvider::new(cfg).unwrap();
    let cancel = CancellationToken::new();

    let probe_err = provider.probe(&cancel).await.unwrap_err();
    assert_eq!(probe_err.http_status_and_body().0, Some(302));

    let chat_err = provider
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("hi")], vec![]),
            &mut |_| {},
            &cancel,
        )
        .await
        .unwrap_err();
    assert_eq!(chat_err.http_status_and_body().0, Some(302));
    assert_eq!(trap_hits.load(Ordering::SeqCst), 0);

    primary_task.await.unwrap();
    trap_task.abort();
}

#[tokio::test]
async fn dns_rebinding_rejection_blocks_second_request_before_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = hits.clone();
    let (keepalive_tx, keepalive_rx) = tokio::sync::oneshot::channel::<()>();

    let srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let _req = read_http_request(&mut sock).await;
            let body =
                "data: {\"choices\":[{\"delta\":{\"content\":\"first ok\"}}]}\n\ndata: [DONE]\n\n";
            // Omit `Connection: close` and hold `sock` open across the 2nd request so
            // `.pool_max_idle_per_host(0)` genuinely forces a fresh TCP connection + DNS lookup.
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            let _ = keepalive_rx.await;
        }
    });

    let rebind_resolver = Arc::new(SequenceResolver::new(vec![
        vec![addr],
        vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            addr.port(),
        )],
    ]));

    let cfg = ProviderConfig {
        base_url: format!("http://rebind.localhost:{}/v1", addr.port()),
        model: Some("test-model".to_string()),
        ..Default::default()
    };
    let provider = LocalHttpProvider::with_dns_resolver(cfg, rebind_resolver.clone()).unwrap();
    let cancel = CancellationToken::new();

    let out1 = provider
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("1")], vec![]),
            &mut |_| {},
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(out1.content, "first ok");

    // pool_max_idle_per_host(0) forces fresh DNS resolve on 2nd request -> rebounds to public IP -> blocked
    let err2 = provider
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("2")], vec![]),
            &mut |_| {},
            &cancel,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err2, ProviderTransportError::NetworkPolicyDenied { .. }),
        "expected NetworkPolicyDenied on rebind, got {err2:?}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(rebind_resolver.call_count(), 2);

    let _ = keepalive_tx.send(());
    srv.await.unwrap();
}

#[tokio::test]
async fn non_loopback_plaintext_auth_refused_for_dns_resolved_private_ip_and_allowed_on_loopback() {
    let priv_resolver = Arc::new(SequenceResolver::new(vec![vec![
        "192.168.1.50:8080".parse().unwrap(),
    ]]));
    let priv_cfg = ProviderConfig {
        base_url: "http://lan-box.localhost:8080/v1".to_string(),
        network_policy: NetworkPolicy::Private,
        api_key: Some(SecretKey::new("secret-token")),
        allow_plaintext_auth: false,
        ..Default::default()
    };
    let priv_provider = LocalHttpProvider::with_dns_resolver(priv_cfg, priv_resolver).unwrap();
    let err = priv_provider
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("hi")], vec![]),
            &mut |_| {},
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ProviderTransportError::PlaintextAuthRefused(_)
    ));

    // Loopback plaintext HTTP with API key succeeds and delivers Authorization header.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let req = read_http_request(&mut sock).await;
        assert_eq!(req.header("authorization"), Some("Bearer loop-secret"));
        let body = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
    });

    let ok_cfg = ProviderConfig {
        base_url: format!("http://{addr}/v1"),
        api_key: Some(SecretKey::new("loop-secret")),
        allow_plaintext_auth: false,
        ..Default::default()
    };
    let ok_provider = LocalHttpProvider::new(ok_cfg).unwrap();
    let out = ok_provider
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("hi")], vec![]),
            &mut |_| {},
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(out.content, "ok");
    srv.await.unwrap();
}

#[tokio::test]
async fn capability_probe_ordering_empty_health_nonblocking_and_lazy_props() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let order = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let order_srv = order.clone();

    let srv = tokio::spawn(async move {
        // Expect 4 requests:
        // 1: GET /v1/models (context_length=0 -> Unknown, unloaded)
        // 2: GET /health (200 empty body)
        // 3: POST /v1/chat/completions
        // 4: GET /props (only after first completion!)
        for idx in 0..4 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut sock).await;
            let path = req
                .request_line
                .split_whitespace()
                .nth(1)
                .unwrap_or("")
                .to_string();
            order_srv.lock().await.push(path.clone());

            let resp = match (idx, path.as_str()) {
                (0, "/v1/models") => {
                    let body = r#"{"data":[{"id":"auto-m","context_length":0,"status":{"value":"unloaded"}}]}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                }
                (1, "/health") => {
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                }
                (2, "/v1/chat/completions") => {
                    let body = "data: {\"choices\":[{\"delta\":{\"content\":\"done\"}}]}\n\ndata: [DONE]\n\n";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                }
                (3, "/props") => {
                    let body = r#"{"default_generation_settings":{"n_ctx":16384},"total_slots":2,"chat_template_caps":{"preserve_thinking":true,"supports_tools":true,"supports_return_progress":true}}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                }
                other => panic!("unexpected request step {other:?}"),
            };
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let cfg = ProviderConfig {
        base_url: format!("http://{addr}/v1"),
        ..Default::default()
    };
    let provider = LocalHttpProvider::new(cfg).unwrap();
    let cancel = CancellationToken::new();

    let report = provider.probe(&cancel).await.unwrap();
    assert_eq!(report.selected_model.as_deref(), Some("auto-m"));
    assert!(report.auto_selected);
    assert!(!report.selected_model_loaded);
    assert_eq!(report.context_length, None); // 0 treated as Unknown
    assert!(report.health.available);
    assert!(!report.health.supported);
    assert!(report.props.is_none()); // /props NOT called before loaded/completion!

    assert!(
        provider
            .probe_props_if_ready(&cancel)
            .await
            .unwrap()
            .is_none()
    );

    let outcome = provider
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("hi")], vec![]),
            &mut |_| {},
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(outcome.content, "done");

    let props = provider
        .probe_props_if_ready(&cancel)
        .await
        .unwrap()
        .expect("/props should run lazily after first completion");
    assert_eq!(props.context_length, Some(16384));
    assert_eq!(props.preserve_thinking, Some(true));
    assert_eq!(
        provider.capabilities().effective_reasoning_history,
        ReasoningHistoryPolicy::PreserveAll
    );

    srv.await.unwrap();
    let recorded = order.lock().await.clone();
    assert_eq!(
        recorded,
        vec!["/v1/models", "/health", "/v1/chat/completions", "/props"]
    );
}

#[tokio::test]
async fn slow_or_404_health_never_gates_chat_completion_and_loaded_triggers_props() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        // 1: /v1/models (loaded=true, meta.n_ctx=8192)
        // 2: /health -> 404
        // 3: /props -> 200
        // 4: /v1/chat/completions -> 200
        for _ in 0..4 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut sock).await;
            let path = req.request_line.split_whitespace().nth(1).unwrap_or("");
            let resp = match path {
                "/v1/models" => {
                    let body = r#"{"data":[{"id":"m1","meta":{"n_ctx":8192},"status":{"value":"loaded"}}]}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                }
                "/health" => "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found".to_string(),
                "/props" => {
                    let body = r#"{"default_generation_settings":{"n_ctx":8192}}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                }
                "/v1/chat/completions" => {
                    let body = "data: {\"choices\":[{\"delta\":{\"content\":\"ready\"}}]}\n\ndata: [DONE]\n\n";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                }
                other => panic!("unexpected {other}"),
            };
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let cfg = ProviderConfig {
        base_url: format!("http://{addr}/v1"),
        model: Some("m1".to_string()),
        ..Default::default()
    };
    let provider = LocalHttpProvider::new(cfg).unwrap();
    let cancel = CancellationToken::new();

    let report = provider.probe(&cancel).await.unwrap();
    assert!(report.selected_model_loaded);
    assert_eq!(report.context_length, Some(8192));
    assert!(!report.health.available);
    assert!(!report.health.supported);
    assert!(report.props.is_some());

    let out = provider
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("hi")], vec![]),
            &mut |_| {},
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(out.content, "ready");
    srv.await.unwrap();
}

#[tokio::test]
async fn props_404_405_and_501_return_ok_none_when_model_is_loaded() {
    for props_status in [404u16, 405, 501] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            // 1: /v1/models (loaded)
            // 2: /health -> 200 empty
            // 3: /props during probe() -> props_status
            // 4: /props during probe_props_if_ready() -> props_status
            for _ in 0..4 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let req = read_http_request(&mut sock).await;
                let path = req.request_line.split_whitespace().nth(1).unwrap_or("");
                let resp = match path {
                    "/v1/models" => {
                        let body = r#"{"data":[{"id":"m1","status":{"value":"loaded"}}]}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    "/health" => {
                        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    }
                    "/props" => format!(
                        "HTTP/1.1 {props_status} Unsupported\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    ),
                    other => panic!("unexpected {other}"),
                };
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let cfg = ProviderConfig {
            base_url: format!("http://{addr}/v1"),
            model: Some("m1".to_string()),
            ..Default::default()
        };
        let provider = LocalHttpProvider::new(cfg).unwrap();
        let cancel = CancellationToken::new();

        let report = provider.probe(&cancel).await.unwrap();
        assert!(report.selected_model_loaded);
        assert!(
            report.props.is_none(),
            "/props HTTP {props_status} should yield None during probe"
        );
        assert!(!report.capabilities.props_probed);

        let lazy_props = provider.probe_props_if_ready(&cancel).await.unwrap();
        assert!(
            lazy_props.is_none(),
            "/props HTTP {props_status} should yield Ok(None) from probe_props_if_ready"
        );
        assert!(!provider.capabilities().props_probed);

        srv.await.unwrap();
    }
}

#[tokio::test]
async fn georgian_utf8_streaming_split_mid_codepoint_decodes_losslessly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let sse_payload = concat!(
        "data: {\"choices\":[{\"delta\":{\"content\":\"ქართული NVMe 🦀\"}}]}\n\n",
        "data: [DONE]\n\n"
    );

    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let _req = read_http_request(&mut sock).await;
        let headers =
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
        sock.write_all(headers.as_bytes()).await.unwrap();
        // Flush 2 bytes at a time so 3-byte Georgian and 4-byte emoji UTF-8 codepoints split across TCP frames.
        for chunk in sse_payload.as_bytes().chunks(2) {
            sock.write_all(chunk).await.unwrap();
            sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    });

    let cfg = ProviderConfig {
        base_url: format!("http://{addr}/v1"),
        model: Some("m".to_string()),
        ..Default::default()
    };
    let provider = LocalHttpProvider::new(cfg).unwrap();
    let mut deltas = Vec::new();
    let out = provider
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("ka")], vec![]),
            &mut |d| deltas.push(d),
            &CancellationToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(out.content, "ქართული NVMe 🦀");
    assert!(!out.content.contains('\u{FFFD}'));
    srv.await.unwrap();
}

#[tokio::test]
async fn premature_eof_without_done_fails_strictly_across_sse_modes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        // 1: clean close without [DONE]
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _req = read_http_request(&mut sock).await;
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {\"choices\":[{\"delta\":{\"content\":\"cut\"}}]}\n\n";
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
        // 2: empty 200 OK
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _req = read_http_request(&mut sock).await;
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
        // 3: truncated Transfer-Encoding: chunked without 0\r\n\r\n
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _req = read_http_request(&mut sock).await;
            let chunk_data = "data: {\"choices\":[{\"delta\":{\"content\":\"half\"}}]}\n\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{chunk_data}\r\n",
                chunk_data.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let cfg = ProviderConfig {
        base_url: format!("http://{addr}/v1"),
        model: Some("m".to_string()),
        ..Default::default()
    };
    let provider = LocalHttpProvider::new(cfg).unwrap();
    let cancel = CancellationToken::new();

    for case in 0..3 {
        let err = provider
            .chat_completion(
                CompletionRequest::new(vec![ApiMessage::user(format!("case {case}"))], vec![]),
                &mut |_| {},
                &cancel,
            )
            .await
            .unwrap_err();
        assert_eq!(
            err,
            ProviderTransportError::Protocol(ProviderError::PrematureEof),
            "case {case} should yield PrematureEof"
        );
    }

    srv.await.unwrap();
}

#[tokio::test]
async fn two_phase_timeouts_reset_on_keepalive_and_prompt_progress_then_enforce_stream_idle() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        // 1: Slow prefill kept alive by `: keep-alive` and `prompt_progress`, then completes!
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _req = read_http_request(&mut sock).await;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(120)).await;
            sock.write_all(b": keep-alive\n\n").await.unwrap();
            tokio::time::sleep(Duration::from_millis(120)).await;
            sock.write_all(b"data: {\"prompt_progress\":{\"processed\":5,\"total\":10}}\n\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(120)).await;
            sock.write_all(
                b"data: {\"choices\":[{\"delta\":{\"content\":\"alive\"}}]}\n\ndata: [DONE]\n\n",
            )
            .await
            .unwrap();
        }
        // 2: Phase 2 stream_idle timeout after content arrives
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _req = read_http_request(&mut sock).await;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {\"choices\":[{\"delta\":{\"content\":\"start\"}}]}\n\n",
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        // 3: Phase 1 first_event timeout when silent
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _req = read_http_request(&mut sock).await;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(280)).await;
        }
    });

    let cfg = ProviderConfig {
        base_url: format!("http://{addr}/v1"),
        model: Some("m".to_string()),
        timeouts: TimeoutConfig {
            first_event: Duration::from_millis(200),
            stream_idle: Duration::from_millis(80),
            ..Default::default()
        },
        ..Default::default()
    };
    let provider = LocalHttpProvider::new(cfg).unwrap();
    let cancel = CancellationToken::new();

    let mut deltas = Vec::new();
    let out = provider
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("1")], vec![]),
            &mut |d| deltas.push(d),
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(out.content, "alive");
    assert!(deltas.contains(&StreamDelta::PromptProgress {
        processed: 5,
        total: 10
    }));

    let idle_err = provider
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("2")], vec![]),
            &mut |_| {},
            &cancel,
        )
        .await
        .unwrap_err();
    assert_eq!(idle_err, ProviderTransportError::StreamIdleTimeout);

    let first_err = provider
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("3")], vec![]),
            &mut |_| {},
            &cancel,
        )
        .await
        .unwrap_err();
    assert_eq!(first_err, ProviderTransportError::FirstEventTimeout);

    srv.await.unwrap();
}

#[tokio::test]
async fn retry_after_503_handles_clamping_bounded_wait_and_cancellation() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        // Call 1 (3 attempts): 503 Retry-After: 0 -> 503 Retry-After: 999 -> 200 OK
        for attempt in 0..3 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _req = read_http_request(&mut sock).await;
            let resp = match attempt {
                0 => "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy".to_string(),
                1 => "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 999\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy".to_string(),
                _ => {
                    let body = "data: {\"choices\":[{\"delta\":{\"content\":\"recovered\"}}]}\n\ndata: [DONE]\n\n";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                }
            };
            sock.write_all(resp.as_bytes()).await.unwrap();
        }

        // Call 2 (bounded total wait exceeded -> returns 503)
        for _ in 0..4 {
            if let Ok((mut sock, _)) = listener.accept().await {
                let _req = read_http_request(&mut sock).await;
                let resp = "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Length: 7\r\nConnection: close\r\n\r\nloading";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let cfg = ProviderConfig {
        base_url: format!("http://{addr}/v1"),
        model: Some("m".to_string()),
        timeouts: TimeoutConfig {
            retry_after_min: Duration::from_millis(20),
            retry_after_max: Duration::from_millis(50),
            retry_total_wait: Duration::from_millis(120),
            ..Default::default()
        },
        ..Default::default()
    };
    let provider = LocalHttpProvider::new(cfg).unwrap();
    let cancel = CancellationToken::new();

    let t0 = Instant::now();
    let out = provider
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("retry")], vec![]),
            &mut |_| {},
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(out.content, "recovered");
    assert!(t0.elapsed() >= Duration::from_millis(65));

    // Bounded total wait check: 503 loop terminates with HttpStatus(503)
    let err_503 = provider
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("always503")], vec![]),
            &mut |_| {},
            &cancel,
        )
        .await
        .unwrap_err();
    assert_eq!(err_503.http_status_and_body(), (Some(503), "loading"));

    // Cancellation during 503 Retry-After wait returns immediately
    let cancel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cancel_addr = cancel_listener.local_addr().unwrap();
    let cancel_srv = tokio::spawn(async move {
        let (mut sock, _) = cancel_listener.accept().await.unwrap();
        let _req = read_http_request(&mut sock).await;
        sock.write_all(
            b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 30\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy",
        )
        .await
        .unwrap();
    });
    let slow_provider = LocalHttpProvider::new(ProviderConfig {
        base_url: format!("http://{cancel_addr}/v1"),
        model: Some("m".to_string()),
        ..Default::default()
    })
    .unwrap();
    let tok = CancellationToken::new();
    let tok_trigger = tok.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        tok_trigger.cancel();
    });
    let t_cancel = Instant::now();
    let cancel_err = slow_provider
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("cancel503")], vec![]),
            &mut |_| {},
            &tok,
        )
        .await
        .unwrap_err();
    assert_eq!(cancel_err, ProviderTransportError::Cancelled);
    assert!(t_cancel.elapsed() < Duration::from_millis(200));

    cancel_srv.await.unwrap();
    srv.abort();
}

#[tokio::test]
async fn retry_503_zero_floor_is_bounded_by_elapsed_wall_time_and_attempt_cap() {
    // 1. retry_after_min = ZERO + repeated Retry-After: 0 terminates cleanly at retry_total_wait.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = hits.clone();

    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let _req = read_http_request(&mut sock).await;
            let resp = "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 10\r\nConnection: close\r\n\r\nstill busy";
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let cfg = ProviderConfig {
        base_url: format!("http://{addr}/v1"),
        model: Some("m".to_string()),
        timeouts: TimeoutConfig {
            retry_after_min: Duration::ZERO,
            retry_after_max: Duration::from_millis(5),
            retry_total_wait: Duration::from_millis(25),
            ..Default::default()
        },
        ..Default::default()
    };
    let provider = LocalHttpProvider::new(cfg).unwrap();
    let cancel = CancellationToken::new();

    let res = tokio::time::timeout(
        Duration::from_millis(400),
        provider.chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("zero")], vec![]),
            &mut |_| {},
            &cancel,
        ),
    )
    .await
    .expect("503 retry loop with retry_after_min=ZERO must terminate within retry_total_wait");
    let err = res.unwrap_err();
    assert_eq!(err.http_status_and_body(), (Some(503), "still busy"));
    let total_hits = hits.load(Ordering::SeqCst);
    assert!(
        (2..=30).contains(&total_hits),
        "expected bounded attempts within 25ms (1ms floor), got {total_hits}"
    );

    // 2. MAX_503_RETRIES caps attempts even when retry_total_wait is long.
    hits.store(0, Ordering::SeqCst);
    let capped_cfg = ProviderConfig {
        base_url: format!("http://{addr}/v1"),
        model: Some("m".to_string()),
        timeouts: TimeoutConfig {
            retry_after_min: Duration::ZERO,
            retry_after_max: Duration::from_millis(1),
            retry_total_wait: Duration::from_secs(30),
            ..Default::default()
        },
        ..Default::default()
    };
    let capped_provider = LocalHttpProvider::new(capped_cfg).unwrap();
    let capped_res = tokio::time::timeout(
        Duration::from_secs(5),
        capped_provider.chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("cap")], vec![]),
            &mut |_| {},
            &cancel,
        ),
    )
    .await
    .expect("MAX_503_RETRIES must bound attempts before long retry_total_wait expires");
    assert_eq!(
        capped_res.unwrap_err().http_status_and_body(),
        (Some(503), "still busy")
    );
    assert_eq!(hits.load(Ordering::SeqCst), 65);

    srv.abort();

    // 3. Slow 503 responses consume wall-clock retry_total_wait even with short sleep floor.
    let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = slow_listener.local_addr().unwrap();
    let slow_hits = Arc::new(AtomicUsize::new(0));
    let slow_hits_srv = slow_hits.clone();
    let slow_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = slow_listener.accept().await {
            let n = slow_hits_srv.fetch_add(1, Ordering::SeqCst);
            let _req = read_http_request(&mut sock).await;
            if n >= 1 {
                tokio::time::sleep(Duration::from_millis(45)).await;
            }
            let resp = "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow";
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let slow_cfg = ProviderConfig {
        base_url: format!("http://{slow_addr}/v1"),
        model: Some("m".to_string()),
        timeouts: TimeoutConfig {
            retry_after_min: Duration::from_millis(5),
            retry_after_max: Duration::from_millis(5),
            retry_total_wait: Duration::from_millis(35),
            ..Default::default()
        },
        ..Default::default()
    };
    let slow_provider = LocalHttpProvider::new(slow_cfg).unwrap();
    let slow_err = slow_provider
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("slow503")], vec![]),
            &mut |_| {},
            &cancel,
        )
        .await
        .unwrap_err();
    assert_eq!(slow_err.http_status_and_body(), (Some(503), "slow"));
    assert_eq!(slow_hits.load(Ordering::SeqCst), 2);
    slow_srv.abort();
}

#[tokio::test]
async fn http_422_downgrades_reasoning_history_while_400_overflow_passes_through() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let bodies = Arc::new(tokio::sync::Mutex::new(VecDeque::<String>::new()));
    let bodies_srv = bodies.clone();

    let srv = tokio::spawn(async move {
        for step in 0..3 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut sock).await;
            bodies_srv.lock().await.push_back(req.body);
            let resp = match step {
                0 => {
                    let b = r#"{"error":{"message":"Extra inputs are not permitted: reasoning_content"}}"#;
                    format!(
                        "HTTP/1.1 422 Unprocessable Entity\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    )
                }
                1 => {
                    let b = "data: {\"choices\":[{\"delta\":{\"content\":\"downgraded ok\"}}]}\n\ndata: [DONE]\n\n";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    )
                }
                _ => {
                    let b = r#"{"error":{"message":"request (9000 tokens) exceeds the available context size (8192 tokens)","n_prompt_tokens":9000,"n_ctx":8192}}"#;
                    format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    )
                }
            };
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let cfg = ProviderConfig {
        base_url: format!("http://{addr}/v1"),
        model: Some("m".to_string()),
        reasoning_history_policy: ReasoningHistoryPolicy::PreserveAll,
        ..Default::default()
    };
    let provider = LocalHttpProvider::new(cfg).unwrap();
    let cancel = CancellationToken::new();

    let msgs = vec![
        ApiMessage::user("hi"),
        ApiMessage::assistant(
            Some("step1".to_string()),
            Some("secret thoughts".to_string()),
            None,
        ),
        ApiMessage::user("next"),
    ];
    let out = provider
        .chat_completion(
            CompletionRequest::new(msgs.clone(), vec![]),
            &mut |_| {},
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(out.content, "downgraded ok");
    assert_eq!(
        provider.capabilities().effective_reasoning_history,
        ReasoningHistoryPolicy::Omit
    );
    assert!(
        provider
            .capabilities()
            .disabled_fields
            .contains("reasoning_content")
    );

    // Verify 400 context overflow is returned directly without provider-side retry
    let overflow_err = provider
        .chat_completion(CompletionRequest::new(msgs, vec![]), &mut |_| {}, &cancel)
        .await
        .unwrap_err();
    assert_eq!(overflow_err.http_status_and_body().0, Some(400));

    srv.await.unwrap();
    let recorded = bodies.lock().await;
    assert!(recorded[0].contains("secret thoughts"));
    assert!(!recorded[1].contains("secret thoughts"));
}

#[tokio::test]
async fn hard_body_caps_enforced_before_allocation_for_metadata_completion_and_sse() {
    let default_caps = WireByteCaps::default();
    assert_eq!(
        default_caps.max_metadata_body_bytes,
        MAX_METADATA_BODY_BYTES
    );
    assert_eq!(default_caps.max_completion_bytes, MAX_COMPLETION_BYTES);
    assert_eq!(default_caps.max_sse_line_bytes, MAX_SSE_LINE_BYTES);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        // 1: /v1/models with huge Content-Length (rejected before reading)
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _req = read_http_request(&mut sock).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 999999999\r\nConnection: close\r\n\r\n{}")
                .await;
        }
        // 2: /v1/models chunked > 128 bytes
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _req = read_http_request(&mut sock).await;
            let big = format!("{{\"data\":[{{\"id\":\"{}\"}}]}}", "x".repeat(200));
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{big}\r\n0\r\n\r\n",
                big.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
        // 3: non-streaming completion > 256 bytes
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _req = read_http_request(&mut sock).await;
            let big = format!(
                "{{\"choices\":[{{\"message\":{{\"content\":\"{}\"}}}}]}}",
                "y".repeat(300)
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big}",
                big.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
        // 4: SSE line > 96 bytes
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _req = read_http_request(&mut sock).await;
            let long_line = format!(
                "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{}\"}}}}]}}\n\ndata: [DONE]\n\n",
                "z".repeat(120)
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{long_line}"
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let cfg = ProviderConfig {
        base_url: format!("http://{addr}/v1"),
        model: Some("m".to_string()),
        caps: WireByteCaps {
            max_metadata_body_bytes: 128,
            max_completion_bytes: 256,
            max_sse_line_bytes: 96,
            ..Default::default()
        },
        ..Default::default()
    };
    let provider = LocalHttpProvider::new(cfg).unwrap();
    let cancel = CancellationToken::new();

    assert!(matches!(
        provider.probe(&cancel).await.unwrap_err(),
        ProviderTransportError::MetadataTooLarge { limit: 128, .. }
    ));
    assert!(matches!(
        provider.probe(&cancel).await.unwrap_err(),
        ProviderTransportError::MetadataTooLarge { limit: 128, .. }
    ));

    let mut non_stream_req = CompletionRequest::new(vec![ApiMessage::user("ns")], vec![]);
    non_stream_req.stream = Some(false);
    assert!(matches!(
        provider
            .chat_completion(non_stream_req, &mut |_| {}, &cancel)
            .await
            .unwrap_err(),
        ProviderTransportError::Protocol(ProviderError::CompletionTooLarge { limit: 256, .. })
    ));

    assert!(matches!(
        provider
            .chat_completion(
                CompletionRequest::new(vec![ApiMessage::user("sse")], vec![]),
                &mut |_| {},
                &cancel
            )
            .await
            .unwrap_err(),
        ProviderTransportError::Protocol(ProviderError::LineTooLong { limit: 96 })
    ));

    srv.await.unwrap();
}

#[tokio::test]
async fn unix_domain_socket_transport_delivers_x_session_id_and_api_key() {
    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("provider.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    let seen_sessions = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let seen_srv = seen_sessions.clone();

    let srv = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut sock).await;
            assert_eq!(req.header("authorization"), Some("Bearer uds-secret"));
            seen_srv
                .lock()
                .await
                .push(req.header("x-session-id").unwrap_or("").to_string());
            let body =
                "data: {\"choices\":[{\"delta\":{\"content\":\"uds ok\"}}]}\n\ndata: [DONE]\n\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let cfg = ProviderConfig {
        base_url: format!("unix://{}", sock_path.display()),
        model: Some("uds-model".to_string()),
        api_key: Some(SecretKey::new("uds-secret")),
        allow_plaintext_auth: false,
        session_id: "sess-initial".to_string(),
        ..Default::default()
    };
    let provider = LocalHttpProvider::new(cfg).unwrap();
    let cancel = CancellationToken::new();

    let out1 = provider
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("hello")], vec![]),
            &mut |_| {},
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(out1.content, "uds ok");

    provider.set_session_id("sess-rotated".to_string());
    let out2 = provider
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("next")], vec![]),
            &mut |_| {},
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(out2.content, "uds ok");

    srv.await.unwrap();
    assert_eq!(
        *seen_sessions.lock().await,
        vec!["sess-initial".to_string(), "sess-rotated".to_string()]
    );
}

#[test]
fn endpoint_url_derivation_hex_ip_block_and_http_date_variants() {
    // URL normalization with and without /v1 and with subpath prefix
    let no_v1 = validate_endpoint(&ProviderConfig {
        base_url: "http://127.0.0.1:8080".to_string(),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        no_v1.v1_url("models").as_str(),
        "http://127.0.0.1:8080/v1/models"
    );
    assert_eq!(
        no_v1.root_url("health").as_str(),
        "http://127.0.0.1:8080/health"
    );

    let sub_v1 = validate_endpoint(&ProviderConfig {
        base_url: "http://127.0.0.1:8080/proxy/v1/".to_string(),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        sub_v1.v1_url("chat/completions").as_str(),
        "http://127.0.0.1:8080/proxy/v1/chat/completions"
    );
    assert_eq!(
        sub_v1.root_url("props").as_str(),
        "http://127.0.0.1:8080/proxy/props"
    );

    // http+unix:// percent-encoded UDS path
    let http_unix = validate_endpoint(&ProviderConfig {
        base_url: "http+unix://%2Ftmp%2Flen-test.sock/api/v1".to_string(),
        ..Default::default()
    })
    .unwrap();
    assert!(matches!(
        http_unix,
        ResolvedEndpoint::Unix { ref socket_path, .. } if socket_path.as_path() == Path::new("/tmp/len-test.sock")
    ));
    assert_eq!(
        http_unix.v1_url("models").as_str(),
        "http://localhost/api/v1/models"
    );
    assert_eq!(
        http_unix.root_url("health").as_str(),
        "http://localhost/api/health"
    );

    // Decimal & hex public IP literals (8.8.8.8) normalized by WHATWG URL parser must be denied
    for obfuscated in [
        "http://0x08080808:8080/v1",
        "http://134744072:8080/v1",
        "http://[::ffff:8.8.8.8]:8080/v1",
    ] {
        let err = validate_endpoint(&ProviderConfig {
            base_url: obfuscated.to_string(),
            network_policy: NetworkPolicy::Private,
            ..Default::default()
        })
        .unwrap_err();
        assert!(
            matches!(err, ProviderTransportError::NetworkPolicyDenied { .. }),
            "expected NetworkPolicyDenied for {obfuscated}, got {err:?}"
        );
    }

    // RFC 850 and asctime HTTP-date formats
    let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let min = Duration::from_millis(250);
    let max = Duration::from_secs(30);
    assert_eq!(
        parse_retry_after_header("Tuesday, 14-Nov-23 22:13:28 GMT", now, min, max),
        Some(Duration::from_secs(8))
    );
    assert_eq!(
        parse_retry_after_header("Tue Nov 14 22:13:35 2023", now, min, max),
        Some(Duration::from_secs(15))
    );

    // LocalHttpProvider Debug must redact secret key
    let prov = LocalHttpProvider::new(ProviderConfig {
        api_key: Some(SecretKey::new("never-print-this-key")),
        ..Default::default()
    })
    .unwrap();
    let dbg = format!("{prov:?}");
    assert!(!dbg.contains("never-print-this-key"));
    assert!(dbg.contains("REDACTED"));
}

#[tokio::test]
async fn slow_health_probe_never_blocks_probe_or_chat_and_multi_model_selection_works() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        // 1: /v1/models (3 models with varying ctx fields & 0=unknown)
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _req = read_http_request(&mut sock).await;
            let body = r#"{"data":[
                {"id":"m1","meta":{"n_ctx":0},"max_model_len":32768,"status":{"value":"unloaded"}},
                {"id":"m2","meta":{"n_ctx":0},"max_model_len":0,"context_length":16384,"status":{"value":"loaded"}},
                {"id":"m3","context_length":0}
            ]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
        // 2: /health hangs past health_probe timeout
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _req = read_http_request(&mut sock).await;
            tokio::time::sleep(Duration::from_millis(160)).await;
        }
        // 3: /v1/chat/completions still succeeds immediately
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut sock).await;
            assert_eq!(req.header("x-session-id"), Some("per-req-sid"));
            let body =
                "data: {\"choices\":[{\"delta\":{\"content\":\"unblocked\"}}]}\n\ndata: [DONE]\n\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let cfg = ProviderConfig {
        base_url: format!("http://{addr}/v1"),
        timeouts: TimeoutConfig {
            health_probe: Duration::from_millis(40),
            ..Default::default()
        },
        ..Default::default()
    };
    let provider = LocalHttpProvider::new(cfg).unwrap();
    let cancel = CancellationToken::new();

    let report = provider.probe(&cancel).await.unwrap();
    assert_eq!(report.models.len(), 3);
    assert_eq!(report.models[0].context_length, Some(32768));
    assert_eq!(report.models[1].context_length, Some(16384));
    assert_eq!(report.models[2].context_length, None);
    assert!(!report.auto_selected);
    assert_eq!(report.selected_model, None);
    assert_eq!(
        report.first_loaded_model().map(|m| m.id.as_str()),
        Some("m2")
    );
    assert!(!report.health.available);
    assert!(report.health.error.is_some());

    let mut req = CompletionRequest::new(vec![ApiMessage::user("go")], vec![]);
    req.model = Some("m2".to_string());
    req.session_id = Some("per-req-sid".to_string());
    let out = provider
        .chat_completion(req, &mut |_| {}, &cancel)
        .await
        .unwrap();
    assert_eq!(out.content, "unblocked");

    srv.await.unwrap();
}

#[tokio::test]
async fn streamed_completion_total_cap_and_props_cap_and_503_http_date_with_json_fallback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        // 1: SSE stream with small individual lines whose total exceeds max_completion_bytes=160
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _req = read_http_request(&mut sock).await;
            let mut body = String::new();
            for _ in 0..4 {
                body.push_str(
                    "data: {\"choices\":[{\"delta\":{\"content\":\"0123456789abcdef0123456789\"}}]}\n\n",
                );
            }
            body.push_str("data: [DONE]\n\n");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{body}"
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
        // 2: 503 with IMF-fixdate (far future -> clamped), 3: 503 without Retry-After, 4: 200 application/json
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _req = read_http_request(&mut sock).await;
            sock.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: Wed, 21 Oct 2099 07:28:00 GMT\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy",
            )
            .await
            .unwrap();
        }
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _req = read_http_request(&mut sock).await;
            sock.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy",
            )
            .await
            .unwrap();
        }
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _req = read_http_request(&mut sock).await;
            let body = r#"{"choices":[{"message":{"content":"json ok"},"finish_reason":"stop"}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
        // 5: /props exceeding max_metadata_body_bytes=64 after first completion
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _req = read_http_request(&mut sock).await;
            let body = format!("{{\"model_alias\":\"{}\"}}", "a".repeat(100));
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let cfg = ProviderConfig {
        base_url: format!("http://{addr}/v1"),
        model: Some("m".to_string()),
        timeouts: TimeoutConfig {
            retry_after_min: Duration::from_millis(15),
            retry_after_max: Duration::from_millis(35),
            retry_total_wait: Duration::from_millis(200),
            ..Default::default()
        },
        caps: WireByteCaps {
            max_metadata_body_bytes: 64,
            max_completion_bytes: 160,
            max_sse_line_bytes: 128,
            ..Default::default()
        },
        ..Default::default()
    };
    let provider = LocalHttpProvider::new(cfg).unwrap();
    let cancel = CancellationToken::new();

    let cap_err = provider
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("overflow")], vec![]),
            &mut |_| {},
            &cancel,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        cap_err,
        ProviderTransportError::Protocol(ProviderError::CompletionTooLarge { limit: 160, .. })
    ));

    let mut deltas = Vec::new();
    let json_out = provider
        .chat_completion(
            CompletionRequest::new(vec![ApiMessage::user("recover")], vec![]),
            &mut |d| deltas.push(d),
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(json_out.content, "json ok");
    assert!(deltas.contains(&StreamDelta::Content("json ok".to_string())));

    let props_err = provider.probe_props_if_ready(&cancel).await.unwrap_err();
    assert!(matches!(
        props_err,
        ProviderTransportError::MetadataTooLarge { limit: 64, .. }
    ));

    srv.await.unwrap();
}

#[test]
fn extra_body_merges_custom_keys_respects_disabled_and_never_overwrites_reserved() {
    let mut extra_body = BTreeMap::new();
    extra_body.insert("min_p".to_string(), serde_json::json!(0.05));
    extra_body.insert("repeat_penalty".to_string(), serde_json::json!(1.1));
    extra_body.insert(
        "grammar_options".to_string(),
        serde_json::json!({ "strict": true, "max_depth": 4 }),
    );
    extra_body.insert(
        "messages".to_string(),
        serde_json::json!([{ "role": "user", "content": "hijack" }]),
    );
    extra_body.insert("tools".to_string(), serde_json::json!(["bad"]));
    extra_body.insert("stream".to_string(), serde_json::json!(false));
    extra_body.insert("model".to_string(), serde_json::json!("hijacked-model"));
    extra_body.insert("cap_disabled".to_string(), serde_json::json!(42));
    extra_body.insert("req_disabled".to_string(), serde_json::json!(99));

    let cfg = ProviderConfig {
        model: Some("local-model".to_string()),
        stream: true,
        extra_body,
        ..Default::default()
    };

    let mut req = CompletionRequest::new(vec![ApiMessage::user("hello")], vec![]);
    req.disabled_fields.insert("req_disabled".to_string());

    let mut caps = ServerCapabilities::default();
    caps.disabled_fields.insert("cap_disabled".to_string());

    let payload = build_chat_completion_payload(&cfg, &req, &caps, None);
    let obj = payload.as_object().expect("payload must be JSON object");

    assert_eq!(obj.get("min_p"), Some(&serde_json::json!(0.05)));
    assert_eq!(obj.get("repeat_penalty"), Some(&serde_json::json!(1.1)));
    assert_eq!(
        obj.get("grammar_options"),
        Some(&serde_json::json!({ "strict": true, "max_depth": 4 }))
    );

    assert!(!obj.contains_key("cap_disabled"));
    assert!(!obj.contains_key("req_disabled"));

    assert_eq!(obj.get("model"), Some(&serde_json::json!("local-model")));
    assert_eq!(obj.get("stream"), Some(&serde_json::json!(true)));
    assert!(!obj.contains_key("tools"));
    assert_eq!(
        obj.get("messages"),
        Some(&serde_json::json!([{ "role": "user", "content": "hello" }]))
    );
}
