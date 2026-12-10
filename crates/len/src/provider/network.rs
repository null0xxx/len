use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use len_core::NetworkPolicy;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::{Host, Url};

use super::{ProviderConfig, ProviderTransportError, TimeoutConfig};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedEndpoint {
    Tcp {
        v1_base: Url,
        root_base: Url,
        is_https: bool,
        host_display: String,
        plaintext_auth_requires_loopback: bool,
    },
    Unix {
        socket_path: PathBuf,
        v1_base: Url,
        root_base: Url,
    },
}

impl ResolvedEndpoint {
    #[must_use]
    pub fn v1_url(&self, segment: &str) -> Url {
        let base = match self {
            Self::Tcp { v1_base, .. } | Self::Unix { v1_base, .. } => v1_base,
        };
        append_path_segment(base, segment)
    }

    #[must_use]
    pub fn root_url(&self, segment: &str) -> Url {
        let base = match self {
            Self::Tcp { root_base, .. } | Self::Unix { root_base, .. } => root_base,
        };
        append_path_segment(base, segment)
    }
}

fn append_path_segment(base: &Url, segment: &str) -> Url {
    let mut url = base.clone();
    let base_path = url.path().trim_end_matches('/');
    let clean_seg = segment.trim_start_matches('/');
    let joined = if base_path.is_empty() {
        format!("/{clean_seg}")
    } else {
        format!("{base_path}/{clean_seg}")
    };
    url.set_path(&joined);
    url
}

#[must_use]
pub fn is_ip_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_loopback();
            }
            v6.is_loopback()
        }
    }
}

#[must_use]
pub fn is_ip_allowed(ip: IpAddr, policy: NetworkPolicy) -> bool {
    match ip {
        IpAddr::V4(v4) => is_ipv4_allowed(v4, policy),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_ipv4_allowed(mapped, policy);
            }
            if v6.is_loopback() {
                return true;
            }
            match policy {
                NetworkPolicy::Loopback => false,
                NetworkPolicy::Private => is_ipv6_private(v6),
            }
        }
    }
}

fn is_ipv4_allowed(v4: Ipv4Addr, policy: NetworkPolicy) -> bool {
    if v4.is_loopback() {
        return true;
    }
    match policy {
        NetworkPolicy::Loopback => false,
        NetworkPolicy::Private => {
            if v4.is_private() {
                return true;
            }
            // RFC6598 shared address space (100.64.0.0/10)
            let [a, b, ..] = v4.octets();
            a == 100 && (64..=127).contains(&b)
        }
    }
}

fn is_ipv6_private(v6: Ipv6Addr) -> bool {
    let seg0 = v6.segments()[0];
    // IPv6 ULA: fc00::/7
    let is_ula = (seg0 & 0xfe00) == 0xfc00;
    // IPv6 unicast link-local: fe80::/10
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    is_ula || is_link_local
}

#[must_use]
pub fn is_localhost_domain(domain: &str) -> bool {
    let trimmed = domain.trim_end_matches('.');
    !trimmed.starts_with('.')
        && (trimmed.eq_ignore_ascii_case("localhost")
            || trimmed.to_ascii_lowercase().ends_with(".localhost"))
}

pub fn validate_endpoint(
    config: &ProviderConfig,
) -> Result<ResolvedEndpoint, ProviderTransportError> {
    let raw_url = config.base_url.trim();
    if raw_url.is_empty() {
        return Err(ProviderTransportError::InvalidEndpoint(
            "base_url must not be empty".to_string(),
        ));
    }

    if let Some(socket_path) = &config.unix_socket {
        return build_unix_endpoint(socket_path.clone(), raw_url);
    }

    if let Some(rest) = raw_url.strip_prefix("unix://") {
        let path_str = rest.trim();
        if path_str.is_empty() || path_str.contains('\0') {
            return Err(ProviderTransportError::InvalidEndpoint(
                "unix:// base_url requires a valid filesystem socket path".to_string(),
            ));
        }
        let dummy = Url::parse("http://localhost/v1").expect("valid constant URL");
        let (v1_base, root_base) = derive_v1_and_root_urls(&dummy);
        return Ok(ResolvedEndpoint::Unix {
            socket_path: PathBuf::from(path_str),
            v1_base,
            root_base,
        });
    }

    if let Some(rest) = raw_url.strip_prefix("http+unix://") {
        let (encoded_sock, path_part) = match rest.find(['/', '?', '#']) {
            Some(idx) => {
                let suffix = &rest[idx..];
                let path = if suffix.starts_with('/') {
                    suffix.to_string()
                } else {
                    format!("/{suffix}")
                };
                (&rest[..idx], path)
            }
            None => (rest, "/v1".to_string()),
        };
        let decoded = percent_decode(encoded_sock)?;
        if decoded.is_empty() || decoded.contains('\0') {
            return Err(ProviderTransportError::InvalidEndpoint(
                "http+unix:// requires a valid socket path".to_string(),
            ));
        }
        let dummy = Url::parse(&format!("http://localhost{path_part}"))
            .map_err(|e| ProviderTransportError::InvalidEndpoint(e.to_string()))?;
        let _is_https = validate_http_url_basics(&dummy)?;
        let (v1_base, root_base) = derive_v1_and_root_urls(&dummy);
        return Ok(ResolvedEndpoint::Unix {
            socket_path: PathBuf::from(decoded),
            v1_base,
            root_base,
        });
    }

    let url = Url::parse(raw_url)
        .map_err(|e| ProviderTransportError::InvalidEndpoint(format!("invalid base_url: {e}")))?;

    let is_https = validate_http_url_basics(&url)?;

    let host_display = url
        .host_str()
        .ok_or_else(|| {
            ProviderTransportError::InvalidEndpoint("missing host in base_url".to_string())
        })?
        .to_string();

    let plaintext_auth_requires_loopback =
        config.api_key.is_some() && !is_https && !config.allow_plaintext_auth;
    let effective_policy = if plaintext_auth_requires_loopback {
        NetworkPolicy::Loopback
    } else {
        config.network_policy
    };

    let ip_opt = match url.host() {
        Some(Host::Ipv4(v4)) => Some(IpAddr::V4(v4)),
        Some(Host::Ipv6(v6)) => Some(IpAddr::V6(v6)),
        Some(Host::Domain(domain)) => {
            if domain.is_empty() {
                return Err(ProviderTransportError::InvalidEndpoint(
                    "empty domain in base_url".to_string(),
                ));
            }
            if effective_policy == NetworkPolicy::Loopback && !is_localhost_domain(domain) {
                if config.network_policy == NetworkPolicy::Loopback {
                    return Err(ProviderTransportError::NetworkPolicyDenied {
                        host: host_display,
                        detail: format!(
                            "network policy 'loopback' only permits localhost domains (denied '{domain}')"
                        ),
                    });
                }
                return Err(ProviderTransportError::PlaintextAuthRefused(format!(
                    "refusing LEN_API_KEY over non-loopback plaintext HTTP ({domain}); enable allow_plaintext_auth = true or use HTTPS"
                )));
            }
            None
        }
        None => {
            return Err(ProviderTransportError::InvalidEndpoint(
                "missing host in base_url".to_string(),
            ));
        }
    };

    if let Some(ip) = ip_opt {
        if !is_ip_allowed(ip, config.network_policy) {
            return Err(ProviderTransportError::NetworkPolicyDenied {
                host: host_display,
                detail: format!(
                    "address {ip} is denied by network_policy={}",
                    config.network_policy.as_str()
                ),
            });
        }
        if plaintext_auth_requires_loopback && !is_ip_loopback(ip) {
            return Err(ProviderTransportError::PlaintextAuthRefused(format!(
                "refusing LEN_API_KEY over non-loopback plaintext HTTP ({ip}); enable allow_plaintext_auth = true or use HTTPS"
            )));
        }
    }

    let (v1_base, root_base) = derive_v1_and_root_urls(&url);
    Ok(ResolvedEndpoint::Tcp {
        v1_base,
        root_base,
        is_https,
        host_display,
        plaintext_auth_requires_loopback,
    })
}

fn validate_http_url_basics(url: &Url) -> Result<bool, ProviderTransportError> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ProviderTransportError::InvalidEndpoint(
            "embedded credentials in base_url are forbidden".to_string(),
        ));
    }

    if url.query().is_some() || url.fragment().is_some() {
        return Err(ProviderTransportError::InvalidEndpoint(
            "base_url must not contain query parameters or fragments".to_string(),
        ));
    }

    match url.scheme() {
        "http" => Ok(false),
        "https" => {
            #[cfg(feature = "tls")]
            {
                Ok(true)
            }
            #[cfg(not(feature = "tls"))]
            {
                Err(ProviderTransportError::TlsFeatureDisabled(
                    "https:// endpoints require building `len` with `--features tls`".to_string(),
                ))
            }
        }
        other => Err(ProviderTransportError::InvalidEndpoint(format!(
            "unsupported URL scheme '{other}'"
        ))),
    }
}

fn build_unix_endpoint(
    socket_path: PathBuf,
    raw_url: &str,
) -> Result<ResolvedEndpoint, ProviderTransportError> {
    let path_str = socket_path.to_string_lossy();
    if path_str.is_empty() || path_str.contains('\0') {
        return Err(ProviderTransportError::InvalidEndpoint(
            "unix_socket path must be non-empty and contain no NUL bytes".to_string(),
        ));
    }

    let parsed = Url::parse(raw_url).map_err(|e| {
        ProviderTransportError::InvalidEndpoint(format!("invalid base_url for UDS: {e}"))
    })?;
    let is_https = validate_http_url_basics(&parsed)?;
    let scheme = if is_https { "https" } else { "http" };

    let mut normalized = Url::parse(&format!("{scheme}://localhost"))
        .map_err(|e| ProviderTransportError::InvalidEndpoint(e.to_string()))?;
    normalized.set_path(parsed.path());
    let (v1_base, root_base) = derive_v1_and_root_urls(&normalized);
    Ok(ResolvedEndpoint::Unix {
        socket_path,
        v1_base,
        root_base,
    })
}

fn derive_v1_and_root_urls(url: &Url) -> (Url, Url) {
    let clean_path = url.path().trim_end_matches('/');
    let mut v1_base = url.clone();
    let mut root_base = url.clone();

    if let Some(prefix) = clean_path.strip_suffix("/v1") {
        v1_base.set_path(clean_path);
        root_base.set_path(if prefix.is_empty() { "/" } else { prefix });
    } else {
        let v1_path = if clean_path.is_empty() {
            "/v1".to_string()
        } else {
            format!("{clean_path}/v1")
        };
        v1_base.set_path(&v1_path);
        root_base.set_path(if clean_path.is_empty() {
            "/"
        } else {
            clean_path
        });
    }

    (v1_base, root_base)
}

fn percent_decode(input: &str) -> Result<String, ProviderTransportError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ProviderTransportError::InvalidEndpoint(
                    "truncated percent-escape in http+unix:// socket path".to_string(),
                ));
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or_else(|| {
                ProviderTransportError::InvalidEndpoint(
                    "invalid percent-escape in http+unix:// socket path".to_string(),
                )
            })?;
            let lo = hex_nibble(bytes[i + 2]).ok_or_else(|| {
                ProviderTransportError::InvalidEndpoint(
                    "invalid percent-escape in http+unix:// socket path".to_string(),
                )
            })?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| {
        ProviderTransportError::InvalidEndpoint("non-UTF-8 http+unix:// socket path".to_string())
    })
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub(crate) enum PolicyDnsFailure {
    NetworkPolicyDenied { host: String, detail: String },
    PlaintextAuthRefused(String),
    EmptyResolution(String),
}

#[derive(Debug)]
pub(crate) struct PolicyDnsError(pub(crate) PolicyDnsFailure);

impl fmt::Display for PolicyDnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            PolicyDnsFailure::NetworkPolicyDenied { host, detail } => {
                write!(f, "network policy denied host '{host}': {detail}")
            }
            PolicyDnsFailure::PlaintextAuthRefused(msg) => f.write_str(msg),
            PolicyDnsFailure::EmptyResolution(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for PolicyDnsError {}

pub(crate) fn extract_policy_transport_error(
    err: &(dyn std::error::Error + 'static),
) -> Option<ProviderTransportError> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(node) = cur {
        if let Some(policy_err) = node.downcast_ref::<PolicyDnsError>() {
            return Some(match &policy_err.0 {
                PolicyDnsFailure::NetworkPolicyDenied { host, detail } => {
                    ProviderTransportError::NetworkPolicyDenied {
                        host: host.clone(),
                        detail: detail.clone(),
                    }
                }
                PolicyDnsFailure::PlaintextAuthRefused(msg) => {
                    ProviderTransportError::PlaintextAuthRefused(msg.clone())
                }
                PolicyDnsFailure::EmptyResolution(msg) => {
                    ProviderTransportError::NetworkPolicyDenied {
                        host: String::new(),
                        detail: msg.clone(),
                    }
                }
            });
        }
        cur = node.source();
    }
    None
}

/// DNS resolver enforcing `NetworkPolicy` (and plaintext auth loopback restriction) on every resolved `SocketAddr`.
pub struct PolicyDnsResolver {
    policy: NetworkPolicy,
    plaintext_auth_requires_loopback: bool,
    restrict_system_loopback_to_localhost: bool,
    inner: Arc<dyn Resolve>,
}

impl fmt::Debug for PolicyDnsResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyDnsResolver")
            .field("policy", &self.policy)
            .field(
                "plaintext_auth_requires_loopback",
                &self.plaintext_auth_requires_loopback,
            )
            .finish()
    }
}

struct SystemDnsResolver;

impl Resolve for SystemDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0u16))
                .await?
                .collect();
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

impl PolicyDnsResolver {
    #[must_use]
    pub fn new(policy: NetworkPolicy, plaintext_auth_requires_loopback: bool) -> Self {
        Self {
            policy,
            plaintext_auth_requires_loopback,
            restrict_system_loopback_to_localhost: true,
            inner: Arc::new(SystemDnsResolver),
        }
    }

    #[must_use]
    pub fn with_inner(
        policy: NetworkPolicy,
        plaintext_auth_requires_loopback: bool,
        inner: Arc<dyn Resolve>,
    ) -> Self {
        Self {
            policy,
            plaintext_auth_requires_loopback,
            restrict_system_loopback_to_localhost: false,
            inner,
        }
    }
}

impl Resolve for PolicyDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let effective_policy = if self.plaintext_auth_requires_loopback {
            NetworkPolicy::Loopback
        } else {
            self.policy
        };

        if self.restrict_system_loopback_to_localhost
            && effective_policy == NetworkPolicy::Loopback
            && !is_localhost_domain(&host)
        {
            let err = if self.policy == NetworkPolicy::Loopback {
                PolicyDnsError(PolicyDnsFailure::NetworkPolicyDenied {
                    host: host.clone(),
                    detail: format!(
                        "network policy 'loopback' only permits localhost resolution (denied '{host}')"
                    ),
                })
            } else {
                PolicyDnsError(PolicyDnsFailure::PlaintextAuthRefused(format!(
                    "refusing LEN_API_KEY over non-loopback plaintext HTTP domain '{host}'; enable allow_plaintext_auth = true or use HTTPS"
                )))
            };
            return Box::pin(async move {
                Err(Box::new(err) as Box<dyn std::error::Error + Send + Sync>)
            });
        }

        let plaintext_auth_requires_loopback = self.plaintext_auth_requires_loopback;
        let policy = self.policy;
        let fut = self.inner.resolve(name);
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = fut.await?.collect();
            if addrs.is_empty() {
                return Err(
                    Box::new(PolicyDnsError(PolicyDnsFailure::EmptyResolution(format!(
                        "DNS resolution for '{host}' returned zero addresses"
                    )))) as Box<dyn std::error::Error + Send + Sync>,
                );
            }
            for addr in &addrs {
                if !is_ip_allowed(addr.ip(), effective_policy) {
                    if plaintext_auth_requires_loopback && is_ip_allowed(addr.ip(), policy) {
                        return Err(
                            Box::new(PolicyDnsError(PolicyDnsFailure::PlaintextAuthRefused(
                                format!(
                                    "plaintext auth refused for non-loopback resolved address {} ({host})",
                                    addr.ip()
                                ),
                            )))
                                as Box<dyn std::error::Error + Send + Sync>,
                        );
                    }
                    return Err(
                        Box::new(PolicyDnsError(PolicyDnsFailure::NetworkPolicyDenied {
                            host: host.clone(),
                            detail: format!(
                                "resolved address {} denied by network policy '{}'",
                                addr.ip(),
                                effective_policy.as_str()
                            ),
                        })) as Box<dyn std::error::Error + Send + Sync>,
                    );
                }
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

pub(crate) fn build_reqwest_client(
    endpoint: &ResolvedEndpoint,
    config: &ProviderConfig,
    timeouts: &TimeoutConfig,
    custom_resolver: Option<Arc<dyn Resolve>>,
) -> Result<reqwest::Client, ProviderTransportError> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .http1_only()
        .pool_max_idle_per_host(0)
        .tcp_nodelay(true)
        .connect_timeout(timeouts.connect);

    #[cfg(feature = "tls")]
    if let Some(pem) = &config.tls_ca_cert_pem {
        let cert = reqwest::Certificate::from_pem(pem).map_err(|e| {
            ProviderTransportError::InvalidEndpoint(format!("invalid TLS CA certificate PEM: {e}"))
        })?;
        builder = builder.tls_certs_merge([cert]);
    }
    #[cfg(not(feature = "tls"))]
    let _ = &config.tls_ca_cert_pem;

    match endpoint {
        ResolvedEndpoint::Unix { socket_path, .. } => {
            builder = builder.unix_socket(socket_path.as_path());
        }
        ResolvedEndpoint::Tcp {
            plaintext_auth_requires_loopback,
            ..
        } => {
            let resolver = match custom_resolver {
                Some(inner) => Arc::new(PolicyDnsResolver::with_inner(
                    config.network_policy,
                    *plaintext_auth_requires_loopback,
                    inner,
                )),
                None => Arc::new(PolicyDnsResolver::new(
                    config.network_policy,
                    *plaintext_auth_requires_loopback,
                )),
            };
            builder = builder.dns_resolver(resolver);
        }
    }

    builder
        .build()
        .map_err(|e| ProviderTransportError::Transport(format!("failed to build HTTP client: {e}")))
}
