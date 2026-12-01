//! 网络诊断引擎：目标解析、DNS 查询、4 次 TCP RTT 探测与 TLS X.509 证书检查。
//! @author kongweiguang

use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use rustls::{
    ClientConfig, DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use serde::Serialize;
use tokio::net::{TcpStream, lookup_host};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use x509_parser::{
    extensions::GeneralName,
    prelude::{FromDer, X509Certificate},
};

use crate::{
    config::{DIAG_RTT_PROBES, DIAG_TCP_TIMEOUT, DIAG_TLS_TIMEOUT, TLS_WARN_DAYS},
    error::AppError,
    port_spec::{format_endpoint, normalize_host},
};

/// 解析后的诊断目标。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTarget {
    pub host: String,
    pub port: u16,
    pub check_tls: bool,
}

/// DNS 解析结果摘要。
#[derive(Clone, Debug, Serialize)]
pub struct DnsInfo {
    pub host: String,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub elapsed_ms: u64,
}

/// 4 次 TCP RTT 探测统计。
#[derive(Clone, Debug, Serialize)]
pub struct RttInfo {
    pub endpoint: String,
    pub probes: usize,
    pub succeeded: usize,
    pub loss_percent: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avg_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_ms: Option<u64>,
}

/// TLS 证书健康状态分级，供 UI 徽章与 MCP 结构化结果共用。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TlsCertStatus {
    Valid,
    Expiring,
    Expired,
    Error,
}

/// TLS 证书解析与校验结果。
#[derive(Clone, Debug, Serialize)]
pub struct TlsInfo {
    pub status: TlsCertStatus,
    pub verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_cn: Option<String>,
    pub san: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days_remaining: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// 完整诊断报告。
#[derive(Clone, Debug, Serialize)]
pub struct DiagnoseReport {
    pub target: String,
    pub port: u16,
    pub dns: DnsInfo,
    pub rtt: RttInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsInfo>,
}

/// 解析诊断目标（支持纯主机名、IP、`host:port`、`[ipv6]:port` 或 `http(s)://...` URL）。
///
/// 端口优先级：显式 `port_override` > URL/目标串内端口 > TLS/HTTPS 默认 443 > 普通默认 80。
pub fn parse_diagnose_target(
    raw: &str,
    port_override: Option<u16>,
    check_tls_override: Option<bool>,
) -> Result<ParsedTarget, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidTarget);
    }

    let (scheme_tls, rest) = if let Some(after) = trimmed.strip_prefix("https://") {
        (Some(true), after)
    } else if let Some(after) = trimmed.strip_prefix("http://") {
        (Some(false), after)
    } else if trimmed.contains("://") {
        return Err(AppError::InvalidTarget);
    } else {
        (None, trimmed)
    };

    // 剥离路径、查询串与片段
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    if authority.is_empty() || authority.contains('@') {
        return Err(AppError::InvalidTarget);
    }

    let (raw_host, parsed_port) = split_host_and_port(authority)?;
    let host = normalize_host(raw_host).map_err(|_| AppError::InvalidTarget)?;

    let check_tls = check_tls_override.unwrap_or_else(|| {
        scheme_tls.unwrap_or_else(|| matches!(port_override.or(parsed_port), Some(443 | 8443)))
    });

    let port = match port_override.or(parsed_port) {
        Some(0) => return Err(AppError::InvalidPortNumber),
        Some(p) => p,
        None => {
            if check_tls || scheme_tls == Some(true) {
                443
            } else {
                80
            }
        }
    };

    Ok(ParsedTarget {
        host,
        port,
        check_tls,
    })
}

/// 拆分 `host` 与可选 `:port`，兼容裸 IPv6 与 `[ipv6]:port`。
fn split_host_and_port(authority: &str) -> Result<(&str, Option<u16>), AppError> {
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let (ipv6, tail) = after_bracket
            .split_once(']')
            .ok_or(AppError::InvalidTarget)?;
        if tail.is_empty() {
            return Ok((ipv6, None));
        }
        let port_str = tail.strip_prefix(':').ok_or(AppError::InvalidTarget)?;
        let port: u16 = port_str.parse().map_err(|_| AppError::InvalidPortNumber)?;
        if port == 0 {
            return Err(AppError::InvalidPortNumber);
        }
        return Ok((ipv6, Some(port)));
    }
    // 裸 IPv6 地址（含多个冒号）不拆端口
    if authority.parse::<IpAddr>().is_ok() {
        return Ok((authority, None));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        let port: u16 = port_str.parse().map_err(|_| AppError::InvalidPortNumber)?;
        if port == 0 {
            return Err(AppError::InvalidPortNumber);
        }
        return Ok((host, Some(port)));
    }
    Ok((authority, None))
}

/// 执行完整主机诊断：DNS 解析 -> 4 次 TCP RTT 探测 -> 可选 TLS 证书检查。
pub async fn diagnose_host(
    raw_target: &str,
    port_override: Option<u16>,
    check_tls_override: Option<bool>,
    cancel: CancellationToken,
) -> Result<DiagnoseReport, AppError> {
    let parsed = parse_diagnose_target(raw_target, port_override, check_tls_override)?;

    // 1. DNS 解析
    let dns_started = Instant::now();
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    let primary_ip: IpAddr;

    if let Ok(ip) = parsed.host.parse::<IpAddr>() {
        primary_ip = ip;
        match ip {
            IpAddr::V4(v4) => ipv4.push(v4.to_string()),
            IpAddr::V6(v6) => ipv6.push(v6.to_string()),
        }
    } else {
        let lookup = tokio::select! {
            _ = cancel.cancelled() => return Err(AppError::Cancelled),
            res = lookup_host((parsed.host.as_str(), parsed.port)) => {
                res.map_err(|_| AppError::DnsFailed(parsed.host.clone()))?
            }
        };
        let mut first_v4 = None;
        let mut first_v6 = None;
        for addr in lookup {
            match addr.ip() {
                IpAddr::V4(v4) => {
                    let s = v4.to_string();
                    if !ipv4.contains(&s) {
                        ipv4.push(s);
                    }
                    if first_v4.is_none() {
                        first_v4 = Some(IpAddr::V4(v4));
                    }
                }
                IpAddr::V6(v6) => {
                    let s = v6.to_string();
                    if !ipv6.contains(&s) {
                        ipv6.push(s);
                    }
                    if first_v6.is_none() {
                        first_v6 = Some(IpAddr::V6(v6));
                    }
                }
            }
        }
        primary_ip = first_v4
            .or(first_v6)
            .ok_or_else(|| AppError::DnsFailed(parsed.host.clone()))?;
    }
    let dns_elapsed_ms = dns_started.elapsed().as_millis() as u64;

    // 2. 4 次 TCP RTT 探测
    let addr = SocketAddr::new(primary_ip, parsed.port);
    let mut samples = Vec::with_capacity(DIAG_RTT_PROBES);
    for _ in 0..DIAG_RTT_PROBES {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let started = Instant::now();
        let res = tokio::select! {
            _ = cancel.cancelled() => return Err(AppError::Cancelled),
            res = tokio::time::timeout(DIAG_TCP_TIMEOUT, TcpStream::connect(addr)) => res,
        };
        if let Ok(Ok(_stream)) = res {
            samples.push(started.elapsed().as_millis() as u64);
        }
    }

    let succeeded = samples.len();
    let loss_percent = (((DIAG_RTT_PROBES - succeeded) * 100) / DIAG_RTT_PROBES) as u8;
    let (min_ms, avg_ms, max_ms) = if samples.is_empty() {
        (None, None, None)
    } else {
        let min = samples.iter().copied().min();
        let max = samples.iter().copied().max();
        let sum: u64 = samples.iter().copied().sum();
        let avg = Some(sum / (samples.len() as u64));
        (min, avg, max)
    };

    // 3. 可选 TLS 证书检查
    let tls = if parsed.check_tls {
        Some(inspect_tls_certificate(&parsed.host, addr, &cancel).await)
    } else {
        None
    };

    Ok(DiagnoseReport {
        target: parsed.host.clone(),
        port: parsed.port,
        dns: DnsInfo {
            host: parsed.host,
            ipv4,
            ipv6,
            elapsed_ms: dns_elapsed_ms,
        },
        rtt: RttInfo {
            endpoint: format_endpoint(&primary_ip.to_string(), parsed.port),
            probes: DIAG_RTT_PROBES,
            succeeded,
            loss_percent,
            min_ms,
            avg_ms,
            max_ms,
        },
        tls,
    })
}

/// 捕获对端证书并同步执行 WebPKI 校验的诊断验证器。
///
/// 设计取舍：诊断工具的核心价值在于即使目标证书已过期或自签名，也能向运维人员展示
/// 证书的 CN/SAN/签发者/过期时间，同时通过 `verify_error` 诚实报告链验证结果；
/// 该连接仅用于只读握手探测，握手后立即断开，绝不传输敏感数据。
#[derive(Debug)]
struct InspectingCertVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    captured_leaf: Arc<Mutex<Option<Vec<u8>>>>,
    verify_error: Arc<Mutex<Option<String>>>,
}

impl ServerCertVerifier for InspectingCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Ok(mut guard) = self.captured_leaf.lock() {
            *guard = Some(end_entity.as_ref().to_vec());
        }
        if let Err(err) = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) && let Ok(mut guard) = self.verify_error.lock()
        {
            *guard = Some(err.to_string());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// 执行 TLS 握手并解析对端叶证书 X.509 元数据。
async fn inspect_tls_certificate(
    host: &str,
    addr: SocketAddr,
    cancel: &CancellationToken,
) -> TlsInfo {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let inner_verifier = match rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    {
        Ok(verifier) => verifier,
        Err(err) => return tls_error_info(format!("TLS verifier init failed: {err}")),
    };

    let captured_leaf = Arc::new(Mutex::new(None));
    let verify_error = Arc::new(Mutex::new(None));
    let verifier = Arc::new(InspectingCertVerifier {
        inner: inner_verifier,
        captured_leaf: captured_leaf.clone(),
        verify_error: verify_error.clone(),
    });

    let config =
        match ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions() {
            Ok(builder) => builder
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth(),
            Err(err) => return tls_error_info(format!("TLS config failed: {err}")),
        };

    let server_name = match ServerName::try_from(host.to_owned()) {
        Ok(name) => name,
        Err(_) => return tls_error_info("Invalid TLS SNI server name".to_owned()),
    };

    let tcp = tokio::select! {
        _ = cancel.cancelled() => return tls_error_info("Cancelled".to_owned()),
        res = tokio::time::timeout(DIAG_TLS_TIMEOUT, TcpStream::connect(addr)) => match res {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => return tls_error_info(format!("TCP connect failed: {err}")),
            Err(_) => return tls_error_info("TCP connect timed out".to_owned()),
        }
    };

    let connector = TlsConnector::from(Arc::new(config));
    let handshake_res = tokio::select! {
        _ = cancel.cancelled() => return tls_error_info("Cancelled".to_owned()),
        res = tokio::time::timeout(DIAG_TLS_TIMEOUT, connector.connect(server_name, tcp)) => res,
    };

    let handshake_err = match handshake_res {
        Ok(Ok(_tls_stream)) => None,
        Ok(Err(err)) => Some(format!("TLS handshake failed: {err}")),
        Err(_) => Some("TLS handshake timed out".to_owned()),
    };

    let leaf_der = captured_leaf.lock().ok().and_then(|g| g.clone());
    let chain_err = verify_error.lock().ok().and_then(|g| g.clone());

    match leaf_der {
        Some(der) => parse_x509_leaf(&der, chain_err.or(handshake_err)),
        None => tls_error_info(
            handshake_err
                .or(chain_err)
                .unwrap_or_else(|| "No peer certificate received".to_owned()),
        ),
    }
}

/// 解析 X.509 叶证书 DER 字节，提取 Subject CN、SAN、Issuer、有效期及剩余天数。
pub fn parse_x509_leaf(der: &[u8], verify_error: Option<String>) -> TlsInfo {
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        return tls_error_info("Failed to parse X.509 certificate".to_owned());
    };

    let subject_cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(str::to_owned)
        .or_else(|| Some(cert.subject().to_string()));

    let issuer = cert
        .issuer()
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(str::to_owned)
        .or_else(|| Some(cert.issuer().to_string()));

    let mut san = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            match name {
                GeneralName::DNSName(dns) => san.push((*dns).to_owned()),
                GeneralName::IPAddress(bytes) => {
                    if bytes.len() == 4 {
                        let ip = std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
                        san.push(ip.to_string());
                    } else if bytes.len() == 16 {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(bytes);
                        let ip = std::net::Ipv6Addr::from(octets);
                        san.push(ip.to_string());
                    }
                }
                _ => {}
            }
        }
    }

    let validity = cert.validity();
    let not_before_ts = validity.not_before.timestamp();
    let not_after_ts = validity.not_after.timestamp();
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days_remaining = (not_after_ts - now_ts) / 86_400;

    let verified = verify_error.is_none();
    let status = if now_ts > not_after_ts || now_ts < not_before_ts {
        TlsCertStatus::Expired
    } else if days_remaining < TLS_WARN_DAYS {
        TlsCertStatus::Expiring
    } else if !verified {
        TlsCertStatus::Error
    } else {
        TlsCertStatus::Valid
    };

    TlsInfo {
        status,
        verified,
        subject_cn,
        san,
        issuer,
        not_before: Some(validity.not_before.to_string()),
        not_after: Some(validity.not_after.to_string()),
        days_remaining: Some(days_remaining),
        error: verify_error,
    }
}

/// 构造无证书可用时的 TLS 错误结构体。
fn tls_error_info(message: String) -> TlsInfo {
    TlsInfo {
        status: TlsCertStatus::Error,
        verified: false,
        subject_cn: None,
        san: Vec::new(),
        issuer: None,
        not_before: None,
        not_after: None,
        days_remaining: None,
        error: Some(message),
    }
}
