//! 端口解析、CIDR 安全门禁、ARP 解析、真实回环端口扫描/Banner/取消与诊断/TLS 集成测试。
//! @author kongweiguang

use std::{net::Ipv4Addr, sync::Arc, time::Duration};

use kerminal_plugin_net_scanner::{
    diag::{TlsCertStatus, diagnose_host, parse_diagnose_target},
    error::AppError,
    lan::{PrivateCidr, normalize_mac, parse_arp_a_output, parse_linux_proc_arp},
    port_spec::{
        PRESET_COMMON_PORTS, PortPreset, guess_service, parse_port_spec, safe_browser_url,
    },
    scanner::scan_ports,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::{io::AsyncWriteExt, net::TcpListener};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

#[test]
fn port_spec_parsing_and_limits() {
    assert_eq!(PRESET_COMMON_PORTS.len(), 22);
    assert_eq!(PortPreset::Common.ports().len(), 22);
    assert!(!PortPreset::Web.ports().is_empty());
    assert!(!PortPreset::Db.ports().is_empty());

    let parsed = parse_port_spec("443, 22, 80, 8000-8002, 22").unwrap();
    assert_eq!(parsed, vec![22, 80, 443, 8000, 8001, 8002]);

    // 边界：恰好 2048 个端口允许
    let exact = parse_port_spec("1000-3047").unwrap();
    assert_eq!(exact.len(), 2048);

    // 超限：2049 个端口被拒绝
    assert_eq!(parse_port_spec("1000-3048"), Err(AppError::TooManyPorts));
    assert_eq!(parse_port_spec("1-65535"), Err(AppError::TooManyPorts));

    // 非法格式拒绝
    assert_eq!(parse_port_spec(""), Err(AppError::InvalidPortSpec));
    assert_eq!(parse_port_spec("0"), Err(AppError::InvalidPortSpec));
    assert_eq!(parse_port_spec("100-50"), Err(AppError::InvalidPortSpec));
    assert_eq!(parse_port_spec("80,,443"), Err(AppError::InvalidPortSpec));
    assert_eq!(parse_port_spec("abc"), Err(AppError::InvalidPortSpec));
}

#[test]
fn service_guess_and_safe_browser_url_policy() {
    assert_eq!(guess_service(22, None), "SSH");
    assert_eq!(guess_service(2222, Some("SSH-2.0-OpenSSH_9.6")), "SSH");
    assert_eq!(guess_service(6379, Some("+PONG")), "Redis");

    // HTTPS 允许任意主机
    assert_eq!(
        safe_browser_url("example.com", 443, None).as_deref(),
        Some("https://example.com")
    );
    assert_eq!(
        safe_browser_url("example.com", 8443, None).as_deref(),
        Some("https://example.com:8443")
    );

    // HTTP 仅允许回环或 RFC1918 私网
    assert_eq!(
        safe_browser_url("127.0.0.1", 8080, None).as_deref(),
        Some("http://127.0.0.1:8080")
    );
    assert_eq!(
        safe_browser_url("localhost", 80, None).as_deref(),
        Some("http://localhost")
    );
    assert_eq!(
        safe_browser_url("192.168.1.50", 8000, None).as_deref(),
        Some("http://192.168.1.50:8000")
    );
    // 公网 HTTP 禁止外部打开
    assert_eq!(safe_browser_url("example.com", 80, None), None);
    assert_eq!(safe_browser_url("93.184.216.34", 8080, None), None);
}

#[test]
fn cidr_private_and_size_safety_gates() {
    let lan24 = PrivateCidr::parse_safe("192.168.1.42/24").unwrap();
    assert_eq!(lan24.canonical_string(), "192.168.1.0/24");
    assert_eq!(lan24.host_ips().len(), 254);
    assert!(lan24.contains(Ipv4Addr::new(192, 168, 1, 200)));
    assert!(!lan24.contains(Ipv4Addr::new(192, 168, 2, 1)));

    // 边界：/22（1024 地址 -> 1022 可用主机）允许
    let lan22 = PrivateCidr::parse_safe("10.10.0.0/22").unwrap();
    assert_eq!(lan22.host_ips().len(), 1022);

    // 172.16/12 与 169.254/16 链路本地允许
    assert!(PrivateCidr::parse_safe("172.16.8.0/28").is_ok());
    assert!(PrivateCidr::parse_safe("169.254.10.0/28").is_ok());

    // 超过 /22（2048 地址）拒绝
    assert_eq!(
        PrivateCidr::parse_safe("10.0.0.0/21"),
        Err(AppError::CidrTooLarge)
    );
    assert_eq!(
        PrivateCidr::parse_safe("192.168.0.0/16"),
        Err(AppError::CidrTooLarge)
    );

    // 公网和回环拒绝
    assert_eq!(
        PrivateCidr::parse_safe("8.8.8.0/24"),
        Err(AppError::CidrNotPrivate)
    );
    assert_eq!(
        PrivateCidr::parse_safe("1.1.1.1/32"),
        Err(AppError::CidrNotPrivate)
    );
    assert_eq!(
        PrivateCidr::parse_safe("127.0.0.0/24"),
        Err(AppError::CidrNotPrivate)
    );
    // 非法格式拒绝
    assert_eq!(
        PrivateCidr::parse_safe("192.168.1.1"),
        Err(AppError::InvalidCidr)
    );
    assert_eq!(
        PrivateCidr::parse_safe("192.168.1.0/33"),
        Err(AppError::InvalidCidr)
    );
}

#[test]
fn arp_parsers_handle_windows_macos_and_linux_formats() {
    assert_eq!(
        normalize_mac("a-b-cc-dd-ee-0f").as_deref(),
        Some("0A:0B:CC:DD:EE:0F")
    );
    assert_eq!(normalize_mac("ff-ff-ff-ff-ff-ff"), None);
    assert_eq!(normalize_mac("00:00:00:00:00:00"), None);

    let win_sample = "\
接口: 192.168.1.10 --- 0x6
  Internet 地址         物理地址              类型
  192.168.1.1           aa-bb-cc-dd-ee-01     动态
  192.168.1.255         ff-ff-ff-ff-ff-ff     静态
  224.0.0.22            01-00-5e-00-00-16     静态
";
    let win_map = parse_arp_a_output(win_sample);
    assert_eq!(win_map.len(), 1);
    assert_eq!(
        win_map
            .get(&Ipv4Addr::new(192, 168, 1, 1))
            .map(String::as_str),
        Some("AA:BB:CC:DD:EE:01")
    );

    let macos_sample = "\
router.lan (192.168.1.1) at 0:11:22:33:44:55 on en0 ifscope [ethernet]
nas.lan (192.168.1.20) at (incomplete) on en0 ifscope [ethernet]
";
    let macos_map = parse_arp_a_output(macos_sample);
    assert_eq!(macos_map.len(), 1);
    assert_eq!(
        macos_map
            .get(&Ipv4Addr::new(192, 168, 1, 1))
            .map(String::as_str),
        Some("00:11:22:33:44:55")
    );

    let linux_sample = "\
IP address       HW type     Flags       HW address            Mask     Device
10.0.0.1         0x1         0x2         de:ad:be:ef:00:01     *        eth0
10.0.0.2         0x1         0x0         00:00:00:00:00:00     *        eth0
";
    let linux_map = parse_linux_proc_arp(linux_sample);
    assert_eq!(linux_map.len(), 1);
    assert_eq!(
        linux_map
            .get(&Ipv4Addr::new(10, 0, 0, 1))
            .map(String::as_str),
        Some("DE:AD:BE:EF:00:01")
    );
}

#[tokio::test]
async fn real_loopback_port_scan_banner_and_cancellation() {
    // 1. 启动一个真实本地 TCP 监听器并主动发送 SSH 风格欢迎语
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open_port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let _ = socket.write_all(b"SSH-2.0-KerminalTest_1.0\r\n").await;
            let _ = socket.shutdown().await;
        }
    });

    // 2. 找一个已关闭的临时端口作为对照
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);

    let mut progress_count = 0usize;
    let report = scan_ports(
        "127.0.0.1",
        vec![open_port, closed_port],
        Duration::from_millis(500),
        true,
        CancellationToken::new(),
        |_| {
            progress_count += 1;
        },
    )
    .await
    .unwrap();
    let _ = server.await;

    assert!(!report.cancelled);
    assert_eq!(report.scanned_ports, 2);
    assert_eq!(progress_count, 2);
    assert_eq!(report.open_ports.len(), 1);
    assert_eq!(report.open_ports[0].port, open_port);
    assert_eq!(report.open_ports[0].service, "SSH");
    assert_eq!(
        report.open_ports[0].banner.as_deref(),
        Some("SSH-2.0-KerminalTest_1.0")
    );

    // 3. 验证取消语义
    let cancel = CancellationToken::new();
    cancel.cancel();
    let cancelled_report = scan_ports(
        "127.0.0.1",
        vec![open_port, closed_port],
        Duration::from_millis(500),
        false,
        cancel,
        |_| {},
    )
    .await
    .unwrap();
    assert!(cancelled_report.cancelled);
    assert_eq!(cancelled_report.completed_ports, 0);
}

#[tokio::test]
async fn real_loopback_diagnostics_and_tls_cert_inspection() {
    // 校验目标解析
    let parsed = parse_diagnose_target("https://example.com:8443/health", None, None).unwrap();
    assert_eq!(parsed.host, "example.com");
    assert_eq!(parsed.port, 8443);
    assert!(parsed.check_tls);

    // 生成自签名测试证书并在本地启动真实 TLS 监听器
    let cert_params =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();
    let cert_der = CertificateDer::from(cert_params.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        cert_params.key_pair.serialize_der(),
    ));

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_config));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let tls_server = tokio::spawn(async move {
        // 前 4 次为 TCP RTT 探活连接，第 5 次为 TLS 握手连接
        for idx in 0..5 {
            if let Ok((stream, _)) = listener.accept().await
                && idx == 4
            {
                let _ = acceptor.accept(stream).await;
            }
        }
    });

    let report = diagnose_host(
        "127.0.0.1",
        Some(port),
        Some(true),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    let _ = tls_server.await;

    assert_eq!(report.dns.ipv4, vec!["127.0.0.1"]);
    assert_eq!(report.rtt.probes, 4);
    assert_eq!(report.rtt.succeeded, 4);
    assert_eq!(report.rtt.loss_percent, 0);
    assert!(report.rtt.avg_ms.is_some());

    let tls = report.tls.expect("TLS info should be present");
    // 自签名证书不会被 WebPKI 信任，但仍能完整解析 CN/SAN/有效期
    assert!(!tls.verified);
    assert_eq!(tls.status, TlsCertStatus::Error);
    assert!(tls.san.iter().any(|s| s == "localhost"));
    assert!(tls.not_before.is_some());
    assert!(tls.not_after.is_some());
    assert!(tls.days_remaining.is_some());
}

#[test]
fn pagination_keeps_flat_copy_list_within_page_budget() {
    use kerminal_plugin_net_scanner::{
        config::PAGE_SIZE,
        controller::{PortsState, ports_display_patch},
        l10n::Locale,
        scanner::OpenPort,
    };

    let mut state = PortsState {
        scanned_host: "127.0.0.1".to_owned(),
        ..Default::default()
    };
    for port in 1..=65u16 {
        state.open_ports.push(OpenPort {
            port,
            latency_ms: 1,
            service: "TCP".to_owned(),
            banner: None,
        });
    }
    let page0 = ports_display_patch(&state, Locale::En);
    assert_eq!(page0["ports_has_pages"], true);
    assert_eq!(page0["ports_can_prev"], false);
    assert_eq!(page0["ports_can_next"], true);
    assert_eq!(page0["ports_items"].as_array().unwrap().len(), PAGE_SIZE);

    state.page = 1;
    let page1 = ports_display_patch(&state, Locale::En);
    assert_eq!(page1["ports_can_prev"], true);
    assert_eq!(page1["ports_can_next"], false);
    assert_eq!(
        page1["ports_items"].as_array().unwrap().len(),
        65 - PAGE_SIZE
    );
}

#[test]
fn saved_hosts_parsing_formatting_and_ssh_helpers() {
    use kerminal_plugin_net_scanner::hosts::{
        SavedHost, build_ssh_command, format_saved_host_label, is_ssh_port, parse_saved_hosts,
        saved_host_options,
    };
    use serde_json::json;

    let payload = json!({
        "hosts": [
            {
                "id": "h1",
                "name": "生产网关",
                "kind": "ssh",
                "group_id": "g1",
                "group_name": "生产",
                "host": "10.0.1.5",
                "port": 2222,
                "username": "ops"
            },
            {
                "id": "h1",
                "name": "重复 ID 应被去重",
                "kind": "ssh",
                "host": "10.0.1.99"
            },
            {
                "id": "h2",
                "name": "无地址本地条目",
                "kind": "local"
            },
            {
                "id": "h3",
                "name": "10.0.1.8",
                "kind": "ssh",
                "group_name": "测试",
                "host": "10.0.1.8"
            },
            {
                "id": "h4",
                "name": "db-node",
                "kind": "ssh",
                "host": "10.0.2.8",
                "port": 22
            }
        ]
    });

    let parsed = parse_saved_hosts(&payload);
    assert_eq!(parsed.len(), 3);
    assert_eq!(
        parsed[0],
        SavedHost {
            id: "h1".into(),
            name: "生产网关".into(),
            host: "10.0.1.5".into(),
            port: Some(2222),
            group_name: Some("生产".into()),
            username: Some("ops".into()),
        }
    );
    assert_eq!(
        format_saved_host_label(&parsed[0]),
        "生产网关 · 10.0.1.5 [生产]"
    );
    // 名称与地址一致时不重复拼接
    assert_eq!(format_saved_host_label(&parsed[1]), "10.0.1.8 [测试]");
    // 无分组时不加方括号
    assert_eq!(format_saved_host_label(&parsed[2]), "db-node · 10.0.2.8");

    let opts = saved_host_options(&parsed);
    assert_eq!(opts.len(), 3);
    assert_eq!(opts[0]["value"], "h1");
    assert_eq!(opts[0]["label"], "生产网关 · 10.0.1.5 [生产]");

    // 空对象/无效载荷静默降级为空
    assert!(parse_saved_hosts(&json!({})).is_empty());

    // SSH 识别与命令构造
    assert!(is_ssh_port(22, None));
    assert!(is_ssh_port(2222, None));
    assert!(is_ssh_port(22022, Some("SSH-2.0-OpenSSH_9.6")));
    assert!(!is_ssh_port(80, Some("HTTP/1.1 200 OK")));

    assert_eq!(build_ssh_command("10.0.1.5", None), "ssh 10.0.1.5");
    assert_eq!(build_ssh_command("10.0.1.5", Some(22)), "ssh 10.0.1.5");
    assert_eq!(
        build_ssh_command("10.0.1.5", Some(2222)),
        "ssh -p 2222 10.0.1.5"
    );
}
