//! Integration tests for PostgreSQL inbound `SslRequest` TLS termination,
//! Prometheus `/metrics` export, and structured security alerting.

use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use dais_core::DaisConfig;
use dais_policy::PolicyEngine;
use dais_proxy::wire::{
    read_frame, read_startup_packet, write_frame, StartupPacket, WireFrame, SSL_REQUEST_CODE,
};
use dais_proxy::{
    AlertHook, AlertKind, AlertSeverity, InMemoryAlertSink, InboundTlsConfig, MetricsServer,
    PolicySettings, PqcTlsMode, ProxyConfig, ProxyMetrics, ProxyServer, SslMode,
};
use rustls::crypto::aws_lc_rs as aws_lc_provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

// TEST-ONLY EPHEMERAL SELF-SIGNED LOCALHOST CERTIFICATE (SAN: localhost, 127.0.0.1).
// Never use in production.
const TEST_CERT_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----\n\
MIIBwDCCAWWgAwIBAgIUVVtfZZxYzrsd7/QEyPwgdwvWkk4wCgYIKoZIzj0EAwIw\n\
FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIxMDA4NTA0NVoYDzIwNTExMjA0\n\
MDg1MDQ1WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO\n\
PQMBBwNCAAToKmnZX9Se4iKukCdX0zk8U2DdvdM9GiX+7a76n9VHZxwwkefCT/WJ\n\
4ikZ91pTLTKbxLEsOlLpexlzBd0h+Pr/o4GSMIGPMB0GA1UdDgQWBBQfl2neQQri\n\
QpmvylFyhorhitu6mTAfBgNVHSMEGDAWgBQfl2neQQriQpmvylFyhorhitu6mTAM\n\
BgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcD\n\
ATAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwCgYIKoZIzj0EAwIDSQAwRgIh\n\
AJG7beyFuiaK5XsEdaeLxY/5j1djZeGmYJj7H3YA52IPAiEA/6Dd7ctYOEz0eEHe\n\
q8Ohnv5xuKwBY1jBaeHiOCktvYs=\n\
-----END CERTIFICATE-----\n";

// TEST-ONLY EPHEMERAL PRIVATE KEY matching TEST_CERT_PEM.
const TEST_KEY_PEM: &[u8] = b"\
-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg90660OwF/oTXxL3G\n\
ybBoYBHRfNz4ve9hP676/2MY3FShRANCAAToKmnZX9Se4iKukCdX0zk8U2DdvdM9\n\
GiX+7a76n9VHZxwwkefCT/WJ4ikZ91pTLTKbxLEsOlLpexlzBd0h+Pr/\n\
-----END PRIVATE KEY-----\n";

fn test_policy_settings(mode: &str) -> Arc<PolicySettings> {
    let yaml = format!(
        r#"
version: 1
project: test-app
environments:
  production:
    database_url_env: DATABASE_URL_DIRECT
    mode: {mode}
    protected_tables: ["*"]
    rules:
      block: [truncate, delete_without_where, update_without_where, drop_database]
      hold: [drop_table, drop_column, mass_write]
      mass_write_threshold_rows: 100
      soft_drop_retention_days: 7
    agents_read_only_by_default: false
vault:
  kind: s3
  bucket_env: DAIS_VAULT_BUCKET
  object_lock_days: 7
  local_key_file: /tmp/test.key
receipts:
  signing_key_env: DAIS_RECEIPT_KEY
"#
    );
    let cfg = DaisConfig::from_yaml_str(&yaml).unwrap();
    let env = cfg.environments.get("production").unwrap();
    Arc::new(PolicySettings {
        engine: PolicyEngine::from_env_config(env).unwrap(),
        env_name: "production".into(),
        env_is_production: true,
        actor_id: "test-agent".into(),
        is_agent: true,
        agent_write_allowed: true,
        shadow_sink: None,
        session_tagging: false,
        receipt_shipper: None,
        approval_queue: None,
        approval_timeout_secs: 5,
        control: None,
    })
}

async fn spawn_mock_postgres() -> (std::net::SocketAddr, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let Some(StartupPacket::Startup(_)) = read_startup_packet(&mut sock).await.unwrap() else {
                            return;
                        };
                        // AuthenticationOk ('R', 0i32) + ReadyForQuery ('Z', 'I')
                        let auth_ok = WireFrame {
                            tag: b'R',
                            payload: Bytes::from_static(&[0, 0, 0, 0]),
                        };
                        let ready = WireFrame {
                            tag: b'Z',
                            payload: Bytes::from_static(b"I"),
                        };
                        write_frame(&mut sock, &auth_ok).await.unwrap();
                        write_frame(&mut sock, &ready).await.unwrap();
                        sock.flush().await.unwrap();

                        while let Ok(Some(frame)) = read_frame(&mut sock).await {
                            if frame.tag == b'X' {
                                break;
                            }
                            let cmd_complete = WireFrame {
                                tag: b'C',
                                payload: Bytes::from_static(b"SELECT 1\0"),
                            };
                            write_frame(&mut sock, &cmd_complete).await.unwrap();
                            write_frame(&mut sock, &ready).await.unwrap();
                            sock.flush().await.unwrap();
                        }
                    });
                }
            }
        }
    });

    (addr, tx)
}

fn build_startup_packet(user: &str, database: &str) -> Vec<u8> {
    let mut body = BytesMut::new();
    body.put_i32(196_608); // PG v3.0
    body.put_slice(b"user\0");
    body.put_slice(user.as_bytes());
    body.put_u8(0);
    body.put_slice(b"database\0");
    body.put_slice(database.as_bytes());
    body.put_u8(0);
    body.put_u8(0);

    let total_len = (body.len() + 4) as i32;
    let mut pkt = BytesMut::with_capacity(total_len as usize);
    pkt.put_i32(total_len);
    pkt.extend_from_slice(&body);
    pkt.to_vec()
}

fn build_ssl_request() -> [u8; 8] {
    let mut req = [0u8; 8];
    req[0..4].copy_from_slice(&8i32.to_be_bytes());
    req[4..8].copy_from_slice(&SSL_REQUEST_CODE.to_be_bytes());
    req
}

fn build_query(sql: &str) -> WireFrame {
    let mut payload = Vec::with_capacity(sql.len() + 1);
    payload.extend_from_slice(sql.as_bytes());
    payload.push(0);
    WireFrame {
        tag: b'Q',
        payload: Bytes::from(payload),
    }
}

fn test_root_store() -> RootCertStore {
    let mut store = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(TEST_CERT_PEM) {
        store.add(cert.unwrap()).unwrap();
    }
    store
}

#[tokio::test]
async fn unconfigured_inbound_tls_replies_n_and_proxies_plaintext() {
    let (pg_addr, pg_stop) = spawn_mock_postgres().await;
    let metrics = Arc::new(ProxyMetrics::new());
    let server = ProxyServer::bind(ProxyConfig {
        listen_addr: "127.0.0.1:0".into(),
        upstream_addr: pg_addr.to_string(),
        upstream_host: "localhost".into(),
        ssl_mode: SslMode::Disable,
        policy: None,
    })
    .await
    .unwrap()
    .with_metrics(Arc::clone(&metrics));

    let proxy_addr = server.local_addr().unwrap();
    let (proxy_stop, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = server
            .run(async {
                let _ = rx.await;
            })
            .await;
    });

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(&build_ssl_request()).await.unwrap();
    let mut reply = [0u8; 1];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"N");

    client
        .write_all(&build_startup_packet("agent", "app"))
        .await
        .unwrap();
    let auth = read_frame(&mut client).await.unwrap().unwrap();
    assert_eq!(auth.tag, b'R');
    let ready = read_frame(&mut client).await.unwrap().unwrap();
    assert_eq!(ready.tag, b'Z');

    write_frame(&mut client, &build_query("SELECT 1"))
        .await
        .unwrap();
    let complete = read_frame(&mut client).await.unwrap().unwrap();
    assert_eq!(complete.tag, b'C');
    let _ = read_frame(&mut client).await.unwrap().unwrap();

    write_frame(
        &mut client,
        &WireFrame {
            tag: b'X',
            payload: Bytes::new(),
        },
    )
    .await
    .unwrap();
    drop(client);
    tokio::time::sleep(Duration::from_millis(20)).await;

    let snap = metrics.snapshot();
    assert_eq!(snap.connections_total, 1);
    assert_eq!(snap.connections_plaintext_inbound, 1);
    assert_eq!(snap.queries_allow, 1);

    let _ = proxy_stop.send(());
    let _ = pg_stop.send(());
}

#[tokio::test]
async fn inbound_ssl_request_terminates_tls13_pqc_and_exports_metrics_and_alerts() {
    let (pg_addr, pg_stop) = spawn_mock_postgres().await;
    let metrics = Arc::new(ProxyMetrics::new());
    let alerts = Arc::new(InMemoryAlertSink::new());

    let inbound_tls =
        InboundTlsConfig::from_pem(TEST_CERT_PEM, TEST_KEY_PEM).with_pqc_mode(PqcTlsMode::Strict);

    let server = ProxyServer::bind(ProxyConfig {
        listen_addr: "127.0.0.1:0".into(),
        upstream_addr: pg_addr.to_string(),
        upstream_host: "localhost".into(),
        ssl_mode: SslMode::Disable,
        policy: Some(test_policy_settings("enforce")),
    })
    .await
    .unwrap()
    .with_inbound_tls(inbound_tls)
    .unwrap()
    .with_metrics(Arc::clone(&metrics))
    .with_alert_hook(Arc::clone(&alerts) as Arc<dyn AlertHook>);

    let proxy_addr = server.local_addr().unwrap();
    let (proxy_stop, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = server
            .run(async {
                let _ = rx.await;
            })
            .await;
    });

    let metrics_srv = MetricsServer::bind("127.0.0.1:0", Arc::clone(&metrics))
        .await
        .unwrap();
    let metrics_addr = metrics_srv.local_addr().unwrap();
    let (metrics_stop, m_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = metrics_srv
            .run(async {
                let _ = m_rx.await;
            })
            .await;
    });

    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    tcp.write_all(&build_ssl_request()).await.unwrap();
    let mut reply = [0u8; 1];
    tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"S");

    let client_cfg =
        ClientConfig::builder_with_provider(Arc::new(aws_lc_provider::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(test_root_store())
            .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let sni = ServerName::try_from("localhost".to_string()).unwrap();
    let mut tls = connector.connect(sni, tcp).await.unwrap();

    tls.write_all(&build_startup_packet("agent", "app"))
        .await
        .unwrap();
    tls.flush().await.unwrap();
    let auth = read_frame(&mut tls).await.unwrap().unwrap();
    assert_eq!(auth.tag, b'R');
    let ready = read_frame(&mut tls).await.unwrap().unwrap();
    assert_eq!(ready.tag, b'Z');

    // Allowed query
    write_frame(&mut tls, &build_query("SELECT 1"))
        .await
        .unwrap();
    tls.flush().await.unwrap();
    assert_eq!(read_frame(&mut tls).await.unwrap().unwrap().tag, b'C');
    assert_eq!(read_frame(&mut tls).await.unwrap().unwrap().tag, b'Z');

    // Blocked query with literal that must NOT appear in alerts
    write_frame(
        &mut tls,
        &build_query("DELETE FROM users -- secret-token-123"),
    )
    .await
    .unwrap();
    tls.flush().await.unwrap();
    let err_frame = read_frame(&mut tls).await.unwrap().unwrap();
    assert_eq!(err_frame.tag, b'E');
    assert_eq!(read_frame(&mut tls).await.unwrap().unwrap().tag, b'Z');

    write_frame(
        &mut tls,
        &WireFrame {
            tag: b'X',
            payload: Bytes::new(),
        },
    )
    .await
    .unwrap();
    tls.flush().await.unwrap();
    drop(tls);
    tokio::time::sleep(Duration::from_millis(30)).await;

    let snap = metrics.snapshot();
    assert_eq!(snap.connections_total, 1);
    assert_eq!(snap.connections_active, 0);
    assert_eq!(snap.connections_tls_inbound, 1);
    assert_eq!(snap.tls_inbound_hybrid_pqc, 1);
    assert_eq!(snap.queries_allow, 1);
    assert_eq!(snap.queries_block, 1);
    assert_eq!(snap.alerts_emitted_total, 1);

    let fired = alerts.events();
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].kind, AlertKind::QueryBlocked);
    assert_eq!(fired[0].severity, AlertSeverity::Critical);
    assert!(!fired[0].summary.contains("secret-token-123"));

    let mut http = TcpStream::connect(metrics_addr).await.unwrap();
    http.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut body = String::new();
    http.read_to_string(&mut body).await.unwrap();
    assert!(body.starts_with("HTTP/1.1 200 OK"));
    assert!(body.contains("dais_proxy_connections_total 1"));
    assert!(body.contains("dais_proxy_queries_total{decision=\"block\"} 1"));
    assert!(body.contains(
        "dais_proxy_tls_handshakes_total{direction=\"inbound\",outcome=\"success\",pqc=\"hybrid\"} 1"
    ));

    let _ = metrics_stop.send(());
    let _ = proxy_stop.send(());
    let _ = pg_stop.send(());
}

#[tokio::test]
async fn strict_inbound_tls_rejects_tls12_downgrade_and_emits_alert() {
    let (pg_addr, pg_stop) = spawn_mock_postgres().await;
    let metrics = Arc::new(ProxyMetrics::new());
    let alerts = Arc::new(InMemoryAlertSink::new());

    let inbound_tls =
        InboundTlsConfig::from_pem(TEST_CERT_PEM, TEST_KEY_PEM).with_pqc_mode(PqcTlsMode::Strict);

    let server = ProxyServer::bind(ProxyConfig {
        listen_addr: "127.0.0.1:0".into(),
        upstream_addr: pg_addr.to_string(),
        upstream_host: "localhost".into(),
        ssl_mode: SslMode::Disable,
        policy: None,
    })
    .await
    .unwrap()
    .with_inbound_tls(inbound_tls)
    .unwrap()
    .with_metrics(Arc::clone(&metrics))
    .with_alert_hook(Arc::clone(&alerts) as Arc<dyn AlertHook>);

    let proxy_addr = server.local_addr().unwrap();
    let (proxy_stop, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = server
            .run(async {
                let _ = rx.await;
            })
            .await;
    });

    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    tcp.write_all(&build_ssl_request()).await.unwrap();
    let mut reply = [0u8; 1];
    tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"S");

    // Attempt TLS 1.2 downgrade against Strict (TLS 1.3 + PQC) inbound server
    let tls12_cfg =
        ClientConfig::builder_with_provider(Arc::new(aws_lc_provider::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(test_root_store())
            .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls12_cfg));
    let sni = ServerName::try_from("localhost".to_string()).unwrap();
    assert!(connector.connect(sni, tcp).await.is_err());

    tokio::time::sleep(Duration::from_millis(30)).await;
    let snap = metrics.snapshot();
    assert_eq!(snap.tls_inbound_rejected, 1);
    assert_eq!(snap.alerts_emitted_total, 1);
    let fired = alerts.events();
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].kind, AlertKind::TlsDowngradeRejected);

    let _ = proxy_stop.send(());
    let _ = pg_stop.send(());
}

#[tokio::test]
async fn require_inbound_tls_rejects_plaintext_startup_with_28000() {
    let (pg_addr, pg_stop) = spawn_mock_postgres().await;
    let metrics = Arc::new(ProxyMetrics::new());
    let alerts = Arc::new(InMemoryAlertSink::new());

    let inbound_tls = InboundTlsConfig::from_pem(TEST_CERT_PEM, TEST_KEY_PEM)
        .with_pqc_mode(PqcTlsMode::Compatible)
        .with_require_tls(true);

    let server = ProxyServer::bind(ProxyConfig {
        listen_addr: "127.0.0.1:0".into(),
        upstream_addr: pg_addr.to_string(),
        upstream_host: "localhost".into(),
        ssl_mode: SslMode::Disable,
        policy: None,
    })
    .await
    .unwrap()
    .with_inbound_tls(inbound_tls)
    .unwrap()
    .with_metrics(Arc::clone(&metrics))
    .with_alert_hook(Arc::clone(&alerts) as Arc<dyn AlertHook>);

    let proxy_addr = server.local_addr().unwrap();
    let (proxy_stop, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = server
            .run(async {
                let _ = rx.await;
            })
            .await;
    });

    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    tcp.write_all(&build_startup_packet("agent", "app"))
        .await
        .unwrap();
    let err = read_frame(&mut tcp).await.unwrap().unwrap();
    assert_eq!(err.tag, b'E');
    let payload_str = String::from_utf8_lossy(&err.payload);
    assert!(payload_str.contains("28000"));

    tokio::time::sleep(Duration::from_millis(30)).await;
    let snap = metrics.snapshot();
    assert_eq!(snap.connections_rejected_plaintext, 1);
    assert_eq!(alerts.events().len(), 1);
    assert_eq!(alerts.events()[0].kind, AlertKind::PlaintextRejected);

    let _ = proxy_stop.send(());
    let _ = pg_stop.send(());
}

#[tokio::test]
async fn shadow_mode_emits_alert_and_shadow_metrics() {
    let (pg_addr, pg_stop) = spawn_mock_postgres().await;
    let metrics = Arc::new(ProxyMetrics::new());
    let alerts = Arc::new(InMemoryAlertSink::new());

    let server = ProxyServer::bind(ProxyConfig {
        listen_addr: "127.0.0.1:0".into(),
        upstream_addr: pg_addr.to_string(),
        upstream_host: "localhost".into(),
        ssl_mode: SslMode::Disable,
        policy: Some(test_policy_settings("shadow")),
    })
    .await
    .unwrap()
    .with_metrics(Arc::clone(&metrics))
    .with_alert_hook(Arc::clone(&alerts) as Arc<dyn AlertHook>);

    let proxy_addr = server.local_addr().unwrap();
    let (proxy_stop, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = server
            .run(async {
                let _ = rx.await;
            })
            .await;
    });

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client
        .write_all(&build_startup_packet("agent", "app"))
        .await
        .unwrap();
    let _ = read_frame(&mut client).await.unwrap().unwrap();
    let _ = read_frame(&mut client).await.unwrap().unwrap();

    write_frame(&mut client, &build_query("TRUNCATE users"))
        .await
        .unwrap();
    // Shadow mode allows the query through to mock postgres
    let complete = read_frame(&mut client).await.unwrap().unwrap();
    assert_eq!(complete.tag, b'C');
    let _ = read_frame(&mut client).await.unwrap().unwrap();

    write_frame(
        &mut client,
        &WireFrame {
            tag: b'X',
            payload: Bytes::new(),
        },
    )
    .await
    .unwrap();
    drop(client);
    tokio::time::sleep(Duration::from_millis(30)).await;

    let snap = metrics.snapshot();
    assert_eq!(snap.queries_shadow_would_block, 1);
    assert_eq!(alerts.events().len(), 1);
    assert_eq!(alerts.events()[0].kind, AlertKind::ShadowWouldBlock);

    let _ = proxy_stop.send(());
    let _ = pg_stop.send(());
}
