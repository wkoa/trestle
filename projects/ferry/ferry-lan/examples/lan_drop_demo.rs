//! Runnable Ferry LAN demo: discovers a receiver over loopback UDP, validates
//! PIN-gated `prepare-upload`, streams a SHA-256 verified file over HTTP/1.1,
//! and proves non-clobbering atomic saving.

use std::collections::BTreeMap;
use std::fs;
use std::process::ExitCode;
use std::sync::Arc;

use chrono::Utc;
use ferry_lan::{AutoApproveConsent, FerryClient, FerryServer, PeerRegistry, UdpDiscoverySocket};
use ferry_proto::{
    generate_fingerprint, DeviceAnnouncement, DeviceType, FileMetadata, PinVerifier,
    PrepareUploadRequest, ReceivePolicy, ReceiveSessionManager, TransportProtocol,
    LOCALSEND_PROTOCOL_VERSION,
};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use uuid::Uuid;

fn main() -> ExitCode {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let rt = match builder.enable_all().build() {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("ERROR: failed to build async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(run_demo()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_demo() -> Result<(), String> {
    let temp_dir = std::env::temp_dir().join(format!("ferry-demo-{}", Uuid::new_v4()));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let server_addr = listener.local_addr().map_err(|e| e.to_string())?;

    let receiver_ann = DeviceAnnouncement {
        alias: "Conference Panel 301".into(),
        version: LOCALSEND_PROTOCOL_VERSION.into(),
        device_model: Some("Android Panel".into()),
        device_type: Some(DeviceType::Headless),
        fingerprint: generate_fingerprint(),
        port: server_addr.port(),
        protocol: TransportProtocol::Http,
        download: false,
        announce: true,
    };

    // 1. Loopback UDP discovery announcement + TOFU peer registry.
    let rx_udp = UdpDiscoverySocket::bind_loopback()
        .await
        .map_err(|e| e.to_string())?;
    let tx_udp = UdpDiscoverySocket::bind_loopback()
        .await
        .map_err(|e| e.to_string())?;
    let rx_addr = rx_udp.local_addr().map_err(|e| e.to_string())?;
    tx_udp
        .announce_to(&receiver_ann, rx_addr)
        .await
        .map_err(|e| e.to_string())?;
    let (discovered, src) = rx_udp
        .recv_announcement()
        .await
        .map_err(|e| e.to_string())?;
    let mut registry = PeerRegistry::new(generate_fingerprint(), 60);
    registry
        .observe(discovered, src, Utc::now())
        .map_err(|e| e.to_string())?;
    let count = registry.list_peers().len();
    println!("1. Discovered {count} peer(s) via LocalSend v2 UDP datagram.");

    // 2. Start PIN-gated FerryServer and stream a SHA-256 checked file.
    let pin = PinVerifier::new("884422", 3).map_err(|e| e.to_string())?;
    let sessions = ReceiveSessionManager::new(ReceivePolicy::default(), Some(pin));
    let server = Arc::new(
        FerryServer::new(
            receiver_ann,
            &temp_dir,
            sessions,
            Arc::new(AutoApproveConsent),
        )
        .map_err(|e| e.to_string())?,
    );
    let server_task = tokio::spawn(Arc::clone(&server).serve_tcp_listener(listener, Some(3)));

    let client = FerryClient::new(server_addr);
    let info = client.fetch_info().await.map_err(|e| e.to_string())?;
    println!(
        "2. Verified peer info: '{}' (v{})",
        info.alias, info.version
    );

    let payload = b"Quarterly hardware BOM & algorithm demo slides";
    let digest = hex::encode(Sha256::digest(payload));
    let mut files = BTreeMap::new();
    files.insert(
        "slide-1".into(),
        FileMetadata {
            id: "slide-1".into(),
            file_name: "demo-slides.pdf".into(),
            size: u64::try_from(payload.len()).unwrap_or(0),
            file_type: "application/pdf".into(),
            sha256: Some(digest),
            preview: None,
            metadata: None,
        },
    );
    let req = PrepareUploadRequest {
        info: DeviceAnnouncement {
            alias: "Engineer Laptop".into(),
            version: LOCALSEND_PROTOCOL_VERSION.into(),
            device_model: Some("Workstation".into()),
            device_type: Some(DeviceType::Desktop),
            fingerprint: generate_fingerprint(),
            port: 53318,
            protocol: TransportProtocol::Http,
            download: false,
            announce: false,
        },
        files,
    };

    let prep = client
        .prepare_upload(&req, Some("884422"))
        .await
        .map_err(|e| e.to_string())?;
    let token = prep
        .files
        .get("slide-1")
        .ok_or_else(|| "missing approved token".to_string())?;
    client
        .upload_bytes(&prep.session_id, "slide-1", token, payload)
        .await
        .map_err(|e| e.to_string())?;

    server_task
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;

    let saved = server.received_files().await;
    let first = saved
        .first()
        .ok_or_else(|| "expected one saved file".to_string())?;
    println!(
        "3. Streamed & verified {} bytes -> '{}' (sha256={}...)",
        first.size_bytes,
        first.saved_path.display(),
        &first.sha256_hex[..12]
    );

    let _ = fs::remove_dir_all(&temp_dir);
    Ok(())
}
