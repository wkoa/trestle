//! Ferry LAN: async LocalSend v2 UDP discovery, TOFU-verified peer registry,
//! and bounded streaming HTTP/1.1 file transfer server and client.

mod discovery;
mod http;

use ferry_proto::FerryError;
use thiserror::Error;

pub use discovery::{
    decode_announcement_datagram, encode_announcement_datagram, DiscoveredPeer, PeerRegistry,
    UdpDiscoverySocket,
};
pub use http::{
    AutoApproveConsent, ConsentDecision, ConsentHandler, FerryClient, FerryServer, ReceivedFile,
    DEFAULT_IO_TIMEOUT,
};

/// Errors raised by Ferry LAN discovery and streaming transport operations.
#[derive(Debug, Error)]
pub enum LanError {
    #[error("protocol error: {0}")]
    Protocol(#[from] FerryError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("HTTP framing error: {0}")]
    Http(String),
    #[error("remote peer returned HTTP {status}: {body}")]
    RemoteStatus { status: u16, body: String },
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::sync::Arc;

    use chrono::Utc;
    use ferry_proto::{
        generate_fingerprint, DeviceAnnouncement, DeviceType, FileMetadata, PinVerifier,
        PrepareUploadRequest, ReceivePolicy, ReceiveSessionManager, TransportProtocol,
        LOCALSEND_PROTOCOL_VERSION,
    };
    use sha2::{Digest, Sha256};
    use tokio::net::TcpListener;
    use uuid::Uuid;

    use super::*;

    fn peer_announcement(alias: &str, port: u16) -> DeviceAnnouncement {
        DeviceAnnouncement {
            alias: alias.into(),
            version: LOCALSEND_PROTOCOL_VERSION.into(),
            device_model: Some("Desktop".into()),
            device_type: Some(DeviceType::Desktop),
            fingerprint: generate_fingerprint(),
            port,
            protocol: TransportProtocol::Http,
            download: false,
            announce: true,
        }
    }

    #[tokio::test]
    async fn loopback_udp_discovery_and_peer_registry_work_end_to_end() {
        let rx = UdpDiscoverySocket::bind_loopback().await.unwrap();
        let tx = UdpDiscoverySocket::bind_loopback().await.unwrap();
        let rx_addr = rx.local_addr().unwrap();

        let peer = peer_announcement("Conference Panel 301", 53317);
        tx.announce_to(&peer, rx_addr).await.unwrap();

        let (received, src) = rx.recv_announcement().await.unwrap();
        assert_eq!(received, peer);

        let mut registry = PeerRegistry::new(generate_fingerprint(), 60);
        assert!(registry.observe(received, src, Utc::now()).unwrap());
        assert_eq!(registry.list_peers().len(), 1);
    }

    #[tokio::test]
    async fn streaming_upload_verifies_pin_token_sha256_and_avoids_overwrite() {
        let dir = std::env::temp_dir().join(format!("ferry-lan-test-{}", Uuid::new_v4()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let host_info = peer_announcement("Host Desk", addr.port());
        let pin = PinVerifier::new("123456", 3).unwrap();
        let mgr = ReceiveSessionManager::new(ReceivePolicy::default(), Some(pin));
        let server = Arc::new(
            FerryServer::new(host_info.clone(), &dir, mgr, Arc::new(AutoApproveConsent)).unwrap(),
        );
        let server_task = tokio::spawn(Arc::clone(&server).serve_tcp_listener(listener, Some(6)));

        let client = FerryClient::new(addr);
        let info = client.fetch_info().await.unwrap();
        assert_eq!(info.alias, host_info.alias);

        let payload = b"clean-room localsend v2 streaming payload";
        let digest = hex::encode(Sha256::digest(payload));
        let mut files = BTreeMap::new();
        files.insert(
            "doc1".into(),
            FileMetadata {
                id: "doc1".into(),
                file_name: "deck.pdf".into(),
                size: u64::try_from(payload.len()).unwrap(),
                file_type: "application/pdf".into(),
                sha256: Some(digest.clone()),
                preview: None,
                metadata: None,
            },
        );
        let req = PrepareUploadRequest {
            info: peer_announcement("Sender Laptop", 53318),
            files,
        };

        // Wrong PIN rejected with 401.
        let bad_pin = client.prepare_upload(&req, Some("000000")).await;
        assert!(matches!(
            bad_pin,
            Err(LanError::RemoteStatus { status: 401, .. })
        ));

        // Valid PIN approves session and returns single-use token.
        let prep = client.prepare_upload(&req, Some("123456")).await.unwrap();
        let token = prep.files.get("doc1").unwrap();
        client
            .upload_bytes(&prep.session_id, "doc1", token, payload)
            .await
            .unwrap();

        // Second session with identical filename must not overwrite first file.
        let prep2 = client.prepare_upload(&req, Some("123456")).await.unwrap();
        let tok2 = prep2.files.get("doc1").unwrap();
        client
            .upload_bytes(&prep2.session_id, "doc1", tok2, payload)
            .await
            .unwrap();

        server_task.await.unwrap().unwrap();
        let saved = server.received_files().await;
        assert_eq!(saved.len(), 2);
        assert_ne!(saved[0].saved_path, saved[1].saved_path);
        assert_eq!(fs::read(&saved[0].saved_path).unwrap(), payload);
        assert_eq!(fs::read(&saved[1].saved_path).unwrap(), payload);
        assert_eq!(saved[0].sha256_hex, digest);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn query_params_are_percent_encoded_and_io_timeouts_trigger_cleanly() {
        use std::io;
        use std::time::Duration;
        use tokio::io::AsyncWriteExt;

        // 1. Query param percent-encoding handles reserved chars (&, =, %, +, space, CRLF).
        let special_pin = "a&b=c%20+d #1";
        let special_file_id = "doc/1&x=2%3+4";
        let encoded = http::percent_encode(special_pin);
        assert!(!encoded.contains('&') && !encoded.contains(' ') && !encoded.contains('#'));
        let target = format!(
            "/api/localsend/v2/upload?pin={encoded}&fileId={}",
            http::percent_encode(special_file_id)
        );
        let (path, parsed) = http::split_path_query(&target);
        assert_eq!(path, "/api/localsend/v2/upload");
        assert_eq!(parsed.get("pin").map(String::as_str), Some(special_pin));
        assert_eq!(
            parsed.get("fileId").map(String::as_str),
            Some(special_file_id)
        );

        // End-to-end upload with special PIN containing &, =, %, +, #, and spaces round-trips cleanly.
        let dir = std::env::temp_dir().join(format!("ferry-lan-enc-{}", Uuid::new_v4()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let host_info = peer_announcement("Encoded Host", addr.port());
        let pin = PinVerifier::new(special_pin, 3).unwrap();
        let mgr = ReceiveSessionManager::new(ReceivePolicy::default(), Some(pin));
        let server = Arc::new(
            FerryServer::new(host_info, &dir, mgr, Arc::new(AutoApproveConsent))
                .unwrap()
                .with_io_timeout(Duration::from_secs(2)),
        );
        let server_task = tokio::spawn(Arc::clone(&server).serve_tcp_listener(listener, Some(2)));

        let client = FerryClient::new(addr).with_io_timeout(Duration::from_secs(2));
        let payload = b"encoded query upload body";
        let digest = hex::encode(Sha256::digest(payload));
        let mut files = BTreeMap::new();
        files.insert(
            "doc-1".into(),
            FileMetadata {
                id: "doc-1".into(),
                file_name: "report.txt".into(),
                size: u64::try_from(payload.len()).unwrap(),
                file_type: "text/plain".into(),
                sha256: Some(digest),
                preview: None,
                metadata: None,
            },
        );
        let req = PrepareUploadRequest {
            info: peer_announcement("Sender", 53319),
            files,
        };
        let prep = client
            .prepare_upload(&req, Some(special_pin))
            .await
            .unwrap();
        let token = prep.files.get("doc-1").unwrap();
        client
            .upload_bytes(&prep.session_id, "doc-1", token, payload)
            .await
            .unwrap();
        server_task.await.unwrap().unwrap();
        assert_eq!(server.received_files().await.len(), 1);

        // 2. Client timeout fires cleanly against a silent peer.
        let silent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent_listener.local_addr().unwrap();
        let _hold = tokio::spawn(async move {
            let (_stream, _) = silent_listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let fast_client = FerryClient::new(silent_addr).with_io_timeout(Duration::from_millis(50));
        let client_err = fast_client.fetch_info().await.unwrap_err();
        assert!(matches!(
            client_err,
            LanError::Io(ref err) if err.kind() == io::ErrorKind::TimedOut
        ));

        // 3. Server timeout aborts a stalled HTTP stream cleanly with TimedOut.
        let (client_end, server_end) = tokio::io::duplex(256);
        let slow_server = FerryServer::new(
            peer_announcement("Timeout Host", 53320),
            &dir,
            ReceiveSessionManager::new(ReceivePolicy::default(), None),
            Arc::new(AutoApproveConsent),
        )
        .unwrap()
        .with_io_timeout(Duration::from_millis(50));
        let mut partial_client = client_end;
        partial_client
            .write_all(b"GET /api/localsend/v2/info HTTP/1.1\r\n")
            .await
            .unwrap();
        let server_err = slow_server.serve_stream(server_end).await.unwrap_err();
        assert!(matches!(
            server_err,
            LanError::Io(ref err) if err.kind() == io::ErrorKind::TimedOut
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
