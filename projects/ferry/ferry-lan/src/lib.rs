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
}
