//! Runnable Weir Helper Protocol IPC session demonstration.
//!
//! Simulates a bounded duplex client <-> elevated-helper IPC session using
//! RFC 5737 placeholders: streams validated [`HelperCommand`]s and
//! [`HelperEvent`]s and demonstrates rejection of unknown commands, injected
//! fields, path traversal, Windows reserved device names, oversized frames,
//! and unsafe tunnel IPs.
//!
//! Run with:
//! `cargo run -p weir-helper-proto --example helper_ipc_demo`

use std::error::Error;
use std::io::Cursor;
use std::net::Ipv4Addr;

use weir_helper_proto::{
    read_command, read_event, write_command, write_event, HelperCommand, HelperEvent, ProtoError,
    MAX_MESSAGE_BYTES,
};

/// Minimal simulated elevated helper processing validated commands into lifecycle events.
struct SimulatedHelper {
    assigned_ip: Option<Ipv4Addr>,
}

impl SimulatedHelper {
    const fn new() -> Self {
        Self { assigned_ip: None }
    }

    fn handle_command(
        &mut self,
        cmd: HelperCommand,
        outbound: &mut Vec<u8>,
    ) -> Result<(), ProtoError> {
        match cmd {
            HelperCommand::Start {
                session_id,
                profile,
            } => {
                println!("  [helper] accepted Start(session_id={session_id}, profile={profile})");
                write_event(outbound, &HelperEvent::Starting)?;
                let ip = Ipv4Addr::new(192, 0, 2, 10);
                self.assigned_ip = Some(ip);
                write_event(outbound, &HelperEvent::TunnelActive { assigned_ip: ip })?;
            }
            HelperCommand::Status => {
                let ev = match self.assigned_ip {
                    Some(assigned_ip) => HelperEvent::TunnelActive { assigned_ip },
                    None => HelperEvent::Stopped,
                };
                println!("  [helper] handled Status -> {ev:?}");
                write_event(outbound, &ev)?;
            }
            HelperCommand::Stop => {
                self.assigned_ip = None;
                println!("  [helper] handled Stop -> tearing down tunnel");
                write_event(outbound, &HelperEvent::Stopped)?;
            }
        }
        Ok(())
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    println!("=== 1. Validated Duplex Client <-> Helper IPC Session ===");
    let mut client_to_helper = Vec::new();
    let commands = [
        HelperCommand::Start {
            session_id: "sess-demo-0001".to_string(),
            profile: "corp-split.v1".to_string(),
        },
        HelperCommand::Status,
        HelperCommand::Stop,
    ];
    for cmd in &commands {
        println!("  [client] sending {cmd:?}");
        write_command(&mut client_to_helper, cmd)?;
    }

    let mut helper = SimulatedHelper::new();
    let mut helper_to_client = Vec::new();
    let mut helper_rx = Cursor::new(client_to_helper);
    while let Some(cmd) = read_command(&mut helper_rx)? {
        helper.handle_command(cmd, &mut helper_to_client)?;
    }

    let mut client_rx = Cursor::new(helper_to_client);
    let mut received_events = Vec::new();
    while let Some(event) = read_event(&mut client_rx)? {
        println!("  [client] received {event:?}");
        received_events.push(event);
    }
    if received_events.len() != 4 {
        return Err(format!("expected 4 lifecycle events, got {}", received_events.len()).into());
    }

    println!("\n=== 2. Rejecting Untrusted / Injected / Traversal Wire Frames ===");
    let malicious_stream_frames: [(&str, &[u8]); 4] = [
        (
            "arbitrary route mutation",
            b"{\"type\":\"add_route\",\"cidr\":\"0.0.0.0/0\"}\n",
        ),
        (
            "injected dns field",
            b"{\"type\":\"start\",\"session_id\":\"s1\",\"profile\":\"corp-split.v1\",\"dns\":\"192.0.2.53\"}\n",
        ),
        (
            "path traversal profile",
            b"{\"type\":\"start\",\"session_id\":\"s1\",\"profile\":\"../etc/policy\"}\n",
        ),
        (
            "Windows reserved device profile",
            b"{\"type\":\"start\",\"session_id\":\"s1\",\"profile\":\"CON.json\"}\n",
        ),
    ];

    for (label, raw) in malicious_stream_frames {
        let mut rx = Cursor::new(raw);
        match read_command(&mut rx) {
            Err(err) => println!("  [rejected] {label}: {err}"),
            Ok(cmd) => {
                return Err(format!("expected rejection for {label}, got {cmd:?}").into());
            }
        }
    }

    let smuggled = b"{\"type\":\"stop\"}\n{\"type\":\"status\"}\n";
    match weir_helper_proto::decode_command(smuggled) {
        Err(err @ ProtoError::EmbeddedNewline) => {
            println!("  [rejected] embedded newline smuggling: {err}");
        }
        other => {
            return Err(format!("expected EmbeddedNewline, got {other:?}").into());
        }
    }

    let oversized = vec![b'a'; MAX_MESSAGE_BYTES + 16];
    let mut oversized_rx = Cursor::new(oversized);
    match read_command(&mut oversized_rx) {
        Err(err @ ProtoError::MessageTooLarge { .. }) => {
            println!("  [rejected] oversized frame without newline: {err}");
        }
        other => {
            return Err(format!("expected MessageTooLarge, got {other:?}").into());
        }
    }

    let loopback_event = b"{\"type\":\"tunnel_active\",\"assigned_ip\":\"127.0.0.1\"}\n";
    let mut bad_event_rx = Cursor::new(&loopback_event[..]);
    match read_event(&mut bad_event_rx) {
        Err(err @ ProtoError::InvalidEvent(_)) => {
            println!("  [rejected] unsafe loopback assigned_ip event: {err}");
        }
        other => {
            return Err(format!("expected InvalidEvent, got {other:?}").into());
        }
    }

    Ok(())
}
