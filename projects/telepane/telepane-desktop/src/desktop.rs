use crate::{
    channel::{self, Channel},
    native, ControlMessage as Msg, Result,
};
use enigo::Mouse;
use std::{
    net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};
use telepane_input::{
    keyboard::{ShortcutKey, ShortcutPolicy},
    SafeInputDispatcher,
};
use telepane_proto::{DisplayDescriptor, KeyMode, SessionNegotiation};
use telepane_session::{ControllerPolicy, ControllerSession, HostPolicy, HostSession};
use zeroize::Zeroizing;

/// Single-use invitation. Never log or persist the returned text.
pub struct Invitation {
    listener: TcpListener,
    key: Zeroizing<[u8; 32]>,
    expires: Instant,
    peers: Option<Vec<Ipv4Addr>>,
}
impl std::fmt::Debug for Invitation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Invitation(<redacted>)")
    }
}
impl Invitation {
    pub fn bind(ip: Ipv4Addr) -> Result<(Self, String)> {
        if !ip.is_private() {
            return Err("local network required".into());
        }
        Self::listen(ip, None)
    }

    /// Use a shared-space interface with explicit members from a trusted overlay.
    /// Reject addresses outside the overlay even if they are on a private LAN.
    pub fn bind_overlay(ip: Ipv4Addr, peers: Vec<Ipv4Addr>) -> Result<(Self, String)> {
        if !channel::shared(ip)
            || peers.is_empty()
            || peers.iter().any(|p| !channel::shared(*p) || *p == ip)
        {
            return Err("invalid overlay membership".into());
        }
        Self::listen(ip, Some(peers))
    }

    fn listen(ip: Ipv4Addr, peers: Option<Vec<Ipv4Addr>>) -> Result<(Self, String)> {
        let listener = TcpListener::bind((ip, 0))?;
        listener.set_nonblocking(true)?;
        let (text, key) = channel::invitation(SocketAddrV4::new(ip, listener.local_addr()?.port()));
        Ok((
            Self {
                listener,
                peers,
                key,
                expires: Instant::now() + Duration::from_secs(120),
            },
            text,
        ))
    }
}
fn permitted(event: &Msg) -> bool {
    match event {
        Msg::KeyEvent {
            code,
            mode,
            is_modifier,
            ..
        } => {
            *mode == KeyMode::ScancodeMap
                && matches!(*code,4..=49|51..=56|58..=69|74..=82|224..=231)
                && *is_modifier == (*code >= 224)
        }
        Msg::TextSequence { text } => text.len() <= 4096 && !text.chars().any(char::is_control),
        Msg::PointerMove { .. } | Msg::PointerButton { .. } | Msg::PointerScroll { .. } => true,
        _ => false,
    }
}
fn active(stop: &AtomicBool, started: Instant) -> bool {
    !stop.load(Ordering::Acquire) && started.elapsed() < Duration::from_secs(3600)
}
/// Wait for one authenticated peer and then require a fresh interactive
/// decision. The callback returns None while the user is deciding.
pub fn host(
    invite: Invitation,
    stop: &AtomicBool,
    mut decision: impl FnMut(Ipv4Addr) -> Option<bool>,
    started_sharing: impl FnOnce(),
    allowed: fn() -> bool,
    capture: fn() -> Result<Vec<u8>>,
) -> Result<()> {
    let start = Instant::now();
    let (socket, addr) = loop {
        if !active(stop, start) {
            return Ok(());
        }
        if Instant::now() >= invite.expires {
            return Err("expired".into());
        }
        match invite.listener.accept() {
            Ok((socket, std::net::SocketAddr::V4(addr)))
                if invite
                    .peers
                    .as_ref()
                    .map_or_else(|| addr.ip().is_private(), |peers| peers.contains(addr.ip())) =>
            {
                break (socket, *addr.ip())
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(60))
            }
            _ => return Err("not a local peer".into()),
        }
    };
    socket.set_nonblocking(false)?;
    let mut link = Channel::open(socket, &invite.key, false)?;
    drop(invite);
    let negotiation: SessionNegotiation = serde_json::from_slice(&link.recv(4096)?)?;
    negotiation.validate()?;
    let waiting = Instant::now();
    loop {
        if !active(stop, start) || waiting.elapsed() > Duration::from_secs(30) {
            return Err("expired".into());
        }
        match decision(addr) {
            Some(true) => break,
            Some(false) => return Err("declined".into()),
            None => {
                link.send(b"pending")?;
                thread::sleep(Duration::from_millis(250));
            }
        }
    }
    if !active(stop, start) {
        return Ok(());
    }
    let device = native::device(allowed).map_err(|_| "permission")?;
    let (w, h) = device.0.main_display()?;
    let mut session = HostSession::new(
        HostPolicy {
            allow_clipboard: false,
            ..Default::default()
        },
        vec![DisplayDescriptor::new(
            0,
            u32::try_from(w)?,
            u32::try_from(h)?,
            1.,
            true,
        )],
        SafeInputDispatcher::new(native::Guard(allowed), device),
        0,
    )?;
    let reply = session.handle_negotiation(&negotiation, 0)?;
    session.approve_consent(1)?;
    started_sharing();
    let result = (|| -> Result<()> {
        link.send(&serde_json::to_vec(&(reply, cfg!(target_os = "macos")))?)?;
        link.send(&serde_json::to_vec(&Msg::ConsentApproved)?)?;
        while active(stop, start) {
            let tick = Instant::now();
            let events: Vec<Msg> = serde_json::from_slice(&link.recv(32768)?)?;
            if events.len() > 128 || !events.iter().all(permitted) {
                return Err("invalid input".into());
            }
            for event in events {
                if !active(stop, start) {
                    return Ok(());
                }
                session.handle_control_message(&event, start.elapsed().as_millis() as u64)?;
            }
            if !active(stop, start) {
                break;
            }
            if !allowed() {
                return Err("permission".into());
            }
            let bytes = capture()?;
            if !active(stop, start) {
                break;
            }
            link.send(&bytes)?;
            thread::sleep(Duration::from_millis(90).saturating_sub(tick.elapsed()));
        }
        Ok(())
    })();
    session.handle_control_message(
        &Msg::SessionClose {
            reason: "finished".into(),
        },
        start.elapsed().as_millis() as u64,
    )?;
    result
}
/// Receive frames and transmit foreground viewer events only.
pub fn controller(
    text: &str,
    exchange: bool,
    stop: &AtomicBool,
    input: impl FnMut() -> Vec<Msg>,
    frame: impl FnMut(Vec<u8>),
) -> Result<()> {
    controller_with_peers(text, exchange, stop, input, frame, &[])
}

/// Additionally permit authenticated overlay peers with shared-space addresses.
pub fn controller_with_peers(
    text: &str,
    exchange: bool,
    stop: &AtomicBool,
    mut input: impl FnMut() -> Vec<Msg>,
    mut frame: impl FnMut(Vec<u8>),
    peers: &[Ipv4Addr],
) -> Result<()> {
    let (addr, key) = channel::parse(text, peers)?;
    let socket = TcpStream::connect_timeout(&addr.into(), Duration::from_secs(5))?;
    let mut link = Channel::open(socket, &key, true)?;
    drop(key);
    let mut session = ControllerSession::new(
        ControllerPolicy {
            allow_clipboard: false,
            ..Default::default()
        },
        0,
    )?;
    link.send(&serde_json::to_vec(&session.build_negotiation())?)?;
    let start = Instant::now();
    let (reply, remote_mac): (SessionNegotiation, bool) = loop {
        if !active(stop, start) {
            return Ok(());
        }
        if start.elapsed() > Duration::from_secs(40) {
            return Err("expired".into());
        }
        let reply = link.recv(8192)?;
        if reply != b"pending" {
            break serde_json::from_slice(&reply)?;
        }
    };
    session.handle_host_negotiation(&reply, 1)?;
    let consent: Msg = serde_json::from_slice(&link.recv(1024)?)?;
    if consent != Msg::ConsentApproved {
        return Err("declined".into());
    }
    session.handle_control_message(&consent, 2)?;
    let family = |mac| {
        if mac {
            ShortcutKey::Command
        } else {
            ShortcutKey::Control
        }
    };
    let policy = ShortcutPolicy::negotiate(
        family(cfg!(target_os = "macos")),
        Some(family(remote_mac)),
        exchange,
    );
    while active(stop, start) {
        let mut batch = input();
        if batch.len() > 128 {
            return Err("queue full".into());
        }
        for event in &mut batch {
            if !permitted(event) {
                return Err("invalid input".into());
            }
            if let Msg::KeyEvent {
                code,
                is_modifier: true,
                ..
            } = event
            {
                *code = policy.map_modifier(*code, [224, 228], [227, 231]);
            }
            *event = session.prepare_outbound(event.clone())?;
        }
        link.send(&serde_json::to_vec(&batch)?)?;
        let bytes = link.recv(2 * 1024 * 1024)?;
        if !bytes.starts_with(&[255, 216]) || !bytes.ends_with(&[255, 217]) {
            return Err("invalid frame".into());
        }
        if active(stop, start) {
            frame(bytes)
        }
    }
    Ok(())
}
