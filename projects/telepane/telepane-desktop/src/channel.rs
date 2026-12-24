//! One authenticated, length-bounded stream per invitation.
use crate::Result;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::{rngs::OsRng, RngCore};
use snow::{Builder, TransportState};
use std::{
    io::{Read, Write},
    net::{SocketAddrV4, TcpStream},
    time::Duration,
};
use zeroize::Zeroizing;

const MAX: usize = 2 * 1024 * 1024;
const PART: usize = 60000;
const TIMEOUT: Duration = Duration::from_secs(6);

pub(crate) fn invitation(addr: SocketAddrV4) -> (String, Zeroizing<[u8; 32]>) {
    let mut key = Zeroizing::new([0; 32]);
    OsRng.fill_bytes(key.as_mut());
    (
        format!("tp1/{addr}/{}", URL_SAFE_NO_PAD.encode(&key[..])),
        key,
    )
}

pub(crate) fn shared(ip: std::net::Ipv4Addr) -> bool {
    matches!(ip.octets(), [100, 64..=127, _, _])
}

pub(crate) fn parse(
    text: &str,
    peers: &[std::net::Ipv4Addr],
) -> Result<(SocketAddrV4, Zeroizing<[u8; 32]>)> {
    if text.len() > 96 {
        return Err("invalid invite".into());
    }
    let (addr, key) = text
        .strip_prefix("tp1/")
        .and_then(|s| s.split_once('/'))
        .ok_or("invalid invite")?;
    let addr: SocketAddrV4 = addr.parse()?;
    let permitted = addr.ip().is_private() || (shared(*addr.ip()) && peers.contains(addr.ip()));
    if !permitted || addr.port() < 1024 {
        return Err("local network required".into());
    }
    let mut secret = Zeroizing::new([0; 32]);
    if URL_SAFE_NO_PAD
        .decode_slice(key, secret.as_mut())
        .map_err(|_| "invalid code")?
        != 32
    {
        return Err("invalid code".into());
    }
    Ok((addr, secret))
}
pub(crate) struct Channel {
    socket: TcpStream,
    transport: TransportState,
}
fn write_packet(socket: &mut TcpStream, bytes: &[u8]) -> Result<()> {
    socket.write_all(&u16::try_from(bytes.len())?.to_be_bytes())?;
    socket.write_all(bytes)?;
    Ok(())
}
fn read_packet(socket: &mut TcpStream) -> Result<Vec<u8>> {
    let mut size = [0; 2];
    socket.read_exact(&mut size)?;
    let mut bytes = vec![0; u16::from_be_bytes(size) as usize];
    socket.read_exact(&mut bytes)?;
    Ok(bytes)
}
impl Channel {
    pub(crate) fn open(mut socket: TcpStream, key: &[u8; 32], controller: bool) -> Result<Self> {
        socket.set_nodelay(true)?;
        socket.set_read_timeout(Some(TIMEOUT))?;
        socket.set_write_timeout(Some(TIMEOUT))?;
        let builder = Builder::new("Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s".parse()?).psk(0, key)?;
        let mut state = if controller {
            builder.build_initiator()?
        } else {
            builder.build_responder()?
        };
        let mut buf = [0; 128];
        for send in [controller, !controller] {
            if send {
                let n = state.write_message(b"telepane-v1", &mut buf)?;
                write_packet(&mut socket, &buf[..n])?;
            } else {
                let n = state.read_message(&read_packet(&mut socket)?, &mut buf)?;
                if &buf[..n] != b"telepane-v1" {
                    return Err("bad version".into());
                }
            }
        }
        Ok(Self {
            socket,
            transport: state.into_transport_mode()?,
        })
    }
    pub(crate) fn send(&mut self, body: &[u8]) -> Result<()> {
        if body.is_empty() || body.len() > MAX {
            return Err("invalid frame size".into());
        }
        let mut cipher = vec![0; PART + 32];
        let mut chunk = Vec::with_capacity(PART + 1);
        for (index, part) in body.chunks(PART).enumerate() {
            chunk.clear();
            chunk.push(u8::from((index + 1) * PART >= body.len()));
            chunk.extend_from_slice(part);
            let n = self.transport.write_message(&chunk, &mut cipher)?;
            write_packet(&mut self.socket, &cipher[..n])?;
        }
        Ok(())
    }
    pub(crate) fn recv(&mut self, limit: usize) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        let mut plain = vec![0; 65535];
        loop {
            let n = self
                .transport
                .read_message(&read_packet(&mut self.socket)?, &mut plain)?;
            if !(2..=PART + 1).contains(&n) || plain[0] > 1 || bytes.len() + n - 1 > limit.min(MAX)
            {
                return Err("invalid frame".into());
            }
            bytes.extend_from_slice(&plain[1..n]);
            if plain[0] == 1 {
                return Ok(bytes);
            }
            if n != PART + 1 {
                return Err("fragment size".into());
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::{net::TcpListener, thread};
    #[test]
    fn one_use_transport_roundtrip_and_wrong_key() {
        for wrong in [false, true] {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let addr = listener.local_addr().unwrap();
            let mut key = [0; 32];
            OsRng.fill_bytes(&mut key);
            let host = thread::spawn(move || {
                let mut conn = Channel::open(listener.accept().unwrap().0, &key, false)?;
                let frame = conn.recv(MAX)?;
                conn.send(&frame)
            });
            if wrong {
                key[0] ^= 1;
            }
            let result = Channel::open(TcpStream::connect(addr).unwrap(), &key, true);
            if wrong {
                assert!(result.is_err());
                assert!(host.join().unwrap().is_err());
            } else {
                let mut conn = result.unwrap();
                let bytes = vec![11; 180001];
                conn.send(&bytes).unwrap();
                assert_eq!(conn.recv(MAX).unwrap(), bytes);
                host.join().unwrap().unwrap();
            }
        }
    }
    #[test]
    fn invitation_scope() {
        let addr = SocketAddrV4::new(std::net::Ipv4Addr::from(0xac10_0001), 49152);
        let (text, key) = invitation(addr);
        let (peer, secret) = parse(&text, &[]).unwrap();
        assert_eq!(addr, peer);
        assert!(key == secret);
        assert!(parse(&text.replace(&addr.ip().to_string(), "203.0.113.1"), &[]).is_err());
    }

    #[test]
    fn shared_addresses_require_explicit_overlay_membership() {
        use std::net::Ipv4Addr;
        let allowed = Ipv4Addr::new(100, 64, 0, 1);
        for ip in [allowed, Ipv4Addr::new(100, 128, 0, 1), Ipv4Addr::LOCALHOST] {
            let (text, _) = invitation(SocketAddrV4::new(ip, 49152));
            assert!(parse(&text, &[]).is_err());
            assert_eq!(parse(&text, &[allowed]).is_ok(), ip == allowed);
            assert_eq!(parse(&text, &[ip]).is_ok(), ip == allowed);
        }
    }
}
