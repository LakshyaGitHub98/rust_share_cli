//! One-use rendezvous for TLS connections. Shell permissions live on the host.

use std::{
    collections::{HashMap, hash_map::Entry},
    ffi::OsStr,
    fmt,
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    num::NonZeroU16,
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

use crate::windows_tls;

const PREFIX: &str = "RS1~";
const INVITE_TIMEOUT: Duration = Duration::from_secs(120);
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_INVITES: usize = 256;
const MAGIC: &[u8; 4] = b"RSR1";
const HOST: u8 = 1;
const GUEST: u8 = 2;
const REGISTERED: u8 = 1;
const PAIRED: u8 = 2;
const UNAVAILABLE: u8 = 3;
const BUSY: u8 = 4;
const EXPIRED: u8 = 5;

type Token = [u8; 16];

pub(crate) struct Endpoint {
    pub(crate) host: String,
    pub(crate) port: NonZeroU16,
    pub(crate) pin: Option<[u8; 32]>,
}

impl Endpoint {
    pub(crate) fn parse(address: &str, pin: Option<&str>) -> Option<Self> {
        let (host, port) = address.rsplit_once(':')?;
        if host.len() > 253
            || !host.split('.').all(|part| {
                !part.is_empty()
                    && part.len() <= 63
                    && !part.starts_with('-')
                    && !part.ends_with('-')
                    && part
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        {
            return None;
        }
        let pin = match pin {
            Some(value) => Some(unhex(value)?),
            None => None,
        };
        Some(Self {
            host: host.to_owned(),
            port: port.parse().ok()?,
            pin,
        })
    }
}

pub(crate) struct Invite {
    endpoint: Endpoint,
    token: Token,
}

impl Invite {
    pub(crate) fn parse(code: &str) -> Option<Self> {
        let mut pieces = code.trim().strip_prefix(PREFIX)?.split('~');
        let address = pieces.next()?;
        let token = unhex(pieces.next()?)?;
        let endpoint = Endpoint::parse(address, pieces.next())?;
        if pieces.next().is_some() {
            return None;
        }
        Some(Self { endpoint, token })
    }
}

impl fmt::Display for Invite {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Endpoint { host, port, pin } = &self.endpoint;
        write!(output, "{PREFIX}{host}:{port}~{}", hex(&self.token))?;
        if let Some(pin) = pin {
            write!(output, "~{}", hex(pin))?;
        }
        Ok(())
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use fmt::Write;
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(result, "{byte:02x}").expect("writing to String cannot fail");
    }
    result
}

fn unhex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0; N];
    for (offset, output) in bytes.iter_mut().enumerate() {
        *output = u8::from_str_radix(&value[offset * 2..offset * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

pub(crate) fn host(endpoint: Endpoint) -> io::Result<()> {
    let invite = Invite {
        endpoint,
        token: random_token()?,
    };
    let (mut stream, _tls) = open(&invite, HOST)?;
    expect_status(&mut stream, REGISTERED)?;

    let control_server = crate::host_command::Server::bind()?;
    let host_code = control_server.code()?;
    println!("Invite code: {invite}");
    println!("Share the invite code with one guest. It expires in 2 minutes.");
    println!("Private host control code (do not share): {host_code}");
    println!("Waiting for the guest. Press Ctrl+C to cancel.");
    io::stdout().flush()?;

    stream.set_read_timeout(Some(INVITE_TIMEOUT + IO_TIMEOUT))?;
    expect_status(&mut stream, PAIRED)?;
    crate::local::host_viewer(stream, control_server, host_code)
}

pub(crate) fn join(invite: &Invite, request_control: bool) -> io::Result<()> {
    let (mut stream, _tls) = open(invite, GUEST)?;
    expect_status(&mut stream, PAIRED)?;
    crate::local::join_viewer(stream, request_control)
}

fn open(invite: &Invite, role: u8) -> io::Result<(TcpStream, windows_tls::Helper)> {
    let (mut stream, tls) = windows_tls::connect(&invite.endpoint)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut request = [0; 21];
    request[..4].copy_from_slice(MAGIC);
    request[4] = role;
    request[5..].copy_from_slice(&invite.token);
    stream.write_all(&request)?;
    Ok((stream, tls))
}

fn expect_status(stream: &mut TcpStream, expected: u8) -> io::Result<()> {
    let mut status = [0];
    stream.read_exact(&mut status)?;
    match status[0] {
        value if value == expected => Ok(()),
        UNAVAILABLE => Err(io::Error::other(
            "This invite is invalid, expired, or already used. Ask the host for a fresh invite.",
        )),
        BUSY => Err(io::Error::other(
            "The relay is busy. Try again in a moment.",
        )),
        EXPIRED => Err(io::Error::other(
            "The invite expired. Start a new host session to generate another code.",
        )),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid relay response.",
        )),
    }
}

fn random_token() -> io::Result<Token> {
    let mut token = [0; 16];
    crate::windows::random_bytes(&mut token)?;
    Ok(token)
}

struct Pending {
    guest: Option<mpsc::SyncSender<TcpStream>>,
    expires: Instant,
}

type Invites = Mutex<HashMap<Token, Pending>>;

pub(crate) fn serve(bind: SocketAddr, pfx: Option<&OsStr>) -> io::Result<()> {
    let backend = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    backend.set_nonblocking(true)?;
    let key = random_token()?;
    let mut gateway = windows_tls::listen(bind, pfx, backend.local_addr()?.port(), key)?;
    let invites = Arc::new(Invites::default());

    loop {
        gateway.check()?;
        match backend.accept() {
            Ok((mut connection, _)) => {
                connection.set_nonblocking(false)?;
                connection.set_read_timeout(Some(Duration::from_secs(1)))?;
                let mut received = [0; 16];
                if connection.read_exact(&mut received).is_err() || received != key {
                    continue;
                }
                let invites = Arc::clone(&invites);
                thread::Builder::new()
                    .name("relay-peer".into())
                    .spawn(move || {
                        let _ = rendezvous(connection, &invites);
                    })?;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20))
            }
            Err(error) => return Err(error),
        }
    }
}

fn rendezvous(mut stream: TcpStream, invites: &Invites) -> io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.set_nodelay(true)?;
    let mut request = [0; 21];
    stream.read_exact(&mut request)?;
    if &request[..4] != MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid relay request.",
        ));
    }
    let token = request[5..].try_into().expect("relay token length");

    match request[4] {
        HOST => register(stream, invites, token),
        GUEST => pair(stream, invites, token),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid relay role.",
        )),
    }
}

fn register(mut host: TcpStream, invites: &Invites, token: Token) -> io::Result<()> {
    let (sender, receiver) = mpsc::sync_channel(1);
    let registered = {
        let now = Instant::now();
        let mut invites = invites.lock().expect("relay invites lock");
        invites.retain(|_, pending| pending.expires > now);
        if invites.len() >= MAX_INVITES {
            BUSY
        } else if let Entry::Vacant(entry) = invites.entry(token) {
            entry.insert(Pending {
                guest: Some(sender),
                expires: now + INVITE_TIMEOUT,
            });
            REGISTERED
        } else {
            UNAVAILABLE
        }
    };
    host.write_all(&[registered])?;
    if registered != REGISTERED {
        return Ok(());
    }
    let Some(mut guest) = wait_for_guest(&host, receiver)? else {
        return host.write_all(&[EXPIRED]);
    };

    if let Err(error) = host.write_all(&[PAIRED]) {
        let _ = guest.write_all(&[UNAVAILABLE]);
        return Err(error);
    }
    guest.write_all(&[PAIRED])?;
    bridge(host, guest)
}

fn wait_for_guest(
    host: &TcpStream,
    guest: mpsc::Receiver<TcpStream>,
) -> io::Result<Option<TcpStream>> {
    let deadline = Instant::now() + INVITE_TIMEOUT;
    host.set_read_timeout(Some(Duration::from_millis(200)))?;
    let mut probe = [0];
    while Instant::now() < deadline {
        match guest.try_recv() {
            Ok(stream) => return Ok(Some(stream)),
            Err(mpsc::TryRecvError::Disconnected) => return Ok(None),
            Err(mpsc::TryRecvError::Empty) => {}
        }
        match host.peek(&mut probe) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Host left before the guest joined.",
                ));
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Host sent session data before pairing.",
                ));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(None)
}

fn pair(mut guest: TcpStream, invites: &Invites, token: Token) -> io::Result<()> {
    let pending = {
        let mut invites = invites.lock().expect("relay invites lock");
        invites
            .get_mut(&token)
            .filter(|invite| invite.expires > Instant::now())
            .and_then(|invite| invite.guest.take())
    };
    if let Some(pending) = pending {
        if let Err(mpsc::SendError(mut guest)) = pending.send(guest) {
            guest.write_all(&[UNAVAILABLE])?;
        }
        return Ok(());
    }
    guest.write_all(&[UNAVAILABLE])
}

fn bridge(mut host: TcpStream, mut guest: TcpStream) -> io::Result<()> {
    for socket in [&host, &guest] {
        socket.set_read_timeout(None)?;
        socket.set_write_timeout(None)?;
    }
    let mut from_guest = guest.try_clone()?;
    let mut to_host = host.try_clone()?;
    let reverse = thread::Builder::new()
        .name("relay-guest-to-host".into())
        .spawn(move || {
            let result = io::copy(&mut from_guest, &mut to_host);
            let _ = from_guest.shutdown(Shutdown::Both);
            let _ = to_host.shutdown(Shutdown::Both);
            result
        })?;
    let result = io::copy(&mut host, &mut guest);
    let _ = host.shutdown(Shutdown::Both);
    let _ = guest.shutdown(Shutdown::Both);
    let reverse = reverse
        .join()
        .map_err(|_| io::Error::other("Relay transfer thread stopped."))?;
    result.and(reverse).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_invites_with_an_optional_certificate_pin() {
        for pin in [None, Some([0xab; 32])] {
            let original = Invite {
                endpoint: Endpoint {
                    host: "relay.example.com".into(),
                    port: NonZeroU16::new(443).unwrap(),
                    pin,
                },
                token: [0xcd; 16],
            };
            let encoded = original.to_string();
            let parsed = Invite::parse(&encoded).unwrap();
            assert_eq!(parsed.to_string(), encoded);
            assert!(Invite::parse(&format!("{encoded}~extra")).is_none());
        }
        assert!(Endpoint::parse("https://relay.example.com:443", None).is_none());
        assert!(Endpoint::parse("relay.example.com:0", None).is_none());
    }
}
