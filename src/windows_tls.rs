//! Windows supplies TLS and certificate validation through .NET SslStream.

use std::{
    ffi::{OsStr, OsString},
    io::{self, Read},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    os::windows::{ffi::OsStringExt, process::CommandExt},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use crate::relay::{Endpoint, hex};

const HELPER: &str = include_str!("windows_tls.ps1");
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);

pub(crate) struct Helper(Child);

impl Helper {
    pub(crate) fn check(&mut self) -> io::Result<()> {
        match self.0.try_wait()? {
            Some(status) => Err(io::Error::other(format!(
                "Windows TLS helper stopped ({status})."
            ))),
            None => Ok(()),
        }
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(crate) fn connect(endpoint: &Endpoint) -> io::Result<(TcpStream, Helper)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let mut key = [0; 16];
    crate::windows::random_bytes(&mut key)?;

    let mut command = bridge_command(listener.local_addr()?.port(), key)?;
    command
        .env("RUSTSHARE_TLS_MODE", "connect")
        .env("RUSTSHARE_TLS_HOST", &endpoint.host)
        .env("RUSTSHARE_TLS_PORT", endpoint.port.to_string())
        .env(
            "RUSTSHARE_TLS_PIN",
            endpoint.pin.map_or_else(String::new, |pin| hex(&pin)),
        )
        .env_remove("RUSTSHARE_PFX_PASSWORD");
    let mut helper = Helper(command.spawn()?);
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;

    loop {
        helper.check()?;
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(Duration::from_secs(1)))?;
                let mut received = [0; 16];
                if stream.read_exact(&mut received).is_ok() && received == key {
                    stream.set_read_timeout(None)?;
                    stream.set_nodelay(true)?;
                    return Ok((stream, helper));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err(error),
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Timed out establishing TLS with the relay.",
            ));
        }
    }
}

pub(crate) fn listen(
    bind: SocketAddr,
    pfx: Option<&OsStr>,
    bridge_port: u16,
    key: [u8; 16],
) -> io::Result<Helper> {
    let mut command = bridge_command(bridge_port, key)?;
    command
        .env("RUSTSHARE_TLS_MODE", "relay")
        .env("RUSTSHARE_TLS_BIND", bind.ip().to_string())
        .env("RUSTSHARE_TLS_PORT", bind.port().to_string());
    if let Some(pfx) = pfx {
        command.env("RUSTSHARE_TLS_PFX", pfx);
    } else {
        command.env_remove("RUSTSHARE_TLS_PFX");
        command.env_remove("RUSTSHARE_PFX_PASSWORD");
    }
    Ok(Helper(command.spawn()?))
}

fn bridge_command(bridge_port: u16, key: [u8; 16]) -> io::Result<Command> {
    let mut application =
        crate::windows::system_executable("WindowsPowerShell\\v1.0\\powershell.exe")?;
    application.pop();
    let mut command = Command::new(OsString::from_wide(&application));
    command
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            &encode_command(HELPER),
        ])
        .env("RUSTSHARE_TLS_BRIDGE_PORT", bridge_port.to_string())
        .env("RUSTSHARE_TLS_BRIDGE_KEY", hex(&key))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    Ok(command)
}

fn encode_command(script: &str) -> String {
    const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut encoded = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        let indices = [
            first >> 2,
            ((first & 3) << 4) | (second >> 4),
            ((second & 15) << 2) | (third >> 6),
            third & 63,
        ];
        for (offset, index) in indices.into_iter().enumerate() {
            let byte = if offset > chunk.len() {
                b'='
            } else {
                BASE64[index as usize]
            };
            encoded.push(char::from(byte));
        }
    }
    encoded
}
