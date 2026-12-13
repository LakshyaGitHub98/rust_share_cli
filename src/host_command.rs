//! An authenticated loopback channel for host commands from a separate prompt.

use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpStream},
    num::NonZeroU16,
    time::Duration,
};

#[cfg(windows)]
use std::{net::TcpListener, sync::Weak};

const TIMEOUT: Duration = Duration::from_secs(2);
const APPLIED: u8 = 0;
const NO_REQUEST: u8 = 1;
const GUEST_GONE: u8 = 2;
const FAILED: u8 = 3;
const INVALID_CODE: u8 = 4;

#[derive(Clone, Copy)]
pub(crate) enum Action {
    Approve = 1,
    Revoke = 2,
}

pub(crate) struct Code {
    port: NonZeroU16,
    secret: u128,
}

impl Code {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let (port, secret) = value.trim().split_once('-')?;
        if secret.len() != 32 || !secret.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        Some(Self {
            port: port.parse().ok()?,
            secret: u128::from_str_radix(secret, 16).ok()?,
        })
    }

    pub(crate) fn send(&self, action: Action) -> io::Result<()> {
        let address = (Ipv4Addr::LOCALHOST, self.port.get()).into();
        let mut stream = TcpStream::connect_timeout(&address, TIMEOUT)?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;

        let mut command = [0; 17];
        command[..16].copy_from_slice(&self.secret.to_be_bytes());
        command[16] = action as u8;
        stream.write_all(&command)?;

        let mut response = [0];
        stream.read_exact(&mut response)?;
        match response[0] {
            APPLIED => {
                println!(
                    "{}",
                    match action {
                        Action::Approve => "Guest control approved.",
                        Action::Revoke => "Guest is read-only.",
                    }
                );
                Ok(())
            }
            NO_REQUEST => Err(io::Error::other(
                "The guest is read-only and has no pending request. The guest can request control on join with '--request-control'.",
            )),
            GUEST_GONE => Err(io::Error::other("The guest disconnected.")),
            INVALID_CODE => Err(io::Error::other(
                "The private host control code is incorrect.",
            )),
            FAILED => Err(io::Error::other("The host could not change guest control.")),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid host response.",
            )),
        }
    }
}

#[cfg(windows)]
pub(crate) struct Server {
    listener: TcpListener,
    secret: u128,
}

#[cfg(windows)]
impl Server {
    pub(crate) fn bind() -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let mut bytes = [0; 16];
        crate::windows::random_bytes(&mut bytes)?;
        Ok(Self {
            listener,
            secret: u128::from_be_bytes(bytes),
        })
    }

    pub(crate) fn code(&self) -> io::Result<String> {
        Ok(format!(
            "{}-{:032x}",
            self.listener.local_addr()?.port(),
            self.secret
        ))
    }

    pub(crate) fn run(self, control: Weak<crate::control::HostControl>) {
        for connection in self.listener.incoming() {
            let (Ok(mut stream), Some(control)) = (connection, control.upgrade()) else {
                break;
            };
            let _ = self.handle(&mut stream, &control);
        }
    }

    fn handle(
        &self,
        stream: &mut TcpStream,
        control: &crate::control::HostControl,
    ) -> io::Result<()> {
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        let mut secret = [0; 16];
        let mut command = [0];
        stream.read_exact(&mut secret)?;
        stream.read_exact(&mut command)?;
        if u128::from_be_bytes(secret) != self.secret {
            return stream.write_all(&[INVALID_CODE]);
        }

        let action = match command[0] {
            value if value == Action::Approve as u8 => Action::Approve,
            value if value == Action::Revoke as u8 => Action::Revoke,
            _ => return stream.write_all(&[FAILED]),
        };
        let response = match control.apply(action) {
            Ok(()) => APPLIED,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => NO_REQUEST,
            Err(error) if error.kind() == io::ErrorKind::NotConnected => GUEST_GONE,
            Err(_) => FAILED,
        };
        stream.write_all(&[response])
    }
}

#[cfg(test)]
mod tests {
    use super::Code;

    #[test]
    fn accepts_whitespace_around_a_pasted_code() {
        let code = Code::parse("  12345-0123456789abcdef0123456789abcdef\r\n").unwrap();
        assert_eq!(code.port.get(), 12345);
        assert_eq!(code.secret, 0x0123456789abcdef0123456789abcdef);
        assert!(Code::parse("12345- 0123456789abcdef0123456789abcdef").is_none());
    }
}
