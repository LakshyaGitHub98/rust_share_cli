//! The host owns the permission check and serializes writes to the shell.

use std::{
    io::{self, Read, Write},
    net::{Shutdown, TcpStream},
    sync::{
        Arc, Mutex, Weak,
        mpsc::{self, Receiver, SyncSender, TrySendError},
    },
};

use crate::{
    host_command,
    keyboard::{self, Action, Event},
    protocol::{self, MAX_INPUT},
};

#[derive(PartialEq, Eq)]
enum Access {
    ReadOnly,
    Requested,
    Granted(u64),
    Disconnected,
}

pub(crate) struct ShellInput {
    grant: Option<u64>,
    bytes: Vec<u8>,
}

pub(crate) struct HostControl {
    access: Mutex<Access>,
    control_changes: Mutex<()>,
    host_code: String,
    viewer: Mutex<TcpStream>,
    input: SyncSender<ShellInput>,
}

impl HostControl {
    pub(crate) fn new(
        viewer: TcpStream,
        host_code: String,
        requested: bool,
    ) -> (Arc<Self>, Receiver<ShellInput>) {
        let (input, receiver) = mpsc::sync_channel(32);
        let control = Self {
            access: Mutex::new(if requested {
                Access::Requested
            } else {
                Access::ReadOnly
            }),
            control_changes: Mutex::new(()),
            host_code,
            viewer: Mutex::new(viewer),
            input,
        };
        (Arc::new(control), receiver)
    }

    pub(crate) fn relay_guest(&self, mut viewer: TcpStream) {
        let result = self.read_guest(&mut viewer);
        if self.disconnect() {
            if let Err(error) = result {
                eprintln!("\r\n[RustShare] Guest connection closed. {error}");
            }
            eprintln!("\r\n[RustShare] Guest disconnected. Control cleared.");
        }
    }

    fn read_guest(&self, viewer: &mut TcpStream) -> io::Result<()> {
        let mut payload = Vec::new();
        while let Some(kind) = protocol::receive(viewer, &mut payload)? {
            match kind {
                protocol::REQUEST if payload.is_empty() => self.request(),
                protocol::INPUT if (9..=8 + MAX_INPUT).contains(&payload.len()) => {
                    let grant = protocol::grant_id(&payload[..8])?;
                    if self.has_grant(grant) {
                        self.enqueue(&payload[8..], Some(grant))?;
                    }
                }
                _ => return Err(protocol::invalid_frame()),
            }
        }
        Ok(())
    }

    pub(crate) fn relay_host(&self, input: impl Read) -> io::Result<()> {
        keyboard::listen(input, &keyboard::HOST, |event| {
            match event {
                Event::Input(bytes) => self.enqueue(bytes, None)?,
                Event::Shortcut(Action::RequestOrApprove) => {
                    self.handle_shortcut(host_command::Action::Approve)
                }
                Event::Shortcut(Action::Revoke) => {
                    self.handle_shortcut(host_command::Action::Revoke)
                }
                Event::Shortcut(Action::Leave) => unreachable!("Leave is a guest shortcut"),
            }
            Ok(())
        })
    }

    pub(crate) fn write_shell(
        control: Weak<Self>,
        receiver: Receiver<ShellInput>,
        mut shell: impl Write,
    ) -> io::Result<()> {
        for input in receiver {
            let Some(control) = control.upgrade() else {
                break;
            };
            // Both the network reader and the final pipe writer verify the
            // grant. Bytes queued under an old grant cannot cross a re-grant.
            if input.grant.is_none_or(|id| control.has_grant(id)) {
                shell.write_all(&input.bytes)?;
            }
        }
        Ok(())
    }

    fn enqueue(&self, bytes: &[u8], grant: Option<u64>) -> io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let input = ShellInput {
            grant,
            bytes: bytes.to_vec(),
        };
        match self.input.try_send(input) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) if grant.is_none() => {
                eprintln!("\r\n[RustShare] Shell input is busy. Try typing again.");
                Ok(())
            }
            Err(TrySendError::Full(_)) => Err(io::Error::other("Guest input queue filled up.")),
            Err(TrySendError::Disconnected(_)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "The shell closed its input.",
            )),
        }
    }

    fn has_grant(&self, id: u64) -> bool {
        *self.access.lock().expect("permission lock") == Access::Granted(id)
    }

    fn request(&self) {
        let mut access = self.access.lock().expect("permission lock");
        if *access != Access::ReadOnly {
            return;
        }
        *access = Access::Requested;
        drop(access);
        eprintln!("\r\n[RustShare] Guest requests control. ~g approves. ~r denies.");
        eprintln!(
            "[RustShare] From a separate prompt, run 'rustshare approve {}' or use revoke with the same private code.",
            self.host_code
        );
    }

    fn handle_shortcut(&self, action: host_command::Action) {
        if let Err(error) = self.apply(action) {
            eprintln!("\r\n[RustShare] {error}");
        }
    }

    pub(crate) fn apply(&self, action: host_command::Action) -> io::Result<()> {
        // Keep changes and notifications in order if keyboard and CLI actions overlap.
        let _changes = self.control_changes.lock().expect("control changes lock");
        match action {
            host_command::Action::Approve => self.approve(),
            host_command::Action::Revoke => self.revoke(),
        }
    }

    fn approve(&self) -> io::Result<()> {
        let mut access = self.access.lock().expect("permission lock");
        match *access {
            Access::Requested => {}
            Access::Granted(_) => {
                drop(access);
                eprintln!("\r\n[RustShare] Guest already has control.");
                return Ok(());
            }
            Access::Disconnected => {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "The guest disconnected.",
                ));
            }
            Access::ReadOnly => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "The guest is read-only and has no pending request.",
                ));
            }
        }
        let grant = crate::windows::new_grant_id()?;
        *access = Access::Granted(grant);
        drop(access);
        if !self.send(protocol::GRANTED, &grant.to_be_bytes()) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "The guest disconnected.",
            ));
        }
        eprintln!("\r\n[RustShare] Guest control approved. ~r takes it back.");
        Ok(())
    }

    fn revoke(&self) -> io::Result<()> {
        let mut access = self.access.lock().expect("permission lock");
        if !matches!(*access, Access::Requested | Access::Granted(_)) {
            return Ok(());
        }
        // Close the input gate before notifying the guest, even if it has
        // stopped reading from the socket.
        *access = Access::ReadOnly;
        drop(access);
        eprintln!("\r\n[RustShare] Guest is read-only.");
        self.send(protocol::REVOKED, &[]);
        Ok(())
    }

    pub(crate) fn send(&self, kind: u8, payload: &[u8]) -> bool {
        if *self.access.lock().expect("permission lock") == Access::Disconnected {
            return false;
        }
        let result = protocol::send(
            &mut *self.viewer.lock().expect("viewer lock"),
            kind,
            payload,
        );
        if result.is_err() {
            self.disconnect();
        }
        result.is_ok()
    }

    pub(crate) fn disconnect(&self) -> bool {
        let mut access = self.access.lock().expect("permission lock");
        if *access == Access::Disconnected {
            return false;
        }
        *access = Access::Disconnected;
        drop(access);
        let _ = self
            .viewer
            .lock()
            .expect("viewer lock")
            .shutdown(Shutdown::Both);
        true
    }
}
