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
    viewer: Mutex<TcpStream>,
    input: SyncSender<ShellInput>,
}

impl HostControl {
    pub(crate) fn new(viewer: TcpStream) -> (Arc<Self>, Receiver<ShellInput>) {
        let (input, receiver) = mpsc::sync_channel(32);
        let control = Self {
            access: Mutex::new(Access::ReadOnly),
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
                Event::Shortcut(Action::RequestOrApprove) => self.approve(),
                Event::Shortcut(Action::Revoke) => self.revoke(),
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
    }

    fn approve(&self) {
        let mut access = self.access.lock().expect("permission lock");
        if *access != Access::Requested {
            drop(access);
            eprintln!("\r\n[RustShare] No guest control request is pending.");
            return;
        }
        let grant = match crate::windows::new_grant_id() {
            Ok(grant) => grant,
            Err(error) => {
                drop(access);
                eprintln!("\r\n[RustShare] Could not approve control. {error}");
                return;
            }
        };
        *access = Access::Granted(grant);
        drop(access);
        if self.send(protocol::GRANTED, &grant.to_be_bytes()) {
            eprintln!("\r\n[RustShare] Guest control approved. ~r takes it back.");
        }
    }

    fn revoke(&self) {
        let mut access = self.access.lock().expect("permission lock");
        if !matches!(*access, Access::Requested | Access::Granted(_)) {
            drop(access);
            eprintln!("\r\n[RustShare] No guest control to revoke.");
            return;
        }
        // Close the input gate before notifying the guest, even if it has
        // stopped reading from the socket.
        *access = Access::ReadOnly;
        drop(access);
        eprintln!("\r\n[RustShare] Guest is read-only.");
        self.send(protocol::REVOKED, &[]);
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
