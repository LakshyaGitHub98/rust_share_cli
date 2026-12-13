use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use crate::{
    keyboard::{self, Action, Event},
    protocol,
};

const SOCKET_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(windows)]
pub fn host() -> io::Result<()> {
    use std::net::TcpListener;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let control_server = crate::host_command::Server::bind()?;
    let host_code = control_server.code()?;
    let code = listener.local_addr()?.port();
    println!("Local join code: {code}");
    println!("Private host control code (do not share): {host_code}");
    println!("Waiting for a viewer before opening Command Prompt. Press Ctrl+C to cancel.");
    println!(
        "In the other terminal in this project, run: cargo run -- join {code} --request-control"
    );
    io::stdout().flush()?;

    let (viewer, _) = listener.accept()?;
    drop(listener);
    host_viewer(viewer, control_server, host_code)
}

#[cfg(windows)]
pub(crate) fn host_viewer(
    mut viewer: TcpStream,
    control_server: crate::host_command::Server,
    host_code: String,
) -> io::Result<()> {
    viewer.set_write_timeout(Some(Duration::from_secs(1)))?;
    viewer.set_nodelay(true)?;
    viewer.write_all(protocol::HEADER)?;
    viewer.set_read_timeout(Some(SOCKET_TIMEOUT))?;
    let mut payload = Vec::new();
    let first_frame = protocol::receive(&mut viewer, &mut payload)?;
    viewer.set_read_timeout(None)?;
    let decision = match (first_frame, payload.as_slice()) {
        (Some(protocol::JOIN), [0]) => None,
        (Some(protocol::JOIN), [1]) => Some(prompt_for_control()?),
        _ => return Err(protocol::invalid_frame()),
    };

    println!(
        "At a fresh prompt, type ~r without Enter to revoke control. Ctrl+R also works if your terminal forwards it."
    );
    println!("Type 'exit' in the shared shell to finish.");
    io::stdout().flush()?;
    crate::windows::run_shell(viewer, control_server, host_code, decision)
}

#[cfg(windows)]
fn prompt_for_control() -> io::Result<crate::host_command::Action> {
    use crate::host_command::Action;

    print!("Guest requests keyboard control. Allow? [y/N] ");
    io::stdout().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    let answer = answer.trim();
    if answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes") {
        Ok(Action::Approve)
    } else {
        Ok(Action::Revoke)
    }
}

#[cfg(not(windows))]
pub fn host() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Hosting is available on Windows.",
    ))
}

pub fn join(port: u16, request_control: bool) -> io::Result<()> {
    let address = (Ipv4Addr::LOCALHOST, port).into();
    let stream = TcpStream::connect_timeout(&address, SOCKET_TIMEOUT).map_err(|error| {
        if error.kind() == io::ErrorKind::ConnectionRefused {
            io::Error::new(
                error.kind(),
                format!("No host is accepting guests for join code {port}. Start a fresh 'rustshare host' on this computer, leave it waiting, and use its new Local join code. Each host session accepts one guest connection."),
            )
        } else {
            error
        }
    })?;
    join_viewer(stream, request_control)
}

pub(crate) fn join_viewer(mut stream: TcpStream, request_control: bool) -> io::Result<()> {
    stream.set_read_timeout(Some(SOCKET_TIMEOUT))?;
    let mut header = [0; protocol::HEADER.len()];
    stream.read_exact(&mut header)?;
    if &header != protocol::HEADER {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "This port does not offer a compatible RustShare session.",
        ));
    }
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(Some(SOCKET_TIMEOUT))?;
    stream.set_nodelay(true)?;
    protocol::send(&mut stream, protocol::JOIN, &[u8::from(request_control)])?;

    #[cfg(windows)]
    let _output_mode = crate::windows::ConsoleMode::output()?;
    #[cfg(windows)]
    let _input_mode = crate::windows::ConsoleMode::input()?;

    if request_control {
        eprintln!("[RustShare] Request sent. Wait for the host to answer the approval prompt.");
    } else {
        eprintln!(
            "[RustShare] Read-only. Type ~g to request control or ~. to leave, without Enter."
        );
    }
    let keys = Arc::new(GuestKeys::default());
    let sender = Arc::clone(&keys);
    let mut input_stream = stream.try_clone()?;
    // The keyboard reader can stay blocked when the host closes the session.
    thread::Builder::new()
        .name("guest-input".into())
        .spawn(move || {
            if let Err(error) = sender.forward(&mut input_stream, io::stdin().lock()) {
                eprintln!("\r\n[RustShare] Could not send guest input. {error}");
                let _ = input_stream.shutdown(Shutdown::Both);
            }
        })?;

    let mut output = TerminalOutput::default();
    let mut payload = Vec::new();
    loop {
        match protocol::receive(&mut stream, &mut payload) {
            Ok(Some(protocol::OUTPUT)) => output.write(&payload)?,
            Ok(Some(protocol::GRANTED)) => {
                keys.grant
                    .store(protocol::grant_id(&payload)?, Ordering::Release);
                eprintln!("\r\n[RustShare] Host approved. You can type into the shared shell.");
            }
            Ok(Some(protocol::REVOKED)) if payload.is_empty() => {
                keys.grant.store(0, Ordering::Release);
                eprintln!(
                    "\r\n[RustShare] Read-only. Type ~g at a fresh prompt to request control again."
                );
            }
            Ok(Some(_)) => return Err(protocol::invalid_frame()),
            Ok(None) => break,
            Err(_) if keys.leaving.load(Ordering::Acquire) => break,
            Err(error) => return Err(error),
        }
    }
    output.finish()
}

#[derive(Default)]
struct GuestKeys {
    grant: AtomicU64,
    leaving: AtomicBool,
}

impl GuestKeys {
    fn forward(&self, stream: &mut TcpStream, input: impl Read) -> io::Result<()> {
        keyboard::listen(input, &keyboard::GUEST, |event| {
            match event {
                Event::Input(bytes) => self.send_input(stream, bytes)?,
                Event::Shortcut(Action::RequestOrApprove) => {
                    if self.grant.load(Ordering::Acquire) == 0 {
                        request(stream)?;
                    }
                }
                Event::Shortcut(Action::Leave) => {
                    self.leaving.store(true, Ordering::Release);
                    stream.shutdown(Shutdown::Both)?;
                }
                #[cfg(windows)]
                Event::Shortcut(Action::Revoke) => unreachable!("Revoke is a host shortcut"),
            }
            Ok(())
        })
    }

    fn send_input(&self, stream: &mut TcpStream, bytes: &[u8]) -> io::Result<()> {
        let grant = self.grant.load(Ordering::Acquire);
        if grant == 0 || bytes.is_empty() {
            return Ok(());
        }
        let mut payload = [0; 8 + protocol::MAX_INPUT];
        payload[..8].copy_from_slice(&grant.to_be_bytes());
        payload[8..8 + bytes.len()].copy_from_slice(bytes);
        protocol::send(stream, protocol::INPUT, &payload[..8 + bytes.len()])
    }
}

fn request(stream: &mut TcpStream) -> io::Result<()> {
    protocol::send(stream, protocol::REQUEST, &[])?;
    eprintln!("\r\n[RustShare] Control requested. Wait for the host to approve.");
    Ok(())
}

#[cfg(windows)]
pub(crate) fn stream_output(
    mut source: impl Read,
    control: &crate::control::HostControl,
) -> io::Result<()> {
    let mut output = TerminalOutput::default();
    let mut display = Ok(());
    let mut buffer = [0; protocol::MAX_PAYLOAD];

    loop {
        let count = source.read(&mut buffer)?;
        if count == 0 {
            return display.and_then(|()| output.finish());
        }
        let bytes = &buffer[..count];
        // A disconnected or stalled viewer must not stop the host shell.
        control.send(protocol::OUTPUT, bytes);
        if display.is_ok() {
            display = output.write(bytes);
        }
    }
}

#[derive(Default)]
struct TerminalOutput {
    buffer: Vec<u8>,
}

impl TerminalOutput {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.buffer.extend_from_slice(bytes);
        // Pipe reads can split UTF-8 characters, which Windows console writes
        // must receive whole. Keep the incomplete suffix for the next frame.
        let complete = match std::str::from_utf8(&self.buffer) {
            Err(error) if error.error_len().is_none() => error.valid_up_to(),
            _ => self.buffer.len(),
        };
        let mut stdout = io::stdout().lock();
        stdout.write_all(String::from_utf8_lossy(&self.buffer[..complete]).as_bytes())?;
        stdout.flush()?;
        self.buffer.drain(..complete);
        Ok(())
    }

    fn finish(self) -> io::Result<()> {
        let mut stdout = io::stdout().lock();
        if !self.buffer.is_empty() {
            stdout.write_all("�".as_bytes())?;
        }
        stdout.flush()
    }
}
