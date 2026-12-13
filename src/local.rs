use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, TcpStream},
    time::Duration,
};

use crate::protocol;

const SOCKET_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(windows)]
pub fn host() -> io::Result<()> {
    use std::net::TcpListener;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let code = listener.local_addr()?.port();
    println!("Local join code: {code}");
    println!("Waiting for a viewer before opening Command Prompt. Press Ctrl+C to cancel.");
    io::stdout().flush()?;

    let (mut viewer, _) = listener.accept()?;
    drop(listener);
    viewer.set_write_timeout(Some(SOCKET_TIMEOUT))?;
    viewer.write_all(protocol::HEADER)?;
    println!("Viewer connected. Type 'exit' in the shared shell to finish.");
    io::stdout().flush()?;
    crate::windows::run_shell(viewer)
}

#[cfg(not(windows))]
pub fn host() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Hosting is available on Windows.",
    ))
}

pub fn join(port: u16) -> io::Result<()> {
    let mut stream =
        TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), SOCKET_TIMEOUT)?;
    stream.shutdown(Shutdown::Write)?;
    stream.set_read_timeout(Some(SOCKET_TIMEOUT))?;
    let mut header = [0; protocol::HEADER.len()];
    stream.read_exact(&mut header)?;
    if &header != protocol::HEADER {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "That port is not a RustShare session.",
        ));
    }
    stream.set_read_timeout(None)?;

    #[cfg(windows)]
    let _output_mode = crate::windows::ConsoleMode::output()?;

    eprintln!("Connected in read-only mode. Press Ctrl+C to leave.");
    let mut output = TerminalOutput::default();
    let mut payload = Vec::new();
    while let Some(kind) = protocol::receive(&mut stream, &mut payload)? {
        if kind != protocol::OUTPUT {
            return Err(protocol::invalid_frame());
        }
        output.write(&payload)?;
    }
    output.finish()
}

#[cfg(windows)]
pub(crate) fn stream_output(mut source: impl Read, viewer: TcpStream) -> io::Result<()> {
    let mut viewer = Some(viewer);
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
        if let Some(socket) = &mut viewer
            && protocol::send(socket, protocol::OUTPUT, bytes).is_err()
        {
            viewer = None;
        }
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
