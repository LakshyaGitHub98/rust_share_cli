use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, TcpStream},
    time::Duration,
};

const STREAM_HEADER: &[u8; 16] = b"rustshare-view1\n";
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
    viewer.write_all(STREAM_HEADER)?;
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
    let mut header = [0; STREAM_HEADER.len()];
    stream.read_exact(&mut header)?;
    if &header != STREAM_HEADER {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "That port is not a RustShare session.",
        ));
    }
    stream.set_read_timeout(None)?;

    #[cfg(windows)]
    let _output_mode = crate::windows::ConsoleMode::output()?;

    eprintln!("Connected in read-only mode. Press Ctrl+C to leave.");
    stream_output(stream, None)
}

pub(crate) fn stream_output(
    mut source: impl Read,
    mut viewer: Option<TcpStream>,
) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let drain_on_display_error = viewer.is_some();
    let mut display = Ok(());
    let mut buffer = [0; 8192];
    let mut pending = 0;

    loop {
        let count = source.read(&mut buffer[pending..])?;
        if count == 0 {
            return display.and_then(|()| {
                if pending != 0 {
                    stdout.write_all("�".as_bytes())?;
                }
                stdout.flush()
            });
        }
        let end = pending + count;

        // A disconnected or stalled viewer must not stop the host shell.
        if let Some(socket) = &mut viewer
            && socket.write_all(&buffer[pending..end]).is_err()
        {
            viewer = None;
        }

        // Windows console writes need complete UTF-8 characters. TCP and pipe
        // reads can split a character between chunks.
        let complete = match std::str::from_utf8(&buffer[..end]) {
            Err(error) if error.error_len().is_none() => error.valid_up_to(),
            _ => end,
        };
        if display.is_ok() {
            let text = String::from_utf8_lossy(&buffer[..complete]);
            display = stdout
                .write_all(text.as_bytes())
                .and_then(|()| stdout.flush());
            if !drain_on_display_error && display.is_err() {
                return display;
            }
        }
        buffer.copy_within(complete..end, 0);
        pending = end - complete;
    }
}
