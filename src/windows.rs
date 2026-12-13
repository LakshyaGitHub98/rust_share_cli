//! Windows ConPTY and console mode handling.

use std::{
    ffi::c_void,
    fs::File,
    io::{self, IsTerminal},
    mem::size_of,
    net::TcpStream,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
    ptr::{null, null_mut},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    thread,
};

use crate::{control::HostControl, host_command};

const STD_INPUT_HANDLE: u32 = (-10_i32) as u32;
const STD_OUTPUT_HANDLE: u32 = (-11_i32) as u32;
const INPUT_LINE_ECHO_AND_PROCESSED: u32 = 0x0007;
const ENABLE_VIRTUAL_TERMINAL_INPUT: u32 = 0x0200;
const ENABLE_PROCESSED_OUTPUT: u32 = 0x0001;
const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
const STARTF_USESTDHANDLES: u32 = 0x0100;
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
const PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE: usize = 0x0002_0016;
const INFINITE: u32 = u32::MAX;
const WAIT_OBJECT_0: u32 = 0;
const CTRL_C_EVENT: u32 = 0;
const CTRL_BREAK_EVENT: u32 = 1;
const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

static ORIGINAL_OUTPUT_MODE: AtomicU32 = AtomicU32::new(0);

pub(crate) fn new_grant_id() -> io::Result<u64> {
    let mut bytes = [0; size_of::<u64>()];
    loop {
        random_bytes(&mut bytes)?;
        let grant = u64::from_ne_bytes(bytes);
        if grant != 0 {
            return Ok(grant);
        }
    }
}

pub(crate) fn random_bytes(bytes: &mut [u8]) -> io::Result<()> {
    let length = u32::try_from(bytes.len())
        .map_err(|_| io::Error::other("Windows RNG buffer is too large."))?;
    // SAFETY: The system RNG accepts a null algorithm handle with this flag.
    // The buffer is writable for the full supplied length.
    let status = unsafe {
        BCryptGenRandom(
            null_mut(),
            bytes.as_mut_ptr(),
            length,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(io::Error::other(format!(
            "Windows RNG failed (NTSTATUS {:#010x}).",
            status as u32
        )));
    }
    Ok(())
}

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(algorithm: RawHandle, buffer: *mut u8, length: u32, flags: u32) -> i32;
}

pub fn run_shell(
    viewer: TcpStream,
    control_server: host_command::Server,
    host_code: String,
    decision: Option<host_command::Action>,
) -> io::Result<()> {
    let _output_mode = ConsoleMode::output()?;
    let _input_mode = ConsoleMode::input()?;
    let viewer_reader = viewer.try_clone()?;
    let (control, input) = HostControl::new(viewer, host_code, decision.is_some());
    let (pty_input, host_input) = pipe()?;
    let (host_output, pty_output) = pipe()?;
    let console = PseudoConsole::new(&pty_input, &pty_output)?;

    let shell = console.spawn_command_prompt();
    // ConPTY keeps its own references to these pipe ends.
    drop((pty_input, pty_output));
    let shell = match shell {
        Ok(shell) => shell,
        Err(error) => {
            // Close the undrained output pipe before closing the console.
            drop(host_output);
            return Err(error);
        }
    };

    let output_control = Arc::clone(&control);
    let output = thread::Builder::new()
        .name("shell-output".into())
        .spawn(move || crate::local::stream_output(host_output, &output_control))?;

    // The input reader may be blocked on a keystroke when the shell exits.
    // Leave it detached so it cannot delay process exit or mode restoration.
    let session = (|| {
        if let Some(action) = decision {
            control.apply(action)?;
        }
        let command_control = Arc::downgrade(&control);
        thread::Builder::new()
            .name("host-commands".into())
            .spawn(move || control_server.run(command_control))?;
        let shell_control = Arc::downgrade(&control);
        thread::Builder::new()
            .name("shell-input".into())
            .spawn(move || HostControl::write_shell(shell_control, input, host_input))?;
        let guest_control = Arc::clone(&control);
        thread::Builder::new()
            .name("guest-connection".into())
            .spawn(move || guest_control.relay_guest(viewer_reader))?;
        let keyboard_control = Arc::clone(&control);
        thread::Builder::new()
            .name("host-keyboard".into())
            .spawn(move || keyboard_control.relay_host(io::stdin().lock()))?;
        wait_for_exit(&shell)
    })();

    // Close while the output thread is still draining the pipe. Older Windows
    // versions can block in ClosePseudoConsole until that output is drained.
    drop(console);
    let output = output
        .join()
        .map_err(|_| io::Error::other("Shell output thread stopped unexpectedly."));
    control.disconnect();
    session.and(output?)
}

fn pipe() -> io::Result<(File, File)> {
    let (mut read_end, mut write_end) = (null_mut(), null_mut());
    // SAFETY: Both output pointers are writable. Success returns owned handles.
    unsafe {
        check(CreatePipe(&mut read_end, &mut write_end, null_mut(), 0))?;
        Ok((
            File::from_raw_handle(read_end),
            File::from_raw_handle(write_end),
        ))
    }
}

fn check(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn wait_for_exit(process: &OwnedHandle) -> io::Result<()> {
    // SAFETY: The owned process handle remains open throughout the wait.
    if unsafe { WaitForSingleObject(process.as_raw_handle(), INFINITE) } == WAIT_OBJECT_0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(crate) struct ConsoleMode {
    handle: RawHandle,
    previous: u32,
    interrupt_handler: bool,
}

impl ConsoleMode {
    pub(crate) fn output() -> io::Result<Option<Self>> {
        if !io::stdout().is_terminal() {
            return Ok(None);
        }
        let mut console = Self::change(STD_OUTPUT_HANDLE, |mode| {
            mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING
        })?;
        ORIGINAL_OUTPUT_MODE.store(console.previous, Ordering::Relaxed);
        // SAFETY: The callback has the system ABI and can run on any thread.
        check(unsafe { SetConsoleCtrlHandler(Some(restore_output_on_interrupt), 1) })?;
        console.interrupt_handler = true;
        Ok(Some(console))
    }

    pub(crate) fn input() -> io::Result<Option<Self>> {
        io::stdin()
            .is_terminal()
            .then(|| {
                Self::change(STD_INPUT_HANDLE, |mode| {
                    (mode & !INPUT_LINE_ECHO_AND_PROCESSED) | ENABLE_VIRTUAL_TERMINAL_INPUT
                })
            })
            .transpose()
    }

    fn change(kind: u32, new_mode: impl FnOnce(u32) -> u32) -> io::Result<Self> {
        let mut previous = 0;
        // SAFETY: The process owns the standard handle. GetConsoleMode checks
        // whether it refers to a console before we try to change it.
        unsafe {
            let handle = GetStdHandle(kind);
            check(GetConsoleMode(handle, &mut previous))?;
            check(SetConsoleMode(handle, new_mode(previous)))?;
            Ok(Self {
                handle,
                previous,
                interrupt_handler: false,
            })
        }
    }
}

impl Drop for ConsoleMode {
    fn drop(&mut self) {
        // SAFETY: The standard console handle was borrowed and has not been closed.
        unsafe {
            SetConsoleMode(self.handle, self.previous);
            if self.interrupt_handler {
                SetConsoleCtrlHandler(Some(restore_output_on_interrupt), 0);
            }
        }
    }
}

unsafe extern "system" fn restore_output_on_interrupt(event: u32) -> i32 {
    if event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT {
        // SAFETY: These console calls require no Rust state from the main thread.
        unsafe {
            SetConsoleMode(
                GetStdHandle(STD_OUTPUT_HANDLE),
                ORIGINAL_OUTPUT_MODE.load(Ordering::Relaxed),
            );
        }
    }
    // Let the default handler terminate the interrupted process.
    0
}

struct PseudoConsole(RawHandle);

impl PseudoConsole {
    fn new(input: &File, output: &File) -> io::Result<Self> {
        let mut handle = null_mut();
        // SAFETY: Both pipes stay open for the call. The out pointer is writable.
        let status = unsafe {
            CreatePseudoConsole(
                Coord { x: 80, y: 24 },
                input.as_raw_handle(),
                output.as_raw_handle(),
                0,
                &mut handle,
            )
        };
        if status < 0 {
            return Err(io::Error::other(format!(
                "CreatePseudoConsole failed (HRESULT {:#010x}).",
                status as u32
            )));
        }
        Ok(Self(handle))
    }

    fn spawn_command_prompt(&self) -> io::Result<OwnedHandle> {
        let application = system_executable("cmd.exe")?;
        let mut command_line: Vec<u16> = "cmd.exe /D\0".encode_utf16().collect();
        let mut attributes = AttributeList::new()?;
        let mut startup = StartupInfoEx {
            startup: StartupInfo {
                size: size_of::<StartupInfoEx>() as u32,
                // Null standard handles let the child open its ConPTY handles
                // even when this process was launched with redirected I/O.
                flags: STARTF_USESTDHANDLES,
                ..StartupInfo::default()
            },
            attributes: attributes.as_ptr(),
        };
        let mut process = ProcessInformation::default();

        // SAFETY: The documented ConPTY attribute takes the handle itself as
        // lpValue. The still-open console and attribute list outlive CreateProcessW.
        unsafe {
            check(UpdateProcThreadAttribute(
                startup.attributes,
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                self.0,
                size_of::<RawHandle>(),
                null_mut(),
                null_mut(),
            ))?;
            check(CreateProcessW(
                application.as_ptr(),
                command_line.as_mut_ptr(),
                null_mut(),
                null_mut(),
                0,
                EXTENDED_STARTUPINFO_PRESENT,
                null_mut(),
                null(),
                &mut startup.startup,
                &mut process,
            ))?;
            drop(OwnedHandle::from_raw_handle(process.thread));
            Ok(OwnedHandle::from_raw_handle(process.process))
        }
    }
}

impl Drop for PseudoConsole {
    fn drop(&mut self) {
        // SAFETY: This handle came from CreatePseudoConsole and is owned here.
        unsafe { ClosePseudoConsole(self.0) };
    }
}

pub(crate) fn system_executable(relative: &str) -> io::Result<Vec<u16>> {
    let mut directory = vec![0; 260];
    // SAFETY: The buffer holds the given number of writable UTF-16 units.
    let length =
        unsafe { GetSystemDirectoryW(directory.as_mut_ptr(), directory.len() as u32) } as usize;
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    if length >= directory.len() {
        return Err(io::Error::other(
            "Windows system directory path is too long.",
        ));
    }
    directory.truncate(length);
    directory.push(b'\\' as u16);
    directory.extend(relative.encode_utf16());
    directory.push(0);
    Ok(directory)
}

struct AttributeList(Vec<usize>);

impl AttributeList {
    fn new() -> io::Result<Self> {
        let mut bytes = 0;
        // SAFETY: A null buffer queries the required size. The second call uses
        // a buffer of at least that size with pointer alignment.
        unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut bytes) };
        if bytes == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut storage = vec![0; bytes.div_ceil(size_of::<usize>())];
        check(unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), 1, 0, &mut bytes)
        })?;
        Ok(Self(storage))
    }

    fn as_ptr(&mut self) -> *mut c_void {
        self.0.as_mut_ptr().cast()
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        // SAFETY: This list was initialized successfully and still owns its buffer.
        unsafe { DeleteProcThreadAttributeList(self.as_ptr()) };
    }
}

#[repr(C)]
struct Coord {
    x: i16,
    y: i16,
}

#[repr(C)]
#[derive(Default)]
struct StartupInfo {
    size: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    chars_x: u32,
    chars_y: u32,
    fill: u32,
    flags: u32,
    show_window: u16,
    reserved_bytes: u16,
    reserved_data: *mut u8,
    stdin: RawHandle,
    stdout: RawHandle,
    stderr: RawHandle,
}

#[repr(C)]
struct StartupInfoEx {
    startup: StartupInfo,
    attributes: *mut c_void,
}

#[repr(C)]
#[derive(Default)]
struct ProcessInformation {
    process: RawHandle,
    thread: RawHandle,
    process_id: u32,
    thread_id: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreatePipe(
        read: *mut RawHandle,
        write: *mut RawHandle,
        security: *mut c_void,
        size: u32,
    ) -> i32;
    fn CreatePseudoConsole(
        size: Coord,
        input: RawHandle,
        output: RawHandle,
        flags: u32,
        handle: *mut RawHandle,
    ) -> i32;
    fn ClosePseudoConsole(handle: RawHandle);
    fn GetStdHandle(kind: u32) -> RawHandle;
    fn GetConsoleMode(handle: RawHandle, mode: *mut u32) -> i32;
    fn SetConsoleMode(handle: RawHandle, mode: u32) -> i32;
    fn SetConsoleCtrlHandler(
        handler: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    fn InitializeProcThreadAttributeList(
        list: *mut c_void,
        count: u32,
        flags: u32,
        size: *mut usize,
    ) -> i32;
    fn UpdateProcThreadAttribute(
        list: *mut c_void,
        flags: u32,
        attribute: usize,
        value: *mut c_void,
        size: usize,
        previous: *mut c_void,
        returned: *mut usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(list: *mut c_void);
    fn CreateProcessW(
        application: *const u16,
        command: *mut u16,
        process_security: *mut c_void,
        thread_security: *mut c_void,
        inherit: i32,
        flags: u32,
        environment: *mut c_void,
        working_directory: *const u16,
        startup: *mut StartupInfo,
        information: *mut ProcessInformation,
    ) -> i32;
    fn WaitForSingleObject(handle: RawHandle, milliseconds: u32) -> u32;
}
