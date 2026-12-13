#[cfg(windows)]
mod control;
mod keyboard;
mod local;
mod protocol;
#[cfg(windows)]
mod windows;

use std::{env, ffi::OsString, num::NonZeroU16, process::ExitCode};

const HELP: &str = "\
RustShare is a command-line tool for sharing terminal sessions.

Usage: rustshare <COMMAND>

Commands:
  host        Open a shared Windows shell for one local viewer
  join CODE   Watch the shell using the code printed by host

Options:
  -h, --help  Print help

Use two terminal windows on the same computer.";

const HOST_HELP: &str = "\
Wait for one local viewer, then open a new Windows Command Prompt.
Approve with ~g or Ctrl+G. Revoke or deny with ~r or Ctrl+R.
Type ~ shortcuts at the start of a line, without pressing Enter.

Usage: rustshare host

Options:
  -h, --help  Print help";

const JOIN_HELP: &str = "\
Request control with ~g or Ctrl+G. Leave with ~. or Ctrl+].
Type ~ shortcuts at the start of a line, without pressing Enter.
Use the numeric code printed by 'rustshare host'.

Usage: rustshare join <CODE>

Options:
  -h, --help  Print help";

enum Command {
    Host,
    Join { code: NonZeroU16 },
    Help(&'static str),
}

fn is_help(argument: &OsString) -> bool {
    argument == "--help" || argument == "-h"
}

fn parse_command(arguments: &[OsString]) -> Result<Command, &'static str> {
    match arguments {
        [argument] if is_help(argument) => Ok(Command::Help(HELP)),
        [command] if command == "host" => Ok(Command::Host),
        [command, argument] if command == "host" && is_help(argument) => {
            Ok(Command::Help(HOST_HELP))
        }
        [command, argument] if command == "join" && is_help(argument) => {
            Ok(Command::Help(JOIN_HELP))
        }
        [command, code] if command == "join" => {
            let code = code
                .to_str()
                .and_then(|code| code.parse().ok())
                .ok_or("Use the numeric code printed by 'rustshare host' (1–65535).")?;
            Ok(Command::Join { code })
        }
        [command] if command == "join" => Err("Missing invite code. Usage: rustshare join <CODE>"),
        [command, ..] if command == "join" => {
            Err("Expected one invite code. Usage: rustshare join <CODE>")
        }
        [command, ..] if command == "host" => Err("Unexpected argument. Usage: rustshare host"),
        [] => Err("Missing command. Choose 'host' or 'join'."),
        _ => Err("Unrecognized command. Choose 'host' or 'join'."),
    }
}

fn main() -> ExitCode {
    let arguments: Vec<_> = env::args_os().skip(1).collect();

    let command = match parse_command(&arguments) {
        Ok(command) => command,
        Err(message) => {
            eprintln!("error: {message}\nRun 'rustshare --help' for available commands.");
            return ExitCode::from(2);
        }
    };

    let (operation, result) = match command {
        Command::Help(help) => {
            println!("{help}");
            return ExitCode::SUCCESS;
        }
        Command::Host => ("host a local session", local::host()),
        Command::Join { code } => ("watch the local shell", local::join(code.get())),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: Could not {operation}. {error}");
            ExitCode::FAILURE
        }
    }
}
