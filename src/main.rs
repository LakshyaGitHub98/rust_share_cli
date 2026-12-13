#[cfg(windows)]
mod control;
mod host_command;
mod keyboard;
mod local;
mod protocol;
#[cfg(windows)]
mod relay;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
mod windows_tls;

use std::{env, ffi::OsString, num::NonZeroU16, process::ExitCode};

const HELP: &str = "\
RustShare is a command-line tool for sharing terminal sessions.

Usage: rustshare <COMMAND>

Commands:
  host        Open a shared Windows shell for one local viewer
  join CODE   Watch the shell using the code printed by host
  relay       Run a TLS relay for internet sessions
  approve     Approve using the private host control code
  revoke      Revoke using the private host control code

Options:
  -h, --help  Print help

Use terminals on the same computer.";

const HOST_HELP: &str = "\
Wait for one local viewer, then open a new Windows Command Prompt.
If the guest requests control while joining, type y and press Enter to allow it.
From a separate local prompt, use 'rustshare approve CONTROL_CODE' or
'rustshare revoke CONTROL_CODE'. Keep the host control code private.
Inside the host window, ~g approves and ~r revokes at a fresh prompt.

Usage: rustshare host

Options:
  -h, --help  Print help";

const JOIN_HELP: &str = "\
Use --request-control to show a yes/no approval prompt to the host before the shell opens.
Inside the viewer, type ~g to request or ~. to leave, without Enter.
Use the numeric code printed by 'rustshare host'.

Usage: rustshare join <CODE> [--request-control]

Options:
  -h, --help  Print help";

#[cfg(windows)]
const RELAY_HELP: &str = "\
Run a TLS relay on a Windows server. Both peers make outbound TLS connections.

Usage: rustshare relay <IP:PORT> <CERTIFICATE.pfx>

The PFX must include the server certificate and private key. Provide its password
in the RUSTSHARE_PFX_PASSWORD environment variable. The selected TCP port must be
reachable by both peers. The relay can read traffic, so run it on a server you trust.

Options:
  -h, --help  Print help";

enum Command {
    #[cfg(windows)]
    Relay {
        bind: std::net::SocketAddr,
        pfx: OsString,
    },
    Host,
    Join {
        code: NonZeroU16,
        request_control: bool,
    },
    HostControl {
        code: host_command::Code,
        action: host_command::Action,
    },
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
        #[cfg(windows)]
        [command, argument] if command == "relay" && is_help(argument) => {
            Ok(Command::Help(RELAY_HELP))
        }
        #[cfg(windows)]
        [command, bind, pfx] if command == "relay" => {
            let bind = bind
                .to_str()
                .and_then(|value| value.parse().ok())
                .ok_or("Give the relay a listen address, for example 0.0.0.0:443.")?;
            Ok(Command::Relay {
                bind,
                pfx: pfx.clone(),
            })
        }
        #[cfg(windows)]
        [command, ..] if command == "relay" => {
            Err("Usage: rustshare relay <IP:PORT> <CERTIFICATE.pfx>")
        }
        [command, code, options @ ..] if command == "join" => {
            let request_control = match options {
                [] => false,
                [option] if option == "--request-control" => true,
                _ => return Err("Usage: rustshare join <CODE> [--request-control]"),
            };
            let code = code
                .to_str()
                .and_then(|code| code.parse().ok())
                .ok_or("Use the numeric join code printed by 'rustshare host' (1–65535).")?;
            Ok(Command::Join {
                code,
                request_control,
            })
        }
        [command] if command == "join" => Err("Missing invite code. Usage: rustshare join <CODE>"),
        [command, code] if (command == "approve" || command == "revoke") && is_help(code) => {
            Ok(Command::Help(
                "Usage: rustshare <approve|revoke> <CONTROL_CODE>\nUse the private code from the host window at a separate local prompt.",
            ))
        }
        [command, code] if command == "approve" || command == "revoke" => {
            let code = code
                .to_str()
                .and_then(host_command::Code::parse)
                .ok_or("Use the full private host control code, including the hyphen.")?;
            let action = if command == "approve" {
                host_command::Action::Approve
            } else {
                host_command::Action::Revoke
            };
            Ok(Command::HostControl { code, action })
        }
        [command, ..] if command == "approve" || command == "revoke" => {
            Err("Usage: rustshare <approve|revoke> <CONTROL_CODE>")
        }
        [command, ..] if command == "host" => Err("Unexpected argument. Usage: rustshare host"),
        [] => Err("Missing command."),
        _ => Err("Unrecognized command."),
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
        #[cfg(windows)]
        Command::Relay { bind, pfx } => ("run the TLS relay", relay::serve(bind, &pfx)),
        Command::Join {
            code,
            request_control,
        } => (
            "watch the local shell",
            local::join(code.get(), request_control),
        ),
        Command::HostControl { code, action } => ("change guest control", code.send(action)),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: Could not {operation}. {error}");
            ExitCode::FAILURE
        }
    }
}
