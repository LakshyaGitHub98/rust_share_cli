use std::io::{self, Read};

use crate::protocol::MAX_INPUT;

const CSI: &[u8; 2] = b"\x1b[";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    RequestOrApprove,
    #[cfg(windows)]
    Revoke,
    Leave,
}

pub(crate) enum Event<'a> {
    Input(&'a [u8]),
    Shortcut(Action),
}

pub(crate) struct Binding {
    control: u8,
    alias: u8,
    action: Action,
}

const REQUEST_OR_APPROVE: Binding = Binding {
    control: 0x07, // Ctrl+G
    alias: b'g',
    action: Action::RequestOrApprove,
};

pub(crate) const GUEST: [Binding; 2] = [
    REQUEST_OR_APPROVE,
    Binding {
        control: 0x1d, // Ctrl+]
        alias: b'.',
        action: Action::Leave,
    },
];

#[cfg(windows)]
pub(crate) const HOST: [Binding; 2] = [
    REQUEST_OR_APPROVE,
    Binding {
        control: 0x12, // Ctrl+R
        alias: b'r',
        action: Action::Revoke,
    },
];

pub(crate) fn listen(
    mut keyboard: impl Read,
    bindings: &[Binding],
    mut on_event: impl FnMut(Event<'_>) -> io::Result<()>,
) -> io::Result<()> {
    // Reserve room for a tilde and a partial focus sequence from a prior read.
    let mut buffer = [0; MAX_INPUT - 1 - CSI.len()];
    let mut keys = Vec::with_capacity(MAX_INPUT);
    let mut text = Vec::with_capacity(MAX_INPUT);
    let mut line_start = true;
    let mut pending_tilde = false;
    let mut focus_prefix = 0;

    loop {
        let count = keyboard.read(&mut buffer)?;
        if count == 0 {
            if pending_tilde {
                text.push(b'~');
            }
            text.extend_from_slice(&CSI[..focus_prefix]);
            if !text.is_empty() {
                on_event(Event::Input(&text))?;
            }
            return Ok(());
        }

        // A terminal may report focus changes when the user switches windows.
        // Those events are local UI state and do not move the shell input cursor.
        keys.clear();
        for &key in &buffer[..count] {
            if focus_prefix == CSI.len() && matches!(key, b'I' | b'O') {
                focus_prefix = 0;
            } else if CSI.get(focus_prefix) == Some(&key) {
                focus_prefix += 1;
            } else {
                keys.extend_from_slice(&CSI[..focus_prefix]);
                focus_prefix = usize::from(key == CSI[0]);
                if focus_prefix == 0 {
                    keys.push(key);
                }
            }
        }

        for &key in &keys {
            let mut action = bindings.iter().find(|binding| binding.control == key);
            if pending_tilde {
                pending_tilde = false;
                if let Some(binding) = bindings.iter().find(|binding| binding.alias == key) {
                    action = Some(binding);
                } else {
                    text.push(b'~');
                    line_start = false;
                    // A doubled tilde gives the shell one literal tilde.
                    if key == b'~' {
                        continue;
                    }
                }
            } else if line_start && key == b'~' {
                pending_tilde = true;
                continue;
            }

            if let Some(binding) = action {
                if !text.is_empty() {
                    on_event(Event::Input(&text))?;
                    text.clear();
                }
                on_event(Event::Shortcut(binding.action))?;
                if binding.action == Action::Leave {
                    return Ok(());
                }
            } else {
                text.push(key);
                line_start = matches!(key, b'\r' | b'\n' | 0x03);
            }
        }
        if !text.is_empty() {
            on_event(Event::Input(&text))?;
            text.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_alias_split_between_reads_and_stops_at_leave() -> io::Result<()> {
        let keyboard = (&b"~"[..]).chain(&b"gwhoami\r~.ignored"[..]);
        let mut transcript = Vec::new();
        listen(keyboard, &GUEST, |event| {
            match event {
                Event::Input(bytes) => transcript.extend_from_slice(bytes),
                Event::Shortcut(Action::RequestOrApprove) => {
                    transcript.extend_from_slice(b"[request]")
                }
                Event::Shortcut(Action::Leave) => transcript.extend_from_slice(b"[leave]"),
                #[cfg(windows)]
                Event::Shortcut(Action::Revoke) => unreachable!(),
            }
            Ok(())
        })?;
        assert_eq!(transcript, b"[request]whoami\r[leave]");
        Ok(())
    }

    #[test]
    fn preserves_non_shortcut_shell_input() -> io::Result<()> {
        let keyboard = &b"echo ~g\r~~g\r~name\x1b[D\r~\x1b["[..];
        let mut output = Vec::new();
        listen(keyboard, &GUEST, |event| {
            let Event::Input(bytes) = event else {
                panic!("Unexpected shortcut")
            };
            output.extend_from_slice(bytes);
            Ok(())
        })?;
        assert_eq!(output, b"echo ~g\r~g\r~name\x1b[D\r~\x1b[");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn focus_changes_do_not_break_the_revoke_shortcut() -> io::Result<()> {
        let keyboard = (&b"\x1b"[..]).chain(&b"[I~\x1b["[..]).chain(&b"Or"[..]);
        let mut revokes = 0;
        listen(keyboard, &HOST, |event| {
            assert!(matches!(event, Event::Shortcut(Action::Revoke)));
            revokes += 1;
            Ok(())
        })?;
        assert_eq!(revokes, 1);
        Ok(())
    }
}
