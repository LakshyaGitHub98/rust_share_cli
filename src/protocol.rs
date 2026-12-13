//! Framing for the local connection. Both peers bound the size of each frame.

use std::io::{self, Read, Write};

pub(crate) const HEADER: &[u8; 16] = b"rustshare-ctrl2\n";
pub(crate) const MAX_PAYLOAD: usize = 8192;

pub(crate) const OUTPUT: u8 = 1;

pub(crate) fn send(writer: &mut impl Write, kind: u8, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_PAYLOAD {
        return Err(invalid_frame());
    }
    let [high, low] = (payload.len() as u16).to_be_bytes();
    writer.write_all(&[kind, high, low])?;
    writer.write_all(payload)
}

pub(crate) fn receive(reader: &mut impl Read, payload: &mut Vec<u8>) -> io::Result<Option<u8>> {
    let mut kind = [0];
    match reader.read_exact(&mut kind) {
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        result => result?,
    }
    let mut size = [0; 2];
    reader.read_exact(&mut size)?;
    let size = usize::from(u16::from_be_bytes(size));
    if size > MAX_PAYLOAD {
        return Err(invalid_frame());
    }
    payload.resize(size, 0);
    reader.read_exact(payload)?;
    Ok(Some(kind[0]))
}

pub(crate) fn invalid_frame() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid RustShare frame.")
}
