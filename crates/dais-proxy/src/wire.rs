//! PostgreSQL v3 wire-protocol frame reader and writer.

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::ProxyError;

/// PostgreSQL `SSLRequest` protocol code (`80877103`).
pub const SSL_REQUEST_CODE: i32 = 80_877_103;
/// PostgreSQL `CancelRequest` protocol code (`80877102`).
pub const CANCEL_REQUEST_CODE: i32 = 80_877_102;
/// Maximum allowed startup packet size (16 KiB).
const MAX_STARTUP_LEN: usize = 16 * 1024;
/// Maximum allowed regular wire frame size (64 MiB).
const MAX_FRAME_LEN: usize = 64 * 1024 * 1024;

/// Initial packet sent by a PostgreSQL client before regular tagged frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupPacket {
    /// Client requested TLS upgrade (`SSLRequest`).
    SslRequest,
    /// Client requested query cancellation (`CancelRequest`), holding raw packet bytes.
    CancelRequest(Bytes),
    /// Standard `StartupMessage` holding raw packet bytes (length prefix + payload).
    Startup(Bytes),
}

/// A tagged PostgreSQL v3 message frame (`tag: u8`, `len: i32`, `payload`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireFrame {
    /// 1-byte message type tag (e.g. `b'Q'`, `b'P'`, `b'Z'`, `b'E'`).
    pub tag: u8,
    /// Message payload excluding the 1-byte tag and 4-byte length prefix.
    pub payload: Bytes,
}

/// Read the initial untagged startup packet from a client stream.
pub async fn read_startup_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<StartupPacket>, ProxyError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(ProxyError::Io(e)),
    }

    let total_len = i32::from_be_bytes(len_buf);
    if total_len < 8 || (total_len as usize) > MAX_STARTUP_LEN {
        return Err(ProxyError::Protocol(format!(
            "startup packet length {total_len} out of bounds (expected 8..={MAX_STARTUP_LEN})"
        )));
    }

    let body_len = (total_len as usize) - 4;
    let mut full = BytesMut::with_capacity(total_len as usize);
    full.put_slice(&len_buf);
    full.resize(total_len as usize, 0);
    reader.read_exact(&mut full[4..]).await?;

    let code = i32::from_be_bytes([full[4], full[5], full[6], full[7]]);
    if code == SSL_REQUEST_CODE && body_len == 4 {
        return Ok(Some(StartupPacket::SslRequest));
    }
    if code == CANCEL_REQUEST_CODE {
        return Ok(Some(StartupPacket::CancelRequest(full.freeze())));
    }

    Ok(Some(StartupPacket::Startup(full.freeze())))
}

/// Read a single tagged PostgreSQL v3 frame. Returns `Ok(None)` on clean EOF.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<WireFrame>, ProxyError> {
    let mut header = [0u8; 5];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(ProxyError::Io(e)),
    }

    let tag = header[0];
    let len = i32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    if len < 4 || (len as usize) > MAX_FRAME_LEN {
        return Err(ProxyError::Protocol(format!(
            "frame '{tag}' length {len} out of bounds (expected 4..={MAX_FRAME_LEN})"
        )));
    }

    let payload_len = (len as usize) - 4;
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload).await?;
    }

    Ok(Some(WireFrame {
        tag,
        payload: Bytes::from(payload),
    }))
}

/// Write a single tagged PostgreSQL v3 frame.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &WireFrame,
) -> Result<(), ProxyError> {
    let total_len = i32::try_from(frame.payload.len() + 4)
        .map_err(|_| ProxyError::Protocol("frame payload exceeds i32::MAX".into()))?;
    let mut header = [0u8; 5];
    header[0] = frame.tag;
    header[1..5].copy_from_slice(&total_len.to_be_bytes());
    writer.write_all(&header).await?;
    if !frame.payload.is_empty() {
        writer.write_all(&frame.payload).await?;
    }
    Ok(())
}

/// Build a PostgreSQL `ErrorResponse` (`'E'`) frame.
pub fn build_error_frame(sqlstate: &str, message: &str) -> WireFrame {
    let mut buf = BytesMut::new();
    buf.put_u8(b'S');
    buf.put_slice(b"ERROR\0");
    buf.put_u8(b'V');
    buf.put_slice(b"ERROR\0");
    buf.put_u8(b'C');
    buf.put_slice(sqlstate.as_bytes());
    buf.put_u8(0);
    buf.put_u8(b'M');
    buf.put_slice(message.as_bytes());
    buf.put_u8(0);
    buf.put_u8(0); // terminator
    WireFrame {
        tag: b'E',
        payload: buf.freeze(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn roundtrips_wire_frame() {
        let orig = WireFrame {
            tag: b'Q',
            payload: Bytes::from_static(b"SELECT 1;\0"),
        };
        let mut wire = Vec::new();
        write_frame(&mut wire, &orig).await.unwrap();

        let mut cursor = Cursor::new(wire);
        let decoded = read_frame(&mut cursor).await.unwrap().unwrap();
        assert_eq!(decoded, orig);
        assert!(read_frame(&mut cursor).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn parses_ssl_request_then_startup() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&8i32.to_be_bytes());
        buf.extend_from_slice(&SSL_REQUEST_CODE.to_be_bytes());
        // Follow with a minimal StartupMessage (len=12, proto=3.0, "\0\0\0\0")
        buf.extend_from_slice(&12i32.to_be_bytes());
        buf.extend_from_slice(&196_608i32.to_be_bytes());
        buf.extend_from_slice(&[0, 0, 0, 0]);

        let mut cursor = Cursor::new(buf);
        assert_eq!(
            read_startup_packet(&mut cursor).await.unwrap(),
            Some(StartupPacket::SslRequest)
        );
        assert!(matches!(
            read_startup_packet(&mut cursor).await.unwrap(),
            Some(StartupPacket::Startup(_))
        ));
    }
}
