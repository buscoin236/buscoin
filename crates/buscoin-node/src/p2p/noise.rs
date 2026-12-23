use buscoin_core::params::MAX_P2P_FRAME_BYTES;
use snow::{Builder, Keypair, StatelessTransportState};
use std::io;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;

pub const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
pub const NOISE_MAX_MSG: usize = 65_535;
pub const NOISE_TAG_LEN: usize = 16;
pub const NOISE_MAX_PLAINTEXT: usize = NOISE_MAX_MSG - NOISE_TAG_LEN; // 65_519 bytes

#[derive(Debug)]
pub enum NoiseError {
    Io(io::Error),
    Snow(snow::Error),
    HandshakeFailed(String),
    FrameTooLarge(usize),
    MalformedChunk(String),
    NonceExhausted,
}

impl std::fmt::Display for NoiseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "io error: {e}"),
            Self::Snow(e) => write!(f, "noise crypto error: {e}"),
            Self::HandshakeFailed(s) => write!(f, "noise handshake failed: {s}"),
            Self::FrameTooLarge(n) => {
                write!(
                    f,
                    "noise frame length {n} exceeds limit {MAX_P2P_FRAME_BYTES}"
                )
            }
            Self::MalformedChunk(s) => write!(f, "malformed noise chunk: {s}"),
            Self::NonceExhausted => write!(f, "noise transport nonce exhausted"),
        }
    }
}

impl std::error::Error for NoiseError {}

impl From<io::Error> for NoiseError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<snow::Error> for NoiseError {
    fn from(e: snow::Error) -> Self {
        Self::Snow(e)
    }
}

pub fn generate_static_keypair() -> Result<Keypair, NoiseError> {
    Ok(Builder::new(NOISE_PATTERN.parse()?).generate_keypair()?)
}

async fn write_hs_msg(stream: &mut TcpStream, msg: &[u8]) -> Result<(), NoiseError> {
    let len = u16::try_from(msg.len())
        .map_err(|_| NoiseError::MalformedChunk("handshake message > 65535".into()))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(msg).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_hs_msg(stream: &mut TcpStream) -> Result<Vec<u8>, NoiseError> {
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len == 0 || len > NOISE_MAX_MSG {
        return Err(NoiseError::MalformedChunk(format!(
            "invalid handshake frame len {len}"
        )));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Performs the 3-message `Noise_XX` handshake as outbound initiator.
pub async fn connect_noise(
    mut stream: TcpStream,
    local_private: &[u8],
) -> Result<(NoiseTransport, [u8; 32]), NoiseError> {
    let mut hs = Builder::new(NOISE_PATTERN.parse()?)
        .local_private_key(local_private)?
        .build_initiator()?;

    let mut buf = vec![0u8; NOISE_MAX_MSG];
    let mut out = vec![0u8; NOISE_MAX_MSG];

    // -> e
    let len = hs.write_message(&[], &mut buf)?;
    write_hs_msg(&mut stream, &buf[..len]).await?;

    // <- e, ee, s, es
    let msg = read_hs_msg(&mut stream).await?;
    let _ = hs.read_message(&msg, &mut out)?;

    // -> s, se
    let len = hs.write_message(&[], &mut buf)?;
    write_hs_msg(&mut stream, &buf[..len]).await?;

    let remote_static: [u8; 32] = hs
        .get_remote_static()
        .ok_or_else(|| NoiseError::HandshakeFailed("missing remote static key".into()))?
        .try_into()
        .map_err(|_| NoiseError::HandshakeFailed("remote static key must be 32 bytes".into()))?;

    let state = Arc::new(hs.into_stateless_transport_mode()?);
    Ok((NoiseTransport::new(stream, state), remote_static))
}

/// Performs the 3-message `Noise_XX` handshake as inbound responder.
pub async fn accept_noise(
    mut stream: TcpStream,
    local_private: &[u8],
) -> Result<(NoiseTransport, [u8; 32]), NoiseError> {
    let mut hs = Builder::new(NOISE_PATTERN.parse()?)
        .local_private_key(local_private)?
        .build_responder()?;

    let mut buf = vec![0u8; NOISE_MAX_MSG];
    let mut out = vec![0u8; NOISE_MAX_MSG];

    // <- e
    let msg = read_hs_msg(&mut stream).await?;
    let _ = hs.read_message(&msg, &mut out)?;

    // -> e, ee, s, se
    let len = hs.write_message(&[], &mut buf)?;
    write_hs_msg(&mut stream, &buf[..len]).await?;

    // <- s, se
    let msg = read_hs_msg(&mut stream).await?;
    let _ = hs.read_message(&msg, &mut out)?;

    let remote_static: [u8; 32] = hs
        .get_remote_static()
        .ok_or_else(|| NoiseError::HandshakeFailed("missing remote static key".into()))?
        .try_into()
        .map_err(|_| NoiseError::HandshakeFailed("remote static key must be 32 bytes".into()))?;

    let state = Arc::new(hs.into_stateless_transport_mode()?);
    Ok((NoiseTransport::new(stream, state), remote_static))
}

/// Chunked Noise transport framing supporting arbitrary logical messages up to `MAX_P2P_FRAME_BYTES`.
pub struct NoiseTransport {
    reader: NoiseReader,
    writer: NoiseWriter,
}

impl NoiseTransport {
    fn new(stream: TcpStream, state: Arc<StatelessTransportState>) -> Self {
        let (rx, tx) = stream.into_split();
        Self {
            reader: NoiseReader {
                rx,
                state: Arc::clone(&state),
                recv_nonce: 0,
            },
            writer: NoiseWriter {
                tx,
                state,
                send_nonce: 0,
            },
        }
    }

    pub fn into_split(self) -> (NoiseReader, NoiseWriter) {
        (self.reader, self.writer)
    }

    pub async fn write_frame(&mut self, payload: &[u8]) -> Result<(), NoiseError> {
        self.writer.write_frame(payload).await
    }

    pub async fn read_frame(&mut self) -> Result<Option<Vec<u8>>, NoiseError> {
        self.reader.read_frame().await
    }
}

pub struct NoiseWriter {
    tx: OwnedWriteHalf,
    state: Arc<StatelessTransportState>,
    send_nonce: u64,
}

impl NoiseWriter {
    pub async fn write_frame(&mut self, payload: &[u8]) -> Result<(), NoiseError> {
        if payload.len() > MAX_P2P_FRAME_BYTES {
            return Err(NoiseError::FrameTooLarge(payload.len()));
        }

        let mut pt_buf = vec![0u8; NOISE_MAX_PLAINTEXT];
        let mut ct_buf = vec![0u8; NOISE_MAX_MSG];
        let total_len_bytes = (payload.len() as u32).to_be_bytes();

        // First chunk carries the 4-byte total length prefix + up to (NOISE_MAX_PLAINTEXT - 4) bytes.
        let first_payload_cap = NOISE_MAX_PLAINTEXT - 4;
        let first_take = payload.len().min(first_payload_cap);
        pt_buf[0..4].copy_from_slice(&total_len_bytes);
        pt_buf[4..4 + first_take].copy_from_slice(&payload[..first_take]);
        self.write_encrypted_chunk(&pt_buf[..4 + first_take], &mut ct_buf)
            .await?;

        let mut offset = first_take;
        while offset < payload.len() {
            let take = (payload.len() - offset).min(NOISE_MAX_PLAINTEXT);
            self.write_encrypted_chunk(&payload[offset..offset + take], &mut ct_buf)
                .await?;
            offset += take;
        }

        self.tx.flush().await?;
        Ok(())
    }

    async fn write_encrypted_chunk(
        &mut self,
        plaintext: &[u8],
        ct_buf: &mut [u8],
    ) -> Result<(), NoiseError> {
        let nonce = self.send_nonce;
        self.send_nonce = self
            .send_nonce
            .checked_add(1)
            .ok_or(NoiseError::NonceExhausted)?;
        let ct_len = self.state.write_message(nonce, plaintext, ct_buf)?;
        let wire_len = u16::try_from(ct_len)
            .map_err(|_| NoiseError::MalformedChunk("ciphertext chunk > 65535".into()))?;
        self.tx.write_all(&wire_len.to_be_bytes()).await?;
        self.tx.write_all(&ct_buf[..ct_len]).await?;
        Ok(())
    }
}

pub struct NoiseReader {
    rx: OwnedReadHalf,
    state: Arc<StatelessTransportState>,
    recv_nonce: u64,
}

impl NoiseReader {
    pub async fn read_frame(&mut self) -> Result<Option<Vec<u8>>, NoiseError> {
        let Some(first_pt) = self.read_decrypted_chunk(true).await? else {
            return Ok(None);
        };
        if first_pt.len() < 4 {
            return Err(NoiseError::MalformedChunk(
                "first chunk shorter than 4-byte length prefix".into(),
            ));
        }

        let total_len =
            u32::from_be_bytes([first_pt[0], first_pt[1], first_pt[2], first_pt[3]]) as usize;
        if total_len > MAX_P2P_FRAME_BYTES {
            return Err(NoiseError::FrameTooLarge(total_len));
        }

        let first_data = &first_pt[4..];
        if first_data.len() > total_len {
            return Err(NoiseError::MalformedChunk(
                "chunk data exceeds declared frame length".into(),
            ));
        }

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(first_data);

        while out.len() < total_len {
            let Some(chunk) = self.read_decrypted_chunk(false).await? else {
                return Err(NoiseError::MalformedChunk(
                    "unexpected EOF mid-frame".into(),
                ));
            };
            if out.len() + chunk.len() > total_len {
                return Err(NoiseError::MalformedChunk(
                    "continuation chunk exceeds declared frame length".into(),
                ));
            }
            out.extend_from_slice(&chunk);
        }

        Ok(Some(out))
    }

    async fn read_decrypted_chunk(
        &mut self,
        allow_eof: bool,
    ) -> Result<Option<Vec<u8>>, NoiseError> {
        let mut len_buf = [0u8; 2];
        match self.rx.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if allow_eof && e.kind() == io::ErrorKind::UnexpectedEof => {
                return Ok(None);
            }
            Err(e) => return Err(NoiseError::Io(e)),
        }

        let ct_len = u16::from_be_bytes(len_buf) as usize;
        if !(NOISE_TAG_LEN..=NOISE_MAX_MSG).contains(&ct_len) {
            return Err(NoiseError::MalformedChunk(format!(
                "invalid ciphertext chunk len {ct_len}"
            )));
        }

        let mut ct_buf = vec![0u8; ct_len];
        self.rx.read_exact(&mut ct_buf).await?;

        let nonce = self.recv_nonce;
        self.recv_nonce = self
            .recv_nonce
            .checked_add(1)
            .ok_or(NoiseError::NonceExhausted)?;

        let mut pt_buf = vec![0u8; ct_len - NOISE_TAG_LEN];
        let pt_len = self.state.read_message(nonce, &ct_buf, &mut pt_buf)?;
        pt_buf.truncate(pt_len);
        Ok(Some(pt_buf))
    }
}
