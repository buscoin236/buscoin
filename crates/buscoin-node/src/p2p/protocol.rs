use crate::p2p::noise::{NoiseError, NoiseTransport};
use bincode::Options;
use buscoin_core::params::MAX_P2P_FRAME_BYTES;
use buscoin_core::types::{bounded_bincode_deserialize, Block, BlockHeader, Hash, Transaction};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

pub const MAX_PEERS_PER_MSG: usize = 64;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum NetMessage {
    Hello {
        protocol_version: u32,
        chain_id: u32,
        genesis_hash: Hash,
        tip_height: u64,
        tip_work: [u8; 32],
        listen_port: u16,
        node_nonce: u64,
    },
    GetPeers,
    Peers(Vec<SocketAddr>),
    GetHeaders {
        locator: Vec<Hash>,
    },
    Headers(Vec<BlockHeader>),
    GetBlocks(Vec<Hash>),
    Block(Block),
    NewTx(Transaction),
    Ping(u64),
    Pong(u64),
}

pub fn encode_msg(msg: &NetMessage) -> Result<Vec<u8>, bincode::Error> {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_P2P_FRAME_BYTES as u64)
        .serialize(msg)
}

pub fn decode_msg(bytes: &[u8]) -> Result<NetMessage, bincode::Error> {
    bounded_bincode_deserialize(bytes, MAX_P2P_FRAME_BYTES as u64)
}

#[derive(Debug)]
pub enum ProtoError {
    Noise(NoiseError),
    Codec(bincode::Error),
}

impl std::fmt::Display for ProtoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Noise(e) => write!(f, "transport error: {e}"),
            Self::Codec(e) => write!(f, "codec error: {e}"),
        }
    }
}

impl std::error::Error for ProtoError {}

impl From<NoiseError> for ProtoError {
    fn from(err: NoiseError) -> Self {
        Self::Noise(err)
    }
}

impl From<bincode::Error> for ProtoError {
    fn from(err: bincode::Error) -> Self {
        Self::Codec(err)
    }
}

pub async fn send_msg(transport: &mut NoiseTransport, msg: &NetMessage) -> Result<(), ProtoError> {
    let bytes = encode_msg(msg)?;
    transport.write_frame(&bytes).await?;
    Ok(())
}

pub async fn recv_msg(transport: &mut NoiseTransport) -> Result<Option<NetMessage>, ProtoError> {
    match transport.read_frame().await? {
        Some(buf) => Ok(Some(decode_msg(&buf)?)),
        None => Ok(None),
    }
}
