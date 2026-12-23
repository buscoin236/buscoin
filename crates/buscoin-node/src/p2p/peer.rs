use crate::node::ActorMsg;
use crate::p2p::noise::NoiseTransport;
use crate::p2p::protocol::{decode_msg, encode_msg, recv_msg, send_msg, NetMessage, ProtoError};
use buscoin_core::types::Hash;
use std::net::SocketAddr;
use tokio::sync::{mpsc, watch};

pub const PENALTY_INVALID_TX: u32 = 25;
pub const PENALTY_MALFORMED: u32 = 25;
pub const PENALTY_RATE_LIMIT: u32 = 50;
pub const PENALTY_INVALID_BLOCK: u32 = 100;
pub const BAN_THRESHOLD: u32 = 100;

pub type PeerId = u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerDirection {
    Inbound,
    Outbound,
}

#[derive(Clone, Debug)]
pub struct LocalHello {
    pub protocol_version: u32,
    pub chain_id: u32,
    pub genesis_hash: Hash,
    pub tip_height: u64,
    pub tip_work: [u8; 32],
    pub listen_port: u16,
    pub node_nonce: u64,
}

impl LocalHello {
    pub fn to_message(&self) -> NetMessage {
        NetMessage::Hello {
            protocol_version: self.protocol_version,
            chain_id: self.chain_id,
            genesis_hash: self.genesis_hash,
            tip_height: self.tip_height,
            tip_work: self.tip_work,
            listen_port: self.listen_port,
            node_nonce: self.node_nonce,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PeerHello {
    pub tip_height: u64,
    pub tip_work: [u8; 32],
    pub listen_port: u16,
    pub node_nonce: u64,
}

#[derive(Debug)]
pub enum HandshakeError {
    Timeout,
    Closed,
    Protocol(ProtoError),
    UnexpectedMessage,
    VersionMismatch { expected: u32, got: u32 },
    ChainIdMismatch { expected: u32, got: u32 },
    GenesisMismatch,
    SelfConnection,
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => write!(f, "handshake timed out"),
            Self::Closed => write!(f, "connection closed during handshake"),
            Self::Protocol(e) => write!(f, "handshake protocol error: {e}"),
            Self::UnexpectedMessage => write!(f, "expected Hello message"),
            Self::VersionMismatch { expected, got } => {
                write!(
                    f,
                    "protocol version mismatch: expected {expected}, got {got}"
                )
            }
            Self::ChainIdMismatch { expected, got } => {
                write!(f, "chain_id mismatch: expected {expected}, got {got}")
            }
            Self::GenesisMismatch => write!(f, "genesis hash mismatch"),
            Self::SelfConnection => write!(f, "self-connection rejected"),
        }
    }
}

impl std::error::Error for HandshakeError {}

pub async fn perform_hello_handshake(
    transport: &mut NoiseTransport,
    local: &LocalHello,
) -> Result<PeerHello, HandshakeError> {
    send_msg(transport, &local.to_message())
        .await
        .map_err(HandshakeError::Protocol)?;
    let Some(msg) = recv_msg(transport)
        .await
        .map_err(HandshakeError::Protocol)?
    else {
        return Err(HandshakeError::Closed);
    };
    match msg {
        NetMessage::Hello {
            protocol_version,
            chain_id,
            genesis_hash,
            tip_height,
            tip_work,
            listen_port,
            node_nonce,
        } => {
            if protocol_version != local.protocol_version {
                return Err(HandshakeError::VersionMismatch {
                    expected: local.protocol_version,
                    got: protocol_version,
                });
            }
            if chain_id != local.chain_id {
                return Err(HandshakeError::ChainIdMismatch {
                    expected: local.chain_id,
                    got: chain_id,
                });
            }
            if genesis_hash != local.genesis_hash {
                return Err(HandshakeError::GenesisMismatch);
            }
            if node_nonce == local.node_nonce {
                return Err(HandshakeError::SelfConnection);
            }
            Ok(PeerHello {
                tip_height,
                tip_work,
                listen_port,
                node_nonce,
            })
        }
        _ => Err(HandshakeError::UnexpectedMessage),
    }
}

pub fn spawn_peer_io(
    peer_id: PeerId,
    remote_addr: SocketAddr,
    transport: NoiseTransport,
    event_tx: mpsc::Sender<ActorMsg>,
    mut out_rx: mpsc::Receiver<NetMessage>,
    mut disconnect_rx: watch::Receiver<bool>,
) {
    let (mut reader, mut writer) = transport.into_split();
    let mut write_disconnect = disconnect_rx.clone();

    // Writer task.
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = write_disconnect.changed() => {
                    if *write_disconnect.borrow() {
                        break;
                    }
                }
                maybe_msg = out_rx.recv() => {
                    let Some(msg) = maybe_msg else {
                        break;
                    };
                    let Ok(bytes) = encode_msg(&msg) else {
                        break;
                    };
                    if writer.write_frame(&bytes).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    // Reader task.
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = disconnect_rx.changed() => {
                    if *disconnect_rx.borrow() {
                        break;
                    }
                }
                item = reader.read_frame() => {
                    match item {
                        Ok(Some(buf)) => {
                            let frame_len = buf.len();
                            match decode_msg(&buf) {
                                Ok(msg) => {
                                    if event_tx
                                        .send(ActorMsg::PeerMessage {
                                            peer_id,
                                            msg,
                                            frame_len,
                                        })
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                Err(err) => {
                                    if event_tx
                                        .send(ActorMsg::PeerDecodeError {
                                            peer_id,
                                            reason: err.to_string(),
                                        })
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                        }
                        Ok(None) => break,
                        Err(err) => {
                            tracing::debug!(peer_id, %remote_addr, error = %err, "peer encrypted frame error");
                            let _ = event_tx.send(ActorMsg::PeerDecodeError {
                                peer_id,
                                reason: err.to_string(),
                            }).await;
                            break;
                        }
                    }
                }
            }
        }
        let _ = event_tx.send(ActorMsg::PeerDisconnected { peer_id }).await;
    });
}
