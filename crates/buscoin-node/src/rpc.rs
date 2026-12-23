use crate::node::{NodeError, NodeHandle};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use buscoin_core::address::{encode_address, parse_address_flexible};
use buscoin_core::params::{block_reward, CHAIN_ID, MAX_RPC_BODY_BYTES, MAX_SUPPLY_STOPS};
use buscoin_core::types::{decode_tx_bounded, Block, Hash, Transaction};
use serde::Serialize;
use std::net::SocketAddr;
use tokio::net::TcpListener;

#[derive(Clone)]
struct RpcState {
    handle: NodeHandle,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

#[derive(Serialize)]
struct InfoResponse {
    node_id: String,
    chain_id: u32,
    height: u64,
    tip_hash: String,
    cumulative_work: String,
    target: String,
    emitted_supply: u64,
    max_supply: u64,
    current_block_reward: u64,
    peer_count: usize,
    mempool_size: usize,
}

#[derive(Serialize)]
struct AccountResponse {
    address: String,
    confirmed_balance: u64,
    confirmed_nonce: u64,
    next_pending_nonce: u64,
    pending_outgoing_total: u64,
}

#[derive(Serialize)]
struct BlockHeaderResponse {
    version: u32,
    height: u64,
    timestamp: u64,
    prev_hash: String,
    tx_root: String,
    state_root: String,
    miner: String,
    target: String,
    nonce: u64,
    hash: String,
}

#[derive(Serialize)]
struct TxSummaryResponse {
    tx_id: String,
    scheme: u8,
    chain_id: u32,
    from: String,
    to: String,
    amount: u64,
    fee: u64,
    nonce: u64,
}

#[derive(Serialize)]
struct BlockResponse {
    header: BlockHeaderResponse,
    transactions: Vec<TxSummaryResponse>,
}

#[derive(Serialize)]
struct AccountStateJson {
    balance: u64,
    nonce: u64,
}

#[derive(Serialize)]
struct ProofLeafJson {
    address: String,
    balance: u64,
    nonce: u64,
}

#[derive(Serialize)]
struct SmtProofJson {
    siblings: Vec<String>,
    leaf: Option<ProofLeafJson>,
}

#[derive(Serialize)]
struct AccountProofResponse {
    height: u64,
    block_hash: String,
    header: BlockHeaderResponse,
    address: String,
    account: Option<AccountStateJson>,
    proof: SmtProofJson,
}

#[derive(Serialize)]
struct SubmitTxResponse {
    tx_id: String,
    status: &'static str,
}

fn json_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorResponse { error: msg.into() })).into_response()
}

pub fn build_router(handle: NodeHandle) -> Router {
    let state = RpcState { handle };
    Router::new()
        .route("/v1/info", get(get_info))
        .route("/v1/account/:address", get(get_account))
        .route("/v1/proof/:address", get(get_proof))
        .route("/v1/block/:id", get(get_block))
        .route("/v1/tx", post(submit_tx))
        .layer(DefaultBodyLimit::max(MAX_RPC_BODY_BYTES))
        .with_state(state)
}

/// Binds and spawns the HTTP JSON RPC server on `addr`, returning the bound address.
pub async fn spawn_rpc(handle: NodeHandle, addr: SocketAddr) -> Result<SocketAddr, NodeError> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| NodeError::Network(format!("RPC bind failed: {e}")))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| NodeError::Network(format!("RPC local_addr failed: {e}")))?;
    let app = build_router(handle);
    tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, app).await {
            tracing::warn!(error = %err, "HTTP RPC server exited with error");
        }
    });
    Ok(local_addr)
}

async fn get_info(State(state): State<RpcState>) -> Response {
    match state.handle.status().await {
        Ok(st) => Json(InfoResponse {
            node_id: hex::encode(st.node_id),
            chain_id: CHAIN_ID,
            height: st.height,
            tip_hash: hex::encode(st.tip_hash),
            cumulative_work: hex::encode(st.tip_work),
            target: hex::encode(st.target),
            emitted_supply: st.emitted_supply,
            max_supply: MAX_SUPPLY_STOPS,
            current_block_reward: block_reward(st.emitted_supply),
            peer_count: st.peer_count,
            mempool_size: st.mempool_len,
        })
        .into_response(),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn get_proof(State(state): State<RpcState>, Path(raw_addr): Path<String>) -> Response {
    let addr = match parse_address_flexible(&raw_addr) {
        Ok(a) => a,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err.to_string()),
    };
    match state.handle.account_proof(addr).await {
        Ok(bundle) => {
            let h = bundle.header;
            let header = BlockHeaderResponse {
                version: h.version,
                height: h.height,
                timestamp: h.timestamp,
                prev_hash: hex::encode(h.prev_hash),
                tx_root: hex::encode(h.tx_root),
                state_root: hex::encode(h.state_root),
                miner: encode_address(&h.miner),
                target: hex::encode(h.target),
                nonce: h.nonce,
                hash: hex::encode(bundle.block_hash),
            };
            let account = bundle.account.map(|a| AccountStateJson {
                balance: a.balance,
                nonce: a.nonce,
            });
            let leaf = bundle.proof.leaf.map(|(leaf_addr, st)| ProofLeafJson {
                address: encode_address(&leaf_addr),
                balance: st.balance,
                nonce: st.nonce,
            });
            let siblings = bundle.proof.siblings.iter().map(hex::encode).collect();

            Json(AccountProofResponse {
                height: bundle.height,
                block_hash: hex::encode(bundle.block_hash),
                header,
                address: encode_address(&addr),
                account,
                proof: SmtProofJson { siblings, leaf },
            })
            .into_response()
        }
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn get_account(State(state): State<RpcState>, Path(raw_addr): Path<String>) -> Response {
    let addr = match parse_address_flexible(&raw_addr) {
        Ok(a) => a,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err.to_string()),
    };
    match state.handle.account_info(addr).await {
        Ok(info) => Json(AccountResponse {
            address: encode_address(&info.address),
            confirmed_balance: info.confirmed_balance,
            confirmed_nonce: info.confirmed_nonce,
            next_pending_nonce: info.next_pending_nonce,
            pending_outgoing_total: info.pending_outgoing_total,
        })
        .into_response(),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn get_block(State(state): State<RpcState>, Path(id): Path<String>) -> Response {
    let trimmed = id.trim();
    let result = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let Ok(bytes) = hex::decode(trimmed) else {
            return json_error(StatusCode::BAD_REQUEST, "invalid block hash hex");
        };
        let Ok(hash): Result<Hash, _> = bytes.try_into() else {
            return json_error(StatusCode::BAD_REQUEST, "block hash must be 32 bytes");
        };
        state.handle.get_block(hash).await
    } else if let Ok(height) = trimmed.parse::<u64>() {
        state.handle.get_block_by_height(height).await
    } else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "block id must be a numeric height or 64-char hex hash",
        );
    };

    match result {
        Ok(Some(block)) => Json(block_to_response(block)).into_response(),
        Ok(None) => json_error(StatusCode::NOT_FOUND, "block not found"),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

fn block_to_response(block: Block) -> BlockResponse {
    let hash = block.hash();
    let h = block.header;
    let transactions = block
        .transactions
        .into_iter()
        .map(|tx| TxSummaryResponse {
            tx_id: hex::encode(tx.tx_id()),
            scheme: tx.public_key.scheme_id(),
            chain_id: tx.chain_id,
            from: encode_address(&tx.from),
            to: encode_address(&tx.to),
            amount: tx.amount,
            fee: tx.fee,
            nonce: tx.nonce,
        })
        .collect();
    BlockResponse {
        header: BlockHeaderResponse {
            version: h.version,
            height: h.height,
            timestamp: h.timestamp,
            prev_hash: hex::encode(h.prev_hash),
            tx_root: hex::encode(h.tx_root),
            state_root: hex::encode(h.state_root),
            miner: encode_address(&h.miner),
            target: hex::encode(h.target),
            nonce: h.nonce,
            hash: hex::encode(hash),
        },
        transactions,
    }
}

async fn submit_tx(State(state): State<RpcState>, body: axum::body::Bytes) -> Response {
    let tx: Transaction = match parse_tx_payload(&body) {
        Ok(t) => t,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };

    match state.handle.submit_tx(tx).await {
        Ok(tx_id) => (
            StatusCode::OK,
            Json(SubmitTxResponse {
                tx_id: hex::encode(tx_id),
                status: "accepted",
            }),
        )
            .into_response(),
        Err(err) => json_error(StatusCode::BAD_REQUEST, err.to_string()),
    }
}

fn parse_tx_payload(body: &[u8]) -> Result<Transaction, String> {
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) {
        if let Some(hex_str) = value.as_str() {
            return decode_hex_tx(hex_str);
        }
        if let Some(hex_str) = value.get("raw_tx_hex").and_then(|v| v.as_str()) {
            return decode_hex_tx(hex_str);
        }
        return serde_json::from_value::<Transaction>(value)
            .map_err(|e| format!("invalid transaction JSON: {e}"));
    }

    let text = std::str::from_utf8(body).map_err(|_| "invalid UTF-8 transaction payload")?;
    decode_hex_tx(text.trim())
}

fn decode_hex_tx(hex_str: &str) -> Result<Transaction, String> {
    let raw = hex::decode(hex_str.trim()).map_err(|e| format!("invalid hex payload: {e}"))?;
    decode_tx_bounded(&raw).map_err(|e| format!("invalid bounded bincode transaction: {e}"))
}
