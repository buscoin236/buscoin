use crate::node::{NodeError, NodeHandle, TxLookupStatus};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
};
use axum::http::{HeaderValue, Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use buscoin_core::address::{encode_address_for_network, parse_address_flexible_for_network};
use buscoin_core::crypto::SigScheme;
use buscoin_core::params::{block_reward, Network, MAX_RPC_BODY_BYTES, MAX_SUPPLY_STOPS};
use buscoin_core::types::{decode_tx_bounded, Hash, Transaction};
use buscoin_storage::{BlockId, MAX_RECENT_BLOCKS_LIMIT};
use serde::{Deserialize, Serialize};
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
    network: String,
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
    tier: &'static str,
    chain_id: u32,
    from: String,
    to: String,
    amount: u64,
    fee: u64,
    nonce: u64,
    size_bytes: usize,
}

#[derive(Serialize)]
struct BlockSummaryResponse {
    height: u64,
    hash: String,
    prev_hash: String,
    timestamp: u64,
    target: String,
    tx_count: usize,
    miner: String,
    block_reward: u64,
    state_root: String,
    cumulative_work: String,
    emitted_supply: u64,
}

#[derive(Serialize)]
struct RecentBlocksResponse {
    blocks: Vec<BlockSummaryResponse>,
}

#[derive(Serialize)]
struct BlockResponse {
    header: BlockHeaderResponse,
    block_reward: u64,
    cumulative_work: String,
    emitted_supply: u64,
    tx_count: usize,
    transactions: Vec<TxSummaryResponse>,
}

#[derive(Serialize)]
struct TxLookupResponse {
    status: &'static str,
    tx_id: String,
    block_hash: Option<String>,
    height: Option<u64>,
    confirmations: u64,
    tx_index: Option<u32>,
    scheme: u8,
    tier: &'static str,
    chain_id: u32,
    from: String,
    to: String,
    amount: u64,
    fee: u64,
    nonce: u64,
    size_bytes: usize,
}

#[derive(Serialize)]
struct MempoolTxItemResponse {
    tx_id: String,
    scheme: u8,
    tier: &'static str,
    from: String,
    to: String,
    amount: u64,
    fee: u64,
    fee_per_byte: u64,
    nonce: u64,
    size_bytes: usize,
}

#[derive(Serialize)]
struct MempoolResponse {
    count: usize,
    total_bytes: usize,
    min_fee_per_byte: u64,
    max_fee_per_byte: u64,
    transactions: Vec<MempoolTxItemResponse>,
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

#[derive(Deserialize)]
struct BlocksQuery {
    limit: Option<usize>,
    before_height: Option<u64>,
}

fn json_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorResponse { error: msg.into() })).into_response()
}

fn tier_label(scheme: u8) -> &'static str {
    if scheme == SigScheme::VaultDualPq as u8 {
        "vault"
    } else {
        "standard"
    }
}

fn tx_to_summary(tx: &Transaction, network: Network) -> TxSummaryResponse {
    let scheme = tx.public_key.scheme_id();
    TxSummaryResponse {
        tx_id: hex::encode(tx.tx_id()),
        scheme,
        tier: tier_label(scheme),
        chain_id: tx.chain_id,
        from: encode_address_for_network(&tx.from, network),
        to: encode_address_for_network(&tx.to, network),
        amount: tx.amount,
        fee: tx.fee,
        nonce: tx.nonce,
        size_bytes: tx.encoded_size(),
    }
}

pub fn build_router(handle: NodeHandle) -> Router {
    build_router_with_cors(handle, None)
}

pub fn build_router_with_cors(handle: NodeHandle, cors_origin: Option<String>) -> Router {
    let state = RpcState { handle };
    let router = Router::new()
        .route("/v1/info", get(get_info))
        .route("/v1/account/:address", get(get_account))
        .route("/v1/proof/:address", get(get_proof))
        .route("/v1/blocks", get(get_blocks))
        .route("/v1/block/:id", get(get_block))
        .route("/v1/tx/:txid", get(get_tx))
        .route("/v1/mempool", get(get_mempool))
        .route("/v1/tx", post(submit_tx))
        .layer(DefaultBodyLimit::max(MAX_RPC_BODY_BYTES))
        .with_state(state);

    if let Some(origin) = cors_origin {
        if let Ok(header_val) = HeaderValue::from_str(origin.trim()) {
            return router.layer(middleware::from_fn(
                move |req: Request<Body>, next: Next| {
                    let allow = header_val.clone();
                    async move {
                        if req.method() == Method::OPTIONS {
                            let mut resp = StatusCode::NO_CONTENT.into_response();
                            let h = resp.headers_mut();
                            h.insert(ACCESS_CONTROL_ALLOW_ORIGIN, allow);
                            h.insert(
                                ACCESS_CONTROL_ALLOW_METHODS,
                                HeaderValue::from_static("GET, POST, OPTIONS"),
                            );
                            h.insert(
                                ACCESS_CONTROL_ALLOW_HEADERS,
                                HeaderValue::from_static("Content-Type"),
                            );
                            return resp;
                        }
                        let mut resp = next.run(req).await;
                        resp.headers_mut()
                            .insert(ACCESS_CONTROL_ALLOW_ORIGIN, allow);
                        resp
                    }
                },
            ));
        }
        tracing::warn!(%origin, "ignoring invalid --rpc-cors HTTP header value");
    }

    router
}

/// Binds and spawns the HTTP JSON RPC server on `addr`, returning the bound address.
pub async fn spawn_rpc(handle: NodeHandle, addr: SocketAddr) -> Result<SocketAddr, NodeError> {
    spawn_rpc_with_cors(handle, addr, None).await
}

/// Binds and spawns the HTTP JSON RPC server with optional CORS origin support.
pub async fn spawn_rpc_with_cors(
    handle: NodeHandle,
    addr: SocketAddr,
    cors_origin: Option<String>,
) -> Result<SocketAddr, NodeError> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| NodeError::Network(format!("RPC bind failed: {e}")))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| NodeError::Network(format!("RPC local_addr failed: {e}")))?;
    let app = build_router_with_cors(handle, cors_origin);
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
            network: st.network.as_str().to_string(),
            node_id: hex::encode(st.node_id),
            chain_id: st.chain_id,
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
    let network = state.handle.network;
    let addr = match parse_address_flexible_for_network(&raw_addr, network) {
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
                miner: encode_address_for_network(&h.miner, network),
                target: hex::encode(h.target),
                nonce: h.nonce,
                hash: hex::encode(bundle.block_hash),
            };
            let account = bundle.account.map(|a| AccountStateJson {
                balance: a.balance,
                nonce: a.nonce,
            });
            let leaf = bundle.proof.leaf.map(|(leaf_addr, st)| ProofLeafJson {
                address: encode_address_for_network(&leaf_addr, network),
                balance: st.balance,
                nonce: st.nonce,
            });
            let siblings = bundle.proof.siblings.iter().map(hex::encode).collect();

            Json(AccountProofResponse {
                height: bundle.height,
                block_hash: hex::encode(bundle.block_hash),
                header,
                address: encode_address_for_network(&addr, network),
                account,
                proof: SmtProofJson { siblings, leaf },
            })
            .into_response()
        }
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn get_account(State(state): State<RpcState>, Path(raw_addr): Path<String>) -> Response {
    let network = state.handle.network;
    let addr = match parse_address_flexible_for_network(&raw_addr, network) {
        Ok(a) => a,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err.to_string()),
    };
    match state.handle.account_info(addr).await {
        Ok(info) => Json(AccountResponse {
            address: encode_address_for_network(&info.address, network),
            confirmed_balance: info.confirmed_balance,
            confirmed_nonce: info.confirmed_nonce,
            next_pending_nonce: info.next_pending_nonce,
            pending_outgoing_total: info.pending_outgoing_total,
        })
        .into_response(),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn get_blocks(State(state): State<RpcState>, Query(query): Query<BlocksQuery>) -> Response {
    let network = state.handle.network;
    let limit = query.limit.unwrap_or(20).min(MAX_RECENT_BLOCKS_LIMIT);
    match state
        .handle
        .get_recent_blocks(limit, query.before_height)
        .await
    {
        Ok(summaries) => {
            let blocks = summaries
                .into_iter()
                .map(|b| BlockSummaryResponse {
                    height: b.height,
                    hash: hex::encode(b.hash),
                    prev_hash: hex::encode(b.header.prev_hash),
                    timestamp: b.header.timestamp,
                    target: hex::encode(b.header.target),
                    tx_count: b.tx_count,
                    miner: encode_address_for_network(&b.header.miner, network),
                    block_reward: b.reward,
                    state_root: hex::encode(b.header.state_root),
                    cumulative_work: hex::encode(b.cumulative_work),
                    emitted_supply: b.emitted_supply,
                })
                .collect();
            Json(RecentBlocksResponse { blocks }).into_response()
        }
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn get_block(State(state): State<RpcState>, Path(id): Path<String>) -> Response {
    let network = state.handle.network;
    let trimmed = id.trim();
    let block_id = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let Ok(bytes) = hex::decode(trimmed) else {
            return json_error(StatusCode::BAD_REQUEST, "invalid block hash hex");
        };
        let Ok(hash): Result<Hash, _> = bytes.try_into() else {
            return json_error(StatusCode::BAD_REQUEST, "block hash must be 32 bytes");
        };
        BlockId::Hash(hash)
    } else if let Ok(height) = trimmed.parse::<u64>() {
        BlockId::Height(height)
    } else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "block id must be a numeric height or 64-char hex hash",
        );
    };

    match state.handle.get_block_details(block_id).await {
        Ok(Some(details)) => {
            let h = details.header;
            let transactions = details
                .transactions
                .iter()
                .map(|tx| tx_to_summary(tx, network))
                .collect();
            Json(BlockResponse {
                header: BlockHeaderResponse {
                    version: h.version,
                    height: h.height,
                    timestamp: h.timestamp,
                    prev_hash: hex::encode(h.prev_hash),
                    tx_root: hex::encode(h.tx_root),
                    state_root: hex::encode(h.state_root),
                    miner: encode_address_for_network(&h.miner, network),
                    target: hex::encode(h.target),
                    nonce: h.nonce,
                    hash: hex::encode(details.hash),
                },
                block_reward: details.reward,
                cumulative_work: hex::encode(details.cumulative_work),
                emitted_supply: details.emitted_supply,
                tx_count: details.tx_count,
                transactions,
            })
            .into_response()
        }
        Ok(None) => json_error(StatusCode::NOT_FOUND, "block not found"),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn get_tx(State(state): State<RpcState>, Path(raw_txid): Path<String>) -> Response {
    let network = state.handle.network;
    let trimmed = raw_txid.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return json_error(StatusCode::BAD_REQUEST, "txid must be a 64-char hex hash");
    }
    let Ok(bytes) = hex::decode(trimmed) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid txid hex");
    };
    let Ok(txid): Result<Hash, _> = bytes.try_into() else {
        return json_error(StatusCode::BAD_REQUEST, "txid must be 32 bytes");
    };

    match state.handle.get_tx_status(txid).await {
        Ok(Some(TxLookupStatus::Confirmed {
            block_hash,
            height,
            confirmations,
            tx_index,
            tx,
        })) => {
            let summary = tx_to_summary(&tx, network);
            Json(TxLookupResponse {
                status: "confirmed",
                tx_id: summary.tx_id,
                block_hash: Some(hex::encode(block_hash)),
                height: Some(height),
                confirmations,
                tx_index: Some(tx_index),
                scheme: summary.scheme,
                tier: summary.tier,
                chain_id: summary.chain_id,
                from: summary.from,
                to: summary.to,
                amount: summary.amount,
                fee: summary.fee,
                nonce: summary.nonce,
                size_bytes: summary.size_bytes,
            })
            .into_response()
        }
        Ok(Some(TxLookupStatus::Pending { tx })) => {
            let summary = tx_to_summary(&tx, network);
            Json(TxLookupResponse {
                status: "pending",
                tx_id: summary.tx_id,
                block_hash: None,
                height: None,
                confirmations: 0,
                tx_index: None,
                scheme: summary.scheme,
                tier: summary.tier,
                chain_id: summary.chain_id,
                from: summary.from,
                to: summary.to,
                amount: summary.amount,
                fee: summary.fee,
                nonce: summary.nonce,
                size_bytes: summary.size_bytes,
            })
            .into_response()
        }
        Ok(None) => json_error(StatusCode::NOT_FOUND, "transaction not found"),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn get_mempool(State(state): State<RpcState>) -> Response {
    let network = state.handle.network;
    match state.handle.get_mempool_snapshot(50).await {
        Ok(snap) => {
            let transactions = snap
                .top_txs
                .into_iter()
                .map(|item| {
                    let scheme = item.tx.public_key.scheme_id();
                    MempoolTxItemResponse {
                        tx_id: hex::encode(item.tx_id),
                        scheme,
                        tier: tier_label(scheme),
                        from: encode_address_for_network(&item.tx.from, network),
                        to: encode_address_for_network(&item.tx.to, network),
                        amount: item.tx.amount,
                        fee: item.tx.fee,
                        fee_per_byte: item.fee_per_byte,
                        nonce: item.tx.nonce,
                        size_bytes: item.size_bytes,
                    }
                })
                .collect();
            Json(MempoolResponse {
                count: snap.count,
                total_bytes: snap.total_bytes,
                min_fee_per_byte: snap.min_fee_per_byte,
                max_fee_per_byte: snap.max_fee_per_byte,
                transactions,
            })
            .into_response()
        }
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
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
