use buscoin_core::address::{encode_address, parse_address_flexible};
use buscoin_core::crypto::KeyMaterial;
use buscoin_core::types::Address;
use buscoin_node::node::{NodeConfig, NodeHandle};
use buscoin_node::rpc::spawn_rpc;
use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "buscoin-node", about = "Bus Coin v1.0 Quantum-Hardened Node")]
struct Cli {
    /// Path to the redb chain database file.
    #[arg(long, default_value = "buscoin.redb")]
    db: PathBuf,

    /// TCP address to listen on for inbound P2P peers.
    #[arg(long, default_value = "127.0.0.1:9001")]
    listen: SocketAddr,

    /// HTTP JSON RPC bind address.
    #[arg(long, default_value = "127.0.0.1:8545")]
    rpc: SocketAddr,

    /// Disable the HTTP JSON RPC server.
    #[arg(long)]
    no_rpc: bool,

    /// Peer socket address to dial (repeatable).
    #[arg(long = "peer")]
    peers: Vec<SocketAddr>,

    /// Enable background multi-core mining.
    #[arg(long)]
    mine: bool,

    /// Optional miner address (Bech32m bus1... or 64-char hex). Generates an ephemeral PQ key if omitted.
    #[arg(long, alias = "miner-pubkey")]
    miner_address: Option<String>,

    /// Number of miner worker threads.
    #[arg(long)]
    threads: Option<usize>,
}

fn parse_miner_address(opt: Option<String>) -> Result<Address, Box<dyn std::error::Error>> {
    match opt {
        Some(raw) => Ok(parse_address_flexible(&raw)?),
        None => {
            let km = KeyMaterial::generate_standard();
            let addr = km.address();
            tracing::info!(
                miner_address = %encode_address(&addr),
                "generated ephemeral StandardHybrid miner key"
            );
            Ok(addr)
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let cli = Cli::parse();
    let miner_pubkey = parse_miner_address(cli.miner_address)?;
    let miner_threads = cli
        .threads
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(std::num::NonZeroUsize::get)
                .unwrap_or(2)
        })
        .max(1);

    let handle = NodeHandle::spawn(NodeConfig {
        db_path: cli.db.clone(),
        listen_addr: cli.listen,
        mine: cli.mine,
        miner_pubkey,
        miner_threads,
    })
    .await?;

    let rpc_addr = if cli.no_rpc {
        None
    } else {
        Some(spawn_rpc(handle.clone(), cli.rpc).await?)
    };

    let status = handle.status().await?;
    tracing::info!(
        listen = %handle.listen_addr,
        rpc = ?rpc_addr.map(|a| a.to_string()),
        miner_address = %encode_address(&miner_pubkey),
        db = %cli.db.display(),
        genesis = %hex::encode(status.genesis_hash),
        height = status.height,
        mine = cli.mine,
        threads = miner_threads,
        "buscoin-node started"
    );

    for peer in cli.peers {
        match handle.connect_peer(peer).await {
            Ok(()) => tracing::info!(%peer, "connected to peer"),
            Err(err) => tracing::warn!(%peer, error = %err, "failed to connect to peer"),
        }
    }

    tokio::signal::ctrl_c().await?;
    tracing::info!("shutting down");
    handle.shutdown().await;
    Ok(())
}
