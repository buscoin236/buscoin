use buscoin_core::address::{encode_address_for_network, parse_address_flexible_for_network};
use buscoin_core::crypto::KeyMaterial;
use buscoin_core::params::{Network, MAINNET_LAUNCHED};
use buscoin_core::types::Address;
use buscoin_node::node::{NodeConfig, NodeHandle};
use buscoin_node::p2p::config::P2pConfig;
use buscoin_node::rpc::spawn_rpc_with_cors;
use clap::Parser;
use std::ffi::OsString;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "buscoin-node", about = "Bus Coin v1.0 Quantum-Hardened Node")]
struct Cli {
    /// Network profile to join (devnet, testnet, or mainnet).
    #[arg(long, default_value = "devnet")]
    network: Network,

    /// Explicit override allowing Mainnet startup while MAINNET_LAUNCHED is false.
    #[arg(long)]
    unsafe_unlaunched_mainnet: bool,

    /// Path to the redb chain database file.
    #[arg(long, default_value = "buscoin.redb")]
    db: PathBuf,

    /// Optional path to persistent Noise X25519 identity key (defaults to <db>.nodekey).
    #[arg(long)]
    node_key: Option<PathBuf>,

    /// TCP address to listen on for inbound P2P peers (defaults to network profile port).
    #[arg(long)]
    listen: Option<SocketAddr>,

    /// HTTP JSON RPC bind address (defaults to network profile port).
    #[arg(long)]
    rpc: Option<SocketAddr>,

    /// Disable the HTTP JSON RPC server.
    #[arg(long)]
    no_rpc: bool,

    /// Optional CORS Access-Control-Allow-Origin header value for HTTP RPC (e.g., "*").
    #[arg(long)]
    rpc_cors: Option<String>,

    /// Peer socket address to dial (repeatable).
    #[arg(long = "peer")]
    peers: Vec<SocketAddr>,

    /// Seed hostname:port to resolve via async DNS and bootstrap peers (repeatable).
    #[arg(long = "seed")]
    seeds: Vec<String>,

    /// Enable background multi-core mining.
    #[arg(long)]
    mine: bool,

    /// Optional miner address (Bech32m bus1.../tbus1... or 64-char hex). Generates an ephemeral key if omitted.
    #[arg(long, alias = "miner-pubkey")]
    miner_address: Option<String>,

    /// Number of miner worker threads.
    #[arg(long)]
    threads: Option<usize>,
}

fn append_suffix(base: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(base.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

fn parse_miner_address(
    opt: Option<String>,
    network: Network,
) -> Result<Address, Box<dyn std::error::Error>> {
    match opt {
        Some(raw) => Ok(parse_address_flexible_for_network(&raw, network)?),
        None => {
            let km = KeyMaterial::generate_standard();
            let addr = km.address();
            tracing::info!(
                network = %network,
                miner_address = %encode_address_for_network(&addr, network),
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

    if cli.network == Network::Mainnet && !MAINNET_LAUNCHED && !cli.unsafe_unlaunched_mainnet {
        eprintln!(
            "ERROR: Bus Coin Mainnet has not launched yet (MAINNET_LAUNCHED = false). \
             Use --network testnet (or --network devnet), or pass --unsafe-unlaunched-mainnet for local testing."
        );
        std::process::exit(1);
    }

    let params = cli.network.params();
    let listen_addr = cli.listen.unwrap_or_else(|| {
        SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            params.default_p2p_port,
        ))
    });
    let rpc_bind = cli.rpc.unwrap_or_else(|| {
        SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            params.default_rpc_port,
        ))
    });

    let miner_pubkey = parse_miner_address(cli.miner_address, cli.network)?;
    let miner_threads = cli
        .threads
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(std::num::NonZeroUsize::get)
                .unwrap_or(2)
        })
        .max(1);

    let node_key_path = cli
        .node_key
        .unwrap_or_else(|| append_suffix(&cli.db, ".nodekey"));
    let peer_book_path = append_suffix(&cli.db, ".peers.json");

    let mut seed_hosts: Vec<String> = params
        .default_seeds
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    seed_hosts.extend(cli.seeds);

    let handle = NodeHandle::spawn(NodeConfig {
        network: cli.network,
        db_path: cli.db.clone(),
        node_key_path: Some(node_key_path.clone()),
        peer_book_path: Some(peer_book_path),
        listen_addr,
        seeds: cli.peers.clone(),
        seed_hosts,
        p2p: P2pConfig::default(),
        mine: cli.mine,
        miner_pubkey,
        miner_threads,
    })
    .await?;

    let rpc_addr = if cli.no_rpc {
        None
    } else {
        Some(spawn_rpc_with_cors(handle.clone(), rpc_bind, cli.rpc_cors).await?)
    };

    let status = handle.status().await?;
    tracing::info!(
        network = %status.network,
        chain_id = format_args!("0x{:08x}", status.chain_id),
        node_id = %hex::encode(handle.node_id),
        node_key = %node_key_path.display(),
        listen = %handle.listen_addr,
        rpc = ?rpc_addr.map(|a| a.to_string()),
        miner_address = %encode_address_for_network(&miner_pubkey, cli.network),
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
