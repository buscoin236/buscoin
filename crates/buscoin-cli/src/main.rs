use buscoin_cli::keystore::{prompt_passphrase, Keystore, KeystoreTier};
use buscoin_core::address::{
    decode_address, format_bus_amount, parse_address_flexible, parse_bus_amount,
};
use buscoin_core::params::MIN_FEE_PER_BYTE;
use buscoin_core::pow::meets_target;
use buscoin_core::smt::{verify_smt_proof, SmtProof};
use buscoin_core::types::{AccountState, BlockHeader, Hash, Transaction};
use clap::{Parser, Subcommand};
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "buscoin-cli",
    about = "Bus Coin v1.0 quantum-hardened offline wallet and RPC client"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Manage encrypted Bus Coin v2 keystores.
    Wallet {
        #[command(subcommand)]
        action: WalletCmd,
    },
    /// Query node status and U-236 supply emission progress.
    Info {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Query account balance and nonces (accepts bus1... address, hex, or keystore path).
    Balance {
        target: String,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Fetch and locally verify a cryptographic SMT inclusion/non-inclusion proof against header PoW + state_root.
    VerifyProof {
        address: String,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Sign a transaction offline and broadcast it via node HTTP RPC.
    Send {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: String,
        #[arg(long)]
        fee: Option<String>,
        #[arg(long)]
        nonce: Option<u64>,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
}

#[derive(Subcommand, Debug)]
enum WalletCmd {
    /// Generate a new dual-tier encrypted keystore.
    New {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, value_enum, default_value_t = KeystoreTier::Standard)]
        tier: KeystoreTier,
    },
    /// Print the bus1... address of a keystore without decrypting.
    Address {
        #[arg(long)]
        key: PathBuf,
    },
}

#[derive(Deserialize)]
struct InfoResp {
    node_id: String,
    chain_id: u32,
    height: u64,
    tip_hash: String,
    emitted_supply: u64,
    max_supply: u64,
    current_block_reward: u64,
    peer_count: usize,
    mempool_size: usize,
}

#[derive(Deserialize)]
struct AccountResp {
    address: String,
    confirmed_balance: u64,
    confirmed_nonce: u64,
    next_pending_nonce: u64,
    pending_outgoing_total: u64,
}

#[derive(Deserialize)]
struct TxAcceptResp {
    tx_id: String,
    status: String,
}

#[derive(Deserialize)]
struct HeaderResp {
    version: u32,
    height: u64,
    timestamp: u64,
    prev_hash: String,
    tx_root: String,
    state_root: String,
    miner: String,
    target: String,
    nonce: u64,
}

#[derive(Deserialize)]
struct AccountStateResp {
    balance: u64,
    nonce: u64,
}

#[derive(Deserialize)]
struct ProofLeafResp {
    address: String,
    balance: u64,
    nonce: u64,
}

#[derive(Deserialize)]
struct SmtProofResp {
    siblings: Vec<String>,
    leaf: Option<ProofLeafResp>,
}

#[derive(Deserialize)]
struct ProofBundleResp {
    height: u64,
    block_hash: String,
    header: HeaderResp,
    address: String,
    account: Option<AccountStateResp>,
    proof: SmtProofResp,
}

#[derive(Deserialize)]
struct ErrorResp {
    error: String,
}

fn decode_hash32(hex_str: &str) -> Result<Hash, Box<dyn std::error::Error>> {
    let raw = hex::decode(hex_str.trim())?;
    let arr: Hash = raw
        .try_into()
        .map_err(|_| "expected 32-byte hex digest".to_string())?;
    Ok(arr)
}

fn trim_rpc(url: &str) -> &str {
    url.trim_end_matches('/')
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let client = reqwest::blocking::Client::new();

    match cli.command {
        Command::Wallet { action } => match action {
            WalletCmd::New { out, tier } => {
                let pw = prompt_passphrase("New wallet passphrase: ")?;
                if std::env::var("BUSCOIN_WALLET_PASSWORD").is_err() {
                    let confirm = prompt_passphrase("Confirm passphrase: ")?;
                    if *pw != *confirm {
                        return Err("passphrases do not match".into());
                    }
                }
                let ks = Keystore::generate(tier, &pw)?;
                ks.save_atomic(&out)?;
                println!("address: {}", ks.address);
                println!("tier:    {}", ks.tier);
            }
            WalletCmd::Address { key } => {
                let ks = Keystore::load(&key)?;
                println!("{}", ks.address);
            }
        },
        Command::Info { rpc } => {
            let url = format!("{}/v1/info", trim_rpc(&rpc));
            let resp: InfoResp = client.get(&url).send()?.error_for_status()?.json()?;
            println!("node_id:              {}", resp.node_id);
            println!("chain_id:             0x{:08x}", resp.chain_id);
            println!("height:               {}", resp.height);
            println!("tip_hash:             {}", resp.tip_hash);
            println!(
                "emitted_supply:       {} / {}",
                format_bus_amount(resp.emitted_supply),
                format_bus_amount(resp.max_supply)
            );
            println!(
                "current_block_reward: {}",
                format_bus_amount(resp.current_block_reward)
            );
            println!("peer_count:           {}", resp.peer_count);
            println!("mempool_size:         {}", resp.mempool_size);
        }
        Command::Balance { target, rpc } => {
            let address_str = if parse_address_flexible(&target).is_ok() {
                target
            } else {
                Keystore::load(&target)?.address
            };
            let url = format!("{}/v1/account/{}", trim_rpc(&rpc), address_str);
            let resp: AccountResp = client.get(&url).send()?.error_for_status()?.json()?;
            println!("address:                {}", resp.address);
            println!(
                "confirmed_balance:      {} ({} stops)",
                format_bus_amount(resp.confirmed_balance),
                resp.confirmed_balance
            );
            println!("confirmed_nonce:        {}", resp.confirmed_nonce);
            println!("next_pending_nonce:     {}", resp.next_pending_nonce);
            println!(
                "pending_outgoing_total: {} ({} stops)",
                format_bus_amount(resp.pending_outgoing_total),
                resp.pending_outgoing_total
            );
        }
        Command::VerifyProof { address, rpc } => {
            let addr_str = if parse_address_flexible(&address).is_ok() {
                address
            } else {
                Keystore::load(&address)?.address
            };
            let target_addr = parse_address_flexible(&addr_str)?;
            let url = format!("{}/v1/proof/{}", trim_rpc(&rpc), addr_str);
            let resp: ProofBundleResp = client.get(&url).send()?.error_for_status()?.json()?;

            let expected_hash = decode_hash32(&resp.block_hash)?;
            let header = BlockHeader {
                version: resp.header.version,
                height: resp.header.height,
                timestamp: resp.header.timestamp,
                prev_hash: decode_hash32(&resp.header.prev_hash)?,
                tx_root: decode_hash32(&resp.header.tx_root)?,
                state_root: decode_hash32(&resp.header.state_root)?,
                miner: parse_address_flexible(&resp.header.miner)?,
                target: decode_hash32(&resp.header.target)?,
                nonce: resp.header.nonce,
            };

            let computed_hash = header.hash();
            if computed_hash != expected_hash {
                return Err("header hash mismatch".into());
            }
            if !meets_target(&computed_hash, &header.target) {
                return Err("header PoW target check failed".into());
            }
            if header.height != resp.height {
                return Err("header height mismatch".into());
            }

            let account = resp.account.map(|a| AccountState {
                balance: a.balance,
                nonce: a.nonce,
            });
            let mut siblings = Vec::with_capacity(resp.proof.siblings.len());
            for s in &resp.proof.siblings {
                siblings.push(decode_hash32(s)?);
            }
            let leaf = match resp.proof.leaf {
                Some(l) => Some((
                    parse_address_flexible(&l.address)?,
                    AccountState {
                        balance: l.balance,
                        nonce: l.nonce,
                    },
                )),
                None => None,
            };
            let proof = SmtProof { siblings, leaf };
            if !verify_smt_proof(&header.state_root, &target_addr, account.as_ref(), &proof) {
                return Err("SMT proof verification FAILED".into());
            }

            let status_label = if account.is_some() {
                "VERIFIED (inclusion)"
            } else {
                "VERIFIED (non-inclusion)"
            };
            let (bal, nonce) = account.as_ref().map_or((0, 0), |a| (a.balance, a.nonce));
            println!("status:      {status_label}");
            println!("address:     {}", resp.address);
            println!("height:      {}", resp.height);
            println!("block_hash:  {}", resp.block_hash);
            println!("state_root:  {}", hex::encode(header.state_root));
            println!("balance:     {} ({bal} stops)", format_bus_amount(bal));
            println!("nonce:       {nonce}");
            println!("proof_depth: {}", proof.siblings.len());
        }
        Command::Send {
            key,
            to,
            amount,
            fee,
            nonce,
            rpc,
        } => {
            let to_addr = decode_address(&to)?;
            let amount_stops = parse_bus_amount(&amount)?;
            let ks = Keystore::load(&key)?;

            let tx_nonce = match nonce {
                Some(n) => n,
                None => {
                    let url = format!("{}/v1/account/{}", trim_rpc(&rpc), ks.address);
                    let acct: AccountResp = client.get(&url).send()?.error_for_status()?.json()?;
                    acct.next_pending_nonce
                }
            };

            let pw = prompt_passphrase("Wallet passphrase: ")?;
            let km = ks.decrypt_key_material(&pw)?;
            drop(pw);

            let fee_stops = match fee {
                Some(f) => parse_bus_amount(&f)?,
                None => {
                    let probe = Transaction::new_signed(&km, to_addr, amount_stops, 0, tx_nonce);
                    (probe.encoded_size() as u64).saturating_mul(MIN_FEE_PER_BYTE)
                }
            };

            let tx = Transaction::new_signed(&km, to_addr, amount_stops, fee_stops, tx_nonce);
            drop(km);

            let url = format!("{}/v1/tx", trim_rpc(&rpc));
            let resp = client.post(&url).json(&tx).send()?;
            if resp.status().is_success() {
                let ok: TxAcceptResp = resp.json()?;
                println!("{} ({}) [fee={} stops]", ok.tx_id, ok.status, fee_stops);
            } else {
                let err_text = resp.text()?;
                let msg = serde_json::from_str::<ErrorResp>(&err_text)
                    .map(|e| e.error)
                    .unwrap_or(err_text);
                return Err(format!("transaction rejected: {msg}").into());
            }
        }
    }

    Ok(())
}
