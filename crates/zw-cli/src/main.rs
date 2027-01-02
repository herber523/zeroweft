#![forbid(unsafe_code)]

mod commands;
mod config;
mod hosts;
mod party;
mod share;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process;

use clap::{Parser, Subcommand};

use crate::commands::{
    BlocklistAction, CertAction, EpochAction, HostsAction, PartyAction, RelayAction, RosterAction,
    ServiceAction,
};

#[derive(Parser)]
#[command(
    name = "zw",
    version,
    about = "zeroweft post-quantum zero-server L3 VPN"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a minimal zero-config node.toml with a single Ed25519 identity
    Init {
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Optional shared discovery encryption secret (64 hex chars; random if omitted)
        #[arg(long)]
        network_secret: Option<String>,
        /// Overwrite an existing configuration file
        #[arg(short, long)]
        force: bool,
        /// Generate a separate admin identity: private key to `admin-key.hex`
        /// beside the config (move it offline), `admin_pubkey` into config
        #[arg(long)]
        separate_admin_key: bool,
        /// Where to write the separate admin private key (requires
        /// --separate-admin-key)
        #[arg(long)]
        admin_key_out: Option<PathBuf>,
    },
    /// Print local NodeID and derived virtual IPv4/IPv6 addresses
    Id {
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Explicitly print network_secret (hidden by default)
        #[arg(long)]
        show_secret: bool,
    },
    /// Add a peer by NodeID (derives X25519 pubkey and virtual IP automatically)
    Add {
        /// Peer Ed25519 NodeID (64 hex chars)
        peer_node_id: String,
        /// Optional friendly peer alias
        #[arg(short, long)]
        name: Option<String>,
        /// Optional static UDP endpoint (ip:port)
        #[arg(short, long)]
        endpoint: Option<SocketAddr>,
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Print a compact zw://v1/<node_id>/<network_secret>/<epoch> invite URI
    Invite {
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Create a one-claim enrollment blob for a new named member (admin only)
        #[arg(long)]
        enroll: Option<String>,
        /// Render a compact UTF-8 QR code for terminal scanning
        #[arg(long)]
        qr: bool,
    },
    /// Join a peer using a zw://v1/<node_id>/<network_secret>/<epoch> invite URI (or `-` for stdin)
    Join {
        /// Invite URI produced by `zw invite`, or `-` to read from stdin
        uri: String,
        /// Optional friendly peer alias
        #[arg(short, long)]
        name: Option<String>,
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Allow overwriting an existing config's network_secret or admin_pubkey
        #[arg(short, long)]
        force: bool,
    },
    /// Generate Ed25519 + X25519 identity keys and print a starter zeroweft.toml snippet
    Keygen,
    /// Start the tunnel (uses default ~/.config/zeroweft/node.toml or ZW_CONFIG)
    Up {
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Append state-transition events (JSONL, metadata only) to this path
        #[arg(long)]
        event_log: Option<PathBuf>,
        /// Opt in to forwarding mesh peers' internet traffic out this node
        #[arg(long)]
        advertise_exit_node: bool,
        /// Route default internet traffic through the named peer or hex NodeID
        #[arg(long)]
        exit_node: Option<String>,
    },
    /// Summarize an events.jsonl dogfooding log
    Stats {
        /// Path to events.jsonl (default: beside the config file)
        #[arg(long)]
        event_log: Option<PathBuf>,
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Display live tunnel topology and throughput (or static config if offline)
    Status {
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Refresh live tunnel topology and throughput every second until Ctrl-C
    Top {
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Run connectivity, NAT type, relay, UPnP, and IPC diagnostics
    Doctor {
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Manage `.zw.internal` entries in /etc/hosts (delimited block only)
    Hosts {
        #[command(subcommand)]
        action: HostsAction,
    },
    /// Share a local TCP port (`:port`) or single file strictly over the mesh virtual IP
    Share {
        /// Local file path or `:port` (e.g. `:3000`)
        target: String,
        /// Optional bind port on the derived mesh IP (0 = ephemeral)
        #[arg(short, long, default_value_t = 0)]
        port: u16,
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Host a LAN game beacon forwarder with a short-lived party enrollment invite
    Party {
        #[command(subcommand)]
        action: PartyAction,
    },
    /// Run a zero-knowledge WebSocket blind relay server, or publish a signed relay list
    Relay {
        #[arg(short, long, default_value = "0.0.0.0:51878")]
        listen: String,
        #[command(subcommand)]
        action: Option<RelayAction>,
    },
    /// Rotate or apply the network secret (epoch key rotation)
    Epoch {
        #[command(subcommand)]
        action: EpochAction,
    },
    /// Manage Ed25519 admin-signed revocation blocklists
    Blocklist {
        #[command(subcommand)]
        action: BlocklistAction,
    },
    /// Issue and verify Ed25519 admin-signed node certificates
    Cert {
        #[command(subcommand)]
        action: CertAction,
    },
    /// Build signed paged peer rosters with optional subnet routes and ACL rules
    Roster {
        #[command(subcommand)]
        action: RosterAction,
    },
    /// Install or uninstall zeroweft as a systemd (Linux) or launchd (macOS) service
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Init {
            config,
            network_secret,
            force,
            separate_admin_key,
            admin_key_out,
        } => commands::node::cmd_init(
            config,
            network_secret,
            force,
            separate_admin_key,
            admin_key_out,
        ),
        Commands::Id {
            config,
            show_secret,
        } => commands::node::cmd_id(config, show_secret),
        Commands::Add {
            peer_node_id,
            name,
            endpoint,
            config,
        } => commands::node::cmd_add(peer_node_id, name, endpoint, config),
        Commands::Invite { config, enroll, qr } => commands::node::cmd_invite(config, enroll, qr),
        Commands::Join {
            uri,
            name,
            config,
            force,
        } => commands::node::cmd_join(uri, name, config, force),
        Commands::Keygen => {
            commands::node::cmd_keygen();
            Ok(())
        }
        Commands::Up {
            config,
            event_log,
            advertise_exit_node,
            exit_node,
        } => commands::runtime::cmd_up(config, event_log, advertise_exit_node, exit_node).await,
        Commands::Stats { event_log, config } => commands::runtime::cmd_stats(event_log, config),
        Commands::Status { config } => commands::runtime::cmd_status(config).await,
        Commands::Top { config } => commands::runtime::cmd_top(config).await,
        Commands::Doctor { config } => commands::runtime::cmd_doctor(config).await,
        Commands::Hosts { action } => commands::cmd_hosts(action),
        Commands::Share {
            target,
            port,
            config,
        } => commands::cmd_share(target, port, config).await,
        Commands::Party { action } => commands::cmd_party(action).await,
        Commands::Relay { listen, action } => match action {
            Some(RelayAction::Publish {
                admin_key,
                config,
                relay_urls,
                retire,
                seq,
            }) => {
                commands::runtime::cmd_relay_publish(admin_key, config, relay_urls, retire, seq)
                    .await
            }
            None => commands::runtime::cmd_relay(listen).await,
        },
        Commands::Epoch { action } => commands::admin::cmd_epoch(action),
        Commands::Blocklist { action } => commands::admin::cmd_blocklist(action),
        Commands::Cert { action } => commands::admin::cmd_cert(action),
        Commands::Roster { action } => commands::admin::cmd_roster(action),
        Commands::Service { action } => commands::service::cmd_service(action),
    };

    if let Err(err) = result {
        eprintln!("error: {err}");
        process::exit(1);
    }
}
