use clap::{Parser, Subcommand};
use rand_core::OsRng;
use zeroweft_core::Identity;

#[derive(Parser)]
#[command(name = "zw", version, about = "zeroweft post-quantum zero-server L3 VPN")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate Ed25519 + X25519 identity keys and print a starter zeroweft.toml snippet
    Keygen,
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Keygen => {
            let identity = Identity::generate(&mut OsRng);
            println!("# zeroweft identity (keep private keys secret!)");
            println!("[identity]");
            println!(
                "ed25519_private_key = \"{}\"",
                hex::encode(identity.ed25519_secret_bytes())
            );
            println!("node_id = \"{}\"", hex::encode(identity.node_id()));
            println!(
                "x25519_private_key = \"{}\"",
                hex::encode(identity.x25519_secret_bytes())
            );
            println!(
                "x25519_public_key = \"{}\"",
                hex::encode(identity.x25519_public())
            );
            println!();
            println!("[interface]");
            println!("address = \"10.77.0.1/24\"");
            println!("listen_port = 51877");
            println!();
            println!("# Example peer entry:");
            println!("# [[peers]]");
            println!("# node_id = \"<peer-ed25519-pubkey-hex>\"");
            println!("# x25519_public_key = \"<peer-x25519-pubkey-hex>\"");
            println!("# allowed_ips = [\"10.77.0.2/32\"]");
        }
    }
}
