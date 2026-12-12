use std::path::Path;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use wristauth_cli::util::require_root;
use wristauth_cli::{Result, config_init, keys};
use wristauth_pam::{CONFIG_PATH, KEYS_DIR};

#[derive(Parser)]
#[command(version, about = "Approve sudo with a smartwatch")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Manage the host config.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Manage enrolled watch keys.
    #[command(subcommand)]
    Keys(KeysCommand),
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Write a template config. Needs root.
    Init,
}

#[derive(Subcommand)]
enum KeysCommand {
    /// List enrolled users and key fingerprints.
    List,
    /// Revoke a user's key. Needs root.
    Remove { user: String },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("wristauth: {err}");

            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    let config = Path::new(CONFIG_PATH);
    let keys_dir = Path::new(KEYS_DIR);

    match cli.command {
        Command::Config(ConfigCommand::Init) => {
            require_root()?;
            config_init::init(config, keys_dir, &config_init::host_id())?;
            println!("wrote {CONFIG_PATH}");
        }
        Command::Keys(KeysCommand::List) => {
            let lines = keys::list(keys_dir)?;

            if lines.is_empty() {
                eprintln!("no enrolled keys");
            }

            for line in lines {
                println!("{line}");
            }
        }
        Command::Keys(KeysCommand::Remove { user }) => {
            require_root()?;
            let print = keys::remove(keys_dir, &user)?;
            println!("removed key for {user} ({print})");
        }
    }

    Ok(())
}
