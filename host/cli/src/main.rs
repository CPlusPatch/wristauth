use std::io;
use std::path::Path;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use wristauth_cli::util::{require_root, resolve_user};
use wristauth_cli::{Result, config_init, enroll, keys, selftest};
use wristauth_pam::{CONFIG_PATH, Interrupt, KEYS_DIR, Outcome, ntfy, seat};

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
    /// Pair a user's watch with this host. Needs root.
    Enroll {
        /// The phone's UnifiedPush endpoint, an https URL.
        #[arg(long)]
        endpoint: String,
        /// Defaults to the user who ran sudo.
        #[arg(long)]
        user: Option<String>,
        /// Replaces the host id in the config.
        #[arg(long)]
        host_id: Option<String>,
    },
    /// Send a test request to the watch, the way sudo would.
    Test {
        /// Defaults to the user who ran sudo, else the current user.
        #[arg(long)]
        user: Option<String>,
    },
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
        Command::Enroll {
            endpoint,
            user,
            host_id,
        } => {
            require_root()?;
            let sudo_user = std::env::var("SUDO_USER").ok();
            let user = resolve_user(user.as_deref(), sudo_user.as_deref(), None)?;
            let args = enroll::Args {
                user: &user,
                endpoint: &endpoint,
                host_id: host_id.as_deref(),
            };

            enroll::enroll(
                &args,
                enroll::load_config(config)?,
                config,
                keys_dir,
                &ntfy::agent(),
                &mut io::stdin().lock(),
                &mut io::stdout(),
            )?;
        }
        Command::Test { user } => {
            let sudo_user = std::env::var("SUDO_USER").ok();
            let login = std::env::var("USER").ok();
            let user = resolve_user(user.as_deref(), sudo_user.as_deref(), login.as_deref())?;
            let interrupt = Interrupt::install()?;
            let outcome = selftest::run(
                &selftest::load_config(config)?,
                keys_dir,
                &user,
                &ntfy::agent(),
                &interrupt,
                seat::check,
                &mut io::stdout(),
            )?;

            if outcome != Outcome::Approved {
                return Err("not approved".into());
            }
        }
    }

    Ok(())
}
