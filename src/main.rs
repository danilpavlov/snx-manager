mod agent;
mod bot;
mod crypto;
mod db;
mod master;
mod wire;

use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};
use wire::*;

#[derive(Parser)]
#[command(version)]
struct Args {
    #[arg(long, env = "SNX_STATE", global = true)]
    state: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Initialize a private CA, server certificate and vault key.
    Init {
        host: String,
    },
    Server {
        #[arg(long, env = "SNX_OWNER")]
        owner: i64,
        #[arg(long, default_value = "0.0.0.0:9443")]
        enroll: String,
        #[arg(long, default_value = "0.0.0.0:9444")]
        listen: String,
        #[arg(long, env = "SNX_TOKEN_FILE", default_value = "bot.token")]
        token_file: PathBuf,
    },
    /// Read the single-use token from stdin. Copy ca.pem here first.
    Enroll {
        host: String,
    },
    Agent,
    /// Complete a pending Connect request in a local terminal.
    Login,
    /// Set or rotate the shared VPN password.
    Password,
    /// Local admin command, e.g. "status", "add pi", "config all transport udp".
    Admin {
        #[arg(required=true,num_args=1..)]
        words: Vec<String>,
    },
}

pub fn atomic(name: &str, data: impl AsRef<[u8]>) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let temp = format!(".{}.tmp", uuid::Uuid::new_v4());
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    f.write_all(data.as_ref())?;
    f.sync_all()?;
    fs::rename(temp, name)?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = crypto::provider().install_default();
    let args = Args::parse();
    let dir = args.state.unwrap_or_else(|| {
        PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config/snx-manager")
    });
    fs::create_dir_all(&dir)?;
    ensure!(dir.is_dir() && !dir.is_symlink(), "unsafe state directory");
    if fs::metadata(&dir)?.permissions().mode() & 0o077 != 0 {
        ensure!(
            fs::read_dir(&dir)?.next().is_none(),
            "state directory must be private (0700)"
        );
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    std::env::set_current_dir(dir)?;
    match args.cmd {
        Cmd::Init { host } => crypto::init(&host)?,
        Cmd::Server {
            owner,
            enroll,
            listen,
            token_file,
        } => master::run(owner, enroll, listen, token_file).await?,
        Cmd::Enroll { host } => agent::enroll(&host).await?,
        Cmd::Agent => agent::run().await?,
        Cmd::Login => agent::login().await?,
        action => {
            let ctl = match action {
                Cmd::Admin { words } => Control::Admin(words.join(" ")),
                Cmd::Password => {
                    let pass = rpassword::prompt_password("New shared VPN password: ")?;
                    ensure!(
                        !pass.is_empty()
                            && pass == rpassword::prompt_password("Repeat password: ")?,
                        "empty or mismatched password"
                    );
                    Control::Password(pass)
                }
                _ => unreachable!(),
            };
            let mut socket = UnixStream::connect("admin.sock").await?;
            socket.write_all(&serde_json::to_vec(&ctl)?).await?;
            socket.shutdown().await?;
            let mut answer = String::new();
            socket.read_to_string(&mut answer).await?;
            ensure!(
                !answer.is_empty() && !answer.starts_with("Error"),
                "{}",
                answer
            );
            println!("{answer}");
        }
    }
    Ok(())
}
