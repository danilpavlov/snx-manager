use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub const MAX: usize = 65536;
pub const HEARTBEAT: u64 = 10;
pub const TIMEOUT: u64 = 30;
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
pub fn id() -> String {
    Uuid::new_v4().to_string()
}
pub fn alias(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 24
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}

#[derive(Serialize, Deserialize)]
pub enum Control {
    Admin(String),
    Password(String),
}
#[derive(Serialize, Deserialize)]
pub struct Enrollment {
    pub csr: String,
}
#[derive(Serialize, Deserialize)]
pub struct Identity {
    pub worker: String,
    pub cert: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub gateway: String,
    pub tunnel: String,
    pub transport: String,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            gateway: "office".into(),
            tunnel: "ssl".into(),
            transport: "auto".into(),
        }
    }
}
impl Settings {
    pub fn validate(&self, platform: &str) -> Result<()> {
        ensure!(alias(&self.gateway), "Invalid gateway alias");
        ensure!(
            matches!(self.tunnel.as_str(), "ipsec" | "ssl"),
            "Expected ssl or ipsec"
        );
        ensure!(
            matches!(self.transport.as_str(), "auto" | "udp" | "tcpt" | "kernel"),
            "Invalid transport"
        );
        ensure!(
            platform != "macos" || self.transport != "kernel",
            "Kernel transport unavailable on macOS"
        );
        Ok(())
    }
    pub fn set(&mut self, key: &str, val: &str) -> Result<()> {
        match key {
            "gateway" => self.gateway = val.into(),
            "tunnel" => self.tunnel = val.into(),
            "transport" => self.transport = val.into(),
            _ => bail!("Unknown field"),
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub revision: i64,
    pub settings: Settings,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Vpn {
    Unknown,
    Disconnected,
    Connecting,
    Connected,
    AwaitingMfa,
}
impl Vpn {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Connected => "connected",
            Self::Disconnected => "disconnected",
            Self::Connecting => "connecting",
            Self::AwaitingMfa => "awaiting MFA",
        }
    }
}
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Connect,
    Disconnect,
}
impl Action {
    pub fn label(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Disconnect => "disconnect",
        }
    }
}
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Accepted,
    Succeeded,
    Failed,
    Expired,
}
impl Phase {
    pub fn label(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Expired => "expired",
        }
    }
}

/// Only fixed descriptions may appear in Telegram or the command log.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    Interactive,
    Certificate,
    ClientUnavailable,
    Gateway,
    Profile,
    ClientExited,
}
impl Failure {
    pub fn description(self) -> &'static str {
        match self {
            Self::Interactive => {
                "The VPN requires interactive authentication. This profile cannot finish unattended."
            }
            Self::Certificate => "Gateway certificate verification failed. Check the trusted CA.",
            Self::ClientUnavailable => "Could not start snxctl on the worker.",
            Self::Gateway => "VPN gateway unreachable.",
            Self::Profile => "The worker could not load its VPN profile.",
            Self::ClientExited => "snxctl exited without establishing a tunnel.",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Report {
    pub vpn: Vpn,
    pub installed: Option<i64>,
    pub active: Option<i64>,
    pub rejected: Option<i64>,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "type", content = "body", rename_all = "snake_case")]
pub enum Frame {
    Hello {
        os: String,
        version: String,
        #[serde(default)]
        headless: bool,
    },
    Welcome {
        heartbeat_seconds: u64,
        timeout_seconds: u64,
    },
    Snapshot(Snapshot),
    Status(Report),
    Command {
        action: Action,
        expires_at: i64,
        required_revision: i64,
        password: Option<String>,
    },
    Result {
        phase: Phase,
        #[serde(default)]
        reason: Option<Failure>,
    },
    Shutdown,
}
#[derive(Serialize, Deserialize)]
pub struct Packet {
    pub v: u8,
    pub id: Uuid,
    pub reply_to: Option<Uuid>,
    #[serde(flatten)]
    pub frame: Frame,
}
impl Packet {
    pub fn new(frame: Frame) -> Self {
        Self {
            v: 1,
            id: Uuid::new_v4(),
            reply_to: None,
            frame,
        }
    }
    pub fn result(reply: Uuid, phase: Phase) -> Self {
        Self {
            reply_to: Some(reply),
            ..Self::new(Frame::Result {
                phase,
                reason: None,
            })
        }
    }
    pub fn failed(reply: Uuid, reason: Failure) -> Self {
        Self {
            reply_to: Some(reply),
            ..Self::new(Frame::Result {
                phase: Phase::Failed,
                reason: Some(reason),
            })
        }
    }
    pub fn parse(raw: &str) -> Result<Self> {
        let p: Self = serde_json::from_str(raw)?;
        ensure!(p.v == 1, "unsupported protocol");
        Ok(p)
    }
    pub fn message(&self) -> Result<tokio_tungstenite::tungstenite::Message> {
        Ok(tokio_tungstenite::tungstenite::Message::text(
            serde_json::to_string(self)?,
        ))
    }
}
