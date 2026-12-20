use crate::{atomic, crypto, wire::*};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use std::{fs, io, net::Ipv4Addr, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    process::Command,
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    Connector, connect_async_tls_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};
use zeroize::Zeroizing;

pub async fn enroll(host: &str) -> Result<()> {
    let addr: Ipv4Addr = host.parse()?;
    ensure!(!Path::new("agent.pem").exists(), "already enrolled");
    let ca = reqwest::Certificate::from_pem(&fs::read("ca.pem")?)?;
    let token = Zeroizing::new(if std::io::IsTerminal::is_terminal(&io::stdin()) {
        rpassword::prompt_password("Enrollment token: ")?
    } else {
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        line
    });
    let csr = String::from_utf8(crypto::csr("agent.key")?)?;
    let client = reqwest::Client::builder()
        .tls_built_in_root_certs(false)
        .add_root_certificate(ca)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(12))
        .build()?;
    let identity: Identity = client
        .post(format!("https://{addr}:9443/v1/enroll"))
        .bearer_auth(token.trim())
        .json(&Enrollment { csr })
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let digest = crypto::hash(crypto::cert(identity.cert.as_bytes())?.as_ref());
    atomic("agent.pem", identity.cert)?;
    atomic("master", host)?;
    println!(
        "Enrolled {} · SHA256 {}",
        identity.worker,
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    Ok(())
}

#[cfg(target_os = "linux")]
async fn daemon() -> Result<UnixStream> {
    use std::{
        os::linux::net::SocketAddrExt,
        os::unix::net::{SocketAddr, UnixStream as StdStream},
    };
    let address = SocketAddr::from_abstract_name(b"snx-rs.sock")?;
    let s = tokio::task::spawn_blocking(move || StdStream::connect_addr(&address)).await??;
    s.set_nonblocking(true)?;
    let socket = UnixStream::from_std(s)?;
    ensure!(socket.peer_cred()?.uid() == 0, "unexpected daemon owner");
    Ok(socket)
}
#[cfg(target_os = "macos")]
async fn daemon() -> Result<UnixStream> {
    let s = UnixStream::connect("/var/run/snx-rs.sock").await?;
    ensure!(s.peer_cred()?.uid() == 0, "unexpected daemon owner");
    Ok(s)
}
async fn rpc(action: &str) -> Result<Value> {
    timeout(Duration::from_secs(2), async {
        let mut s = daemon().await?;
        let req = serde_json::to_vec(action)?;
        s.write_u32(req.len() as u32).await?;
        s.write_all(&req).await?;
        let size = s.read_u32().await? as usize;
        ensure!(size <= 1_000_000, "oversized reply");
        let mut buf = vec![0; size];
        s.read_exact(&mut buf).await?;
        Ok(serde_json::from_slice(&buf)?)
    })
    .await?
}
fn decode(response: &Value) -> Vpn {
    let s = &response["ConnectionStatus"];
    if s == "Disconnected" {
        Vpn::Disconnected
    } else if s == "Connecting" {
        Vpn::Connecting
    } else if s.get("Connected").is_some() {
        Vpn::Connected
    } else if s.get("Mfa").is_some() {
        Vpn::AwaitingMfa
    } else {
        Vpn::Unknown
    }
}
async fn observe() -> Vpn {
    rpc("GetStatus")
        .await
        .map(|s| decode(&s))
        .unwrap_or(Vpn::Unknown)
}

fn profile(s: &Settings) -> Result<String> {
    s.validate(std::env::consts::OS)?;
    let source = fs::read_to_string(format!("gateways/{}.conf", s.gateway))?;
    let mut output = String::new();
    let mut server = false;
    for line in source.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let k = k.trim();
        if matches!(
            k,
            "server-name"
                | "user-name"
                | "login-type"
                | "ignore-routes"
                | "search-domains"
                | "set-routing-domains"
                | "password-factor"
                | "ca-cert"
                | "dns-servers"
                | "default-route"
        ) {
            if k == "server-name" && !v.trim().is_empty() {
                server = true;
            }
            output += &format!("{k}={}\n", v.trim());
        }
    }
    ensure!(server, "missing local gateway");
    output += &format!(
        "tunnel-type={}\ntransport-type={}\nignore-server-cert=false\nlog-level=off\n",
        s.tunnel, s.transport
    );
    Ok(output)
}

fn install(snapshot: &Snapshot) -> Result<()> {
    profile(&snapshot.settings)?;
    atomic("installed.json", serde_json::to_vec(snapshot)?)
}
struct Pending {
    id: uuid::Uuid,
    action: Action,
    expires: i64,
    revision: i64,
    config: Option<Zeroizing<String>>,
}
impl Pending {
    fn take_login(&mut self) -> Option<Zeroizing<String>> {
        if self.expires <= now() {
            None
        } else {
            self.config.take()
        }
    }
}
async fn handle_login(mut socket: UnixStream, config: Option<Zeroizing<String>>) -> Result<()> {
    if let Some(config) = config {
        socket.write_all(config.as_bytes()).await?;
    }
    socket.shutdown().await?;
    Ok(())
}

/// Pass the configuration through a private named pipe so snxctl keeps
/// its terminal for MFA. No password is written to the profile on disk.
pub async fn login() -> Result<()> {
    let mut s = UnixStream::connect("login.sock").await?;
    let mut config = Zeroizing::new(Vec::new());
    s.read_to_end(&mut config).await?;
    ensure!(!config.is_empty(), "no pending connect request");
    let path = format!("login-{}.fifo", id());
    ensure!(
        Command::new("mkfifo")
            .args(["-m", "600", &path])
            .status()
            .await?
            .success(),
        "mkfifo failed"
    );
    let result = async {
        // Noninteractive SSH shells often omit ~/.local/bin from PATH.
        let sibling = std::env::current_exe()?.with_file_name("snxctl");
        let binary = if sibling.is_file() {
            sibling.as_path()
        } else {
            Path::new("snxctl")
        };
        let mut child = Command::new(binary)
            .args(["--config-file", &path, "connect"])
            .kill_on_drop(true)
            .spawn()?;
        timeout(Duration::from_secs(8), async {
            let mut pipe = loop {
                match tokio::net::unix::pipe::OpenOptions::new().open_sender(&path) {
                    Ok(p) => break p,
                    Err(e) if e.raw_os_error() == Some(6) => {
                        ensure!(child.try_wait()?.is_none(), "snxctl exited");
                        sleep(Duration::from_millis(30)).await;
                    }
                    Err(e) => return Err(e.into()),
                }
            };
            pipe.write_all(&config).await?;
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        drop(config);
        ensure!(child.wait().await?.success(), "snxctl failed");
        Ok::<_, anyhow::Error>(())
    }
    .await;
    fs::remove_file(path)?;
    result
}

async fn session(listener: &UnixListener) -> Result<()> {
    let host: Ipv4Addr = fs::read_to_string("master")?.trim().parse()?;
    let (chain, key) = crypto::pair("agent")?;
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(crypto::provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(crypto::roots()?)
        .with_client_auth_cert(chain, key)?;
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX))
        .max_frame_size(Some(MAX));
    let url = format!("wss://{host}:9444/v1/agent");
    let (mut socket, _) = timeout(
        Duration::from_secs(10),
        connect_async_tls_with_config(
            url,
            Some(config),
            true,
            Some(Connector::Rustls(Arc::new(tls))),
        ),
    )
    .await??;
    socket
        .send(
            Packet::new(Frame::Hello {
                os: std::env::consts::OS.into(),
                version: env!("CARGO_PKG_VERSION").into(),
            })
            .message()?,
        )
        .await?;
    let welcome = timeout(Duration::from_secs(10), socket.next())
        .await?
        .context("closed")??;
    ensure!(
        matches!(
            Packet::parse(welcome.to_text()?)?.frame,
            Frame::Welcome { .. }
        ),
        "no welcome"
    );
    eprintln!("Management session established");
    let mut installed: Option<Snapshot> = fs::read("installed.json")
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let mut active = None;
    let mut rejected = None;
    let mut pending: Option<Pending> = None;
    let mut last = None;
    let mut sent = std::time::Instant::now();
    let mut ticks = tokio::time::interval(Duration::from_secs(2));
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut pong = std::time::Instant::now();
    let mut recent = std::collections::HashMap::new();
    loop {
        let mut outgoing = vec![];
        tokio::select! {
            _=term.recv()=>{
                let _=timeout(Duration::from_secs(1),socket.send(Packet::new(Frame::Shutdown).message()?)).await;
                std::process::exit(0);
            },
            _=ticks.tick()=>{
                ensure!(pong.elapsed().as_secs()<TIMEOUT,"heartbeat timeout");
                recent.retain(|_,deadline|*deadline>now());
                let vpn=observe().await;
                if vpn==Vpn::Disconnected{active=None;}
                if let Some(cmd)=pending.as_ref(){
                    let success=match cmd.action{
                        Action::Connect=>vpn==Vpn::Connected && cmd.config.is_none(),
                        Action::Disconnect=>vpn==Vpn::Disconnected
                    };
                    if success||now()>=cmd.expires{
                        if success&&cmd.action==Action::Connect{active=Some(cmd.revision);}
                        outgoing.push(Packet::result(cmd.id,if success{Phase::Succeeded}else{Phase::Expired}));
                        pending=None;
                    }
                }
                let report=Report{vpn,installed:installed.as_ref().map(|s|s.revision),active,rejected,pending_login:pending.as_ref().is_some_and(|p|p.config.is_some())};
                if sent.elapsed().as_secs()>=HEARTBEAT||last.as_ref()!=Some(&report){
                    sent=std::time::Instant::now();
                    last=Some(report.clone());
                    // Write status before completion to correlate intentional disconnects.
                    outgoing.insert(0,Packet::new(Frame::Status(report)));
                    timeout(Duration::from_secs(5),socket.send(Message::Ping(Default::default()))).await??;
                }
            }
            accepted=listener.accept()=>{
                let (s,_)=accepted?;
                let config=pending.as_mut().and_then(Pending::take_login);
                let _=timeout(Duration::from_secs(2),handle_login(s,config)).await;
            }
            msg=socket.next()=>{
                let raw=match msg.context("closed")??{
                    Message::Text(t)=>t,
                    Message::Pong(_)=>{pong=std::time::Instant::now();continue}
                    Message::Ping(_)=>continue,
                    _=>bail!("session ended"),
                };
                let p=Packet::parse(&raw)?;
                match p.frame{
                    Frame::Snapshot(s)=>{
                        if installed.as_ref().is_none_or(|old|s.revision>=old.revision){
                            if install(&s).is_ok(){
                                rejected=None;
                                if pending.as_ref().is_some_and(|c|c.config.is_some()&&c.revision!=s.revision){
                                    outgoing.push(Packet::result(pending.take().unwrap().id,Phase::Failed));
                                }
                                installed=Some(s);
                            }else{rejected=Some(s.revision);}
                            last=None;
                        }
                    }
                    Frame::Command{action,expires_at,required_revision,password}=>{
                        if recent.contains_key(&p.id){continue}
                        recent.insert(p.id,expires_at);
                        let mut phase=Phase::Failed;
                        if expires_at<=now(){phase=Phase::Expired;}
                        else if pending.is_none()&&expires_at<=now()+130{
                            match action{
                                Action::Disconnect=>{
                                    if rpc("Disconnect").await.is_ok_and(|v|v=="Ok"||decode(&v)==Vpn::Disconnected){
                                        pending=Some(Pending{id:p.id,action,expires:expires_at,revision:required_revision,config:None});
                                        phase=Phase::Accepted;
                                    }
                                }
                                Action::Connect=>{
                                    if let Some(snapshot)=&installed
                                        && snapshot.revision==required_revision && rejected.is_none()
                                        && observe().await==Vpn::Disconnected
                                        && let Ok(cfg)=profile(&snapshot.settings){
                                        let mut cfg=Zeroizing::new(cfg);
                                        if let Some(pass)=password{
                                            let pass=Zeroizing::new(pass);
                                            cfg.push_str("password=");STANDARD.encode_string(pass.as_bytes(),&mut cfg);cfg.push('\n');
                                        }
                                        pending=Some(Pending{id:p.id,action,expires:expires_at,revision:required_revision,config:Some(cfg)});
                                        phase=Phase::Accepted;
                                    }
                                }
                            }
                        }
                        outgoing.push(Packet::result(p.id,phase));last=None;
                    }
                    _=>bail!("unexpected packet"),
                }
            }
        }
        for packet in outgoing {
            timeout(Duration::from_secs(5), socket.send(packet.message()?)).await??;
        }
    }
}

pub async fn run() -> Result<()> {
    let lock = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("agent.lock")?;
    lock.try_lock().context("agent already running")?;
    if Path::new("login.sock").exists() {
        fs::remove_file("login.sock")?;
    }
    let listener = UnixListener::bind("login.sock")?;
    let mut wait = 1;
    loop {
        let start = std::time::Instant::now();
        if session(&listener).await.is_err() {
            eprintln!("Management session lost; retrying");
        }
        if start.elapsed().as_secs() > TIMEOUT {
            wait = 1;
        }
        sleep(Duration::from_secs(wait) + Duration::from_millis(crypto::random()[0] as u64)).await;
        wait = (wait * 2).min(60);
    }
}
#[test]
fn statuses() {
    for (reply, vpn) in [
        (serde_json::json!({"Mfa":{}}), Vpn::AwaitingMfa),
        (serde_json::json!({"Connected":{}}), Vpn::Connected),
        (serde_json::json!("Disconnected"), Vpn::Disconnected),
    ] {
        assert_eq!(decode(&serde_json::json!({"ConnectionStatus":reply})), vpn);
    }
    assert_eq!(decode(&Value::Null), Vpn::Unknown);
}
