use crate::{atomic, crypto, wire::*};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use std::{fs, io, net::Ipv4Addr, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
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
}

// Never log or forward output from the VPN client. Only bounded, known
// diagnostics are mapped to user-facing errors.
fn classify(stderr: &[u8]) -> Failure {
    let text = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    if text.contains("no attached tty") || text.contains("no tty") {
        Failure::Interactive
    } else if text.contains("certificate verify failed")
        || text.contains("invalid peer certificate")
        || text.contains("unknownissuer")
    {
        Failure::Certificate
    } else if [
        "connection refused",
        "connection timed out",
        "failed to lookup",
        "dns error",
    ]
    .iter()
    .any(|e| text.contains(e))
    {
        Failure::Gateway
    } else {
        Failure::ClientExited
    }
}

fn snxctl() -> std::path::PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        let sibling = exe.with_file_name("snxctl");
        if sibling.is_file() {
            return sibling;
        }
    }
    for path in [
        "/usr/local/bin/snxctl",
        "/opt/homebrew/bin/snxctl",
        "/usr/bin/snxctl",
    ] {
        if Path::new(path).is_file() {
            return path.into();
        }
    }
    "snxctl".into()
}

type ClientTask = std::pin::Pin<Box<dyn Future<Output = Result<(), Failure>> + Send>>;

/// Feed the profile through an anonymous pipe. Nothing is placed on the
/// command line, in the environment or in a worker-side credential file.
async fn start_client(
    binary: std::path::PathBuf,
    mut config: Zeroizing<String>,
    password: Zeroizing<String>,
) -> Result<(), Failure> {
    use std::process::Stdio;
    config.push_str("password=");
    STANDARD.encode_string(password.as_bytes(), &mut config);
    config.push('\n');
    drop(password);
    let mut child = Command::new(binary)
        .args(["--config-file", "/dev/stdin", "connect"])
        .env("LC_ALL", "C")
        .env("LANG", "en_US.UTF-8")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| Failure::ClientUnavailable)?;
    let mut input = child.stdin.take().ok_or(Failure::ClientUnavailable)?;
    let mut errors = child.stderr.take().ok_or(Failure::ClientUnavailable)?;
    let send = async move {
        let result = input.write_all(config.as_bytes()).await;
        drop(input);
        result
    };
    let drain = async move {
        let mut sample = Zeroizing::new(Vec::new());
        (&mut errors).take(8192).read_to_end(&mut sample).await?;
        tokio::io::copy(&mut errors, &mut tokio::io::sink()).await?;
        Ok::<_, io::Error>(sample)
    };
    let (sent, output, status) = tokio::join!(send, drain, child.wait());
    let errors = output.map_err(|_| Failure::ClientExited)?;
    if sent.is_err() || !status.is_ok_and(|s| s.success()) {
        return Err(classify(&errors));
    }
    Ok(())
}

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn handshake() -> Result<Socket> {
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
                headless: true,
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
    Ok(socket)
}

async fn session(term: &mut tokio::signal::unix::Signal) -> Result<()> {
    let mut socket = tokio::select! {
        _=term.recv()=>return Ok(()),
        result=handshake()=>result?,
    };
    eprintln!("Management session established");
    let mut installed: Option<Snapshot> = fs::read("installed.json")
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let mut active = None;
    let mut rejected = None;
    let mut pending: Option<Pending> = None;
    let mut client: Option<ClientTask> = None;
    let mut exited_at: Option<std::time::Instant> = None;
    let mut last = None;
    let mut sent = std::time::Instant::now();
    let mut ticks = tokio::time::interval(Duration::from_secs(2));
    let mut pong = std::time::Instant::now();
    let mut recent = std::collections::HashMap::new();
    loop {
        let mut outgoing = vec![];
        tokio::select! {
            _=term.recv()=>{
                let _=timeout(Duration::from_secs(1),socket.send(Packet::new(Frame::Shutdown).message()?)).await;
                return Ok(());
            },
            _=ticks.tick()=>{
                ensure!(pong.elapsed().as_secs()<TIMEOUT,"heartbeat timeout");
                recent.retain(|_,deadline|*deadline>now());
                let vpn=observe().await;
                if vpn==Vpn::Disconnected{active=None;}
                if let Some(cmd)=pending.as_ref(){
                    let success=match cmd.action{
                        Action::Connect=>vpn==Vpn::Connected && client.is_none(),
                        Action::Disconnect=>vpn==Vpn::Disconnected
                    };
                    let ended_without_tunnel=exited_at.is_some_and(|t|t.elapsed().as_secs()>=4)
                        && vpn==Vpn::Disconnected;
                    if success || ended_without_tunnel || now()>=cmd.expires {
                        let result=if success{
                            if cmd.action==Action::Connect{active=Some(cmd.revision);}
                            Packet::result(cmd.id,Phase::Succeeded)
                        }else if ended_without_tunnel{
                            Packet::failed(cmd.id,Failure::ClientExited)
                        }else{
                            Packet::result(cmd.id,Phase::Expired)
                        };
                        outgoing.push(result);
                        client=None;
                        pending=None;
                        exited_at=None;
                    }
                }
                let vpn=if client.is_some() && vpn==Vpn::Disconnected {Vpn::Connecting} else {vpn};
                let report=Report{vpn,installed:installed.as_ref().map(|s|s.revision),active,rejected};
                if sent.elapsed().as_secs()>=HEARTBEAT||last.as_ref()!=Some(&report){
                    sent=std::time::Instant::now();
                    last=Some(report.clone());
                    // Write status before completion to correlate intentional disconnects.
                    outgoing.insert(0,Packet::new(Frame::Status(report)));
                    timeout(Duration::from_secs(5),socket.send(Message::Ping(Default::default()))).await??;
                }
            }
            outcome=async{client.as_mut().unwrap().await}, if client.is_some()=>{
                client=None;
                match outcome {
                    Ok(()) => exited_at=Some(std::time::Instant::now()),
                    Err(failure) => if let Some(cmd)=pending.take(){
                        outgoing.push(Packet::failed(cmd.id,failure));
                    }
                }
                // A zero exit code alone is not proof of a tunnel.
                // Ask the daemon for the actual state before reporting success.
                ticks.reset_immediately();
                last=None;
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
                                        pending=Some(Pending{id:p.id,action,expires:expires_at,revision:required_revision});
                                        phase=Phase::Accepted;
                                    }
                                }
                                Action::Connect=>{
                                    if let Some(snapshot)=&installed
                                        && snapshot.revision==required_revision && rejected.is_none()
                                        && observe().await==Vpn::Disconnected
                                        && let Some(pass)=password.filter(|p|!p.is_empty()){
                                        let pass=Zeroizing::new(pass);
                                        match profile(&snapshot.settings){
                                            Ok(cfg)=>{
                                                client=Some(Box::pin(start_client(snxctl(),Zeroizing::new(cfg),pass)));
                                                pending=Some(Pending{id:p.id,action,expires:expires_at,revision:required_revision});
                                                phase=Phase::Accepted;
                                            }
                                            Err(_)=>outgoing.push(Packet::failed(p.id,Failure::Profile)),
                                        }
                                    }
                                }
                            }
                        }
                        if outgoing.is_empty(){outgoing.push(Packet::result(p.id,phase));}
                        last=None;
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

    // A restart can overlap a management reconnect. Keep the same signal
    // receiver for the handshake, established session and retry delay.
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut wait = 1;
    loop {
        let start = std::time::Instant::now();
        if session(&mut term).await.is_ok() {
            return Ok(());
        }
        eprintln!("Management session lost; retrying");
        if start.elapsed().as_secs() > TIMEOUT {
            wait = 1;
        }
        let delay = Duration::from_secs(wait) + Duration::from_millis(crypto::random()[0] as u64);
        tokio::select! {
            _=term.recv()=>return Ok(()),
            _=sleep(delay)=>{},
        }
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

#[tokio::test]
async fn noninteractive_connect_uses_stdin_and_classifies_mfa() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(id());
    fs::create_dir(&dir).unwrap();
    let client = dir.join("snxctl");
    fs::write(
        &client,
        r#"#!/bin/sh
set -eu
test "$#" = 3
test "$1" = --config-file
test "$2" = /dev/stdin
test "$3" = connect
test ! -t 0
test "$(cat "$2")" = "server-name=vpn.invalid
password=dGVzdA=="
echo 'No attached TTY to get user input' >&2
exit 1
"#,
    )
    .unwrap();
    fs::set_permissions(&client, fs::Permissions::from_mode(0o700)).unwrap();
    let result = start_client(
        client.clone(),
        Zeroizing::new("server-name=vpn.invalid\n".into()),
        Zeroizing::new("test".into()),
    )
    .await;
    fs::remove_file(client).unwrap();
    fs::remove_dir(dir).unwrap();
    assert_eq!(result, Err(Failure::Interactive));
}
