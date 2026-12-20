use crate::{
    bot, crypto,
    db::{Session, Store},
    wire::*,
};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    routing::post,
};
use axum_server::tls_rustls::RustlsConfig;
use futures_util::{SinkExt, StreamExt};
use rusqlite::Connection;
use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixListener},
    sync::{Semaphore, mpsc},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        Message,
        handshake::server::{Request, Response},
        protocol::WebSocketConfig,
    },
};

pub type Shared = Arc<Mutex<Store>>;
#[derive(Clone)]
struct Issuer {
    app: Shared,
    slots: Arc<Semaphore>,
}
async fn enroll(
    State(issuer): State<Issuer>,
    headers: HeaderMap,
    Json(req): Json<Enrollment>,
) -> Result<Json<Identity>, StatusCode> {
    let _slot = issuer
        .slots
        .try_acquire()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let t = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?
        .to_string();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let worker = issuer.app.lock().unwrap().pending(&t)?;
        let pem = crypto::sign(req.csr.as_bytes(), &worker, "agent.ext")?;
        let fp = crypto::hash(crypto::cert(&pem)?.as_ref());
        issuer.app.lock().unwrap().enroll(&t, &fp)?;
        Ok(Json(Identity {
            worker,
            cert: String::from_utf8(pem)?,
        }))
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    .map_err(|_| StatusCode::FORBIDDEN)
}
async fn peer(app: Shared, stream: TcpStream, acceptor: TlsAcceptor) -> Result<()> {
    let (mut socket, w, g, mut rx) = timeout(Duration::from_secs(10), async {
        let tls = acceptor.accept(stream).await?;
        let peer = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .context("no identity")?;
        let fingerprint = crypto::hash(peer.as_ref());
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX))
            .max_frame_size(Some(MAX));
        #[allow(clippy::result_large_err)]
        let check = |req: &Request, res: Response| {
            if req.uri().path() == "/v1/agent" {
                Ok(res)
            } else {
                Err(axum::http::Response::builder()
                    .status(404)
                    .body(None)
                    .unwrap())
            }
        };
        let mut ws = accept_hdr_async_with_config(tls, check, Some(config)).await?;
        let hello = ws.next().await.context("missing hello")??;
        let Frame::Hello { os, headless, .. } = Packet::parse(hello.to_text()?)?.frame else {
            anyhow::bail!("missing hello")
        };
        let (tx, rx) = mpsc::channel(16);
        let g = id();
        let s = Session {
            generation: g.clone(),
            headless,
            tx,
            last: Instant::now(),
        };
        ws.send(
            Packet::new(Frame::Welcome {
                heartbeat_seconds: HEARTBEAT,
                timeout_seconds: TIMEOUT,
            })
            .message()?,
        )
        .await?;
        let w = app.lock().unwrap().connect_session(&fingerprint, &os, s)?;
        Ok::<_, anyhow::Error>((ws, w, g, rx))
    })
    .await??;
    let result = async {
        loop {
            tokio::select! {
                outgoing=rx.recv()=>{
                    let Some(p)=outgoing else{break};
                    ensure!(app.lock().unwrap().current(&w,&g),"obsolete session");
                    timeout(Duration::from_secs(5),socket.send(p.message()?)).await??;
                },
                incoming=timeout(Duration::from_secs(TIMEOUT),socket.next())=>{
                    match incoming?.context("closed")??{
                        Message::Text(t)=>app.lock().unwrap().receive(&w,&g,Packet::parse(&t)?)?,
                        Message::Close(_)=>break,
                        Message::Ping(_)|Message::Pong(_)=>{},
                        _=>anyhow::bail!("unexpected frame"),
                    }
                }
            }
        }
        Ok(())
    }
    .await;
    app.lock().unwrap().leave(&w, &g);
    result
}

async fn admin(app: Shared, listener: UnixListener) -> Result<()> {
    loop {
        let (mut s, _) = listener.accept().await?;
        let a = app.clone();
        tokio::spawn(async move {
            let mut buf = vec![];
            let read = timeout(
                Duration::from_secs(10),
                (&mut s).take(MAX as u64).read_to_end(&mut buf),
            )
            .await;
            if !matches!(read, Ok(Ok(_))) {
                return;
            }
            let Ok(c) = serde_json::from_slice::<Control>(&buf) else {
                return;
            };
            let reply = {
                let mut db = a.lock().unwrap();
                let result = db.control(c);
                let _ = db.prune_revoked();
                result.unwrap_or_else(|e| format!("Error: {e}"))
            };
            let _ = s.write_all(reply.as_bytes()).await;
        });
    }
}
pub async fn run(owner: i64, bind: String, listen: String, token_file: PathBuf) -> Result<()> {
    ensure!(owner > 0, "invalid Telegram owner");
    let token = fs::read_to_string(token_file)?;
    let telegram = if token.trim() == "disabled" {
        None
    } else {
        Some(bot::Telegram::new(owner, token.trim())?)
    };
    let lock = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("server.lock")?;
    lock.try_lock().context("server already running")?;
    let app = Arc::new(Mutex::new(Store::new(Connection::open("manager.sqlite")?)?));
    if std::path::Path::new("admin.sock").exists() {
        fs::remove_file("admin.sock")?;
    }
    let ctl = UnixListener::bind("admin.sock")?;
    let cert = RustlsConfig::from_pem_file("server.pem", "server.key").await?;
    let enroll_api = Router::new()
        .route("/v1/enroll", post(enroll))
        .layer(DefaultBodyLimit::max(8192))
        .with_state(Issuer {
            app: app.clone(),
            slots: Arc::new(Semaphore::new(4)),
        });
    let tls = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(crypto::roots()?),
        Arc::new(crypto::provider()),
    )
    .build()?;
    let (chain, key) = crypto::pair("server")?;
    let acceptor = TlsAcceptor::from(Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(crypto::provider()))
            .with_safe_default_protocol_versions()?
            .with_client_cert_verifier(tls)
            .with_single_cert(chain, key)?,
    ));
    let tcp = TcpListener::bind(listen).await?;
    let slots = Arc::new(Semaphore::new(64));
    let workers = async {
        loop {
            let (s, _) = tcp.accept().await?;
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                continue;
            };
            let a = app.clone();
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let _permit = slot;
                let _ = peer(a, s, acc).await;
            });
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    let watchdog = async {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            app.lock().unwrap().tick()?;
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    eprintln!("SNX Manager started");
    tokio::select! {
        r=axum_server::bind_rustls(bind.parse::<std::net::SocketAddr>()?,cert).serve(enroll_api.into_make_service())=>r?,
        r=workers=>r?,
        r=watchdog=>r?,
        r=admin(app.clone(),ctl)=>r?,
        r=async{match &telegram{Some(t)=>t.poll(app.clone()).await,None=>std::future::pending().await}}=>r?,
        r=async{match &telegram{Some(t)=>t.notify(app.clone()).await,None=>std::future::pending().await}}=>r?,
    }
    Ok(())
}
