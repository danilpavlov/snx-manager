use crate::{db::Answer, master::Shared, wire::now};
use anyhow::{Context, Result, ensure};
use reqwest::Client;
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::time::sleep;

pub struct Telegram {
    owner: i64,
    url: String,
    http: Client,
}
fn authorized(u: &Value, owner: i64) -> Option<(&str, Option<&str>)> {
    let cb = u.get("callback_query");
    let source = cb.unwrap_or(&u["message"]);
    let msg = if cb.is_some() {
        &source["message"]
    } else {
        source
    };
    if source["from"]["id"] != owner
        || msg["chat"]["id"] != owner
        || msg["chat"]["type"] != "private"
    {
        return None;
    }
    if let Some(q) = cb {
        Some((q["data"].as_str()?, Some(q["id"].as_str()?)))
    } else if msg["date"].as_i64()? >= now() - 90 {
        Some((msg["text"].as_str()?, None))
    } else {
        None
    }
}
impl Telegram {
    pub fn new(owner: i64, token: &str) -> Result<Self> {
        ensure!(
            token.contains(':')
                && token
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b":_-".contains(&c)),
            "invalid token format"
        );
        Ok(Self {
            owner,
            url: format!("https://api.telegram.org/bot{token}"),
            http: Client::builder()
                .timeout(Duration::from_secs(35))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
        })
    }
    async fn call(&self, method: &str, data: Value) -> Result<Value> {
        let r = self
            .http
            .post(format!("{}/{method}", self.url))
            .json(&data)
            .send()
            .await
            .map_err(|e| {
                let reason = if e.is_timeout() {
                    "timed out"
                } else if e.is_connect() {
                    "connection failed"
                } else {
                    "transport interrupted"
                };
                anyhow::anyhow!("Telegram {method} {reason}")
            })?;
        ensure!(
            r.status().is_success(),
            "Telegram {} returned {}",
            method,
            r.status()
        );
        let v: Value = r
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("Telegram invalid response"))?;
        ensure!(v["ok"] == true, "Telegram operation failed");
        Ok(v["result"].clone())
    }
    async fn send(&self, a: Answer) -> Result<()> {
        let mut body = json!({"chat_id":self.owner,"text":a.text,"protect_content":true});
        if !a.buttons.is_empty() {
            let buttons = a
                .buttons
                .into_iter()
                .map(|(label, data)| json!([{"text":label,"callback_data":data}]))
                .collect::<Vec<_>>();
            body["reply_markup"] = json!({"inline_keyboard":buttons});
        }
        self.call("sendMessage", body).await?;
        Ok(())
    }
    pub async fn poll(&self, app: Shared) -> Result<()> {
        let mut offset = 0;
        let mut ready = false;
        loop {
            // Some networks close idle HTTPS requests after 20 seconds.
            let request =
                json!({"offset":offset,"timeout":8,"allowed_updates":["message","callback_query"]});
            let updates = match self.call("getUpdates", request).await {
                Ok(v) => {
                    if !ready {
                        eprintln!("Telegram polling established");
                        ready = true;
                    }
                    v
                }
                Err(e) => {
                    ready = false;
                    eprintln!("{e}");
                    sleep(Duration::from_secs(5)).await;
                    continue;
                }
            };
            for u in updates.as_array().context("invalid update list")? {
                let Some(uid) = u["update_id"].as_i64() else {
                    continue;
                };
                offset = uid + 1;
                let Some((text, cb)) = authorized(u, self.owner) else {
                    continue;
                };
                if let Some(c) = cb {
                    let _ = self
                        .call("answerCallbackQuery", json!({"callback_query_id":c}))
                        .await;
                }
                let reply = {
                    let mut db = app.lock().unwrap();
                    if db.db.execute(
                        "INSERT OR IGNORE INTO bot_updates VALUES(?1,?2)",
                        params![uid, now()],
                    )? == 0
                    {
                        continue;
                    }
                    // A first owner message makes a previously unavailable chat reachable.
                    db.db.execute("UPDATE notifications SET retry_at=?1 WHERE sent_at IS NULL AND retry_at>?1",[now()])?;
                    let result = db.command(text, Some(uid));
                    db.prune_revoked()?;
                    result.unwrap_or_else(|e| Answer::text(format!("Request failed: {e}")))
                };
                if let Err(e) = self.send(reply).await {
                    eprintln!("{e}");
                }
            }
        }
    }
    pub async fn notify(&self, app: Shared) -> Result<()> {
        loop {
            sleep(Duration::from_millis(500)).await;
            let item:Option<(i64,String,i64,i64)>=app.lock().unwrap().db.query_row("SELECT event_id,worker_id || ' · ' || kind,retry_at,attempts FROM notifications JOIN events ON id=event_id WHERE sent_at IS NULL ORDER BY event_id LIMIT 1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
            let Some((id, message, due, attempts)) = item else {
                continue;
            };
            if due > now() {
                continue;
            }
            match self.send(Answer::text(message)).await {
                Ok(()) => {
                    app.lock().unwrap().db.execute(
                        "UPDATE notifications SET sent_at=?1 WHERE event_id=?2",
                        params![now(), id],
                    )?;
                }
                Err(e) => {
                    eprintln!("notification {id}: {e}");
                    app.lock().unwrap().db.execute("UPDATE notifications SET attempts=attempts+1,retry_at=?1 WHERE event_id=?2",params![now()+(1i64<<attempts.min(8)),id])?;
                }
            }
        }
    }
}
#[test]
fn check_owner_and_chat() {
    let owner = 8_500_000_000;
    let mut m = json!({"message":{"chat":{"type":"private","id":owner},"from":{"id":owner},"text":"/status","date":now()}});
    assert!(authorized(&m, owner).is_some());
    m["message"]["chat"]["type"] = json!("group");
    assert!(authorized(&m, owner).is_none());
    m["message"]["chat"]["type"] = json!("private");
    let mut cb = json!({"callback_query":{"from":{"id":1},"message":m["message"],"id":"a","data":"connect pi"}});
    assert!(authorized(&cb, owner).is_none());
    cb["callback_query"]["from"]["id"] = json!(owner);
    assert!(authorized(&cb, owner).is_some());
}

#[tokio::test]
async fn fake_api_delivers_and_acknowledges() {
    use crate::db::Store;
    use axum::{Json, Router, routing::post};
    use std::sync::{Arc, Mutex};
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut tg = Telegram::new(88, "123:dummy").unwrap();
    tg.url = format!("http://{}", listener.local_addr().unwrap());
    let app=Router::new().route("/getUpdates",post(|Json(body):Json<Value>|async move{
        if body["offset"]!=0{sleep(Duration::from_secs(5)).await;}
        Json(json!({"ok":true,"result":[{"update_id":5,"message":{"chat":{"type":"private","id":88},"from":{"id":88},"date":now(),"text":"/status"}}]}))
    })).route("/sendMessage",post(move|Json(m):Json<Value>|{let tx=tx.clone();async move{
        tx.send(m).await.unwrap();
        Json(json!({"ok":true,"result":{}}))
    }}));
    let api = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let store = Store::new(rusqlite::Connection::open_in_memory().unwrap()).unwrap();
    let token = store.add("pi").unwrap();
    store.enroll(&token, b"fp").unwrap();
    store
        .db
        .execute("UPDATE notifications SET retry_at=?1", [now() + 240])
        .unwrap();
    let db = Arc::new(Mutex::new(store));
    tokio::select! {
        _=tg.poll(db.clone())=>panic!(),
        _=tg.notify(db.clone())=>panic!(),
        _=async{
            let mut messages=vec![];
            for _ in 0..2{
                let m=rx.recv().await.unwrap();assert_eq!(m["chat_id"],88);messages.push(m["text"].as_str().unwrap().to_string());
            }
            assert!(messages.iter().any(|m|m.contains("SNX Manager")));
            assert!(messages.iter().any(|m|m.contains("enrolled")));
            sleep(Duration::from_millis(100)).await;
        }=>{},
        _=sleep(Duration::from_secs(4))=>panic!("Telegram mock timed out"),
    }
    let n: i64 = db
        .lock()
        .unwrap()
        .db
        .query_row(
            "SELECT count(*) FROM notifications WHERE sent_at IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 0);
    api.abort();
}
