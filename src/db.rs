use crate::{crypto, wire::*};
use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use std::{collections::HashMap, fs, time::Instant};
use tokio::sync::mpsc;

pub struct Session {
    pub headless: bool,
    pub generation: String,
    pub tx: mpsc::Sender<Packet>,
    pub last: Instant,
}
pub struct Store {
    vault_key: std::path::PathBuf,
    pub db: Connection,
    pub sessions: HashMap<String, Session>,
    pub seen: HashMap<String, Instant>,
}
#[derive(Default)]
pub struct Answer {
    pub text: String,
    pub buttons: Vec<(String, String)>,
}
impl Answer {
    pub fn text(s: impl Into<String>) -> Self {
        Self {
            text: s.into(),
            buttons: vec![],
        }
    }
}
fn names(db: &Connection) -> Result<Vec<String>> {
    Ok(db
        .prepare("SELECT name FROM workers WHERE revoked_at IS NULL ORDER BY name")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}
fn event(db: &Connection, worker: &str, kind: &str, alert: bool) -> Result<()> {
    db.execute(
        "INSERT INTO events(worker_id,kind,occurred_at) VALUES(?1,?2,?3)",
        params![worker, kind, now()],
    )?;
    if alert {
        db.execute(
            "INSERT INTO notifications(event_id,retry_at) VALUES(last_insert_rowid(),?1)",
            [now()],
        )?;
    }
    Ok(())
}
fn latest(db: &Connection) -> Result<(i64, Settings)> {
    let (version, json): (i64, String) = db.query_row(
        "SELECT revision,defaults_json FROM profiles ORDER BY revision DESC LIMIT 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok((version, serde_json::from_str(&json)?))
}
fn desired(db: &Connection, w: &str) -> Result<Snapshot> {
    let (revision,json):(i64,String)=db.query_row("SELECT revision, settings_json FROM snapshots JOIN workers ON worker_id=id AND revision=desired_revision WHERE id=?1",[w],|r|Ok((r.get(0)?,r.get(1)?)))?;
    Ok(Snapshot {
        revision,
        settings: serde_json::from_str(&json)?,
    })
}
fn save(db: &Connection, w: &str, revision: i64, s: &Settings) -> Result<()> {
    db.execute(
        "INSERT INTO snapshots VALUES(?1,?2,?3)",
        params![w, revision, serde_json::to_string(s)?],
    )?;
    db.execute(
        "UPDATE workers SET desired_revision=?1,config_error=NULL WHERE id=?2",
        params![revision, w],
    )?;
    Ok(())
}
fn edit(db: &Connection, target: &str, key: &str, value: &str) -> Result<Vec<String>> {
    let mut defaults = latest(db)?.1;
    let all = target == "all";
    if all {
        defaults.set(key, value)?;
        defaults.validate("linux")?;
    } else {
        ensure!(names(db)?.contains(&target.to_string()), "Unknown worker");
    }
    db.execute(
        "INSERT INTO profiles(defaults_json,created_at) VALUES(?1,?2)",
        params![serde_json::to_string(&defaults)?, now()],
    )?;
    let rev = db.last_insert_rowid();
    let mut changed = vec![];
    for w in names(db)? {
        if !all && target != w {
            continue;
        }
        let (json, platform): (String, Option<String>) = db.query_row(
            "SELECT overrides,platform FROM workers WHERE id=?1",
            [&w],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let mut overrides: HashMap<String, String> = serde_json::from_str(&json)?;
        if !all {
            let mut probe = defaults.clone();
            probe.set(key, value)?;
            if value == "inherit" {
                overrides.remove(key);
            } else {
                overrides.insert(key.into(), value.into());
            }
            db.execute(
                "UPDATE workers SET overrides=?1 WHERE id=?2",
                params![serde_json::to_string(&overrides)?, w],
            )?;
        }
        let mut effective = defaults.clone();
        for (k, v) in overrides {
            effective.set(&k, &v)?;
        }
        effective
            .validate(platform.as_deref().unwrap_or("linux"))
            .with_context(|| format!("Invalid setting for {w}"))?;
        if desired(db, &w)?.settings != effective {
            save(db, &w, rev, &effective)?;
            event(db, &w, "configuration updated", false)?;
            changed.push(w);
        }
    }
    Ok(changed)
}
impl Store {
    pub fn new(db: Connection) -> Result<Self> {
        db.execute_batch(
            "PRAGMA foreign_keys=ON;PRAGMA journal_mode=WAL;PRAGMA busy_timeout=3000;",
        )?;
        let ver: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        ensure!(ver <= 1, "newer database");
        if ver == 0 {
            let tx = db.unchecked_transaction()?;
            tx.execute_batch(include_str!("../docs/schema.sql"))?;
            tx.execute(
                "INSERT INTO profiles(defaults_json,created_at) VALUES(?1,?2)",
                params![serde_json::to_string(&Settings::default())?, now()],
            )?;
            tx.commit()?;
        }
        db.execute(
            "UPDATE commands SET phase='unknown' WHERE phase IN ('pending','accepted')",
            [],
        )?;
        // Old queued instructions for expired local logins must never be delivered.
        db.execute(
            "DELETE FROM notifications WHERE sent_at IS NULL AND event_id IN
                    (SELECT id FROM events WHERE kind LIKE 'Run snx-manager %')",
            [],
        )?;
        let mut seen = HashMap::new();
        for w in db
            .prepare("SELECT id FROM workers WHERE reachability='online' AND revoked_at IS NULL")?
            .query_map([], |r| r.get::<_, String>(0))?
        {
            seen.insert(w?, Instant::now());
        }
        Ok(Self {
            vault_key: std::env::var_os("SNX_VAULT_KEY_FILE")
                .map(Into::into)
                .unwrap_or_else(|| "vault.key".into()),
            db,
            sessions: HashMap::new(),
            seen,
        })
    }
    pub fn add(&self, w: &str) -> Result<String> {
        ensure!(alias(w) && w != "all", "Invalid name");
        let tx = self.db.unchecked_transaction()?;
        let fresh = tx.execute("INSERT OR IGNORE INTO workers(id,name) VALUES(?1,?1)", [w])?;
        if fresh == 1 {
            let (rev, s) = latest(&tx)?;
            save(&tx, w, rev, &s)?;
        } else {
            ensure!(tx.execute("DELETE FROM enrollment WHERE worker_id=?1 AND consumed_at IS NULL AND expires_at<=?2 AND EXISTS(SELECT 1 FROM workers WHERE id=?1 AND revoked_at IS NULL)",params![w,now()])?==1,"Name already used");
        }
        let token = crypto::token();
        tx.execute(
            "INSERT INTO enrollment(digest,worker_id,expires_at) VALUES(?1,?2,?3)",
            params![crypto::hash(token.as_bytes()), w, now() + 600],
        )?;
        tx.commit()?;
        Ok(token)
    }
    pub fn pending(&self, t: &str) -> Result<String> {
        Ok(self.db.query_row("SELECT worker_id FROM enrollment JOIN workers ON id=worker_id WHERE digest=?1 AND consumed_at IS NULL AND expires_at>?2 AND revoked_at IS NULL",params![crypto::hash(t.as_bytes()),now()],|r|r.get(0))?)
    }
    pub fn enroll(&self, t: &str, fp: &[u8]) -> Result<String> {
        let tx = self.db.unchecked_transaction()?;
        let w = self.pending(t)?;
        ensure!(
            tx.execute(
                "UPDATE enrollment SET consumed_at=?1 WHERE worker_id=?2 AND consumed_at IS NULL",
                params![now(), w]
            )? == 1,
            "used token"
        );
        tx.execute(
            "UPDATE workers SET cert_fingerprint=?1 WHERE id=?2",
            params![fp, w],
        )?;
        event(&tx, &w, "enrolled", true)?;
        tx.commit()?;
        Ok(w)
    }
    pub fn connect_session(&mut self, fp: &[u8], os: &str, session: Session) -> Result<String> {
        ensure!(matches!(os, "linux" | "macos"), "invalid platform");
        let w: String = self.db.query_row(
            "SELECT id FROM workers WHERE cert_fingerprint=?1 AND revoked_at IS NULL",
            [fp],
            |r| r.get(0),
        )?;
        self.db
            .execute("UPDATE workers SET platform=?1 WHERE id=?2", params![os, w])?;
        self.sessions.insert(w.clone(), session);
        self.push(&w)?;
        Ok(w)
    }
    fn push(&self, w: &str) -> Result<()> {
        if let Some(s) = self.sessions.get(w) {
            s.tx.try_send(Packet::new(Frame::Snapshot(desired(&self.db, w)?)))
                .map_err(|_| anyhow::anyhow!("worker busy"))?;
        }
        Ok(())
    }
    pub fn leave(&mut self, w: &str, g: &str) {
        if self.current(w, g) {
            self.sessions.remove(w);
        }
    }
    pub fn current(&self, w: &str, g: &str) -> bool {
        self.sessions.get(w).is_some_and(|s| s.generation == g)
    }
    pub fn receive(&mut self, w: &str, g: &str, p: Packet) -> Result<()> {
        ensure!(self.current(w, g), "obsolete session");
        let tx = self.db.unchecked_transaction()?;
        let mut resend = false;
        match p.frame {
            Frame::Status(r) => {
                let (reach,last,daemon,rev,err):(String,String,Option<String>,i64,Option<String>)=tx.query_row("SELECT reachability,last_vpn,daemon,desired_revision,config_error FROM workers WHERE id=?1",[w],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
                let vpn = r.vpn.label();
                let d = if r.vpn == Vpn::Unknown {
                    "unavailable"
                } else {
                    "available"
                };
                let rejected = r.rejected == Some(rev);
                if reach != "online" {
                    event(
                        &tx,
                        w,
                        if reach == "pending" {
                            "online"
                        } else {
                            "reachable again"
                        },
                        true,
                    )?;
                }
                if daemon.as_deref() != Some(d) && (daemon.is_some() || d == "unavailable") {
                    event(&tx, w, &format!("VPN daemon {d}"), true)?;
                }
                if last != vpn && r.vpn != Vpn::Unknown {
                    let manual:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM commands WHERE worker_id=?1 AND action='disconnect' AND phase IN ('pending','accepted') AND expires_at>?2)",params![w,now()],|r|r.get(0))?;
                    let dropped = last == "connected" && r.vpn == Vpn::Disconnected && !manual;
                    event(
                        &tx,
                        w,
                        if dropped { "VPN dropped" } else { vpn },
                        dropped || matches!(r.vpn, Vpn::AwaitingMfa | Vpn::Connected),
                    )?;
                }
                if rejected && err.is_none() {
                    event(&tx, w, "configuration rejected", true)?;
                }
                let reconnect =
                    r.vpn == Vpn::Connected && r.installed == Some(rev) && r.active != Some(rev);
                let error = if rejected {
                    Some("rejected")
                } else if reconnect {
                    Some("reconnect required")
                } else {
                    None
                };
                if reconnect && err.as_deref() != error {
                    event(&tx, w, "reconnect required", true)?;
                }
                tx.execute("UPDATE workers SET reachability='online',last_seen=?1,last_vpn=?2,daemon=?3,installed_revision=?4,active_revision=?5,config_error=?6 WHERE id=?7",params![now(),vpn,d,r.installed,r.active,error,w])?;
                resend = r.installed != Some(rev) && !rejected;
                self.seen.insert(w.to_string(), Instant::now());
                self.sessions.get_mut(w).unwrap().last = Instant::now();
            }
            Frame::Result { phase, reason } => {
                let cid = p.reply_to.context("missing reply")?.to_string();
                let description = reason
                    .filter(|_| phase == Phase::Failed)
                    .map(Failure::description);
                let action: Option<String> = tx
                    .query_row(
                        "UPDATE commands SET phase=?1, reason=?4 WHERE id=?2 AND worker_id=?3
                     AND phase IN ('pending','accepted') AND phase!=?1 RETURNING action",
                        params![phase.label(), cid, w, description],
                        |r| r.get(0),
                    )
                    .optional()?;
                if let Some(a) = action {
                    let mut message = format!("{a} {}", phase.label());
                    if let Some(detail) = description {
                        message.push_str(" · ");
                        message.push_str(detail);
                    }
                    event(&tx, w, &message, true)?;
                }
            }
            Frame::Shutdown => {
                tx.execute(
                    "UPDATE workers SET reachability='shutdown' WHERE id=?1",
                    [w],
                )?;
                event(&tx, w, "agent shutdown reported", true)?;
                self.seen.remove(w);
                self.sessions.remove(w);
            }
            _ => bail!("unexpected packet"),
        }
        tx.commit()?;
        if resend {
            self.push(w)?;
        }
        Ok(())
    }
    pub fn tick(&mut self) -> Result<()> {
        let tx = self.db.unchecked_transaction()?;
        let expired = self
            .seen
            .iter()
            .filter(|(_, t)| t.elapsed().as_secs() >= TIMEOUT)
            .map(|(w, _)| w.clone())
            .collect::<Vec<_>>();
        for w in expired {
            tx.execute(
                "UPDATE workers SET reachability='unreachable' WHERE id=?1",
                [&w],
            )?;
            event(&tx, &w, "unreachable", true)?;
            self.sessions.remove(&w);
            self.seen.remove(&w);
        }
        let mut stmt=tx.prepare("UPDATE commands SET phase='expired' WHERE phase IN ('pending','accepted') AND expires_at<=?1 RETURNING worker_id")?;
        for w in stmt.query_map([now()], |r| r.get::<_, String>(0))? {
            event(&tx, &w?, "command expired", true)?;
        }
        drop(stmt);
        tx.execute("DELETE FROM confirmations WHERE expires_at<=?1", [now()])?;
        tx.commit()?;
        Ok(())
    }
    fn status(&self) -> Result<Answer> {
        let mut a = Answer::text("SNX Manager");
        let provisioned: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM vault WHERE account='shared')",
            [],
            |r| r.get(0),
        )?;
        if !provisioned {
            a.text
                .push_str("\nShared VPN password missing on the master.");
        }
        let mut stmt=self.db.prepare("SELECT name,reachability,last_vpn,last_seen,desired_revision,installed_revision,active_revision,config_error,approved FROM workers WHERE revoked_at IS NULL ORDER BY name")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let w: String = r.get(0)?;
            let reach: String = r.get(1)?;
            let online = reach == "online" && self.sessions.contains_key(&w);
            let vpn: String = if online { r.get(2)? } else { "unknown".into() };
            let seen = r
                .get::<_, Option<i64>>(3)?
                .map(|t| format!("{}s ago", now() - t))
                .unwrap_or_else(|| "never".into());
            let rev = |i: usize| {
                r.get::<_, Option<i64>>(i)
                    .unwrap_or_default()
                    .map(|n| n.to_string())
                    .unwrap_or("-".into())
            };
            let err = r.get::<_, Option<String>>(7)?.unwrap_or_default();
            let approved = if r.get::<_, bool>(8)? {
                ""
            } else {
                " · vault locked"
            };
            let state = if reach == "online" && !online {
                "checking"
            } else {
                &reach
            };
            a.text += &format!(
                "\n{w} · {state} · VPN {vpn}{approved}\nLast seen {seen} · desired/installed/active {}/{}/{} {err}",
                rev(4),
                rev(5),
                rev(6)
            );
            if online {
                let cmd = if vpn == "connected" {
                    "disconnect"
                } else {
                    "connect"
                };
                a.buttons.push((format!("{cmd} {w}"), format!("{cmd} {w}")));
            }
        }
        a.buttons.push(("Refresh".into(), "status".into()));
        a.buttons.push(("History".into(), "history".into()));
        Ok(a)
    }
    fn dispatch(&self, w: &str, action: Action, update: i64) -> Result<Answer> {
        let s = self.sessions.get(w).context("Worker offline")?;
        ensure!(s.last.elapsed().as_secs() < TIMEOUT, "Stale worker");
        let (rev,installed,vpn,approved):(i64,Option<i64>,String,bool)=self.db.query_row("SELECT desired_revision,installed_revision,last_vpn,approved FROM workers WHERE id=?1 AND reachability='online' AND revoked_at IS NULL",[w],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).context("Worker not ready")?;
        let mut password = None;
        if action == Action::Connect {
            ensure!(
                s.headless,
                "This worker needs an agent update for remote connections"
            );
            ensure!(
                Some(rev) == installed && vpn == "disconnected",
                "Worker must be disconnected and synchronized"
            );
            let secret: Option<Vec<u8>> = self
                .db
                .query_row(
                    "SELECT sealed_value FROM vault WHERE account='shared'",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            let b = secret.context(
                "Set the shared VPN password once on the master using snx-manager password",
            )?;
            ensure!(
                approved,
                "Approve the worker certificate locally before using the vault"
            );
            password = Some(crypto::open(&fs::read(&self.vault_key)?, b)?);
        }
        let expires_at = now() + if action == Action::Connect { 120 } else { 15 };
        let packet = Packet::new(Frame::Command {
            action,
            expires_at,
            required_revision: rev,
            password,
        });
        let permit =
            s.tx.try_reserve()
                .map_err(|_| anyhow::anyhow!("Worker busy"))?;
        self.db.execute("INSERT INTO commands(id,worker_id,update_id,action,required_revision,created_at,expires_at,phase) VALUES(?1,?2,?3,?4,?5,?6,?7,'pending')",params![packet.id.to_string(),w,update,action.label(),rev,now(),expires_at]).context("Command already pending or processed")?;
        permit.send(packet);
        Ok(Answer::text(format!("Requested {} on {w}", action.label())))
    }
    pub fn control(&self, c: Control) -> Result<String> {
        match c {
            Control::Admin(text) => Ok(self.command(&text, None)?.text),
            Control::Password(mut pass) => {
                use zeroize::Zeroize;
                ensure!(
                    !pass.is_empty() && pass.len() <= 4096,
                    "Invalid password length"
                );
                let sealed = crypto::seal(&fs::read(&self.vault_key)?, &pass)?;
                pass.zeroize();
                self.db.execute(
                    "INSERT OR REPLACE INTO vault VALUES('shared',1,?1,?2)",
                    params![sealed, now()],
                )?;
                Ok("Shared VPN password updated".into())
            }
        }
    }
    pub fn command(&self, raw: &str, update: Option<i64>) -> Result<Answer> {
        let local = update.is_none();
        let mut text = raw.trim().trim_start_matches('/').to_string();
        let rev = latest(&self.db)?.0;
        let mut confirmed = local;
        if let Some(key) = text.strip_prefix("confirm ") {
            text=self.db.query_row("DELETE FROM confirmations WHERE id=?1 AND expires_at>?2 AND revision=?3 RETURNING command",params![key,now(),rev],|r|r.get(0)).context("Confirmation expired")?;
            confirmed = true;
        }
        let words = text.split_whitespace().collect::<Vec<_>>();
        let mut preview = String::new();
        if let ["config", target, key, val] = words.as_slice() {
            let tx = self.db.unchecked_transaction()?;
            let changed = edit(&tx, target, key, val)?;
            if confirmed {
                tx.commit()?;
                for w in &changed {
                    let _ = self.push(w);
                }
                return Ok(Answer::text(format!(
                    "Revision {} · updated {}",
                    rev + 1,
                    changed.join(", ")
                )));
            }
            preview = format!("\nAffected workers: {}", changed.join(", "));
        }
        if !confirmed
            && matches!(
                words.as_slice(),
                ["config", _, _, _] | ["revoke" | "connect" | "disconnect", _]
            )
        {
            let key = id();
            self.db.execute(
                "INSERT INTO confirmations VALUES(?1,?2,?3,?4)",
                params![key, text, rev, now() + 60],
            )?;
            return Ok(Answer {
                text: format!("Confirm {text}?{preview}"),
                buttons: vec![("Confirm".into(), format!("confirm {key}"))],
            });
        }
        let uid =
            update.unwrap_or_else(|| -(uuid::Uuid::new_v4().as_u128() as i64).saturating_abs());
        let reply=match words.as_slice(){
            ["status"|"start"|"workers"]=>return self.status(),
            ["history"]=>{
                let mut stmt=self.db.prepare("SELECT occurred_at,worker_id,kind FROM events ORDER BY id DESC LIMIT 20")?;
                let lines=stmt.query_map([],|r|Ok(format!("{}s ago · {} · {}",now()-r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
                format!("Recent events\n{}",lines.join("\n"))
            }
            ["add",w]=>self.add(w)?,
            ["revoke",w]=>{
                let tx=self.db.unchecked_transaction()?;
                ensure!(tx.execute("UPDATE workers SET revoked_at=?1,approved=0 WHERE id=?2 AND revoked_at IS NULL",params![now(),w])?==1,"Unknown worker");
                tx.execute("UPDATE commands SET phase='failed',reason='revoked' WHERE worker_id=?1 AND phase IN ('pending','accepted')",[w])?;
                event(&tx,w,"revoked",true)?;tx.commit()?;
                format!("Revoked {w}")
            }
            ["approve",w,fp] if local=>{
                ensure!(self.db.execute("UPDATE workers SET approved=1 WHERE id=?1 AND hex(cert_fingerprint)=upper(?2) AND cert_fingerprint IS NOT NULL AND revoked_at IS NULL",params![w,fp])?==1,"Fingerprint mismatch");
                format!("Approved {w}")
            }
            ["connect",w]=>return self.dispatch(w,Action::Connect,uid),
            ["disconnect",w]=>return self.dispatch(w,Action::Disconnect,uid),
            ["connect"|"disconnect"]=>return Ok(Answer{text:"Choose a worker".into(),buttons:names(&self.db)?.into_iter().map(|w|(w.clone(),format!("{} {w}",words[0]))).collect()}),
            ["config"]=>{
                let defaults=latest(&self.db)?.1;
                let mut v=format!("Defaults r{rev} · {} {} {}",defaults.gateway,defaults.tunnel,defaults.transport);
                for w in names(&self.db)?{
                    let s=desired(&self.db,&w)?.settings;
                    let overrides:String=self.db.query_row("SELECT overrides FROM workers WHERE id=?1",[&w],|r|r.get(0))?;
                    v+=&format!("\n{w} · {} {} {} · {overrides}",s.gateway,s.tunnel,s.transport);
                }v
            }
            _=>"/status /history /workers /add NAME /revoke NAME /connect /disconnect /config [all|NAME gateway|tunnel|transport VALUE]".into()
        };
        Ok(Answer::text(reply))
    }
    pub fn prune_revoked(&mut self) -> Result<()> {
        let valid = names(&self.db)?;
        self.sessions.retain(|w, _| valid.contains(w));
        self.seen.retain(|w, _| valid.contains(w));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    fn db() -> Store {
        Store::new(Connection::open_in_memory().unwrap()).unwrap()
    }
    fn session(db: &mut Store) -> mpsc::Receiver<Packet> {
        let token = db.add("pi").unwrap();
        db.enroll(&token, b"peer").unwrap();
        assert!(db.enroll(&token, b"replay").is_err());
        let (tx, rx) = mpsc::channel(16);
        db.connect_session(
            b"peer",
            "linux",
            Session {
                headless: true,
                tx,
                generation: "current".into(),
                last: Instant::now(),
            },
        )
        .unwrap();
        rx
    }
    fn report(db: &mut Store, vpn: Vpn) {
        db.receive(
            "pi",
            "current",
            Packet::new(Frame::Status(Report {
                vpn,
                installed: Some(1),
                active: None,
                rejected: None,
            })),
        )
        .unwrap();
    }
    fn count(db: &Store, kind: &str) -> i64 {
        db.db.query_row("SELECT count(*) FROM events JOIN notifications ON events.id=event_id WHERE kind=?1",[kind],|r|r.get(0)).unwrap()
    }
    #[test]
    fn watchdog_deduplicates() {
        let mut d = db();
        let _rx = session(&mut d);
        report(&mut d, Vpn::Disconnected);
        d.leave("pi", "old");
        assert!(d.current("pi", "current"));
        d.seen
            .insert("pi".into(), Instant::now() - Duration::from_secs(29));
        d.tick().unwrap();
        assert_eq!(count(&d, "unreachable"), 0);
        d.seen
            .insert("pi".into(), Instant::now() - Duration::from_secs(30));
        d.tick().unwrap();
        d.tick().unwrap();
        assert_eq!(count(&d, "unreachable"), 1);
        assert!(d.command("connect pi", None).is_err());
        let (tx, mut rx) = mpsc::channel(10);
        d.connect_session(
            b"peer",
            "linux",
            Session {
                headless: true,
                tx,
                generation: "current".into(),
                last: Instant::now(),
            },
        )
        .unwrap();
        report(&mut d, Vpn::Disconnected);
        report(&mut d, Vpn::Disconnected);
        assert_eq!(count(&d, "reachable again"), 1);
        assert!(matches!(rx.try_recv().unwrap().frame, Frame::Snapshot(_)));
        assert!(rx.try_recv().is_err());
    }
    #[test]
    fn override_and_mac_validation() {
        let d = db();
        d.add("mac").unwrap();
        d.add("pi").unwrap();
        d.db.execute("UPDATE workers SET platform='macos' WHERE name='mac'", [])
            .unwrap();
        assert!(d.command("config all transport kernel", None).is_err());
        assert_eq!(latest(&d.db).unwrap().0, 1);
        d.command("config pi transport udp", None).unwrap();
        d.command("config all transport tcpt", None).unwrap();
        assert_eq!(desired(&d.db, "pi").unwrap().settings.transport, "udp");
        assert_eq!(desired(&d.db, "mac").unwrap().settings.transport, "tcpt");
        d.command("config pi transport inherit", None).unwrap();
        assert_eq!(desired(&d.db, "pi").unwrap().settings.transport, "tcpt");
        assert!(d.command("config all gateway ../unsafe", None).is_err());
    }
    #[test]
    fn commands_are_confirmed_once() {
        let mut d = db();
        let mut rx = session(&mut d);
        rx.try_recv().unwrap();
        report(&mut d, Vpn::Connected);
        let a = d.command("/disconnect pi", Some(1)).unwrap();
        assert!(rx.try_recv().is_err());
        d.command(&a.buttons[0].1, Some(2)).unwrap();
        assert!(d.command(&a.buttons[0].1, Some(3)).is_err());
        assert!(d.command("disconnect pi", None).is_err());
        let cmd = rx.try_recv().unwrap();
        assert!(matches!(
            cmd.frame,
            Frame::Command {
                action: Action::Disconnect,
                ..
            }
        ));
        report(&mut d, Vpn::Disconnected);
        assert_eq!(count(&d, "VPN dropped"), 0);
        d.receive("pi", "current", Packet::result(cmd.id, Phase::Succeeded))
            .unwrap();
        report(&mut d, Vpn::Connected);
        report(&mut d, Vpn::Disconnected);
        report(&mut d, Vpn::Disconnected);
        assert_eq!(count(&d, "VPN dropped"), 1);
        let err = d.command("connect pi", None).err().unwrap();
        assert!(err.to_string().contains("shared VPN password"));
        assert!(rx.try_recv().is_err());
        d.db.execute("INSERT INTO vault VALUES('shared',1,x'00',0)", [])
            .unwrap();
        let err = d.command("connect pi", None).err().unwrap();
        assert!(err.to_string().contains("Approve"));
        assert!(rx.try_recv().is_err());
        d.command("revoke pi", None).unwrap();
        d.prune_revoked().unwrap();
        assert!(!d.current("pi", "current"));
        assert!(d.command("connect pi", None).is_err());
    }
    #[test]
    fn owner_confirmation_starts_one_approved_connect_and_reports_errors() {
        let mut d = db();
        let mut rx = session(&mut d);
        rx.try_recv().unwrap();
        report(&mut d, Vpn::Disconnected);
        d.vault_key = std::env::temp_dir().join(id());
        fs::write(&d.vault_key, crypto::random()).unwrap();
        d.control(Control::Password("synthetic-value".into()))
            .unwrap();
        d.command("approve pi 70656572", None).unwrap();
        let confirm = d
            .command("/connect pi", Some(21))
            .unwrap()
            .buttons
            .remove(0)
            .1;
        assert!(rx.try_recv().is_err());
        d.command(&confirm, Some(22)).unwrap();
        fs::remove_file(&d.vault_key).unwrap();
        assert!(d.command(&confirm, Some(23)).is_err());
        let cmd = rx.try_recv().unwrap();
        assert!(
            matches!(cmd.frame,Frame::Command{action:Action::Connect, password:Some(ref pass),..} if pass=="synthetic-value")
        );
        assert!(rx.try_recv().is_err());
        d.receive("pi", "current", Packet::result(cmd.id, Phase::Accepted))
            .unwrap();
        d.receive(
            "pi",
            "current",
            Packet::failed(cmd.id, Failure::Interactive),
        )
        .unwrap();
        let history = d.command("history", None).unwrap().text;
        assert!(history.contains("interactive authentication"));
        assert!(!history.contains("synthetic-value"));
        assert!(!history.contains("snx-manager login"));
    }

    #[test]
    fn expired_enrollment_and_stale_preview() {
        let d = db();
        let t = d.add("worker").unwrap();
        d.db.execute("UPDATE enrollment SET expires_at=0", [])
            .unwrap();
        assert!(d.enroll(&t, b"cert").is_err());
        assert_ne!(d.add("worker").unwrap(), t);
        let a = d.command("config all transport tcpt", Some(1)).unwrap();
        d.command("config all tunnel ipsec", None).unwrap();
        assert!(d.command(&a.buttons[0].1, Some(2)).is_err());
        assert_eq!(latest(&d.db).unwrap().1.transport, "auto");
    }
}
