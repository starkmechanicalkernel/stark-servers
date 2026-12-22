// Stark Servers — the manager: web page, accounts, agents, jobs, alerts and the audit log.
// Copyright 2026 Stark Mechanical Kernel (StarkMK). Licensed under the Apache License 2.0.

use crate::proto::{valid_service_name, Action, FromAgent, HostInfo, Metrics, ToAgent};
use anyhow::{bail, Context, Result};
use argon2::{password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString}, Argon2};
use axum::{
    extract::{ws::{Message, WebSocket, WebSocketUpgrade}, ConnectInfo, FromRequestParts, Path, State},
    http::{header, request::Parts, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    path::Path as FsPath,
    sync::{atomic::{AtomicU64, Ordering}, Arc, Mutex},
    time::Duration,
};
use tokio::sync::mpsc;

const SESSION_SECS: i64 = 12 * 3600;
const OFFLINE_AFTER: i64 = 120;
const DISK_ALERT: f64 = 0.90;
const HISTORY: usize = 120; // points (5 s apart = 10 minutes)

pub fn now() -> i64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 }
fn sha(s: &str) -> String { hex::encode(Sha256::digest(s.as_bytes())) }
fn token(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut b);
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, b)
}
fn join_code() -> String {
    const A: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut b = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut b);
    let s: String = b.iter().map(|x| A[(*x as usize) % A.len()] as char).collect();
    format!("{}-{}-{}", &s[0..4], &s[4..8], &s[8..12])
}
pub fn hash_password(p: &str) -> Result<String> {
    Ok(Argon2::default().hash_password(p.as_bytes(), &SaltString::generate(&mut OsRng)).map_err(|e| anyhow::anyhow!("{e}"))?.to_string())
}
fn check_password(hash: &str, p: &str) -> bool {
    PasswordHash::new(hash).map(|h| Argon2::default().verify_password(p.as_bytes(), &h).is_ok()).unwrap_or(false)
}

// ---------------- database ----------------

pub fn open_db(dir: &FsPath) -> Result<Connection> {
    std::fs::create_dir_all(dir)?;
    let c = Connection::open(dir.join("stark-servers.db"))?;
    c.execute_batch(r#"
        PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, pass TEXT NOT NULL, role TEXT NOT NULL, created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS servers(id INTEGER PRIMARY KEY, name TEXT NOT NULL, secret TEXT NOT NULL, hostname TEXT, os TEXT, created INTEGER NOT NULL, last_seen INTEGER);
        CREATE TABLE IF NOT EXISTS join_codes(code TEXT PRIMARY KEY, name TEXT, expires INTEGER NOT NULL, created_by TEXT);
        CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE, user_name TEXT, label TEXT, status TEXT, exit INTEGER, note TEXT, output TEXT, created INTEGER, finished INTEGER);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, user_name TEXT, what TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE, kind TEXT NOT NULL, message TEXT NOT NULL, opened INTEGER NOT NULL, closed INTEGER);
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
    "#)?;
    crate::starkid::migrate(&c);
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; let _ = std::fs::set_permissions(dir.join("stark-servers.db"), std::fs::Permissions::from_mode(0o600)); }
    Ok(c)
}

pub fn create_user(c: &Connection, name: &str, password: &str, role: &str) -> Result<()> {
    if !valid_user(name) { bail!("names are 1–40 letters, digits, '.', '_' or '-'"); }
    if password.chars().count() < 10 { bail!("passwords need at least 10 characters"); }
    c.execute("INSERT INTO users(name, pass, role, created) VALUES (?1, ?2, ?3, ?4)", params![name, hash_password(password)?, role, now()])
        .map_err(|_| anyhow::anyhow!("that name is taken"))?;
    Ok(())
}
fn valid_user(n: &str) -> bool { !n.is_empty() && n.len() <= 40 && n.chars().all(|c| c.is_alphanumeric() || "._-".contains(c)) }

// ---------------- state ----------------

struct AgentConn { tx: mpsc::Sender<ToAgent>, info: HostInfo, allow_commands: bool, version: String, conn: u64 }
#[derive(Default)]
struct Live { latest: Option<Metrics>, history: VecDeque<(i64, f32, f32)>, last_seen: i64 }

pub struct AppState {
    db: Mutex<Connection>,
    agents: Mutex<HashMap<i64, AgentConn>>,
    live: Mutex<HashMap<i64, Live>>,
    outputs: Mutex<HashMap<i64, String>>,
    failures: Mutex<HashMap<IpAddr, (u32, i64)>>,
    conn_counter: AtomicU64,
    secure_cookie: bool,
}
type St = Arc<AppState>;

impl AppState {
    fn audit(&self, user: &str, what: &str) {
        let _ = self.db.lock().unwrap().execute("INSERT INTO audit(ts, user_name, what) VALUES (?1, ?2, ?3)", params![now(), user, what]);
    }
    fn too_many_failures(&self, ip: IpAddr) -> bool {
        let mut f = self.failures.lock().unwrap();
        let e = f.entry(ip).or_insert((0, now()));
        if now() - e.1 > 900 { *e = (0, now()); }
        e.0 >= 10
    }
    fn fail(&self, ip: IpAddr) { let mut f = self.failures.lock().unwrap(); let e = f.entry(ip).or_insert((0, now())); e.0 += 1; }
}

// ---------------- errors and auth ----------------

pub struct ApiErr(StatusCode, String);
impl IntoResponse for ApiErr {
    fn into_response(self) -> Response { (self.0, Json(json!({ "error": self.1 }))).into_response() }
}
fn bad(msg: impl Into<String>) -> ApiErr { ApiErr(StatusCode::BAD_REQUEST, msg.into()) }
impl From<anyhow::Error> for ApiErr { fn from(e: anyhow::Error) -> Self { ApiErr(StatusCode::BAD_REQUEST, format!("{e:#}")) } }
impl From<rusqlite::Error> for ApiErr { fn from(e: rusqlite::Error) -> Self { ApiErr(StatusCode::INTERNAL_SERVER_ERROR, format!("database: {e}")) } }
type Res<T> = std::result::Result<T, ApiErr>;

#[derive(Clone)]
pub struct User { id: i64, name: String, role: String }
impl User {
    fn rank(&self) -> u8 { match self.role.as_str() { "owner" => 3, "admin" => 2, _ => 1 } }
    fn need(&self, role: &str) -> Res<()> {
        let want = match role { "owner" => 3, "admin" => 2, _ => 1 };
        if self.rank() >= want { Ok(()) } else { Err(ApiErr(StatusCode::FORBIDDEN, format!("this needs the {role} role"))) }
    }
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';')).filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| *k == name).map(|(_, v)| v.to_string())
}

impl FromRequestParts<St> for User {
    type Rejection = ApiErr;
    async fn from_request_parts(parts: &mut Parts, st: &St) -> Res<Self> {
        // Changes must come from our own page: browsers can't add this header cross-site without permission.
        if parts.method != Method::GET && parts.headers.get("x-stark").is_none() {
            return Err(ApiErr(StatusCode::FORBIDDEN, "missing x-stark header".into()));
        }
        let tok = cookie(&parts.headers, "ss").ok_or(ApiErr(StatusCode::UNAUTHORIZED, "sign in first".into()))?;
        let db = st.db.lock().unwrap();
        db.query_row("SELECT u.id, u.name, u.role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?1 AND s.expires > ?2",
            params![sha(&tok), now()], |r| Ok(User { id: r.get(0)?, name: r.get(1)?, role: r.get(2)? }))
            .optional()?.ok_or(ApiErr(StatusCode::UNAUTHORIZED, "your session has ended — sign in again".into()))
    }
}

fn client_ip(peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
    // The proxy in front adds the real address last. Anything before that could be made up by the visitor.
    if peer.ip().is_loopback() {
        if let Some(ip) = headers.get_all("x-forwarded-for").iter().last().and_then(|v| v.to_str().ok()).and_then(|v| v.rsplit(',').next()).and_then(|v| v.trim().parse().ok()) {
            return ip;
        }
    }
    peer.ip()
}

// ---------------- web page ----------------

const INDEX: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const APP_CSS: &str = include_str!("../web/app.css");
const SERIF: &[u8] = include_bytes!("../web/serif.woff2");

fn page(body: &'static str, kind: &'static str) -> Response {
    let mut r = body.into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    r
}

pub async fn serve(data: &FsPath, bind: SocketAddr, secure_cookie: bool) -> Result<()> {
    let db = open_db(data)?;
    let users: i64 = db.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
    if users == 0 { bail!("no accounts yet — run `stark-servers init --owner YOURNAME` first"); }
    // Jobs that were running when the manager stopped can't finish any more.
    db.execute("UPDATE jobs SET status='interrupted', finished=?1 WHERE status='running'", params![now()])?;
    let st: St = Arc::new(AppState {
        db: Mutex::new(db), agents: Default::default(), live: Default::default(), outputs: Default::default(),
        failures: Default::default(), conn_counter: AtomicU64::new(1), secure_cookie,
    });
    tokio::spawn(alert_loop(st.clone()));

    let app = Router::new()
        .route("/", get(|| async { page(INDEX, "text/html; charset=utf-8") }))
        .route("/app.js", get(|| async { page(APP_JS, "text/javascript; charset=utf-8") }))
        .route("/app.css", get(|| async { page(APP_CSS, "text/css; charset=utf-8") }))
        .route("/serif.woff2", get(|| async { let mut r = SERIF.into_response(); r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("font/woff2")); r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("max-age=604800")); r }))
        .route("/agent", get(agent_ws))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/me", get(me))
        .route("/api/me/password", post(change_password))
        .route("/api/servers", get(list_servers))
        .route("/api/servers/{id}", get(server_detail).delete(remove_server))
        .route("/api/servers/{id}/rename", post(rename_server))
        .route("/api/servers/{id}/actions", post(start_action))
        .route("/api/jobs/{id}", get(job))
        .route("/api/join-codes", post(new_join_code))
        .route("/api/alerts", get(list_alerts))
        .route("/api/audit", get(audit_log))
        .route("/api/users", get(list_users).post(add_user))
        .route("/api/users/{id}", axum::routing::delete(remove_user))
        .route("/api/settings", get(get_settings).put(put_settings))
        .route("/api/settings/test", post(test_webhook))
        .merge(crate::starkid::routes::<AppState>())
        .with_state(st);
    let listener = tokio::net::TcpListener::bind(bind).await.with_context(|| format!("listening on {bind}"))?;
    eprintln!("Stark Servers manager on http://{bind}  (put it behind HTTPS before using it over the internet)");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}

// ---------------- accounts ----------------

#[derive(Deserialize)]
struct LoginReq { name: String, password: String }

async fn login(State(st): State<St>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(r): Json<LoginReq>) -> Res<Response> {
    if headers.get("x-stark").is_none() { return Err(ApiErr(StatusCode::FORBIDDEN, "missing x-stark header".into())); }
    let ip = client_ip(peer, &headers);
    if st.too_many_failures(ip) { return Err(ApiErr(StatusCode::TOO_MANY_REQUESTS, "too many attempts — wait 15 minutes".into())); }
    let row: Option<(i64, String, String)> = st.db.lock().unwrap()
        .query_row("SELECT id, pass, role FROM users WHERE name = ?1", params![r.name], |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?))).optional()?;
    let ok = match &row { Some((_, h, _)) => check_password(h, &r.password), None => { let _ = hash_password(&r.password); false } };
    if !ok {
        st.fail(ip);
        st.audit(&r.name, &format!("failed sign-in from {ip}"));
        return Err(ApiErr(StatusCode::UNAUTHORIZED, "wrong name or password".into()));
    }
    let (uid, _, role) = row.unwrap();
    let tok = token(32);
    {
        let db = st.db.lock().unwrap();
        db.execute("DELETE FROM sessions WHERE expires < ?1", params![now()])?;
        db.execute("INSERT INTO sessions(token, user_id, expires) VALUES (?1, ?2, ?3)", params![sha(&tok), uid, now() + SESSION_SECS])?;
    }
    st.audit(&r.name, &format!("signed in from {ip}"));
    let c = format!("ss={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_SECS}{}", if st.secure_cookie { "; Secure" } else { "" });
    let mut resp = Json(json!({ "name": r.name, "role": role })).into_response();
    resp.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&c).unwrap());
    Ok(resp)
}

async fn logout(State(st): State<St>, u: User, headers: HeaderMap) -> Res<Response> {
    if let Some(t) = cookie(&headers, "ss") { st.db.lock().unwrap().execute("DELETE FROM sessions WHERE token = ?1", params![sha(&t)])?; }
    st.audit(&u.name, "signed out");
    let mut resp = Json(json!({})).into_response();
    resp.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_static("ss=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"));
    Ok(resp)
}

async fn me(u: User) -> Json<Value> { Json(json!({ "name": u.name, "role": u.role })) }

#[derive(Deserialize)]
struct PwReq { old: String, new: String }
async fn change_password(State(st): State<St>, u: User, Json(r): Json<PwReq>) -> Res<Json<Value>> {
    if r.new.chars().count() < 10 { return Err(bad("passwords need at least 10 characters")); }
    let hash: String = st.db.lock().unwrap().query_row("SELECT pass FROM users WHERE id = ?1", params![u.id], |x| x.get(0))?;
    if !check_password(&hash, &r.old) { return Err(bad("your current password is wrong")); }
    let db = st.db.lock().unwrap();
    db.execute("UPDATE users SET pass = ?1 WHERE id = ?2", params![hash_password(&r.new)?, u.id])?;
    db.execute("DELETE FROM sessions WHERE user_id = ?1", params![u.id])?;
    drop(db);
    st.audit(&u.name, "changed their password");
    Ok(Json(json!({})))
}

async fn list_users(State(st): State<St>, u: User) -> Res<Json<Value>> {
    u.need("owner")?;
    let db = st.db.lock().unwrap();
    let mut q = db.prepare("SELECT id, name, role, created FROM users ORDER BY name")?;
    let rows: Vec<Value> = q.query_map([], |r| Ok(json!({ "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "role": r.get::<_, String>(2)?, "created": r.get::<_, i64>(3)? })))?.collect::<std::result::Result<_, _>>()?;
    Ok(Json(json!(rows)))
}

#[derive(Deserialize)]
struct NewUser { name: String, role: String }
async fn add_user(State(st): State<St>, u: User, Json(r): Json<NewUser>) -> Res<Json<Value>> {
    u.need("owner")?;
    if !["owner", "admin", "viewer"].contains(&r.role.as_str()) { return Err(bad("role must be owner, admin or viewer")); }
    let pw = token(12);
    create_user(&st.db.lock().unwrap(), &r.name, &pw, &r.role)?;
    st.audit(&u.name, &format!("added {} as {}", r.name, r.role));
    Ok(Json(json!({ "name": r.name, "password": pw })))
}

async fn remove_user(State(st): State<St>, u: User, Path(id): Path<i64>) -> Res<Json<Value>> {
    u.need("owner")?;
    if id == u.id { return Err(bad("you can't remove yourself")); }
    let db = st.db.lock().unwrap();
    let name: Option<String> = db.query_row("SELECT name FROM users WHERE id = ?1", params![id], |r| r.get(0)).optional()?;
    let name = name.ok_or(bad("no such user"))?;
    db.execute("DELETE FROM users WHERE id = ?1", params![id])?;
    drop(db);
    st.audit(&u.name, &format!("removed user {name}"));
    Ok(Json(json!({})))
}

// ---------------- servers ----------------

fn summary(st: &AppState, id: i64) -> Value {
    let agents = st.agents.lock().unwrap();
    let live = st.live.lock().unwrap();
    let a = agents.get(&id);
    let l = live.get(&id);
    let m = l.and_then(|l| l.latest.as_ref());
    let worst_disk = m.map(|m| m.disks.iter().map(|d| if d.total > 0 { d.used as f64 / d.total as f64 } else { 0.0 }).fold(0.0, f64::max));
    json!({
        "online": a.is_some(),
        "allow_commands": a.map(|a| a.allow_commands),
        "version": a.map(|a| a.version.clone()),
        "info": a.map(|a| &a.info),
        "cpu": m.map(|m| m.cpu),
        "mem": m.map(|m| if m.mem_total > 0 { m.mem_used as f64 / m.mem_total as f64 } else { 0.0 }),
        "disk": worst_disk,
        "uptime": m.map(|m| m.uptime),
        "failed": m.map(|m| m.failed_services.len()),
    })
}

async fn list_servers(State(st): State<St>, _u: User) -> Res<Json<Value>> {
    let rows: Vec<(i64, String, Option<String>, Option<String>, Option<i64>, i64)> = {
        let db = st.db.lock().unwrap();
        let mut q = db.prepare("SELECT s.id, s.name, s.hostname, s.os, s.last_seen, (SELECT COUNT(*) FROM alerts a WHERE a.server_id = s.id AND a.closed IS NULL) FROM servers s ORDER BY s.name")?;
        let v = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?.collect::<std::result::Result<_, _>>()?;
        v
    };
    let out: Vec<Value> = rows.into_iter().map(|(id, name, host, os, seen, alerts)| {
        let mut v = summary(&st, id);
        v["id"] = json!(id); v["name"] = json!(name); v["hostname"] = json!(host); v["os"] = json!(os);
        v["last_seen"] = json!(seen); v["alerts"] = json!(alerts);
        v
    }).collect();
    Ok(Json(json!(out)))
}

async fn server_detail(State(st): State<St>, _u: User, Path(id): Path<i64>) -> Res<Json<Value>> {
    let (name, host, os, created, seen): (String, Option<String>, Option<String>, i64, Option<i64>) = st.db.lock().unwrap()
        .query_row("SELECT name, hostname, os, created, last_seen FROM servers WHERE id = ?1", params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
        .optional()?.ok_or(ApiErr(StatusCode::NOT_FOUND, "no such server".into()))?;
    let mut v = summary(&st, id);
    {
        let live = st.live.lock().unwrap();
        if let Some(l) = live.get(&id) {
            v["metrics"] = json!(l.latest);
            v["history"] = json!(l.history.iter().map(|(t, c, m)| json!([t, c, m])).collect::<Vec<_>>());
        }
    }
    let db = st.db.lock().unwrap();
    let mut q = db.prepare("SELECT id, user_name, label, status, exit, note, created, finished FROM jobs WHERE server_id = ?1 ORDER BY id DESC LIMIT 20")?;
    let jobs: Vec<Value> = q.query_map(params![id], |r| Ok(json!({ "id": r.get::<_, i64>(0)?, "user": r.get::<_, Option<String>>(1)?, "label": r.get::<_, String>(2)?, "status": r.get::<_, String>(3)?, "exit": r.get::<_, Option<i64>>(4)?, "note": r.get::<_, Option<String>>(5)?, "created": r.get::<_, i64>(6)?, "finished": r.get::<_, Option<i64>>(7)? })))?.collect::<std::result::Result<_, _>>()?;
    let mut q = db.prepare("SELECT kind, message, opened FROM alerts WHERE server_id = ?1 AND closed IS NULL ORDER BY opened DESC")?;
    let alerts: Vec<Value> = q.query_map(params![id], |r| Ok(json!({ "kind": r.get::<_, String>(0)?, "message": r.get::<_, String>(1)?, "opened": r.get::<_, i64>(2)? })))?.collect::<std::result::Result<_, _>>()?;
    v["id"] = json!(id); v["name"] = json!(name); v["hostname"] = json!(host); v["os"] = json!(os);
    v["created"] = json!(created); v["last_seen"] = json!(seen); v["jobs"] = json!(jobs); v["open_alerts"] = json!(alerts);
    Ok(Json(v))
}

#[derive(Deserialize)]
struct Rename { name: String }
async fn rename_server(State(st): State<St>, u: User, Path(id): Path<i64>, Json(r): Json<Rename>) -> Res<Json<Value>> {
    u.need("admin")?;
    let name = r.name.trim();
    if name.is_empty() || name.chars().count() > 60 { return Err(bad("names are 1–60 characters")); }
    if st.db.lock().unwrap().execute("UPDATE servers SET name = ?1 WHERE id = ?2", params![name, id])? == 0 { return Err(bad("no such server")); }
    st.audit(&u.name, &format!("renamed server #{id} to {name}"));
    Ok(Json(json!({})))
}

async fn remove_server(State(st): State<St>, u: User, Path(id): Path<i64>) -> Res<Json<Value>> {
    u.need("admin")?;
    let name: Option<String> = st.db.lock().unwrap().query_row("SELECT name FROM servers WHERE id = ?1", params![id], |r| r.get(0)).optional()?;
    let name = name.ok_or(bad("no such server"))?;
    if let Some(a) = st.agents.lock().unwrap().remove(&id) { let _ = a.tx.try_send(ToAgent::Bye { reason: "removed from Stark Servers".into() }); }
    st.live.lock().unwrap().remove(&id);
    st.db.lock().unwrap().execute("DELETE FROM servers WHERE id = ?1", params![id])?;
    st.audit(&u.name, &format!("removed server {name}"));
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct ActionReq { action: Action }
async fn start_action(State(st): State<St>, u: User, Path(id): Path<i64>, Json(r): Json<ActionReq>) -> Res<Json<Value>> {
    u.need("admin")?;
    match &r.action {
        Action::RestartService { name } if !valid_service_name(name) => return Err(bad("that is not a valid service name")),
        Action::Command { line } if line.trim().is_empty() || line.len() > 4000 => return Err(bad("type a command (up to 4000 characters)")),
        _ => {}
    }
    let tx = {
        let agents = st.agents.lock().unwrap();
        let a = agents.get(&id).ok_or(ApiErr(StatusCode::CONFLICT, "this server is offline".into()))?;
        if matches!(r.action, Action::Command { .. }) && !a.allow_commands {
            return Err(bad("commands are turned off on this server (the agent must be started with --allow-commands)"));
        }
        a.tx.clone()
    };
    let label = r.action.label();
    let job = {
        let db = st.db.lock().unwrap();
        db.execute("INSERT INTO jobs(server_id, user_name, label, status, output, created) VALUES (?1, ?2, ?3, 'running', '', ?4)", params![id, u.name, label, now()])?;
        db.last_insert_rowid()
    };
    st.outputs.lock().unwrap().insert(job, String::new());
    if tx.send(ToAgent::Run { job, action: r.action }).await.is_err() {
        finish_job(&st, job, false, None, Some("the server disconnected".into()));
        return Err(ApiErr(StatusCode::CONFLICT, "the server disconnected".into()));
    }
    st.audit(&u.name, &format!("{label} on server #{id} (job {job})"));
    Ok(Json(json!({ "job": job })))
}

async fn job(State(st): State<St>, _u: User, Path(id): Path<i64>) -> Res<Json<Value>> {
    let live = st.outputs.lock().unwrap().get(&id).cloned();
    let db = st.db.lock().unwrap();
    let v = db.query_row("SELECT server_id, user_name, label, status, exit, note, output, created, finished FROM jobs WHERE id = ?1", params![id], |r| Ok(json!({
        "id": id, "server": r.get::<_, i64>(0)?, "user": r.get::<_, Option<String>>(1)?, "label": r.get::<_, String>(2)?, "status": r.get::<_, String>(3)?,
        "exit": r.get::<_, Option<i64>>(4)?, "note": r.get::<_, Option<String>>(5)?, "output": r.get::<_, Option<String>>(6)?,
        "created": r.get::<_, i64>(7)?, "finished": r.get::<_, Option<i64>>(8)?,
    }))).optional()?.ok_or(ApiErr(StatusCode::NOT_FOUND, "no such job".into()))?;
    let mut v = v;
    if let Some(o) = live { v["output"] = json!(o); }
    Ok(Json(v))
}

fn finish_job(st: &AppState, job: i64, ok: bool, exit: Option<i32>, note: Option<String>) {
    let out = st.outputs.lock().unwrap().remove(&job).unwrap_or_default();
    let _ = st.db.lock().unwrap().execute("UPDATE jobs SET status=?1, exit=?2, note=?3, output=?4, finished=?5 WHERE id=?6 AND status='running'",
        params![if ok { "ok" } else { "failed" }, exit, note, out, now(), job]);
}

#[derive(Deserialize)]
struct JoinReq { name: Option<String> }
async fn new_join_code(State(st): State<St>, u: User, headers: HeaderMap, Json(r): Json<JoinReq>) -> Res<Json<Value>> {
    u.need("admin")?;
    let code = join_code();
    let expires = now() + 24 * 3600;
    let name = r.name.map(|n| n.trim().chars().take(60).collect::<String>()).filter(|n| !n.is_empty());
    st.db.lock().unwrap().execute("INSERT INTO join_codes(code, name, expires, created_by) VALUES (?1, ?2, ?3, ?4)", params![sha(&code), name, expires, u.name])?;
    st.audit(&u.name, &format!("made a join code{}", name.as_deref().map(|n| format!(" for {n}")).unwrap_or_default()));
    let host = headers.get("x-forwarded-host").or_else(|| headers.get(header::HOST)).and_then(|v| v.to_str().ok()).unwrap_or("localhost");
    let https = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()) == Some("https") || st.secure_cookie;
    let url = format!("{}://{host}/agent", if https { "wss" } else { "ws" });
    Ok(Json(json!({ "code": code, "expires": expires, "manager": url,
        "command": format!("stark-servers agent --manager {url} --join {code}{}", name.as_deref().map(|n| format!(" --name \"{}\"", n.replace('"', ""))).unwrap_or_default()) })))
}

async fn list_alerts(State(st): State<St>, _u: User) -> Res<Json<Value>> {
    let db = st.db.lock().unwrap();
    let mut q = db.prepare("SELECT a.id, a.server_id, s.name, a.kind, a.message, a.opened, a.closed FROM alerts a JOIN servers s ON s.id = a.server_id ORDER BY a.closed IS NOT NULL, a.opened DESC LIMIT 200")?;
    let rows: Vec<Value> = q.query_map([], |r| Ok(json!({ "id": r.get::<_, i64>(0)?, "server": r.get::<_, i64>(1)?, "server_name": r.get::<_, String>(2)?, "kind": r.get::<_, String>(3)?, "message": r.get::<_, String>(4)?, "opened": r.get::<_, i64>(5)?, "closed": r.get::<_, Option<i64>>(6)? })))?.collect::<std::result::Result<_, _>>()?;
    Ok(Json(json!(rows)))
}

async fn audit_log(State(st): State<St>, u: User) -> Res<Json<Value>> {
    u.need("admin")?;
    let db = st.db.lock().unwrap();
    let mut q = db.prepare("SELECT ts, user_name, what FROM audit ORDER BY id DESC LIMIT 300")?;
    let rows: Vec<Value> = q.query_map([], |r| Ok(json!({ "ts": r.get::<_, i64>(0)?, "user": r.get::<_, Option<String>>(1)?, "what": r.get::<_, String>(2)? })))?.collect::<std::result::Result<_, _>>()?;
    Ok(Json(json!(rows)))
}

async fn get_settings(State(st): State<St>, u: User) -> Res<Json<Value>> {
    u.need("owner")?;
    let w: Option<String> = st.db.lock().unwrap().query_row("SELECT value FROM settings WHERE key='webhook'", [], |r| r.get(0)).optional()?;
    Ok(Json(json!({ "webhook": w })))
}
#[derive(Deserialize)]
struct SettingsReq { webhook: Option<String> }
async fn put_settings(State(st): State<St>, u: User, Json(r): Json<SettingsReq>) -> Res<Json<Value>> {
    u.need("owner")?;
    let w = r.webhook.map(|w| w.trim().to_string()).filter(|w| !w.is_empty());
    if let Some(w) = &w { if !w.starts_with("https://") { return Err(bad("the alert address must start with https://")); } }
    st.db.lock().unwrap().execute("INSERT INTO settings(key, value) VALUES ('webhook', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value", params![w])?;
    st.audit(&u.name, if w.is_some() { "set the alert address" } else { "removed the alert address" });
    Ok(Json(json!({})))
}
async fn test_webhook(State(st): State<St>, u: User) -> Res<Json<Value>> {
    u.need("owner")?;
    notify(&st, "Test alert from Stark Servers. If you can read this, alerts work.".into()).await.map_err(|e| bad(format!("{e:#}")))?;
    Ok(Json(json!({})))
}

// ---------------- agents ----------------

async fn agent_ws(State(st): State<St>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, ws: WebSocketUpgrade) -> Response {
    let ip = client_ip(peer, &headers);
    ws.max_message_size(1 << 20).on_upgrade(move |s| async move { if let Err(e) = agent_session(st, s, ip).await { eprintln!("agent {ip}: {e:#}"); } })
}

async fn agent_session(st: St, socket: WebSocket, ip: IpAddr) -> Result<()> {
    let (mut sink, mut stream) = socket.split();
    let first = tokio::time::timeout(Duration::from_secs(10), stream.next()).await.context("no hello")?;
    let Some(Ok(Message::Text(t))) = first else { bail!("no hello") };
    let FromAgent::Hello { join, server_id, secret, name, info, allow_commands, version } = serde_json::from_str(&t)? else { bail!("expected hello") };
    let send = |m: &ToAgent| Message::Text(serde_json::to_string(m).unwrap().into());

    if st.too_many_failures(ip) {
        let _ = sink.send(send(&ToAgent::Bye { reason: "too many failed attempts — wait 15 minutes".into() })).await;
        return Ok(());
    }

    // New server joining with a one-time code.
    if let Some(code) = join {
        let code = code.trim().to_uppercase();
        let found: Option<Option<String>> = {
            let db = st.db.lock().unwrap();
            let row = db.query_row("SELECT name FROM join_codes WHERE code = ?1 AND expires > ?2", params![sha(&code), now()], |r| r.get::<_, Option<String>>(0)).optional()?;
            if row.is_some() { db.execute("DELETE FROM join_codes WHERE code = ?1", params![sha(&code)])?; }
            row
        };
        let Some(code_name) = found else {
            st.fail(ip);
            let _ = sink.send(send(&ToAgent::Bye { reason: "that join code is wrong, used or expired".into() })).await;
            return Ok(());
        };
        let secret = token(32);
        let label = code_name.or(name).filter(|n| !n.trim().is_empty()).unwrap_or_else(|| info.hostname.clone());
        let id = {
            let db = st.db.lock().unwrap();
            db.execute("INSERT INTO servers(name, secret, hostname, os, created, last_seen) VALUES (?1, ?2, ?3, ?4, ?5, ?5)", params![label, sha(&secret), info.hostname, info.os, now()])?;
            db.last_insert_rowid()
        };
        st.audit("agent", &format!("server {label} joined from {ip}"));
        sink.send(send(&ToAgent::Welcome { server_id: id, secret })).await?;
        return Ok(());
    }

    // Known server.
    let (Some(id), Some(secret)) = (server_id, secret) else { bail!("hello without join code or secret") };
    let known: Option<String> = st.db.lock().unwrap().query_row("SELECT secret FROM servers WHERE id = ?1", params![id], |r| r.get(0)).optional()?;
    if known.as_deref() != Some(sha(&secret).as_str()) {
        st.fail(ip);
        let _ = sink.send(send(&ToAgent::Bye { reason: "this server is not known to the manager (removed, or wrong secret)".into() })).await;
        return Ok(());
    }
    st.db.lock().unwrap().execute("UPDATE servers SET hostname=?1, os=?2, last_seen=?3 WHERE id=?4", params![info.hostname, info.os, now(), id])?;
    sink.send(send(&ToAgent::Ready { server_id: id })).await?;

    let (tx, mut rx) = mpsc::channel::<ToAgent>(64);
    let conn = st.conn_counter.fetch_add(1, Ordering::Relaxed);
    if let Some(old) = st.agents.lock().unwrap().insert(id, AgentConn { tx, info, allow_commands, version, conn }) {
        let _ = old.tx.try_send(ToAgent::Bye { reason: "replaced by a newer connection".into() });
    }
    let writer = tokio::spawn(async move {
        while let Some(m) = rx.recv().await {
            let bye = matches!(m, ToAgent::Bye { .. });
            if sink.send(send(&m)).await.is_err() || bye { break; }
        }
    });

    while let Some(Ok(msg)) = stream.next().await {
        let Message::Text(t) = msg else { if matches!(msg, Message::Close(_)) { break } else { continue } };
        let Ok(m) = serde_json::from_str::<FromAgent>(&t) else { continue };
        match m {
            FromAgent::Metrics(m) => {
                let mut live = st.live.lock().unwrap();
                let l = live.entry(id).or_default();
                let mem = if m.mem_total > 0 { m.mem_used as f32 / m.mem_total as f32 } else { 0.0 };
                l.history.push_back((now(), m.cpu, mem));
                while l.history.len() > HISTORY { l.history.pop_front(); }
                l.latest = Some(m);
                l.last_seen = now();
            }
            FromAgent::Output { job, chunk } => {
                if job_belongs(&st, job, id) {
                    if let Some(o) = st.outputs.lock().unwrap().get_mut(&job) { if o.len() < 2 << 20 { o.push_str(&chunk); } }
                }
            }
            FromAgent::Done { job, ok, exit, note } => { if job_belongs(&st, job, id) { finish_job(&st, job, ok, exit, note); } }
            FromAgent::Hello { .. } => {}
        }
    }
    writer.abort();
    {
        let mut agents = st.agents.lock().unwrap();
        if agents.get(&id).map(|a| a.conn) == Some(conn) { agents.remove(&id); }
    }
    let _ = st.db.lock().unwrap().execute("UPDATE servers SET last_seen=?1 WHERE id=?2", params![now(), id]);
    // Anything still running on this server won't report back now.
    let running: Vec<i64> = {
        let db = st.db.lock().unwrap();
        let mut q = db.prepare("SELECT id FROM jobs WHERE server_id=?1 AND status='running'")?;
        let v = q.query_map(params![id], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?;
        v
    };
    for j in running { finish_job(&st, j, false, None, Some("the server disconnected before the job finished".into())); }
    Ok(())
}

fn job_belongs(st: &AppState, job: i64, server: i64) -> bool {
    st.db.lock().unwrap().query_row("SELECT 1 FROM jobs WHERE id=?1 AND server_id=?2 AND status='running'", params![job, server], |_| Ok(())).optional().ok().flatten().is_some()
}

// ---------------- alerts ----------------

async fn alert_loop(st: St) {
    tokio::time::sleep(Duration::from_secs(20)).await;
    loop {
        if let Err(e) = check_alerts(&st).await { eprintln!("alerts: {e:#}"); }
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
}

async fn check_alerts(st: &St) -> Result<()> {
    let servers: Vec<(i64, String, Option<i64>)> = {
        let db = st.db.lock().unwrap();
        let mut q = db.prepare("SELECT id, name, last_seen FROM servers")?;
        let v = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<std::result::Result<_, _>>()?;
        v
    };
    let mut messages = vec![];
    for (id, name, last_seen) in servers {
        let online = st.agents.lock().unwrap().contains_key(&id);
        let mut want: Vec<(String, String)> = vec![];
        if !online && now() - last_seen.unwrap_or(0) > OFFLINE_AFTER {
            want.push(("offline".into(), format!("{name} is offline")));
        }
        if online {
            if let Some(m) = st.live.lock().unwrap().get(&id).and_then(|l| l.latest.clone()) {
                for d in &m.disks {
                    if d.total > 0 && d.used as f64 / d.total as f64 >= DISK_ALERT {
                        want.push((format!("disk:{}", d.mount), format!("{name}: disk {} is {:.0}% full", d.mount, d.used as f64 * 100.0 / d.total as f64)));
                    }
                }
                for s in &m.failed_services { want.push((format!("failed:{s}"), format!("{name}: service {s} has failed"))); }
                for (s, state) in &m.watched {
                    if state != "active" && !m.failed_services.contains(s) { want.push((format!("down:{s}"), format!("{name}: service {s} is {state}"))); }
                }
            }
        }
        let open: Vec<(i64, String, String)> = {
            let db = st.db.lock().unwrap();
            let mut q = db.prepare("SELECT id, kind, message FROM alerts WHERE server_id=?1 AND closed IS NULL")?;
            let v = q.query_map(params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<std::result::Result<_, _>>()?;
            v
        };
        for (kind, msg) in &want {
            if !open.iter().any(|(_, k, _)| k == kind) {
                st.db.lock().unwrap().execute("INSERT INTO alerts(server_id, kind, message, opened) VALUES (?1, ?2, ?3, ?4)", params![id, kind, msg, now()])?;
                messages.push(format!("🔴 {msg}"));
            }
        }
        for (aid, kind, msg) in &open {
            if !want.iter().any(|(k, _)| k == kind) {
                st.db.lock().unwrap().execute("UPDATE alerts SET closed=?1 WHERE id=?2", params![now(), aid])?;
                messages.push(format!("🟢 Resolved: {msg}"));
            }
        }
    }
    for m in messages { let _ = notify(st, m).await; }
    Ok(())
}

/// Post an alert to the configured address (works with Slack, Discord, Mattermost and most chat webhooks).
async fn notify(st: &St, text: String) -> Result<()> {
    let url: Option<String> = st.db.lock().unwrap().query_row("SELECT value FROM settings WHERE key='webhook'", [], |r| r.get(0)).optional()?.flatten();
    let Some(url) = url else { bail!("no alert address is set") };
    tokio::task::spawn_blocking(move || -> Result<()> {
        let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(10))).build().into();
        agent.post(&url).send_json(json!({ "text": text, "content": text }))?;
        Ok(())
    }).await??;
    Ok(())
}

// ---------------- Stark ID ----------------

impl crate::starkid::Host for AppState {
    fn db(&self) -> &Mutex<Connection> { &self.db }
    fn audit(&self, who: &str, what: &str) { AppState::audit(self, who, what) }
    fn secure_cookie(&self) -> bool { self.secure_cookie }
}
