// "Sign in with Stark ID" — connects this app to a Stark ID server (or any OpenID Connect provider).
// Authorization code flow with PKCE, ID token checks (RS256), roles from groups, and the
// sign-out and account notices Stark ID sends so that switching someone off works everywhere.
// The same file is used by Stark Servers and Stark Access.
// Copyright 2026 Stark Mechanical Kernel (StarkMK). Licensed under the Apache License 2.0.

use anyhow::{bail, Context, Result};
use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Form, Json, Router,
};
use base64::Engine;
use rand::RngCore;
use rsa::{pkcs1v15::{Signature, VerifyingKey}, signature::Verifier, BigUint, RsaPublicKey};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::{Arc, Mutex}, time::Duration};

const SESSION_SECS: i64 = 12 * 3600;
const LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";
const EVENT_PREFIX: &str = "https://starkmk.com/id/events/";

/// What the app has to offer this module.
pub trait Host: Send + Sync + 'static {
    fn db(&self) -> &Mutex<Connection>;
    fn audit(&self, who: &str, what: &str);
    fn secure_cookie(&self) -> bool;
    /// Called for account notices (switched off, back on, removed, changed). Sessions are handled already.
    fn account_event(&self, _kind: &str, _sub: &str, _email: Option<&str>) {}
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Config {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// This app's own public address, e.g. https://servers.example.com
    pub public_url: String,
    pub owner_group: String,
    pub admin_group: String,
    pub viewer_group: String,
}

fn now() -> i64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 }
fn sha(s: &str) -> String { hex::encode(Sha256::digest(s.as_bytes())) }
fn b64u(b: impl AsRef<[u8]>) -> String { base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b) }
fn unb64u(s: &str) -> Result<Vec<u8>> { Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim_end_matches('='))?) }
fn random(n: usize) -> String { let mut b = vec![0u8; n]; rand::thread_rng().fill_bytes(&mut b); b64u(b) }

// ---------------- settings ----------------

/// Adds the columns this module needs. Safe to run every start.
pub fn migrate(db: &Connection) {
    let _ = db.execute("ALTER TABLE users ADD COLUMN sub TEXT", []);
    let _ = db.execute("ALTER TABLE sessions ADD COLUMN sid TEXT", []);
}
pub fn load(db: &Connection) -> Option<Config> {
    db.query_row("SELECT value FROM settings WHERE key = 'stark_id'", [], |r| r.get::<_, String>(0)).optional().ok().flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
}
pub fn save(db: &Connection, c: Option<&Config>) -> Result<()> {
    match c {
        Some(c) => { db.execute("INSERT INTO settings(key, value) VALUES ('stark_id', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value", params![serde_json::to_string(c)?])?; }
        None => { db.execute("DELETE FROM settings WHERE key = 'stark_id'", [])?; }
    }
    Ok(())
}

// ---------------- the provider (discovery and keys) ----------------

#[derive(Clone)]
struct Provider { auth: String, token: String, end_session: Option<String>, keys: Vec<(Option<String>, RsaPublicKey)> }
static PROVIDER: Mutex<Option<(String, i64, Provider)>> = Mutex::new(None);
static PENDING: Mutex<Option<HashMap<String, (String, String, i64)>>> = Mutex::new(None);

fn agent() -> ureq::Agent { ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(10))).build().into() }

fn fetch_provider(issuer: &str) -> Result<Provider> {
    let d: Value = agent().get(&format!("{issuer}/.well-known/openid-configuration")).call()?.body_mut().read_json()?;
    if d["issuer"].as_str() != Some(issuer) { bail!("the provider calls itself {} but is set up as {issuer}", d["issuer"]); }
    let get = |k: &str| d[k].as_str().map(String::from).with_context(|| format!("the provider has no {k}"));
    let jwks: Value = agent().get(&get("jwks_uri")?).call()?.body_mut().read_json()?;
    let mut keys = vec![];
    for k in jwks["keys"].as_array().cloned().unwrap_or_default() {
        if k["kty"] != "RSA" { continue; }
        let (Some(n), Some(e)) = (k["n"].as_str(), k["e"].as_str()) else { continue };
        if let Ok(pk) = RsaPublicKey::new(BigUint::from_bytes_be(&unb64u(n)?), BigUint::from_bytes_be(&unb64u(e)?)) {
            keys.push((k["kid"].as_str().map(String::from), pk));
        }
    }
    if keys.is_empty() { bail!("the provider publishes no RSA signing keys"); }
    Ok(Provider { auth: get("authorization_endpoint")?, token: get("token_endpoint")?, end_session: d["end_session_endpoint"].as_str().map(String::from), keys })
}

async fn provider(issuer: &str, fresh: bool) -> Result<Provider> {
    if !fresh {
        if let Some((i, t, p)) = PROVIDER.lock().unwrap().as_ref() { if i == issuer && *t > now() - 3600 { return Ok(p.clone()); } }
    }
    let i = issuer.to_string();
    let p = tokio::task::spawn_blocking(move || fetch_provider(&i)).await??;
    *PROVIDER.lock().unwrap() = Some((issuer.to_string(), now(), p.clone()));
    Ok(p)
}

/// Checks a token's signature against the provider's keys (fetching new keys once if needed), plus iss and aud.
async fn verify(cfg: &Config, jwt: &str) -> Result<Value> {
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 { bail!("not a token"); }
    let header: Value = serde_json::from_slice(&unb64u(parts[0])?)?;
    if header["alg"] != "RS256" { bail!("only RS256 tokens are accepted"); }
    let kid = header["kid"].as_str().map(String::from);
    let sig = Signature::try_from(unb64u(parts[2])?.as_slice())?;
    let msg = format!("{}.{}", parts[0], parts[1]);
    let check = |p: &Provider| p.keys.iter().filter(|(k, _)| kid.is_none() || k.is_none() || *k == kid)
        .any(|(_, pk)| VerifyingKey::<Sha256>::new(pk.clone()).verify(msg.as_bytes(), &sig).is_ok());
    if !check(&provider(&cfg.issuer, false).await?) && !check(&provider(&cfg.issuer, true).await?) { bail!("the token's signature doesn't match the provider's keys"); }
    let c: Value = serde_json::from_slice(&unb64u(parts[1])?)?;
    if c["iss"].as_str() != Some(cfg.issuer.as_str()) { bail!("token from the wrong issuer"); }
    let aud_ok = match &c["aud"] { Value::String(a) => *a == cfg.client_id, Value::Array(a) => a.iter().any(|x| x.as_str() == Some(&cfg.client_id)), _ => false };
    if !aud_ok { bail!("token meant for another app"); }
    Ok(c)
}

// ---------------- routes ----------------

pub fn routes<S: Host>() -> Router<Arc<S>> {
    Router::new()
        .route("/auth/stark-id/enabled", get(enabled::<S>))
        .route("/auth/stark-id/start", get(start::<S>))
        .route("/auth/stark-id/callback", get(callback::<S>))
        .route("/auth/stark-id/backchannel", post(backchannel::<S>))
        .route("/auth/stark-id/events", post(events::<S>))
}

fn page(status: StatusCode, title: &str, text: &str) -> Response {
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
    let html = format!(r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{t}</title><link rel="stylesheet" href="/app.css"></head><body><main class="login"><h1>{t}</h1><p class="lead">{x}</p><p><a href="/">Back to the sign-in page</a></p></main></body></html>"#, t = esc(title), x = esc(text));
    let mut r = (status, html).into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'self'; style-src 'self'; frame-ancestors 'none'"));
    r
}

async fn enabled<S: Host>(State(st): State<Arc<S>>) -> Json<Value> {
    let c = load(&st.db().lock().unwrap());
    Json(json!({ "enabled": c.is_some() }))
}

async fn start<S: Host>(State(st): State<Arc<S>>) -> Response {
    let Some(cfg) = load(&st.db().lock().unwrap()) else { return page(StatusCode::NOT_FOUND, "Stark ID is not set up", "Ask your administrator to connect this app to Stark ID."); };
    let p = match provider(&cfg.issuer, false).await { Ok(p) => p, Err(e) => return page(StatusCode::BAD_GATEWAY, "Stark ID can't be reached", &format!("{e:#}")) };
    let (state, nonce, verifier) = (random(24), random(24), random(48));
    {
        let mut g = PENDING.lock().unwrap();
        let m = g.get_or_insert_with(HashMap::new);
        m.retain(|_, v| v.2 > now());
        if m.len() > 5000 { m.clear(); }
        m.insert(state.clone(), (nonce.clone(), verifier.clone(), now() + 600));
    }
    let mut u = match url::Url::parse(&p.auth) { Ok(u) => u, Err(_) => return page(StatusCode::BAD_GATEWAY, "Stark ID is set up wrong", "Its sign-in address is not valid.") };
    u.query_pairs_mut()
        .append_pair("response_type", "code").append_pair("client_id", &cfg.client_id)
        .append_pair("redirect_uri", &format!("{}/auth/stark-id/callback", cfg.public_url))
        .append_pair("scope", "openid profile email groups").append_pair("state", &state).append_pair("nonce", &nonce)
        .append_pair("code_challenge", &b64u(Sha256::digest(verifier.as_bytes()))).append_pair("code_challenge_method", "S256");
    let mut r = Redirect::to(u.as_str()).into_response();
    // Ties the sign-in to this browser, so nobody can slip their own account into someone else's browser.
    let c = format!("sidst={state}; Path=/auth/stark-id; HttpOnly; SameSite=Lax; Max-Age=600{}", if st.secure_cookie() { "; Secure" } else { "" });
    r.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&c).unwrap());
    r
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';')).filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| *k == name).map(|(_, v)| v.to_string())
}

fn role_for(cfg: &Config, groups: &[String]) -> Option<&'static str> {
    let has = |g: &str| !g.is_empty() && groups.iter().any(|x| x == g);
    if has(&cfg.owner_group) { Some("owner") } else if has(&cfg.admin_group) { Some("admin") } else if has(&cfg.viewer_group) { Some("viewer") } else { None }
}

async fn callback<S: Host>(State(st): State<Arc<S>>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let Some(cfg) = load(&st.db().lock().unwrap()) else { return page(StatusCode::NOT_FOUND, "Stark ID is not set up", "") };
    if let Some(e) = q.get("error") {
        return page(StatusCode::FORBIDDEN, "Sign-in was not completed", q.get("error_description").map(String::as_str).unwrap_or(e));
    }
    let state = q.get("state").cloned().unwrap_or_default();
    if cookie(&headers, "sidst").as_deref() != Some(state.as_str()) || state.is_empty() {
        return page(StatusCode::BAD_REQUEST, "Sign-in expired", "This sign-in was started in another browser or took too long. Try again.");
    }
    let pending = PENDING.lock().unwrap().as_mut().and_then(|m| m.remove(&state));
    let Some((nonce, verifier, exp)) = pending.filter(|p| p.2 > now()) else { return page(StatusCode::BAD_REQUEST, "Sign-in expired", "Try again.") };
    let _ = exp;
    if let Some(iss) = q.get("iss") { if *iss != cfg.issuer { return page(StatusCode::BAD_REQUEST, "Wrong sign-in server", "The answer came from a different server than expected."); } }
    let code = q.get("code").cloned().unwrap_or_default();

    // Swap the code for tokens.
    let p = match provider(&cfg.issuer, false).await { Ok(p) => p, Err(e) => return page(StatusCode::BAD_GATEWAY, "Stark ID can't be reached", &format!("{e:#}")) };
    let (c2, tok_url) = (cfg.clone(), p.token.clone());
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", form(&c2.client_id), form(&c2.client_secret)));
        let redirect = format!("{}/auth/stark-id/callback", c2.public_url);
        let mut r = agent().post(&tok_url).header("Authorization", &format!("Basic {basic}")).config().http_status_as_error(false).build()
            .send_form([("grant_type", "authorization_code"), ("code", code.as_str()), ("redirect_uri", redirect.as_str()), ("code_verifier", verifier.as_str())])?;
        let ok = r.status().is_success();
        let v: Value = r.body_mut().read_json()?;
        if !ok { bail!("{}", v["error_description"].as_str().or(v["error"].as_str()).unwrap_or("the code was refused")); }
        Ok(v)
    }).await;
    let tokens = match res { Ok(Ok(v)) => v, Ok(Err(e)) => return page(StatusCode::BAD_GATEWAY, "Sign-in failed", &format!("{e:#}")), Err(e) => return page(StatusCode::INTERNAL_SERVER_ERROR, "Sign-in failed", &e.to_string()) };
    let claims = match verify(&cfg, tokens["id_token"].as_str().unwrap_or("")).await {
        Ok(c) => c,
        Err(e) => return page(StatusCode::BAD_GATEWAY, "Sign-in failed", &format!("The answer from Stark ID could not be trusted: {e:#}")),
    };
    if claims["exp"].as_i64().unwrap_or(0) < now() - 60 { return page(StatusCode::BAD_REQUEST, "Sign-in failed", "The sign-in answer has expired. Try again."); }
    if claims["nonce"].as_str() != Some(nonce.as_str()) { return page(StatusCode::BAD_REQUEST, "Sign-in failed", "The sign-in answer doesn't belong to this sign-in."); }
    let sub = claims["sub"].as_str().unwrap_or("").to_string();
    if sub.is_empty() { return page(StatusCode::BAD_REQUEST, "Sign-in failed", "No account id in the answer."); }
    let groups: Vec<String> = claims["groups"].as_array().map(|a| a.iter().filter_map(|g| g.as_str().map(String::from)).collect()).unwrap_or_default();
    let username = claims["preferred_username"].as_str().unwrap_or("").to_string();
    let Some(role) = role_for(&cfg, &groups) else {
        st.audit(&username, "was refused: their Stark ID is not in a group for this app");
        return page(StatusCode::FORBIDDEN, "No access", &format!("Your Stark ID ({username}) isn't in a group that may use this app. Ask your administrator to add you to {}, {} or {}.", cfg.owner_group, cfg.admin_group, cfg.viewer_group));
    };

    // Find or create the local account for this Stark ID, and update its role.
    let tok = random(32);
    let res = (|| -> rusqlite::Result<i64> {
        let db = st.db().lock().unwrap();
        let existing: Option<i64> = db.query_row("SELECT id FROM users WHERE sub = ?1", params![sub], |r| r.get(0)).optional()?;
        let uid = match existing {
            Some(id) => { db.execute("UPDATE users SET role = ?1 WHERE id = ?2", params![role, id])?; id }
            None => {
                let base: String = username.chars().filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c)).take(32).collect();
                let base = if base.is_empty() { format!("id-{}", &sub[..sub.len().min(8)]) } else { base };
                let mut name = base.clone();
                let mut n = 1;
                // Never take over a local password account with the same name.
                while db.query_row("SELECT COUNT(*) FROM users WHERE name = ?1", params![name], |r| r.get::<_, i64>(0))? > 0 { n += 1; name = format!("{base}.id{}", if n > 2 { n.to_string() } else { String::new() }); }
                db.execute("INSERT INTO users(name, pass, role, created, sub) VALUES (?1, '!', ?2, ?3, ?4)", params![name, role, now(), sub])?;
                db.last_insert_rowid()
            }
        };
        db.execute("DELETE FROM sessions WHERE expires < ?1", params![now()])?;
        db.execute("INSERT INTO sessions(token, user_id, expires, sid) VALUES (?1, ?2, ?3, ?4)", params![sha(&tok), uid, now() + SESSION_SECS, claims["sid"].as_str()])?;
        Ok(uid)
    })();
    if let Err(e) = res { return page(StatusCode::INTERNAL_SERVER_ERROR, "Sign-in failed", &e.to_string()); }
    st.audit(&username, &format!("signed in with Stark ID as {role}"));
    let mut r = Redirect::to("/").into_response();
    let secure = if st.secure_cookie() { "; Secure" } else { "" };
    let h = r.headers_mut();
    h.append(header::SET_COOKIE, HeaderValue::from_str(&format!("ss={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_SECS}{secure}")).unwrap());
    h.append(header::SET_COOKIE, HeaderValue::from_static("sidst=; Path=/auth/stark-id; HttpOnly; SameSite=Lax; Max-Age=0"));
    r
}

fn form(s: &str) -> String { url::form_urlencoded::byte_serialize(s.as_bytes()).collect() }

/// Checks a notice from Stark ID: signature, issuer, audience, freshness and the event type.
async fn notice(cfg: &Config, jwt: &str, event: impl Fn(&str) -> bool) -> Result<Value> {
    let c = verify(cfg, jwt).await?;
    let iat = c["iat"].as_i64().unwrap_or(0);
    if iat < now() - 600 || iat > now() + 60 { bail!("notice is too old"); }
    if c.get("nonce").is_some() { bail!("a notice must not carry a nonce"); }
    if !c["events"].as_object().map_or(false, |e| e.keys().any(|k| event(k))) { bail!("not the expected kind of notice"); }
    Ok(c)
}

#[derive(Deserialize)]
struct LogoutForm { logout_token: String }
async fn backchannel<S: Host>(State(st): State<Arc<S>>, Form(f): Form<LogoutForm>) -> Response {
    let Some(cfg) = load(&st.db().lock().unwrap()) else { return StatusCode::NOT_FOUND.into_response() };
    let c = match notice(&cfg, &f.logout_token, |k| k == LOGOUT_EVENT).await { Ok(c) => c, Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_request", "error_description": format!("{e:#}") }))).into_response() };
    let n = {
        let db = st.db().lock().unwrap();
        match (c["sid"].as_str(), c["sub"].as_str()) {
            (Some(sid), _) => db.execute("DELETE FROM sessions WHERE sid = ?1", params![sid]).unwrap_or(0),
            (None, Some(sub)) => db.execute("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE sub = ?1)", params![sub]).unwrap_or(0),
            _ => 0,
        }
    };
    if n > 0 { st.audit("Stark ID", &format!("signed out {} session{} (signed out in Stark ID)", n, if n == 1 { "" } else { "s" })); }
    let mut r = StatusCode::OK.into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

#[derive(Deserialize)]
struct EventForm { event_token: String }
async fn events<S: Host>(State(st): State<Arc<S>>, Form(f): Form<EventForm>) -> Response {
    let Some(cfg) = load(&st.db().lock().unwrap()) else { return StatusCode::NOT_FOUND.into_response() };
    let c = match notice(&cfg, &f.event_token, |k| k.starts_with(EVENT_PREFIX)).await { Ok(c) => c, Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": format!("{e:#}") }))).into_response() };
    let sub = c["sub"].as_str().unwrap_or("");
    let kind = c["events"].as_object().and_then(|e| e.keys().find_map(|k| k.strip_prefix(EVENT_PREFIX).map(String::from))).unwrap_or_default();
    if kind == "account-disabled" || kind == "account-deleted" {
        let n = st.db().lock().unwrap().execute("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE sub = ?1)", params![sub]).unwrap_or(0);
        if n > 0 { st.audit("Stark ID", &format!("signed out {n} session(s): account switched off in Stark ID")); }
    }
    st.account_event(&kind, sub, c["email"].as_str());
    StatusCode::OK.into_response()
}

/// Where the app should send people after they sign out, if Stark ID offers it.
#[allow(dead_code)]
pub async fn end_session_url(cfg: &Config) -> Option<String> { provider(&cfg.issuer, false).await.ok().and_then(|p| p.end_session) }
