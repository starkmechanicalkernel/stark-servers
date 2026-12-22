// Runs a real manager and a real agent, and tries what people shouldn't be able to do.
use serde_json::{json, Value};
use std::{fs, net::TcpListener, path::{Path, PathBuf}, process::{Child, Command, Stdio}, time::{Duration, Instant}};

const BIN: &str = env!("CARGO_BIN_EXE_stark-servers");
struct Running(Child);
impl Drop for Running { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }

struct Site { port: u16, dir: PathBuf, _run: Running }
#[derive(Clone, Default)]
struct Who { cookie: String, from: String }
fn until(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() { assert!(t.elapsed() < Duration::from_secs(20), "gave up waiting: {what}"); std::thread::sleep(Duration::from_millis(50)); }
}
impl Site {
    fn new(name: &str) -> Site {
        let dir = std::env::temp_dir().join(format!("stark-servers-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let init = |pw: &str| Command::new(BIN).args(["init", "--owner", "olga", "--data"]).arg(dir.join("m")).env("STARK_SERVERS_PASSWORD", pw).output().unwrap().status.success();
        assert!(!init("short"), "short passwords are refused");
        assert!(init("a-long-password"));
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let run = Command::new(BIN).args(["run", "--bind", &format!("127.0.0.1:{port}"), "--data"]).arg(dir.join("m")).stderr(Stdio::null()).spawn().unwrap();
        let s = Site { port, dir, _run: Running(run) };
        until("the manager starts", || std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());
        s
    }
    fn call(&self, who: &Who, method: &str, path: &str, body: Value, ours: bool) -> (u16, Value, String) {
        let a: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
        let mut r = ureq::http::Request::builder().method(method).uri(format!("http://127.0.0.1:{}{path}", self.port)).header("content-type", "application/json");
        if ours { r = r.header("x-stark", "1"); }
        if !who.cookie.is_empty() { r = r.header("cookie", &who.cookie); }
        if !who.from.is_empty() { r = r.header("x-forwarded-for", &who.from); }
        let r = r.body(body.to_string()).unwrap();
        // A request that is refused before it is read can end with a reset connection: ask again.
        let mut res = (0..5).find_map(|_| if method == "GET" { a.run(r.clone().map(|_| ())) } else { a.run(r.clone()) }.ok()).expect("an answer");
        let cookie = res.headers().get("set-cookie").map(|c| c.to_str().unwrap().split(';').next().unwrap().to_string()).unwrap_or_default();
        (res.status().as_u16(), serde_json::from_str(&res.body_mut().read_to_string().unwrap()).unwrap_or(Value::Null), cookie)
    }
    fn get(&self, w: &Who, p: &str) -> (u16, Value) { let r = self.call(w, "GET", p, Value::Null, true); (r.0, r.1) }
    fn post(&self, w: &Who, p: &str, b: Value) -> (u16, Value) { let r = self.call(w, "POST", p, b, true); (r.0, r.1) }
    fn login(&self, name: &str, pw: &str) -> Who {
        let r = self.call(&Who::default(), "POST", "/api/login", json!({ "name": name, "password": pw }), true);
        assert_eq!(r.0, 200, "{}", r.1);
        Who { cookie: r.2, ..Default::default() }
    }
    fn agent(&self, config: &Path, more: &[&str]) -> Running {
        Running(Command::new(BIN).args(["agent", "--manager", &format!("ws://127.0.0.1:{}/agent", self.port), "--config"]).arg(config).args(more).stderr(Stdio::null()).spawn().unwrap())
    }
}
impl Drop for Site { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.dir); } }

#[test]
fn sign_in_and_roles() {
    let s = Site::new("roles");
    let nobody = Who::default();
    for p in ["/api/me", "/api/servers", "/api/servers/1", "/api/jobs/1", "/api/alerts", "/api/audit", "/api/users", "/api/settings"] { assert_eq!(s.get(&nobody, p).0, 401, "{p}"); }
    assert_eq!(s.get(&Who { cookie: "ss=made-up".into(), ..Default::default() }, "/api/servers").0, 401);
    assert_eq!(s.call(&nobody, "POST", "/api/login", json!({ "name": "olga", "password": "a-long-password" }), false).0, 403, "only from our own page");
    let olga = s.login("olga", "a-long-password");
    assert_eq!(s.call(&olga, "POST", "/api/users", json!({ "name": "x", "role": "owner" }), false).0, 403, "another website can't use someone's sign-in");
    let add = |n: &str, r: &str| { let (c, v) = s.post(&olga, "/api/users", json!({ "name": n, "role": r })); assert_eq!(c, 200, "{v}"); s.login(n, v["password"].as_str().unwrap()) };
    let (adam, vera) = (add("adam", "admin"), add("vera", "viewer"));
    assert_eq!(s.post(&olga, "/api/users", json!({ "name": "z", "role": "god" })).0, 400);
    for w in [&adam, &vera] {
        assert_eq!(s.post(w, "/api/users", json!({ "name": "me2", "role": "owner" })).0, 403, "only owners add people");
        assert_eq!(s.get(w, "/api/users").0, 403);
        assert_eq!(s.call(w, "DELETE", "/api/users/1", Value::Null, true).0, 403);
    }
    assert_eq!(s.get(&vera, "/api/servers").0, 200, "viewers may look");
    assert_eq!(s.post(&vera, "/api/join-codes", json!({})).0, 403);
    assert_eq!(s.post(&vera, "/api/servers/1/actions", json!({ "action": { "kind": "reboot" } })).0, 403);
    // Someone who is removed, or changes their password, is signed out everywhere at once.
    let id = s.get(&olga, "/api/users").1.as_array().unwrap().iter().find(|u| u["name"] == "vera").unwrap()["id"].as_i64().unwrap();
    assert_eq!(s.call(&olga, "DELETE", &format!("/api/users/{id}"), Value::Null, true).0, 200);
    assert_eq!(s.get(&vera, "/api/servers").0, 401);
    let second = s.login("olga", "a-long-password");
    assert_eq!(s.post(&olga, "/api/me/password", json!({ "old": "wrong", "new": "another-long-one" })).0, 400);
    assert_eq!(s.post(&olga, "/api/me/password", json!({ "old": "a-long-password", "new": "another-long-one" })).0, 200);
    assert_eq!(s.get(&second, "/api/me").0, 401);
    // Passwords and sessions aren't readable in the database.
    let raw: Vec<u8> = fs::read_dir(s.dir.join("m")).unwrap().flat_map(|f| fs::read(f.unwrap().path()).unwrap()).collect();
    for secret in ["another-long-one", adam.cookie.trim_start_matches("ss=")] { assert!(!raw.windows(secret.len()).any(|w| w == secret.as_bytes())); }
}

#[test]
fn guessing_is_stopped() {
    let s = Site::new("guess");
    // A proxy adds the real address last. What someone puts first themselves must not help them.
    let guess = |n: usize, pw: &str| s.post(&Who { from: format!("10.9.9.{n}, 203.0.113.7"), ..Default::default() }, "/api/login", json!({ "name": "olga", "password": pw })).0;
    for n in 0..10 { assert_eq!(guess(n, "wrong-password"), 401); }
    assert_eq!(guess(99, "a-long-password"), 429, "even the right password has to wait");
    assert_eq!(s.post(&Who { from: "203.0.113.8".into(), ..Default::default() }, "/api/login", json!({ "name": "olga", "password": "a-long-password" })).0, 200, "others aren't stopped");
}

#[test]
fn servers_join_and_do_only_what_they_allow() {
    let s = Site::new("agent");
    let olga = s.login("olga", "a-long-password");
    let code = s.post(&olga, "/api/join-codes", json!({ "name": "web-1" })).1["code"].as_str().unwrap().to_string();
    let one = s.agent(&s.dir.join("one.json"), &["--join", &code]);
    let server = |name: &str| s.get(&olga, "/api/servers").1.as_array().unwrap().iter().find(|x| x["name"] == name).cloned().unwrap_or_default();
    until("the server is online", || server("web-1")["online"] == true && !server("web-1")["cpu"].is_null());
    let id = server("web-1")["id"].as_i64().unwrap();
    let act = |a: Value| s.post(&olga, &format!("/api/servers/{id}/actions"), json!({ "action": a }));
    // A join code works once.
    let mut again = Command::new(BIN).args(["agent", "--manager", &format!("ws://127.0.0.1:{}/agent", s.port), "--join", &code, "--config"]).arg(s.dir.join("two.json")).stderr(Stdio::null()).spawn().unwrap();
    let mut ended = None;
    until("the second use is refused", || { ended = again.try_wait().unwrap(); ended.is_some() });
    assert!(!ended.unwrap().success());
    assert_eq!(s.get(&olga, "/api/servers").1.as_array().unwrap().len(), 1);
    // Commands are off unless the server itself allows them, and service names can't carry a command.
    assert_eq!(act(json!({ "kind": "command", "line": "echo hi" })).0, 400);
    for n in ["nginx; reboot", "$(reboot)", "a b", "-H", "../x", ""] { assert_eq!(act(json!({ "kind": "restart-service", "name": n })).0, 400, "{n}"); }
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; assert_eq!(fs::metadata(s.dir.join("one.json")).unwrap().permissions().mode() & 0o077, 0, "only the owner can read the server's secret"); }
    drop(one);
    until("it is shown as offline", || server("web-1")["online"] == false);
    assert_eq!(act(json!({ "kind": "cleanup" })).0, 409);
    // Allowed by the server: the command runs, and the result comes back.
    let _on = s.agent(&s.dir.join("one.json"), &["--allow-commands"]);
    until("back online with commands", || server("web-1")["allow_commands"] == true);
    for (line, status, words) in [("echo Hei $((40+2))", "ok", "Hei 42"), ("echo oops >&2; exit 3", "failed", "oops")] {
        let job = act(json!({ "kind": "command", "line": line })).1["job"].as_i64().unwrap();
        let mut j = Value::Null;
        until("the job ends", || { j = s.get(&olga, &format!("/api/jobs/{job}")).1; j["status"] != "running" });
        assert!(j["status"] == status && j["output"].as_str().unwrap().contains(words), "{j}");
    }
    assert!(s.get(&olga, "/api/audit").1.to_string().contains("echo Hei"), "who ran what is in the log");
    // A removed server can't come back with its old secret.
    assert_eq!(s.call(&olga, "DELETE", &format!("/api/servers/{id}"), Value::Null, true).0, 200);
    let _back = s.agent(&s.dir.join("one.json"), &[]);
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(s.get(&olga, "/api/servers").1.as_array().unwrap().len(), 0);
}
