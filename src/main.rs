use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::fs;
use std::fs::OpenOptions;
use std::sync::atomic::{AtomicUsize, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

// Persistent settings: download dir, AllDebrid key (encrypted), concurrency, host subfolders.
#[derive(Clone)]
struct Settings { download_dir: String, api_key: String, concurrency: usize, host_dirs: bool, port: u16, auto_server: bool, lang: String }

#[derive(Clone)]
struct Dl { id: usize, url: String, name: String, status: String, done: u64, total: u64, error: String, direct: String, auto: bool, spd: u64 }
struct Lnk { id: usize, url: String, status: String, need: bool }

// In-memory state: settings, downloads, pasted links, ids, semaphore, cancel list, overwrite decisions, speed, pause flag.
static SETTINGS: Mutex<Settings> = Mutex::new(Settings { download_dir: String::new(), api_key: String::new(), concurrency: 3, host_dirs: true, port: 8091, auto_server: false, lang: String::new() });
static DLS: Mutex<Vec<Dl>> = Mutex::new(Vec::new());
static LINKS: Mutex<Vec<Lnk>> = Mutex::new(Vec::new());
static NEXT_ID: AtomicUsize = AtomicUsize::new(1);
static SEM: Mutex<Option<Arc<Lim>>> = Mutex::new(None);
static CANCEL: Mutex<Vec<usize>> = Mutex::new(Vec::new());
static DEC: Mutex<Vec<(usize, u8)>> = Mutex::new(Vec::new());
static WAITING: Mutex<Vec<usize>> = Mutex::new(Vec::new());
static DECV: Condvar = Condvar::new();
static PAUSED: Mutex<bool> = Mutex::new(false);
static PAUSEV: Condvar = Condvar::new();

// Semaphore limiting the number of concurrent transfers.
struct Lim { m: Mutex<usize>, cv: Condvar, max: usize }
impl Lim {
    fn new(max: usize) -> Lim { Lim { m: Mutex::new(0), cv: Condvar::new(), max } }
    fn acquire(&self) { let mut g = self.m.lock().unwrap(); while *g >= self.max { g = self.cv.wait(g).unwrap(); } *g += 1; }
    fn release(&self) { let mut g = self.m.lock().unwrap(); *g -= 1; self.cv.notify_one(); }
}

fn config_path() -> String { format!("{}/.config/alldebrid-rs/settings.cfg", std::env::var("HOME").unwrap_or_default()) }
fn key_path() -> String { format!("{}/.config/alldebrid-rs/key.bin", std::env::var("HOME").unwrap_or_default()) }

fn machine_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    if let Ok(id) = fs::read_to_string("/etc/machine-id").or_else(|_| fs::read_to_string("/var/lib/dbus/machine-id")) {
        let b = id.trim().as_bytes();
        let n = b.len().min(32);
        k[..n].copy_from_slice(&b[..n]);
    }
    k
}
// Random 32-byte key stored in key.bin (0600), surviving container restarts via the /config volume.
fn file_key() -> [u8; 32] {
    if let Ok(b) = fs::read(key_path()) {
        if b.len() >= 32 { let mut k = [0u8; 32]; k.copy_from_slice(&b[..32]); return k; }
    }
    let mut k = [0u8; 32];
    if let Ok(mut f) = fs::File::open("/dev/urandom") { let _ = f.read_exact(&mut k); }
    if k == [0u8; 32] { k = machine_key(); }
    let dir = format!("{}/.config/alldebrid-rs", std::env::var("HOME").unwrap_or_default());
    let _ = fs::create_dir_all(&dir);
    let _ = fs::write(key_path(), &k);
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(key_path(), fs::Permissions::from_mode(0o600));
    k
}
// Encrypt the API key with AES-256-GCM using the random file key.
fn enc_key(plain: &str) -> String {
    use aes_gcm::{Aes256Gcm, KeyInit, aead::{Aead, Payload}};
    use generic_array::GenericArray;
    let cipher = Aes256Gcm::new_from_slice(&file_key()).unwrap();
    let mut nonce = [0u8; 12];
    let ns = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64;
    for (i, b) in nonce.iter_mut().enumerate() { *b = ((ns >> ((i % 8) * 8)) as u8) ^ (i as u8); }
    let ct = cipher.encrypt(GenericArray::from_slice(&nonce), Payload { msg: plain.as_bytes(), aad: b"" }).unwrap_or_default();
    let mut out = Vec::new(); out.extend_from_slice(&nonce); out.extend_from_slice(&ct);
    out.iter().map(|b| format!("{:02x}", b)).collect()
}
fn dec_key(hex: &str) -> Option<String> {
    use aes_gcm::{Aes256Gcm, KeyInit, aead::{Aead, Payload}};
    use generic_array::GenericArray;
    let mut bytes = Vec::new();
    let hb = hex.as_bytes();
    let mut i = 0;
    while i + 1 < hb.len() { bytes.push(u8::from_str_radix(&hex[i..i + 2], 16).ok()?); i += 2; }
    if bytes.len() < 13 { return None; }
    let (nonce, ct) = bytes.split_at(12);
    // Try the file key first, then fall back to the old machine-id key for pre-existing settings.
    let cf = Aes256Gcm::new_from_slice(&file_key()).unwrap();
    let cm = Aes256Gcm::new_from_slice(&machine_key()).unwrap();
    let pt = cf.decrypt(GenericArray::from_slice(nonce), Payload { msg: ct, aad: b"" })
        .or_else(|_| cm.decrypt(GenericArray::from_slice(nonce), Payload { msg: ct, aad: b"" }))
        .ok()?;
    String::from_utf8(pt).ok()
}
// Load settings from ~/.config/alldebrid-rs/settings.cfg (0600).
fn load_settings() {
    let mut s = SETTINGS.lock().unwrap();
    if let Ok(txt) = fs::read_to_string(config_path()) {
        for line in txt.lines() {
            if let Some(v) = line.strip_prefix("dir=") { s.download_dir = v.to_string(); }
            if let Some(v) = line.strip_prefix("key=") { s.api_key = dec_key(v).unwrap_or_else(|| v.to_string()); }
            if let Some(v) = line.strip_prefix("nb_dl=").or_else(|| line.strip_prefix("conc=")) { s.concurrency = v.parse().unwrap_or(3); }
            if let Some(v) = line.strip_prefix("hostdirs=") { s.host_dirs = v == "1"; }
            if let Some(v) = line.strip_prefix("port=") { s.port = v.parse().unwrap_or(8091); }
            if let Some(v) = line.strip_prefix("autoser=") { s.auto_server = v == "1"; }
            if let Some(v) = line.strip_prefix("lang=") { s.lang = v.to_string(); }
        }
    }
    if s.download_dir.is_empty() { s.download_dir = std::env::var("DOWNLOAD_DIR").unwrap_or_else(|_| format!("{}/Downloads", std::env::var("HOME").unwrap_or_default())); }
    if s.api_key.is_empty() { s.api_key = std::env::var("ALLDEBRID_API_KEY").unwrap_or_default(); }
    if s.lang.is_empty() { s.lang = "fr".to_string(); }
}
// Persist settings, keeping the file at mode 0600.
fn save_settings() {
    let s = SETTINGS.lock().unwrap();
    let dir = format!("{}/.config/alldebrid-rs", std::env::var("HOME").unwrap_or_default());
    let _ = fs::create_dir_all(&dir);
    let path = config_path();
    let _ = fs::write(&path, format!("dir={}\nkey={}\nnb_dl={}\nhostdirs={}\nport={}\nautoser={}\nlang={}\n", s.download_dir, enc_key(&s.api_key), s.concurrency, s.host_dirs as u8, s.port, s.auto_server as u8, s.lang));
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
}

// Update a download's status/progress; persist the history only when the status actually changes.
fn set(id: usize, status: &str, done: u64, total: u64, err: &str) {
    let changed = {
        let mut g = DLS.lock().unwrap();
        match g.iter_mut().find(|d| d.id == id) {
            Some(d) => { let ch = d.status != status; d.status = status.into(); d.done = done; d.total = total; d.error = err.into(); ch }
            None => false,
        }
    };
    if changed { save_history(); }
}

fn esc(s: &str) -> String { s.replace('\\', "\\\\").replace('\t', "\\t").replace('\n', "\\n") }
// Escape a string for safe inclusion inside a JSON string literal.
fn jesc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}
fn unesc(s: &str) -> String {
    let mut out = String::new(); let mut it = s.chars();
    while let Some(c) = it.next() { if c == '\\' { match it.next() { Some('t') => out.push('\t'), Some('n') => out.push('\n'), _ => out.push('\\') } } else { out.push(c); } }
    out
}
fn hist_path() -> String { format!("{}/.config/alldebrid-rs/history.txt", std::env::var("HOME").unwrap_or_default()) }
// Write the download list as tab-separated lines (escaped) so it survives restarts.
fn save_history() {
    let dir = format!("{}/.config/alldebrid-rs", std::env::var("HOME").unwrap_or_default());
    let _ = fs::create_dir_all(&dir);
    let g = DLS.lock().unwrap();
    let mut s = String::new();
    for d in g.iter() { s += &format!("{}\t{}\t{}\t{}\t{}\t{}\t{}\n", d.id, d.status, d.done, d.total, esc(&d.url), esc(&d.name), esc(&d.error)); }
    let _ = fs::write(hist_path(), s);
}
// Reload the history at startup; active statuses become "error"/"interrompu".
fn load_history() {
    if let Ok(t) = fs::read_to_string(hist_path()) {
        let mut g = DLS.lock().unwrap();
        for line in t.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() == 7 {
                let id: usize = f[0].parse().unwrap_or(0);
                NEXT_ID.store(id.max(NEXT_ID.load(Ordering::SeqCst)) + 1, Ordering::SeqCst);
                let mut st = f[1].to_string(); let mut er = unesc(f[6]);
                if matches!(st.as_str(), "queued" | "downloading" | "unlocking" | "paused") { st = "error".into(); er = "interrompu".into(); }
                g.push(Dl { id, url: unesc(f[4]), name: unesc(f[5]), status: st, done: f[2].parse().unwrap_or(0), total: f[3].parse().unwrap_or(0), error: er, direct: String::new(), auto: false, spd: 0 });
            }
        }
    }
}

mod tray;

fn main() {
    if std::env::args().any(|a| a == "--server") { server(); } else { tray::run(); }
}

fn server() {
    load_settings();
    load_history();
    let port = SETTINGS.lock().unwrap().port;
    let listener = TcpListener::bind(format!("127.0.0.1:{}", port)).unwrap();
    println!("alldebrid-rs sur http://127.0.0.1:{}", port);
    for stream in listener.incoming() { if let Ok(s) = stream { thread::spawn(|| handle(s)); } }
}

// Minimal HTTP/1.1 request reader: headers then body.
fn handle(mut s: TcpStream) {
    let mut buf = [0u8; 8192];
    let mut data = Vec::new();
    let mut head_end = None;
    loop {
        let n = match s.read(&mut buf) { Ok(n) => n, Err(_) => return };
        if n == 0 { return; }
        data.extend_from_slice(&buf[..n]);
        if let Some(p) = find(&data, b"\r\n\r\n") { head_end = Some(p + 4); break; }
        if data.len() > 65536 { break; }
    }
    let head_end = head_end.unwrap_or(data.len());
    let head = String::from_utf8_lossy(&data[..head_end]).to_string();
    let mut body = data[head_end..].to_vec();
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split(' ');
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let mut content_length = 0usize;
    for l in lines { let ll = l.to_lowercase(); if ll.starts_with("content-length:") { content_length = ll.split(':').nth(1).unwrap_or("0").trim().parse().unwrap_or(0); } }
    while body.len() < content_length { let n = match s.read(&mut buf) { Ok(n) => n, Err(_) => break }; if n == 0 { break; } body.extend_from_slice(&buf[..n]); }
    let body_str = String::from_utf8_lossy(&body).to_string();

    let route = path.split('?').next().unwrap_or(path).to_string();
    let (code, ctype, resp) = match (method, route.as_str()) {
        ("GET", "/") => (200, "text/html; charset=utf-8", INDEX.replace("SVRLANG", &SETTINGS.lock().unwrap().lang)),
        ("GET", "/api/health") => (200, "application/json", r#"{"ok":true}"#.to_string()),
        ("GET", "/api/settings") => { let s = SETTINGS.lock().unwrap(); (200, "application/json", format!("{{\"download_dir\":\"{}\",\"concurrency\":{},\"has_key\":{},\"host_dirs\":{}}}", jesc(&s.download_dir), s.concurrency, !s.api_key.is_empty(), s.host_dirs)) }
        ("POST", "/api/settings") => {
            let mut s = SETTINGS.lock().unwrap();
            if let Some(v) = field(&body_str, "download_dir") { s.download_dir = v; }
            if let Some(v) = field(&body_str, "api_key") { if !v.is_empty() { s.api_key = v; } }
            if let Some(v) = field(&body_str, "concurrency") { if let Ok(n) = v.parse() { s.concurrency = n; } }
            if let Some(v) = field(&body_str, "host_dirs") { s.host_dirs = v == "true" || v == "1"; }
            if let Some(v) = field(&body_str, "lang") { s.lang = v; }
            *SEM.lock().unwrap() = None; drop(s); save_settings();
            (200, "application/json", r#"{"ok":true}"#.to_string())
        }
        ("GET", "/api/status") => {
            // Lock PAUSED before DLS everywhere: the download loop takes PAUSED then set() takes DLS.
            let paused = *PAUSED.lock().unwrap();
            let g = DLS.lock().unwrap();
            let arr: Vec<String> = g.iter().map(|d| { let eta = if d.status == "downloading" { if d.spd > 0 && d.total > d.done { (d.total - d.done) / d.spd } else { 0 } } else { 0 }; format!("{{\"id\":{},\"url\":\"{}\",\"name\":\"{}\",\"status\":\"{}\",\"done\":{},\"total\":{},\"error\":\"{}\",\"direct\":\"{}\",\"eta\":{}}}", d.id, jesc(&d.url), jesc(&d.name), d.status, d.done, d.total, jesc(&d.error), jesc(&d.direct), eta) }).collect();
            (200, "application/json", format!("{{\"downloads\":[{}],\"paused\":{}}}", arr.join(","), paused))
        }
        ("POST", "/api/add") => {
            let urls = parse_urls(&body_str);
            let force = body_str.contains("\"force\":true");
            let mut out = Vec::new();
            for url in urls {
                let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
                let name = url_name(&url);
                if DLS.lock().unwrap().iter().any(|d| d.url == url) { out.push(format!("{{\"id\":{},\"status\":\"duplicate\"}}", id)); continue; }
                DLS.lock().unwrap().push(Dl { id, url: url.clone(), name, status: "queued".into(), done: 0, total: 0, error: String::new(), direct: String::new(), auto: force, spd: 0 });
                let key = SETTINGS.lock().unwrap().api_key.clone();
                let dir = SETTINGS.lock().unwrap().download_dir.clone();
                thread::spawn(move || run(id, url, key, dir));
                out.push(format!("{{\"id\":{},\"status\":\"queued\"}}", id));
            }
            (200, "application/json", format!("{{\"results\":[{}]}}", out.join(",")))
        }
        ("GET", "/api/browse") => {
            let q = path.split_once('?').map(|x| x.1).unwrap_or("");
            let raw = q.split("path=").nth(1).and_then(|s| s.split('&').next()).unwrap_or("").to_string();
            let cur = pdecode(&raw);
            let cur = if cur.is_empty() { std::env::var("HOME").unwrap_or_default() } else { cur };
            let mut dirs: Vec<String> = Vec::new();
            if let Ok(rd) = fs::read_dir(&cur) { for e in rd.flatten() { if e.path().is_dir() { dirs.push(e.file_name().to_string_lossy().to_string()); } } }
            dirs.sort();
            (200, "application/json", format!("{{\"path\":\"{}\",\"dirs\":[{}]}}", jesc(&cur), dirs.iter().map(|d| format!("\"{}\"", jesc(d))).collect::<Vec<_>>().join(",")))
        }
        ("POST", "/api/clear") => {
            DLS.lock().unwrap().retain(|d| matches!(d.status.as_str(), "queued" | "downloading" | "unlocking" | "exists"));
            save_history();
            (200, "application/json", r#"{"ok":true}"#.to_string())
        }
        ("POST", "/api/purge") => {
            DLS.lock().unwrap().retain(|d| d.status != "dead");
            save_history();
            (200, "application/json", r#"{"ok":true}"#.to_string())
        }
        ("POST", "/api/pause") => {
            let mut p = PAUSED.lock().unwrap(); *p = !*p; PAUSEV.notify_all();
            (200, "application/json", r#"{"ok":true}"#.to_string())
        }
        ("POST", "/api/stopall") => {
            let mut c = CANCEL.lock().unwrap();
            for d in DLS.lock().unwrap().iter() { if matches!(d.status.as_str(), "queued" | "downloading" | "unlocking" | "paused") { c.push(d.id); } }
            drop(c);
            PAUSEV.notify_all();
            (200, "application/json", r#"{"ok":true}"#.to_string())
        }
        ("POST", "/api/overwrite") => {
            let id = body_str.find("\"id\"").and_then(|i| { let r = &body_str[i + 4..]; let c = r.find(':')?; let d: String = r[c + 1..].chars().take_while(|ch| ch.is_ascii_digit()).collect(); d.parse().ok() }).unwrap_or(0);
            let mode: u8 = body_str.find("\"mode\":").and_then(|i| { let r = &body_str[i + 7..]; let d: String = r.chars().take_while(|ch| ch.is_ascii_digit()).collect(); d.parse().ok() }).unwrap_or(0);
            DEC.lock().unwrap().push((id, mode));
            DECV.notify_all();
            if !WAITING.lock().unwrap().contains(&id) {
                // Read SETTINGS before DLS: never hold DLS while waiting on SETTINGS.
                let (key, dir) = { let s = SETTINGS.lock().unwrap(); (s.api_key.clone(), s.download_dir.clone()) };
                if let Some(d) = DLS.lock().unwrap().iter().find(|d| d.id == id) {
                    let url = d.url.clone();
                    thread::spawn(move || run(id, url, key, dir));
                }
            }
            (200, "application/json", r#"{"ok":true}"#.to_string())
        }
        ("POST", "/api/retry") => {
            let id: usize = field(&body_str, "id").and_then(|v| v.parse().ok()).unwrap_or(0);
            // Read SETTINGS before DLS: never hold DLS while waiting on SETTINGS.
            let (key, dir) = { let s = SETTINGS.lock().unwrap(); (s.api_key.clone(), s.download_dir.clone()) };
            let url = {
                let g = DLS.lock().unwrap();
                match g.iter().find(|d| d.id == id) {
                    // Only retry finished entries: a second run on the same file would race the first.
                    Some(d) if matches!(d.status.as_str(), "error" | "abandoned" | "dead") => d.url.clone(),
                    _ => String::new(),
                }
            };
            if url.is_empty() { (404, "application/json", r#"{"ok":false}"#.to_string()) } else {
                if let Some(d) = DLS.lock().unwrap().iter_mut().find(|d| d.id == id) { d.done = 0; d.error = String::new(); d.status = "queued".into(); }
                thread::spawn(move || run(id, url, key, dir));
                (200, "application/json", r#"{"ok":true}"#.to_string())
            }
        }
        ("POST", "/api/remove") => {
            if let Some(i) = body_str.find("\"id\"") {
                let rest = &body_str[i + 4..];
                let c = rest.find(':').unwrap_or(0);
                let digits: String = rest[c + 1..].chars().take_while(|ch| ch.is_ascii_digit()).collect();
                if let Ok(id) = digits.parse::<usize>() {
                    CANCEL.lock().unwrap().push(id);
                    DLS.lock().unwrap().retain(|d| d.id != id);
                    save_history();
                }
            }
            (200, "application/json", r#"{"ok":true}"#.to_string())
        }
        ("GET", "/api/links") => {
            let g = LINKS.lock().unwrap();
            let arr: Vec<String> = g.iter().map(|l| format!("{{\"id\":{},\"url\":\"{}\",\"status\":\"{}\",\"need\":{}}}", l.id, jesc(&l.url), l.status, l.need)).collect();
            (200, "application/json", format!("{{\"links\":[{}]}}", arr.join(",")))
        }
        ("POST", "/api/links/add") => {
            let urls = parse_urls(&body_str);
            let key = SETTINGS.lock().unwrap().api_key.clone();
            let mut out = Vec::new();
            for url in urls {
                let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
                let st = if DLS.lock().unwrap().iter().any(|d| d.url == url) { "downloaded" } else { "checking" };
                LINKS.lock().unwrap().push(Lnk { id, url: url.clone(), status: st.into(), need: false });
                if st == "checking" { let k = key.clone(); thread::spawn(move || check_link(id, url, k)); }
                out.push(format!("{{\"id\":{},\"status\":\"{}\"}}", id, st));
            }
            (200, "application/json", format!("{{\"results\":[{}]}}", out.join(",")))
        }
        ("POST", "/api/links/remove") => {
            if let Some(i) = body_str.find("\"id\"") {
                let rest = &body_str[i + 4..];
                let c = rest.find(':').unwrap_or(0);
                let digits: String = rest[c + 1..].chars().take_while(|ch| ch.is_ascii_digit()).collect();
                if let Ok(id) = digits.parse::<usize>() { LINKS.lock().unwrap().retain(|l| l.id != id); }
            }
            (200, "application/json", r#"{"ok":true}"#.to_string())
        }
        ("POST", "/api/links/clean") => {
            LINKS.lock().unwrap().retain(|l| l.status != "dead");
            (200, "application/json", r#"{"ok":true}"#.to_string())
        }
        ("POST", "/api/links/send") => {
            let mut url = String::new();
            if let Some(i) = body_str.find("\"id\"") {
                let rest = &body_str[i + 4..];
                let c = rest.find(':').unwrap_or(0);
                let digits: String = rest[c + 1..].chars().take_while(|ch| ch.is_ascii_digit()).collect();
                if let Ok(id) = digits.parse::<usize>() {
                    let pos = LINKS.lock().unwrap().iter().position(|l| l.id == id);
                    if let Some(pos) = pos {
                        url = LINKS.lock().unwrap()[pos].url.clone();
                        LINKS.lock().unwrap().remove(pos);
                    }
                }
            }
            if !url.is_empty() { DLS.lock().unwrap().retain(|d| d.url != url); }
            enqueue(url, false);
            (200, "application/json", r#"{"ok":true}"#.to_string())
        }
        ("POST", "/api/links/download") => {
            let mut url = String::new();
            if let Some(i) = body_str.find("\"id\"") {
                let rest = &body_str[i + 4..];
                let c = rest.find(':').unwrap_or(0);
                let digits: String = rest[c + 1..].chars().take_while(|ch| ch.is_ascii_digit()).collect();
                if let Ok(id) = digits.parse::<usize>() {
                    let pos = LINKS.lock().unwrap().iter().position(|l| l.id == id);
                    if let Some(pos) = pos {
                        url = LINKS.lock().unwrap()[pos].url.clone();
                        LINKS.lock().unwrap().remove(pos);
                    }
                }
            }
            if !url.is_empty() { DLS.lock().unwrap().retain(|d| d.url != url); enqueue(url, true); }
            (200, "application/json", r#"{"ok":true}"#.to_string())
        }
        ("POST", "/api/links/downloadall") => {
            let force = body_str.contains("\"force\":true");
            let urls: Vec<String> = LINKS.lock().unwrap().iter().map(|l| l.url.clone()).collect();
            let n = urls.len();
            LINKS.lock().unwrap().retain(|l| !urls.contains(&l.url));
            for url in urls { DLS.lock().unwrap().retain(|d| d.url != url); enqueue(url, force); }
            (200, "application/json", format!("{{\"ok\":true,\"n\":{}}}", n))
        }
        ("POST", "/api/readd") => {
            let force = body_str.contains("\"force\":true");
            let urls: Vec<String> = DLS.lock().unwrap().iter().filter(|d| matches!(d.status.as_str(), "done" | "same" | "skipped" | "error" | "exists")).map(|d| d.url.clone()).collect();
            let n = urls.len();
            DLS.lock().unwrap().retain(|d| !urls.contains(&d.url));
            for url in urls { enqueue(url, force); }
            (200, "application/json", format!("{{\"ok\":true,\"n\":{}}}", n))
        }
        ("POST", "/api/links/cancelall") => {
            LINKS.lock().unwrap().clear();
            (200, "application/json", r#"{"ok":true}"#.to_string())
        }
        _ => (404, "text/plain", "not found".to_string()),
    };
    let reason = if code == 404 { "Not Found" } else { "OK" };
    let _ = write!(s, "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n", code, reason, ctype, resp.len());
    let _ = s.write_all(resp.as_bytes());
    let _ = s.flush();
}

fn enqueue(url: String, auto: bool) {
    if url.is_empty() || DLS.lock().unwrap().iter().any(|d| d.url == url) { return; }
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    let name = url_name(&url);
    DLS.lock().unwrap().push(Dl { id, url: url.clone(), name, status: "queued".into(), done: 0, total: 0, error: String::new(), direct: String::new(), auto, spd: 0 });
    let key = SETTINGS.lock().unwrap().api_key.clone();
    let dir = SETTINGS.lock().unwrap().download_dir.clone();
    thread::spawn(move || run(id, url, key, dir));
}

// Unlock a pasted link: dead if no "link" field; downloaded if the file already exists on disk.
fn check_link(id: usize, url: String, key: String) {
    let mut need = false;
    let st = if key.is_empty() { "pending".to_string() } else if url.starts_with("magnet:") || direct_link(&url) {
        // Magnets and direct links do not need an unlock: keep them pending.
        "pending".to_string()
    } else {
        match ureq::post("https://api.alldebrid.com/v4/link/unlock")
            .set("Authorization", &format!("Bearer {}", key))
            .timeout(Duration::from_secs(20))
            .send_form(&[("link", &url)]) {
            Ok(r) => {
                let t = r.into_string().unwrap_or_default();
                let fsz: u64 = t.find("\"filesize\":").and_then(|i| { let r = &t[i + 10..]; let d: String = r.chars().take_while(|c| c.is_ascii_digit()).collect(); d.parse().ok() }).unwrap_or(0);
                if !t.contains("\"link\":\"") || fsz == 0 { "pending".to_string() } else {
                    let mut name = match t.find("\"filename\":\"") {
                        Some(i) => {
                            let r = &t[i + 12..]; let mut s = String::new(); let mut it = r.chars();
                            while let Some(c) = it.next() { if c == '\\' { match it.next() { Some('"') => s.push('"'), Some('\\') => s.push('\\'), Some('u') => { let mut h = String::new(); for _ in 0..4 { if let Some(x) = it.next() { h.push(x); } } match u32::from_str_radix(&h, 16) { Ok(v) => s.push(char::from_u32(v).unwrap_or('?')), Err(_) => s.push_str(&h), } } Some(c2) => s.push(c2), None => break } } else if c == '"' { break } else { s.push(c); } }
                            s
                        }
                        None => String::new(),
                    };
                    if name.is_empty() { name = url_name(&url); }
                    let dir = SETTINGS.lock().unwrap().download_dir.clone();
                    let host = url.split("://").nth(1).and_then(|s| s.split('/').next()).unwrap_or("dl").to_string();
                    let dir2 = if SETTINGS.lock().unwrap().host_dirs { format!("{}/{}", dir, host) } else { dir };
                    need = !name.is_empty() && std::path::Path::new(&format!("{}/{}", dir2, name)).exists();
                    if need { "downloaded".to_string() } else { "pending".to_string() }
                }
            }
            Err(_) => "pending".to_string(),
        }
    };
    if let Some(l) = LINKS.lock().unwrap().iter_mut().find(|l| l.id == id) { l.status = st; l.need = need; }
}

// Full download pipeline: unlock, conflict handling, segmented transfer, concat, cleanup.
fn run(id: usize, url: String, key: String, dir: String) {
    let res = download(id, &url, &key, &dir);
    CANCEL.lock().unwrap().retain(|&x| x != id);
    match res {
        Ok(sz) => {
            let cur = DLS.lock().unwrap().iter().find(|d| d.id == id).map(|d| d.status.clone()).unwrap_or_default();
            if cur != "skipped" && cur != "same" && cur != "dead" { set(id, "done", sz, sz, ""); }
        }
        Err(e) => set(id, if e == "annulé" { "abandoned" } else { "error" }, 0, 0, &e),
    }
}

// A URL ending with a known file extension is a normal direct link:
// download it from the host, no AllDebrid unlock needed.
fn direct_link(url: &str) -> bool {
    let path = url.split("://").nth(1).unwrap_or(url).split(['?', '#']).next().unwrap_or("");
    matches!(path.rsplit('.').next(), Some(e)
        if ["zip", "mkv", "mp4", "avi", "mov", "webm", "ts", "tar", "gz", "xz", "bz2", "7z", "rar", "pdf", "epub", "iso", "exe", "apk", "dmg", "png", "jpg", "jpeg", "gif", "webp", "mp3", "flac", "ogg", "wav", "bin"].contains(&e))
}

// Magnet flow: upload, poll until ready, then take the largest file link.
fn magnet_unlock(url: &str, key: &str) -> Result<(String, u64, String), String> {
    let resp = ureq::post("https://api.alldebrid.com/v4/magnet/upload")
        .set("Authorization", &format!("Bearer {}", key))
        .timeout(Duration::from_secs(20))
        .send_form(&[("magnets[0]", url)]).map_err(|e| e.to_string())?;
    let text = resp.into_string().map_err(|e| e.to_string())?;
    let mid = text.find("\"id\":").and_then(|i| { let r = text[i + 5..].strip_prefix('"').unwrap_or(&text[i + 5..]).to_string(); let s: String = r.chars().take_while(|c| c.is_ascii_digit()).collect(); if s.is_empty() { None } else { Some(s) } }).ok_or_else(|| format!("magnet: upload {}", text.chars().take(140).collect::<String>()))?;
    let mut ready = false;
    for _ in 0..60 {
        let st = ureq::post("https://api.alldebrid.com/v4.1/magnet/status")
            .set("Authorization", &format!("Bearer {}", key))
            .timeout(Duration::from_secs(20))
            .send_form(&[("id[]", &mid)]).map_err(|e| e.to_string())?;
        let t = st.into_string().map_err(|e| e.to_string())?;
        if t.contains("\"status\":4") || t.contains("\"status\":\"4\"") || t.contains("\"processingPerc\":100") { ready = true; break; }
        thread::sleep(Duration::from_secs(2));
    }
    if !ready { return Err("magnet: pas prêt".into()); }
    let fr = ureq::post("https://api.alldebrid.com/v4/magnet/files")
        .set("Authorization", &format!("Bearer {}", key))
        .timeout(Duration::from_secs(20))
        .send_form(&[("id[]", &mid)]).map_err(|e| e.to_string())?;
    let ft = fr.into_string().map_err(|e| e.to_string())?;
    let mut best = (0u64, String::new(), String::new());
    let mut rest = &ft[..];
    while let Some(p) = rest.find("\"s\":") {
        let r = &rest[p + 4..];
        let sz: String = r.chars().take_while(|c| c.is_ascii_digit()).collect();
        let sz: u64 = sz.parse().unwrap_or(0);
        let ln = rest[p..].find("\"l\":\"").map(|q| { let r = &rest[p + q + 5..]; r.chars().take_while(|c| *c != '"').collect::<String>() }).unwrap_or_default();
        let nm = rest[p..].find("\"n\":\"").map(|q| { let r = &rest[p + q + 5..]; r.chars().take_while(|c| *c != '"').collect::<String>() }).unwrap_or_default();
        if sz > best.0 && !ln.is_empty() { best = (sz, ln, nm); }
        rest = &rest[p + 4..];
    }
    if best.1.is_empty() { return Err("magnet: aucun fichier".into()); }
    Ok((best.1, best.0, if best.2.is_empty() { "magnet".to_string() } else { best.2 }))
}

fn download(id: usize, url: &str, key: &str, dir: &str) -> Result<u64, String> {
    let (direct, filesize, name0) = if url.starts_with("magnet:") {
        magnet_unlock(url, key)?
    } else if direct_link(url) {
        (url.to_string(), 0u64, url_name(url))
    } else if key.is_empty() {
        (url.to_string(), 0u64, url_name(url))
    } else {
        set(id, "unlocking", 0, 0, "");
        let resp = ureq::post("https://api.alldebrid.com/v4/link/unlock")
            .set("Authorization", &format!("Bearer {}", key))
            .timeout(Duration::from_secs(20))
            .send_form(&[("link", url)]).map_err(|e| e.to_string())?;
        let text = resp.into_string().map_err(|e| e.to_string())?;
        let opt = match text.find("\"link\":\"") {
            Some(i) => {
                let rest = &text[i + 8..];
                let q = rest.find('"').ok_or("lien mal formé")?;
                let direct = rest[..q].replace("\\/", "/");
                let filesize: u64 = text.find("\"filesize\":").and_then(|i| { let r = &text[i + 10..]; let d: String = r.chars().take_while(|c| c.is_ascii_digit()).collect(); d.parse().ok() }).unwrap_or(0);
                let name0 = match text.find("\"filename\":\"") {
                    Some(i) => {
                        let r = &text[i + 12..]; let mut s = String::new(); let mut it = r.chars();
                        while let Some(c) = it.next() { if c == '\\' { match it.next() { Some('"') => s.push('"'), Some('\\') => s.push('\\'), Some('u') => { let mut h = String::new(); for _ in 0..4 { if let Some(x) = it.next() { h.push(x); } } match u32::from_str_radix(&h, 16) { Ok(v) => s.push(char::from_u32(v).unwrap_or('?')), Err(_) => s.push_str(&h), } } Some(c2) => s.push(c2), None => break } } else if c == '"' { break } else { s.push(c); } }
                        if s.is_empty() { url_name(url) } else { s }
                    }
                    None => url_name(url),
                };
                Some((direct, filesize, name0))
            }
            // No link returned (unsupported host, plain page): fall back to a direct download.
            // Magnets are not downloadable directly: surface the unlock failure.
            None => {
                if url.starts_with("magnet:") { set(id, "error", 0, 0, "unlock"); return Err("unlock".into()); }
                None
            }
        };
        match opt {
            Some(x) => x,
            None => (url.to_string(), 0u64, url_name(url)),
        }
    };
    if let Some(d) = DLS.lock().unwrap().iter_mut().find(|d| d.id == id) { d.direct = direct.clone(); d.name = name0.clone(); }
    let host = url.split("://").nth(1).and_then(|s| s.split('/').next()).unwrap_or("dl").to_string();
    let dir2 = if SETTINGS.lock().unwrap().host_dirs { format!("{}/{}", dir, host) } else { dir.to_string() };
    let _ = fs::create_dir_all(&dir2);
    let mut name = name0.clone();
    let mut path0 = format!("{}/{}", dir2, name);
    if std::path::Path::new(&path0).exists() {
        let local = fs::metadata(&path0).map(|m| m.len()).unwrap_or(0);
        if filesize > 0 && filesize == local { set(id, "same", 0, filesize, ""); return Ok(filesize); }
        WAITING.lock().unwrap().push(id);
        set(id, "exists", 0, filesize, "");
        let auto = DLS.lock().unwrap().iter().find(|d| d.id == id).map(|d| d.auto).unwrap_or(false);
        let mode = if auto { 1u8 } else {
            loop {
                let mut g = DEC.lock().unwrap();
                if let Some(p) = g.iter().position(|(i, _)| *i == id) { let (_, m) = g.remove(p); break m; }
                g = DECV.wait(g).unwrap();
            }
        };
        WAITING.lock().unwrap().retain(|&x| x != id);
        if mode == 0 { set(id, "skipped", 0, filesize, ""); return Ok(0); }
        if mode == 2 {
            let ext = name.rfind('.').map(|p| name[p..].to_string()).unwrap_or_default();
            let stem = name.rfind('.').map(|p| name[..p].to_string()).unwrap_or(name.clone());
            let mut n = 1;
            let mut cand = if ext.is_empty() { format!("{} ({})", stem, n) } else { format!("{} ({}){}", stem, n, ext) };
            while std::path::Path::new(&format!("{}/{}", dir2, cand)).exists() { n += 1; cand = if ext.is_empty() { format!("{} ({})", stem, n) } else { format!("{} ({}){}", stem, n, ext) }; }
            name = cand;
            path0 = format!("{}/{}", dir2, name);
            if let Some(d) = DLS.lock().unwrap().iter_mut().find(|d| d.id == id) { d.name = name.clone(); }
        }
    }
    set(id, "downloading", 0, filesize, "");
    let mut filesize = filesize;
    if filesize == 0 {
        // Probe size with a 2-byte Range request; fall back to HEAD if it fails.
        if let Ok(r) = ureq::get(&direct).set("Range", "bytes=0-1").timeout(Duration::from_secs(10)).call() {
            filesize = r.header("Content-Range").and_then(|c| c.rsplit('/').next()).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
        }
        if filesize == 0 {
            if let Ok(r) = ureq::head(&direct).timeout(Duration::from_secs(10)).call() {
                filesize = r.header("Content-Length").and_then(|v| v.trim().parse().ok()).unwrap_or(0);
            }
        }
    }
    let known = filesize > 0;
    eprintln!("[dl] id={} filesize={} known={}", id, filesize, known);
    // Read concurrency before taking SEM: /api/settings holds SETTINGS then takes SEM.
    let conc = SETTINGS.lock().unwrap().concurrency;
    let lim = { let mut g = SEM.lock().unwrap(); g.get_or_insert_with(|| Arc::new(Lim::new(conc))).clone() };
    lim.acquire();
    let nseg = if known && filesize > 16 * 1024 * 1024 { 4 } else { 1 };
    let done = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::new();
    for i in 0..nseg {
        let start = if known { filesize * i / nseg } else { 0 };
        let end = if !known { 0 } else if i == nseg - 1 { filesize } else { filesize * (i + 1) / nseg };
        if known && end <= start { continue; }
        let part = format!("{}/.{}.part{}", dir2, name, i);
        if let Ok(m) = fs::metadata(&part) { if m.len() + start >= end { continue; } }
        let d2 = direct.clone(); let dc = done.clone();
        eprintln!("[dl] seg {} start={} end={} part={}", i, start, end, part);
        handles.push(thread::spawn(move || seg(&d2, &part, start, end, id, dc)));
    }
    let t0 = Instant::now();
    let mut last = 0u64;
    loop {
        let d = done.load(Ordering::SeqCst);
        let el = t0.elapsed().as_secs_f64();
        if el > 0.5 { let sp = ((d - last) as f64 / el) as u64; if let Some(x) = DLS.lock().unwrap().iter_mut().find(|x| x.id == id) { x.spd = sp; } last = d; }
        let paused = { let p = PAUSED.lock().unwrap(); *p };
        set(id, if paused { "paused" } else { "downloading" }, d, filesize, "");
        if handles.iter().all(|h| h.is_finished()) { break; }
        if CANCEL.lock().unwrap().contains(&id) { break; }
        thread::sleep(Duration::from_millis(400));
    }
    lim.release();
    if CANCEL.lock().unwrap().contains(&id) { for i in 0..nseg { let _ = fs::remove_file(format!("{}/.{}.part{}", dir2, name, i)); } return Err("annulé".into()); }
    let mut err = None;
    for h in handles {
        // join() yields Result<Result<(),String>,_>: catch the inner Err too, else segment errors are swallowed.
        match h.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => err = Some(e),
            Err(_) => err = Some("segment échoué".to_string()),
        }
    }
    if let Some(e) = err { for i in 0..nseg { let _ = fs::remove_file(format!("{}/.{}.part{}", dir2, name, i)); } return Err(e); }
    let mut out = fs::File::create(&path0).map_err(|e| e.to_string())?;
    eprintln!("[dl] concat -> {}", path0);
    for i in 0..nseg {
        let part = format!("{}/.{}.part{}", dir2, name, i);
        if let Ok(m) = fs::metadata(&part) { eprintln!("[dl] part {} size={}", part, m.len()); }
        if let Ok(mut p) = fs::File::open(&part) {
            let mut buf = [0u8; 65536];
            loop { let n = p.read(&mut buf).map_err(|e| e.to_string())?; if n == 0 { break; } out.write_all(&buf[..n]).map_err(|e| e.to_string())?; }
            let _ = fs::remove_file(&part);
        }
    }
    drop(out);
    let sz = fs::metadata(&path0).map(|m| m.len()).unwrap_or(0);
    if known && sz != filesize { let _ = fs::remove_file(&path0); return Err(format!("taille incohérente {} != {}", sz, filesize)); }
    // Direct fallback on an unsupported host can return the host's HTML page instead of a file.
    if !known && sz < 1048576 {
        if let Ok(mut pf) = fs::File::open(&path0) {
            use std::io::Read;
            let mut probe = [0u8; 512];
            let n = pf.read(&mut probe).unwrap_or(0);
            let s = String::from_utf8_lossy(&probe[..n]).to_lowercase();
            if s.starts_with("<!doctype") || s.starts_with("<html") {
                let _ = fs::remove_file(&path0);
                return Err("page HTML reçue au lieu du fichier (hôte non supporté par AllDebrid)".into());
            }
        }
    }
    Ok(sz)
}

// Download one byte range into a hidden .part file; resumable, pause- and cancel-aware.
fn seg(direct: &str, part: &str, start: u64, end: u64, id: usize, done: Arc<AtomicU64>) -> Result<(), String> {
    let mut pos = start;
    if let Ok(m) = fs::metadata(part) { pos = start + m.len(); }
    eprintln!("[seg] {} pos={} end={}", part, pos, end);
    if end > 0 && pos >= end { return Ok(()); }
    let mut f = OpenOptions::new().create(true).write(true).append(pos > start).open(part).map_err(|e| e.to_string())?;
    // Plain GET (unknown size) can come back empty under server load: retry a couple of times.
    let mut tries = 0;
    loop {
        tries += 1;
        let req = ureq::get(direct).timeout(Duration::from_secs(30));
        let r = if end > 0 { req.set("Range", &format!("bytes={}-{}", pos, end - 1)).call() } else { req.call() }.map_err(|e| e.to_string())?;
        let mut reader = r.into_reader();
        let mut buf = [0u8; 65536];
        let mut got = 0u64;
        loop {
            {
                let mut p = PAUSED.lock().unwrap();
                while *p { if CANCEL.lock().unwrap().contains(&id) { return Err("annulé".into()); } p = PAUSEV.wait(p).unwrap(); }
            }
            if CANCEL.lock().unwrap().contains(&id) { return Err("annulé".into()); }
            // A read error (host cut the stream) ends this attempt; the retry logic below resumes the missing range.
            let n = match reader.read(&mut buf) { Ok(n) => n, Err(_) => break };
            if n == 0 { break; }
            f.write_all(&buf[..n]).map_err(|e| e.to_string())?;
            done.fetch_add(n as u64, Ordering::SeqCst);
            got += n as u64;
        }
        eprintln!("[seg] loop-end got={} tries={} pos={} end={}", got, tries, pos, end);
        // Short transfer (server cut the stream): resume the missing range.
        if end > 0 && pos + got < end && tries < 8 { eprintln!("[seg] retry {} got={} missing={}", part, got, end - pos - got); pos += got; thread::sleep(Duration::from_millis(300)); continue; }
        if end == 0 && got == 0 && tries < 3 { thread::sleep(Duration::from_millis(500)); continue; }
        if end > 0 && pos + got < end { return Err(format!("segment incomplet {} sur {} après {} essais", pos + got, end, tries)); }
        eprintln!("[seg] end {} got={} pos={} tries={}", part, got, pos, tries);
        break;
    }
    Ok(())
}

fn pdecode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'+' { out.push(b' '); i += 1; continue; }
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) { out.push(v); i += 3; continue; }
        }
        out.push(b[i]); i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> { hay.windows(needle.len()).position(|w| w == needle) }
fn field(body: &str, name: &str) -> Option<String> {
    let i = body.find(&format!("\"{}\"", name))?;
    let rest = &body[i..];
    let c = rest.find(':')?;
    let rest = &rest[c + 1..];
    if rest.starts_with('"') {
        let q2 = rest[1..].find('"')?;
        Some(rest[1..1 + q2].to_string())
    } else {
        let e = rest.find(|c| c == ',' || c == '}')?;
        Some(rest[..e].trim().to_string())
    }
}
// Derive a clean file name from a URL: last path segment, query stripped, .html suffix removed.
fn url_name(url: &str) -> String {
    let last = url.rsplit('/').next().unwrap_or("download");
    let last = last.split('?').next().unwrap_or(last);
    let last = last.trim_end_matches(".html");
    if last.is_empty() { "download".to_string() } else { last.to_string() }
}

fn parse_urls(body: &str) -> Vec<String> {
    if let Some(i) = body.find("\"urls\"") {
        let rest = &body[i..];
        let b = match rest.find('[') { Some(b) => b, None => return vec![] };
        let rest = &rest[b..];
        let mut out = Vec::new();
        let mut pos = 0;
        while let Some(q1) = rest[pos..].find('"') {
            let s = pos + q1 + 1;
            match rest[s..].find('"') {
                Some(q2) => { out.push(rest[s..s + q2].to_string()); pos = s + q2 + 1; }
                None => break,
            }
        }
        return out;
    }
    match field(body, "url") { Some(u) => vec![u], None => vec![] }
}

// Single-page UI served at /: tabs, i18n (6 languages), lists, settings.
const INDEX: &str = r#"<!doctype html><html lang="fr"><meta charset="utf-8"><title>AllDebrid RS</title>
<style>
:root{--bg:#0b0e14;--card:#131722;--line:#232a36;--txt:#e6e9ef;--mut:#8b94a3;--acc:#4f8cff;--ok:#2ea06a}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,sans-serif;background:radial-gradient(1200px 600px at 70% -10%,#16203a 0%,var(--bg) 55%);color:var(--txt);min-height:100vh;display:flex;flex-direction:column}
.wrap{max-width:1080px;margin:0 auto;padding:2.5rem 1rem 0;flex:1;display:flex;flex-direction:column;width:100%}
h1{font-size:1.4rem;margin:0 0 1.2rem}h1 span{color:var(--acc)}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:1.1rem;margin-bottom:1.1rem}
textarea{width:100%;height:96px;background:#0d1119;border:1px solid var(--line);border-radius:10px;color:var(--txt);padding:.7rem;font-family:monospace;resize:vertical}
button{background:var(--acc);color:#fff;border:0;border-radius:8px;padding:.5rem .9rem;cursor:pointer;font-weight:600}
button.ghost{background:var(--acc);border:0}
button:disabled{opacity:.35;cursor:default}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:1rem}
.field label{display:block;font-size:.75rem;color:var(--mut);margin-bottom:.3rem}
.field input{width:100%;background:#0d1119;border:1px solid var(--line);border-radius:8px;color:var(--txt);padding:.5rem}
.field input[type=checkbox]{width:auto;accent-color:var(--acc)}
.row{display:flex;gap:.6rem;align-items:center;margin-top:.6rem;flex-wrap:wrap;justify-content:center}
.item{border:1px solid var(--line);border-radius:10px;padding:.6rem;margin:.5rem 0;background:#0d1119}
.listbox{border:1px solid var(--line);border-radius:10px;background:#0a0d13;padding:.6rem;margin-top:.8rem;overflow:auto;flex:1}
.item .name{font-family:monospace;font-size:.8rem;font-weight:700;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;text-align:center}
.item .url{font-size:.68rem;color:var(--mut);font-weight:400;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;text-align:center;margin-top:.15rem}
.bar{flex:1;height:6px;background:#1b2230;border-radius:3px;overflow:hidden}
.bar>div{height:100%;background:var(--ok)}
.meta{font-size:.7rem;color:var(--mut);margin-top:.3rem;text-align:center}
.tabs{display:flex;gap:.3rem}
.tabs button{border-radius:10px 10px 0 0;border:1px solid var(--line);border-bottom:0;background:#0d1119;color:var(--mut);padding:.5rem 1.1rem}
#cardL,#cardD,#cardS{border-top-left-radius:0;flex:1;overflow:auto;margin-bottom:0;display:flex;flex-direction:column}
.tabs button.on{background:var(--card);color:var(--txt);border-color:var(--acc);margin-bottom:-1px}
.box{display:inline-flex;flex-wrap:wrap;gap:.5rem;align-items:center;justify-content:center;border:1px solid var(--line);background:#0d1119;border-radius:10px;padding:.45rem .6rem;margin:.25rem .4rem .25rem 0}
.cap{flex-basis:100%;font-size:.62rem;color:var(--mut);letter-spacing:.05em;margin-bottom:.1rem;text-align:center}
@media (max-width:600px){.wrap{padding:1rem .5rem}h1{font-size:1.1rem}.grid2{grid-template-columns:1fr}button{padding:.45rem .6rem;font-size:.8rem}.item .row{gap:.4rem}}
@media (min-width:1200px){.wrap{max-width:1440px}}
#modal{position:fixed;inset:0;background:rgba(0,0,0,.6);display:none;align-items:center;justify-content:center}
#modal .box{background:var(--card);border:1px solid var(--line);border-radius:12px;width:420px;max-height:70vh;overflow:auto;padding:1rem}
#modal .d{padding:.4rem .5rem;border-radius:6px;cursor:pointer}#modal .d:hover{background:#1b2230}
</style>
<body><div class="wrap">
<h1>AllDebrid <span>RS</span> <select id="lang" onchange="setLang()" style="float:right;background:#0d1119;border:1px solid var(--line);border-radius:8px;color:var(--txt)"><option value="fr">FR</option><option value="en">EN</option><option value="es">ES</option><option value="de">DE</option><option value="it">IT</option><option value="pt">PT</option></select></h1>
<div class="tabs" style="position:relative;z-index:1"><button id="tabL" class="on" data-i18n="tabLinks" onclick="setTab('l')">Liens collés</button><button id="tabD" data-i18n="tabDl" onclick="setTab('d')">Téléchargements</button><button id="tabS" data-i18n="settings" onclick="setTab('s')">Réglages</button></div>
<div class="card" id="cardL" style="border-color:var(--acc)">
<textarea id="u" data-i18n-ph="ph" placeholder="un lien par ligne..."></textarea>
<div class="row"><button data-i18n="add" onclick="go()">Ajouter</button></div>
<div class="listbox" id="listL"></div>
</div>
<div class="card" id="cardD" style="display:none"><div class="row" id="barD" style="margin-bottom:.5rem"></div><div id="msgD" style="color:#f87171;font-size:.8rem;text-align:center;margin-bottom:.4rem"></div><div class="listbox" id="list"></div><div class="row" id="barB" style="margin-top:.6rem"></div></div>
<div class="card" id="cardS" style="display:none">
<div class="grid2">
<div class="field"><label data-i18n="dir">Télécharger vers</label><input id="dir" readonly data-i18n-ph="nodir" placeholder="Aucun dossier choisi"><div class="row"><button class="ghost" data-i18n="browse" onclick="openBrowse()">Parcourir…</button></div><label style="font-size:.8rem;color:var(--txt);margin-top:.5rem;text-align:left"><input type="checkbox" id="hd"> <span data-i18n="hostdirs">Sous-dossiers par hébergeur</span></label></div>
<div class="field"><label data-i18n="key">Clé AllDebrid</label><input id="key" type="password" data-i18n-ph="keyph" placeholder="ta clé API"></div>
</div>
<div class="row" style="margin-top:.8rem;justify-content:flex-start"><label data-i18n="conc" style="font-size:.75rem;color:var(--mut)">DL concurrents</label><input id="conc" type="number" min="1" style="width:70px;background:#0d1119;border:1px solid var(--line);border-radius:8px;color:var(--txt);padding:.4rem"></div>
<div class="row" style="margin-top:.8rem"><button data-i18n="save" onclick="save()">Enregistrer</button></div>
</div>
</div>
<div id="modal"><div class="box"><div id="bpath" style="font-family:monospace;font-size:.75rem;color:var(--mut)"></div><div id="blist"></div><div class="row"><button class="ghost" onclick="up()">..</button><button onclick="choose()">Choisir ce dossier</button></div></div></div>
<script>
function esc(s){return s.replace(/&/g,'&amp;').replace(/</g,'&lt;')}
const TW=()=>`<div style="height:100%;min-height:220px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:.6rem"><img src='data:image/png;base64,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' alt='' style='max-height:340px;max-width:80%;filter:drop-shadow(0 0 6px rgba(96,165,250,.9)) drop-shadow(0 0 18px rgba(79,140,255,.6)) drop-shadow(0 0 32px rgba(79,140,255,.4)'/><div data-i18n="emptyMsg" style="color:var(--mut);font-size:.9rem">${t('emptyMsg')}</div></div>`;
async function go(){const urls=document.getElementById('u').value.match(/https?:\/\/[^\s"'<>]+/g)||[];await fetch('/api/links/add',{method:'POST',body:JSON.stringify({urls})});document.getElementById('u').value='';refreshL();}
const MASK='*****************';
const L={
fr:{downloads:"Téléchargements",settings:"Réglages",dir:"Télécharger vers",key:"Clé AllDebrid",conc:"Nombre de téléchargements simultanés",download:"Télécharger",browse:"Parcourir…",save:"Sauvegarder la configuration",allIgnore:"Tout ignorer",allDel:"Tout supprimer",allDelFin:"Supprimer terminés",cancel:"Annuler",del:"Supprimer",overwrite:"Écraser",ignore:"Ignorer",rename:"Renommer",ph:"un lien par ligne...",nodir:"Aucun dossier choisi",keyph:"ta clé API",pause:"Tout en pause",resume:"Tout reprendre",stopall:"Tout arrêter",tabLinks:"Liens collés",tabDl:"Téléchargements",add:"Ajouter",send:"Envoyer",clean:"Nettoyer les liens morts",allDl:"Tout télécharger",allCancel:"Tout annuler",force:"Forcer",tipClean:"Retire les liens morts de la liste.",tipCancel:"Vide toute la liste des liens collés.",tipDl:"Télécharge le lien. Si le fichier existe déjà, te propose d'écraser ou d'ignorer.",tipForce:"Télécharge le lien et écrase sans demander le fichier existant.",needPol:"Des fichiers existent déjà : choisis Écraser, Renommer ou Ignorer, ou lance (Forcer).",emptyMsg:"C'est bien vide ici !",gL:"Liens",gF:"Si le fichier existe déjà :",gD:"Téléchargements",hostdirs:"Sous-dossiers par hébergeur",purgeDead:"Effacer morts",gDl:"Gestion des Téléchargements",gFile:"Gestion de la file d'attente",retry:"Réessayer"},
en:{downloads:"Downloads",settings:"Settings",dir:"Download to",key:"AllDebrid key",conc:"Number of simultaneous downloads",download:"Download",browse:"Browse…",save:"Save configuration",allIgnore:"Ignore all",allDel:"Delete all",allDelFin:"Delete finished",cancel:"Cancel",del:"Delete",overwrite:"Overwrite",ignore:"Ignore",rename:"Rename",ph:"one link per line...",nodir:"No folder chosen",keyph:"your API key",pause:"Pause all",resume:"Resume all",stopall:"Stop all",tabLinks:"Pasted links",tabDl:"Downloads",add:"Add",send:"Send",clean:"Clean dead links",allDl:"Download all",allCancel:"Cancel all",force:"Force",tipClean:"Removes dead links from the list.",tipCancel:"Empties the whole pasted-links list.",tipDl:"Downloads the link. If the file exists, asks to overwrite or ignore.",tipForce:"Downloads the link and overwrites the existing file without asking.",needPol:"Some files already exist: choose Overwrite, Rename or Ignore, or use (Force).",emptyMsg:"It's pretty empty here!",gL:"Links",gF:"If the file already exists:",gD:"Downloads",hostdirs:"Hoster subfolders",purgeDead:"Delete dead",gDl:"Download management",gFile:"Queue management",retry:"Retry"},
es:{downloads:"Descargas",settings:"Ajustes",dir:"Descargar en",key:"Clave AllDebrid",conc:"Número de descargas simultáneas",download:"Descargar",browse:"Explorar…",save:"Guardar configuración",allIgnore:"Ignorar todo",allDel:"Eliminar todo",allDelFin:"Borrar terminados",cancel:"Cancelar",del:"Eliminar",overwrite:"Sobrescribir",ignore:"Ignorar",rename:"Renombrar",ph:"un enlace por línea...",nodir:"Ninguna carpeta",keyph:"tu clave API",pause:"Pausa todo",resume:"Reanudar todo",stopall:"Detener todo",tabLinks:"Enlaces pegados",tabDl:"Descargas",add:"Añadir",send:"Enviar",clean:"Limpiar enlaces muertos",allDl:"Descargar todo",allCancel:"Cancelar todo",force:"Forzar",tipClean:"Quita los enlaces muertos de la lista.",tipCancel:"Vacía toda la lista de enlaces pegados.",tipDl:"Descarga el enlace. Si el archivo existe, pregunta sobrescribir o ignorar.",tipForce:"Descarga el enlace y sobrescribe el archivo existente sin preguntar.",needPol:"Ya existen archivos: elige Sobrescribir, Renombrar o Ignorar, o usa (Forzar).",emptyMsg:"¡Qué vacío aquí!",gL:"Enlaces",gF:"Si el archivo ya existe:",gD:"Descargas",hostdirs:"Subcarpetas por hoster",purgeDead:"Borrar muertos",gDl:"Gestión de descargas",gFile:"Gestión de la cola",retry:"Reintentar"},
de:{downloads:"Downloads",settings:"Einstellungen",dir:"Download nach",key:"AllDebrid-Schlüssel",conc:"Anzahl gleichzeitiger Downloads",download:"Download",browse:"Durchsuchen…",save:"Konfiguration speichern",allIgnore:"Alle ignorieren",allDel:"Alle löschen",allDelFin:"Fertige löschen",cancel:"Abbrechen",del:"Löschen",overwrite:"Überschreiben",ignore:"Ignorieren",rename:"Umbenennen",ph:"ein Link pro Zeile...",nodir:"Kein Ordner",keyph:"dein API-Schlüssel",pause:"Alle pausieren",resume:"Alle fortsetzen",stopall:"Alle stoppen",tabLinks:"Eingefügte Links",tabDl:"Downloads",add:"Hinzufügen",send:"Senden",clean:"Tote Links entfernen",allDl:"Alle laden",allCancel:"Alle abbrechen",force:"Erzwingen",tipClean:"Entfernt tote Links aus der Liste.",tipCancel:"Leert die gesamte Liste eingefügter Links.",tipDl:"Lädt den Link. Wenn die Datei existiert, fragt nach Überschreiben oder Ignorieren.",tipForce:"Lädt den Link und überschreibt die vorhandene Datei ohne Nachfrage.",needPol:"Dateien existieren bereits: wähle Überschreiben, Umbenennen oder Ignorieren, oder nutze (Erzwingen).",emptyMsg:"Es ist schön leer hier!",gL:"Links",gF:"Wenn die Datei bereits existiert:",gD:"Downloads",hostdirs:"Unterordner pro Hoster",purgeDead:"Tote löschen",gDl:"Download-Verwaltung",gFile:"Warteschlangenverwaltung",retry:"Wiederholen"},
it:{downloads:"Download",settings:"Impostazioni",dir:"Scarica in",key:"Chiave AllDebrid",conc:"Numero di download simultanei",download:"Scarica",browse:"Sfoglia…",save:"Salva configurazione",allIgnore:"Ignora tutto",allDel:"Elimina tutto",allDelFin:"Elimina finiti",cancel:"Annulla",del:"Elimina",overwrite:"Sovrascrivi",ignore:"Ignora",rename:"Rinomina",ph:"un link per riga...",nodir:"Nessuna cartella",keyph:"la tua chiave API",pause:"Pausa tutto",resume:"Riprendi tutto",stopall:"Ferma tutto",tabLinks:"Link incollati",tabDl:"Download",add:"Aggiungi",send:"Invia",clean:"Pulisci link morti",allDl:"Scarica tutto",allCancel:"Annulla tutto",force:"Forza",tipClean:"Rimuove i link morti dalla lista.",tipCancel:"Svuota tutta la lista di link incollati.",tipDl:"Scarica il link. Se il file esiste, chiede se sovrascrivere o ignorare.",tipForce:"Scarica il link e sovrascrive il file esistente senza chiedere.",needPol:"Alcuni file esistono già: scegli Sovrascrivi, Rinomina o Ignora, o usa (Forza).",emptyMsg:"Che vuoto qua!",gL:"Link",gF:"Se il file esiste già:",gD:"Downloads",hostdirs:"Sottocartelle per hoster",purgeDead:"Elimina morti",gDl:"Gestione download",gFile:"Gestione coda",retry:"Riprova"},
pt:{downloads:"Downloads",settings:"Configurações",dir:"Baixar para",key:"Chave AllDebrid",conc:"Número de downloads simultâneos",download:"Baixar",browse:"Procurar…",save:"Salvar configuração",allIgnore:"Ignorar tudo",allDel:"Excluir tudo",allDelFin:"Excluir concluídos",cancel:"Cancelar",del:"Excluir",overwrite:"Sobrescrever",ignore:"Ignorar",rename:"Renomear",ph:"um link por linha...",nodir:"Nenhuma pasta",keyph:"sua chave API",pause:"Pausar tudo",resume:"Retomar tudo",stopall:"Parar tudo",tabLinks:"Links colados",tabDl:"Downloads",add:"Adicionar",send:"Enviar",clean:"Limpar links mortos",allDl:"Baixar tudo",allCancel:"Cancelar tudo",force:"Forçar",tipClean:"Remove os links mortos da lista.",tipCancel:"Esvazia toda a lista de links colados.",tipDl:"Baixa o link. Se o arquivo existir, pergunta sobrescrever ou ignorar.",tipForce:"Baixa o link e sobrescreve o arquivo existente sem perguntar.",needPol:"Alguns arquivos já existem: escolha Sobrescrever, Renomear ou Ignorar, ou use (Forçar).",emptyMsg:"Está bem vazio aqui!",gL:"Links",gF:"Se o arquivo já existir:",gD:"Downloads",hostdirs:"Subpastas por hoster",purgeDead:"Excluir mortos",gDl:"Gerenciamento de downloads",gFile:"Gerenciamento da fila",retry:"Tentar novamente"}};
const ST={fr:{queued:"en file",downloading:"téléchargement",unlocking:"unlock",exists:"existe",same:"identique",skipped:"ignoré",paused:"en pause",done:"terminé",error:"erreur",dead:"lien mort",abandoned:"abandonné"},en:{queued:"queued",downloading:"downloading",unlocking:"unlock",exists:"exists",same:"same",skipped:"skipped",paused:"paused",done:"done",error:"error",dead:"dead link",abandoned:"abandoned"},es:{queued:"en cola",downloading:"descargando",unlocking:"unlock",exists:"existe",same:"igual",skipped:"ignorados",paused:"en pausa",done:"hecho",error:"error",dead:"enlace muerto",abandoned:"abandonado"},de:{queued:"wartend",downloading:"lädt",unlocking:"unlock",exists:"vorhanden",same:"gleich",skipped:"ignoriert",paused:"pausiert",done:"fertig",error:"Fehler",dead:"toter Link",abandoned:"aufgegeben"},it:{queued:"in coda",downloading:"scaricando",unlocking:"unlock",exists:"esiste",same:"uguale",skipped:"ignorati",paused:"in pausa",done:"fatto",error:"errore",dead:"link morto",abandoned:"abbandonato"},pt:{queued:"na fila",downloading:"baixando",unlocking:"unlock",exists:"existe",same:"igual",skipped:"ignorado",paused:"em pausa",done:"concluído",error:"erro",dead:"link morto",abandoned:"abandonado"}};
const LS={fr:{checking:"vérification…",pending:"en attente",downloaded:"déjà téléchargé",dead:"lien mort"},en:{checking:"checking…",pending:"pending",downloaded:"already downloaded",dead:"dead link"},es:{checking:"verificando…",pending:"en espera",downloaded:"ya descargado",dead:"enlace muerto"},de:{checking:"prüfe…",pending:"wartend",downloaded:"bereits geladen",dead:"toter Link"},it:{checking:"verifica…",pending:"in attesa",downloaded:"già scaricato",dead:"link morto"},pt:{checking:"verificando…",pending:"em espera",downloaded:"já baixado",dead:"link morto"}};
const lst=s=>(LS[lang][s]||LS.fr[s]||s);
let tab='l';
function setTab(x){if(!['l','d','s'].includes(x))x='l';tab=x;if(location.hash!=='#'+x)location.hash=x;for(const k of ['l','d','s']){const el=document.getElementById('card'+k.toUpperCase());el.style.display=x===k?'':'none';el.style.borderColor=x===k?'var(--acc)':'';document.getElementById('tab'+k.toUpperCase()).className=x===k?'on':'';}refresh();refreshL();}
async function refreshL(){const r=await fetch('/api/links');const j=await r.json();
const ls=j.links||[];
const hasClr=ls.some(x=>x.status==='dead');
const hasPend=ls.some(x=>x.status==='pending');
const bar=`<span class="box"><span class="cap">${t('gL')}</span><button class="ghost" ${hasClr?'':'disabled'} title="${esc(t('tipClean'))}" onclick="cleanL()">${t('clean')}</button><button class="ghost" ${ls.length?'':'disabled'} title="${esc(t('tipCancel'))}" onclick="cancelAllL()">${t('allCancel')}</button></span><span class="box"><span class="cap">${t('gD')}</span><button ${ls.some(x=>x.status==='checking')?'disabled':''} title="${esc(t('tipDl'))}" onclick="dlAllL(false)">${t('allDl')}</button><button ${ls.some(x=>x.need||x.status==='downloaded')?'':'disabled'} title="${esc(t('tipForce'))}" onclick="dlAllL(true)">${t('allDl')} (${t('force')})</button></span>`;
document.getElementById('listL').innerHTML=(ls.length?`<div class="row" style="margin-bottom:.5rem">${bar}</div>`:'')+ls.map(l=>`<div class="item" style="${l.status==='downloaded'?'background:#265f3c;border-color:#4ade80':l.status==='dead'?'background:#5f2626;border-color:#f87171':''}"><div class="name" title="${esc(l.url)}">${esc(l.url)}</div><div class="row"><span class="meta" style="margin:0">${lst(l.status)}</span><button ${(l.status==='dead'||l.status==='checking')?'disabled':''} title="${esc(t('tipDl'))}" onclick="sendL(${l.id})">${t('download')}</button><button ${(l.status==='dead'||(l.status!=='downloaded'&&!l.need))?'disabled':''} title="${esc(t('tipForce'))}" onclick="dlL(${l.id})">${t('download')} (${t('force')})</button><button class="ghost" onclick="rmL(${l.id})">${t('cancel')}</button></div></div>`).join('')||TW();}
function unck(){const a=document.getElementById('ckO'),b=document.getElementById('ckR');if(a)a.checked=false;if(b)b.checked=false;}
async function dlL(id){unck();await fetch('/api/links/download',{method:'POST',body:JSON.stringify({id})});refreshL();refresh();}
async function dlAllL(f){unck();await fetch('/api/links/downloadall',{method:'POST',body:JSON.stringify({force:f})});refreshL();refresh();}
async function polIgn(){const j=await (await fetch('/api/status')).json();for(const e of (j.downloads||[]).filter(x=>x.status==='exists'))await fetch('/api/overwrite',{method:'POST',body:JSON.stringify({id:e.id,mode:0})});refresh();}
async function readd(f){const pol=document.getElementById('ckO').checked?1:document.getElementById('ckR').checked?2:-1;const j=await (await fetch('/api/status')).json();const ex=(j.downloads||[]).filter(x=>x.status==='exists');if(!f&&ex.length&&pol<0){document.getElementById('msgD').textContent=t('needPol');return;}document.getElementById('msgD').textContent='';if(!f){for(const e of ex)await fetch('/api/overwrite',{method:'POST',body:JSON.stringify({id:e.id,mode:pol})});}await fetch('/api/readd',{method:'POST',body:JSON.stringify({force:f})});refresh();}
async function cancelAllL(){await fetch('/api/links/cancelall',{method:'POST'});refreshL();}
async function sendL(id){unck();await fetch('/api/links/send',{method:'POST',body:JSON.stringify({id})});refreshL();refresh();}
async function rmL(id){await fetch('/api/links/remove',{method:'POST',body:JSON.stringify({id})});refreshL();}
async function cleanL(){await fetch('/api/links/clean',{method:'POST'});refreshL();}
let lang=localStorage.getItem('lang')||'SVRLANG';let svr='SVRLANG';if(localStorage.getItem('langv')!==svr){lang=svr;localStorage.setItem('lang',svr);localStorage.setItem('langv',svr);}
const t=k=>L[lang][k]||L.fr[k];
const st=s=>(ST[lang][s]||ST.fr[s]||s);
function applyLang(){document.querySelectorAll('[data-i18n]').forEach(e=>e.textContent=t(e.dataset.i18n));document.querySelectorAll('[data-i18n-ph]').forEach(e=>e.placeholder=t(e.dataset.i18nPh));document.getElementById('lang').value=lang;}
function setLang(){lang=document.getElementById('lang').value;localStorage.setItem('lang',lang);applyLang();refresh();refreshL();}
async function save(){const k=document.getElementById('key').value;await fetch('/api/settings',{method:'POST',body:JSON.stringify({download_dir:document.getElementById('dir').value,api_key:k===MASK?'':k,concurrency:document.getElementById('conc').value,host_dirs:document.getElementById('hd').checked})});}
async function load(){const r=await fetch('/api/settings');const j=await r.json();if(j.has_key)document.getElementById('key').value=MASK;if(j.download_dir)document.getElementById('dir').value=j.download_dir;document.getElementById('conc').value=j.concurrency;document.getElementById('hd').checked=!!j.host_dirs;}
let cur='';
async function openBrowse(){cur=cur||document.getElementById('dir').value||'';await loadBrowse();document.getElementById('modal').style.display='flex';}
async function loadBrowse(){const r=await fetch('/api/browse?path='+encodeURIComponent(cur));const j=await r.json();cur=j.path;document.getElementById('bpath').textContent=cur;document.getElementById('blist').innerHTML=j.dirs.map(d=>`<div class="d" onclick="cd('${d.replace(/'/g,"\\'")}')">📁 ${esc(d)}</div>`).join('')||'<i>vide</i>';}
async function cd(d){cur=cur+'/'+d;await loadBrowse();}
async function up(){cur=cur.split('/').slice(0,-1).join('/');await loadBrowse();}
async function choose(){document.getElementById('dir').value=cur;document.getElementById('modal').style.display='none';save();}
async function refresh(){const r=await fetch('/api/status');const j=await r.json();
 const hasEx=(j.downloads||[]).some(x=>x.status==='exists');
const hasFin=(j.downloads||[]).some(x=>['done','same','skipped','error','abandoned'].includes(x.status));
 const hasAny=(j.downloads||[]).length>0;
 const dead=(j.downloads||[]).filter(x=>x.status==='dead').length;
 const hasAct=j.paused||(j.downloads||[]).some(x=>['queued','downloading','unlocking','paused'].includes(x.status));
  const oC=document.getElementById('ckO'), rC=document.getElementById('ckR');
  const oV=oC?oC.checked:false, rV=rC?rC.checked:false;
  const bar=`${dead?`<span style="color:#f87171;font-size:.8rem;align-self:center">${dead} × ${st('dead')}</span>`:''}<span class="box"><span class="cap">${t('gDl')}</span><button ${hasEx?'':'disabled'} title="${esc(t('tipDl'))}" onclick="readd(false)">${t('allDl')}</button><button ${(hasEx&&!(oV||rV))?'':'disabled'} title="${esc(t('tipForce'))}" onclick="readd(true)">${t('allDl')} (${t('force')})</button><button class="ghost" ${hasEx?'':'disabled'} onclick="polIgn()">${t('allIgnore')}</button><span class="cap">${t('gF')}</span><label style="font-size:.75rem;color:var(--mut);display:flex;gap:.3rem;align-items:center"><input type="checkbox" id="ckO" onchange="refresh()"> <span>${t('overwrite')}</span></label><label style="font-size:.75rem;color:var(--mut);display:flex;gap:.3rem;align-items:center"><input type="checkbox" id="ckR" onchange="refresh()"> <span>${t('rename')}</span></label></span><span class="box"><span class="cap">${t('gFile')}</span><button class="ghost" ${dead?'':'disabled'} onclick="purge()">${t('purgeDead')}</button><button class="ghost" ${hasFin?'':'disabled'} onclick="clr()">${t('allDelFin')}</button></span>`;
  document.getElementById('barD').innerHTML=bar;
  document.getElementById('ckO').checked=oV; document.getElementById('ckR').checked=rV;
  document.getElementById('barB').innerHTML=`<span class="box"><button class="ghost" ${hasAct?'':'disabled'} onclick="togPause()">${j.paused?t('resume'):t('pause')}</button><button class="ghost" ${hasAct?'':'disabled'} onclick="stopAll()">${t('stopall')}</button></span>`;
  document.getElementById('list').innerHTML=(j.downloads||[]).map(d=>{const p=d.total?Math.min(100,d.done/d.total*100):0;
 const active=['queued','downloading','unlocking'].includes(d.status);
 const done=d.status==='done'||d.status==='same';
 return `<div class="item" style="${done?'background:#265f3c;border-color:#4ade80':(d.status==='dead'||d.status==='abandoned'||d.status==='error')?'background:#5f2626;border-color:#f87171':d.status==='skipped'?'background:#7c4a12;border-color:#fb923c':active?'background:#1c2f4a;border-color:#60a5fa':''}"><div class="name" title="${esc(d.name)}">${esc(d.name)}</div><div class="url" title="${esc(d.url)}">${esc(d.url)}</div>
 <div class="row"><div class="bar"><div style="width:${p}%"></div></div>${d.status==='exists'?`<button onclick="ow(${d.id},1)">${t('overwrite')}</button><button class="ghost" onclick="ow(${d.id},2)">${t('rename')}</button><button class="ghost" onclick="ow(${d.id},0)">${t('ignore')}</button>`:`${['error','abandoned','dead'].includes(d.status)?`<button onclick="retry(${d.id})">${t('retry')}</button>`:''}<button class="ghost" onclick="del(${d.id})">${active?t('cancel'):t('del')}</button>`}</div>
 <div class="meta">${st(d.status)} · ${(d.done/1048576).toFixed(1)} Mo ${d.eta?`· ${Math.floor(d.eta/60)}:${String(d.eta%60).padStart(2,'0')}`:''} ${d.error?'· '+esc(d.error):''}</div>${d.direct?`<div class="meta"><a href="${esc(d.direct)}" target="_blank" style="color:#60a5fa;font-size:.7rem;word-break:break-all">⬇ ${esc(d.direct)}</a></div>`:''}</div>`;}).join('')||TW();}
async function del(id){await fetch('/api/remove',{method:'POST',body:JSON.stringify({id})});refresh();}
async function retry(id){await fetch('/api/retry',{method:'POST',body:JSON.stringify({id})});refresh();}
async function ow(id,m){await fetch('/api/overwrite',{method:'POST',body:JSON.stringify({id,mode:m})});refresh();}
async function clr(){await fetch('/api/clear',{method:'POST'});refresh();}
async function purge(){await fetch('/api/purge',{method:'POST'});refresh();}
async function togPause(){await fetch('/api/pause',{method:'POST'});refresh();}
async function stopAll(){await fetch('/api/stopall',{method:'POST'});refresh();}
applyLang();load();setTab(location.hash.replace('#','')||'l');setInterval(()=>{refresh();refreshL();},1500);
</script>
</body></html>"#;