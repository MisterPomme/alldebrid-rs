// Tray app: starts/stops the alldebrid-rs webserver on demand.
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use tao::event_loop::EventLoop;
use tray_icon::menu::{Menu, MenuItem, MenuEvent};
use tray_icon::{Icon, TrayIconBuilder};

const ICON_PNG: &[u8] = include_bytes!("../icons/icon.png");

fn server_bin() -> String {
    std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| "alldebrid".to_string())
}

struct Ptr(*const MenuItem);
unsafe impl Send for Ptr {}
unsafe impl Sync for Ptr {}
impl Ptr {
    fn set_text(&self, s: &str) { unsafe { (*self.0).set_text(s); } }
}

struct Group(Ptr, Ptr, Ptr);
unsafe impl Send for Group {}
unsafe impl Sync for Group {}
impl Group {
    fn apply(&self, s: bool, st: bool, o: bool) {
        unsafe { (*self.0 .0).set_enabled(s); (*self.1 .0).set_enabled(st); (*self.2 .0).set_enabled(o); }
    }
}


pub fn run() {
    let _ev = EventLoop::new();
    let state: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));

    let menu = Menu::new();
    let i_start = MenuItem::with_id("start", "Démarrer le serveur", true, None);
    let i_stop = MenuItem::with_id("stop", "Arrêter le serveur", false, None);
    let i_open = MenuItem::with_id("open", "Ouvrir l'interface", false, None);
    let i_auto = MenuItem::with_id("auto", "Démarrer avec la session", true, None);
    let i_quit = MenuItem::with_id("quit", "Quitter", true, None);
    menu.append(&i_start).unwrap();
    menu.append(&i_stop).unwrap();
    menu.append(&i_open).unwrap();
    menu.append(&i_auto).unwrap();
    menu.append(&i_quit).unwrap();

    let s = state.clone();
    let grp = Group(Ptr(&i_start as *const MenuItem), Ptr(&i_stop as *const MenuItem), Ptr(&i_open as *const MenuItem));
    let p_auto = Ptr(&i_auto as *const MenuItem);
    MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
        match e.id.0.as_str() {
            "start" => {
                let mut g = s.lock().unwrap();
                if g.is_none() { *g = Command::new(server_bin()).arg("--server").spawn().ok(); }
                drop(g);
                grp.apply(false, true, true);
            }
            "stop" => { if let Some(mut c) = s.lock().unwrap().take() { let _ = c.kill(); let _ = c.wait(); } grp.apply(true, false, false); }
            "open" => { let _ = Command::new("xdg-open").arg("http://127.0.0.1:8091").spawn(); }
            "auto" => {
                let dir = std::env::var("HOME").unwrap_or_default() + "/.config/autostart";
                let f = format!("{}/alldebrid.desktop", dir);
                let exe = server_bin();
                if std::path::Path::new(&f).exists() {
                    let _ = std::fs::remove_file(&f);
                    p_auto.set_text("Démarrer avec la session");
                } else {
                    let _ = std::fs::create_dir_all(&dir);
                    let ico = std::env::var("HOME").unwrap_or_default() + "/.local/share/icons/hicolor/256x256/apps";
                    let _ = std::fs::create_dir_all(&ico);
                    let _ = std::fs::write(format!("{}/alldebrid.png", ico), ICON_PNG);
                    let _ = std::fs::write(&f, format!("[Desktop Entry]\nType=Application\nName=AllDebrid RS\nExec={}\nIcon={}/alldebrid.png\nTerminal=false\nX-GNOME-Autostart-enabled=true\n", exe, ico));
                    p_auto.set_text("Ne plus démarrer avec la session");
                }
            }
            "quit" => { if let Some(mut c) = s.lock().unwrap().take() { let _ = c.kill(); let _ = c.wait(); } std::process::exit(0); }
            _ => {}
        }
    }));

    let img = image::load_from_memory(ICON_PNG).expect("icon png").to_rgba8();
    let icon = Icon::from_rgba(img.as_raw().to_vec(), img.width(), img.height()).expect("icon");
    let _icon = TrayIconBuilder::new()
        .with_icon(icon)
        .with_menu(Box::new(menu))
        .with_tooltip("AllDebrid RS")
        .build()
        .expect("tray icon");

    // tao's run loop never blocks on this setup (poll timeout 0 -> spin);
    // iterate the GTK main context directly instead.
    loop { gtk::main_iteration_do(true); }
}
