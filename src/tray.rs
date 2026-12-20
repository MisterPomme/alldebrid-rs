// Tray app: starts/stops the alldebrid-rs webserver on demand.
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use gtk::prelude::*;
use gtk::traits::{ToggleButtonExt, EntryExt};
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
impl Clone for Ptr { fn clone(&self) -> Self { Ptr(self.0) } }

struct Group(Ptr, Ptr, Ptr);
unsafe impl Send for Group {}
unsafe impl Sync for Group {}
impl Group {
    fn apply(&self, s: bool, st: bool, o: bool) {
        unsafe { (*self.0 .0).set_enabled(s); (*self.1 .0).set_enabled(st); (*self.2 .0).set_enabled(o); }
    }
}

#[derive(Clone)]
struct MPtrs(Ptr, Ptr, Ptr, Ptr, Ptr);
unsafe impl Send for MPtrs {}
unsafe impl Sync for MPtrs {}
impl MPtrs {
    fn lang(&self, l: &str) {
        unsafe {
            (*self.0 .0).set_text(tr(l, "mstart"));
            (*self.1 .0).set_text(tr(l, "mstop"));
            (*self.2 .0).set_text(tr(l, "mopen"));
            (*self.3 .0).set_text(tr(l, "mset"));
            (*self.4 .0).set_text(tr(l, "mquit"));
        }
    }
}


pub fn run() {
    let _ev = EventLoop::new();
    super::load_settings();
    let state: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));

    let menu = Menu::new();
    let cur = super::SETTINGS.lock().unwrap().lang.clone();
    let i_start = MenuItem::with_id("start", tr(&cur, "mstart"), true, None);
    let i_stop = MenuItem::with_id("stop", tr(&cur, "mstop"), false, None);
    let i_open = MenuItem::with_id("open", tr(&cur, "mopen"), false, None);
    let i_set = MenuItem::with_id("set", tr(&cur, "mset"), true, None);
    let i_quit = MenuItem::with_id("quit", tr(&cur, "mquit"), true, None);
    menu.append(&i_start).unwrap();
    menu.append(&i_stop).unwrap();
    menu.append(&i_open).unwrap();
    menu.append(&i_set).unwrap();
    menu.append(&i_quit).unwrap();

    let s = state.clone();
    let grp = Arc::new(Group(Ptr(&i_start as *const MenuItem), Ptr(&i_stop as *const MenuItem), Ptr(&i_open as *const MenuItem)));
    let gr = grp.clone();
    let mp = MPtrs(Ptr(&i_start as *const MenuItem), Ptr(&i_stop as *const MenuItem), Ptr(&i_open as *const MenuItem), Ptr(&i_set as *const MenuItem), Ptr(&i_quit as *const MenuItem));
    let st0 = state.clone();
    MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
        match e.id.0.as_str() {
            "start" => {
                let mut g = s.lock().unwrap();
                if g.is_none() { *g = Command::new(server_bin()).arg("--server").spawn().ok(); }
                drop(g);
                gr.apply(false, true, true);
            }
            "stop" => { if let Some(mut c) = s.lock().unwrap().take() { let _ = c.kill(); let _ = c.wait(); } gr.apply(true, false, false); }
            "open" => { let p = super::SETTINGS.lock().unwrap().port; let _ = Command::new("xdg-open").arg(format!("http://127.0.0.1:{}", p)).spawn(); }
            "set" => settings_window(mp.clone(), st0.clone()),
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

    // Start the server too when the session autostart option says so.
    if super::SETTINGS.lock().unwrap().auto_server {
        *state.lock().unwrap() = Command::new(server_bin()).arg("--server").spawn().ok();
        grp.apply(false, true, true);
    }

    // tao's run loop never blocks on this setup (poll timeout 0 -> spin);
    // iterate the GTK main context directly instead.
    loop { gtk::main_iteration_do(true); }
}

// Settings window strings, by language code.
fn tr(l: &str, k: &str) -> &'static str {
    match (l, k) {
        ("fr", "title") => "Réglages - AllDebrid RS",
        ("en", "title") => "Settings - AllDebrid RS",
        ("es", "title") => "Ajustes - AllDebrid RS",
        ("de", "title") => "Einstellungen - AllDebrid RS",
        ("it", "title") => "Impostazioni - AllDebrid RS",
        ("pt", "title") => "Configurações - AllDebrid RS",
        ("fr", "session") => "Démarrer avec la session",
        ("en", "session") => "Start with the session",
        ("es", "session") => "Iniciar con la sesión",
        ("de", "session") => "Mit der Session starten",
        ("it", "session") => "Avvia con la sessione",
        ("pt", "session") => "Iniciar com a sessão",
        ("fr", "server") => "Démarrer le serveur au lancement",
        ("en", "server") => "Start the server at launch",
        ("es", "server") => "Iniciar el servidor al arrancar",
        ("de", "server") => "Server beim Start starten",
        ("it", "server") => "Avvia il server all'avvio",
        ("pt", "server") => "Iniciar o servidor no arranque",
        ("fr", "test") => "Tester",
        ("en", "test") => "Test",
        ("es", "test") => "Probar",
        ("de", "test") => "Testen",
        ("it", "test") => "Prova",
        ("pt", "test") => "Testar",
        ("fr", "save") => "Enregistrer",
        ("en", "save") => "Save",
        ("es", "save") => "Guardar",
        ("de", "save") => "Speichern",
        ("it", "save") => "Salva",
        ("pt", "save") => "Guardar",
        ("fr", "lang") => "Langue",
        ("en", "lang") => "Language",
        ("es", "lang") => "Idioma",
        ("de", "lang") => "Sprache",
        ("it", "lang") => "Lingua",
        ("pt", "lang") => "Idioma",
        ("fr", "free") => "Port libre",
        ("en", "free") => "Port free",
        ("es", "free") => "Puerto libre",
        ("de", "free") => "Port frei",
        ("it", "free") => "Porta libera",
        ("pt", "free") => "Porta livre",
        ("fr", "busy") => "Port occupé",
        ("en", "busy") => "Port busy",
        ("es", "busy") => "Puerto ocupado",
        ("de", "busy") => "Port belegt",
        ("it", "busy") => "Porta occupata",
        ("pt", "busy") => "Porta ocupada",
        ("fr", "saved") => "Enregistré",
        ("en", "saved") => "Saved",
        ("es", "saved") => "Guardado",
        ("de", "saved") => "Gespeichert",
        ("it", "saved") => "Salvato",
        ("pt", "saved") => "Guardado",
        ("fr", "mstart") => "Démarrer le serveur",
        ("en", "mstart") => "Start the server",
        ("es", "mstart") => "Iniciar el servidor",
        ("de", "mstart") => "Server starten",
        ("it", "mstart") => "Avvia il server",
        ("pt", "mstart") => "Iniciar o servidor",
        ("fr", "mstop") => "Arrêter le serveur",
        ("en", "mstop") => "Stop the server",
        ("es", "mstop") => "Detener el servidor",
        ("de", "mstop") => "Server stoppen",
        ("it", "mstop") => "Ferma il server",
        ("pt", "mstop") => "Parar o servidor",
        ("fr", "mopen") => "Ouvrir l'interface",
        ("en", "mopen") => "Open the UI",
        ("es", "mopen") => "Abrir la interfaz",
        ("de", "mopen") => "Oberfläche öffnen",
        ("it", "mopen") => "Apri l'interfaccia",
        ("pt", "mopen") => "Abrir a interface",
        ("fr", "mset") => "Réglages",
        ("en", "mset") => "Settings",
        ("es", "mset") => "Ajustes",
        ("de", "mset") => "Einstellungen",
        ("it", "mset") => "Impostazioni",
        ("pt", "mset") => "Configurações",
        ("fr", "mquit") => "Quitter",
        ("en", "mquit") => "Quit",
        ("es", "mquit") => "Salir",
        ("de", "mquit") => "Beenden",
        ("it", "mquit") => "Esci",
        ("pt", "mquit") => "Sair",
        _ => "",
    }
}

fn combo0(cur: &str) -> gtk::ComboBoxText {
    let combo = gtk::ComboBoxText::new();
    let mut idx = 0;
    let mut n = 0;
    for l in ["fr", "en", "es", "de", "it", "pt"] {
        combo.append_text(l);
        if l == cur { idx = n; }
        n += 1;
    }
    combo.set_active(Some(idx));
    combo
}

// Settings window: session autostart, server autostart, listen port test/change.
fn settings_window(mp: MPtrs, st: Arc<Mutex<Option<Child>>>) {
    let win = gtk::Window::new(gtk::WindowType::Toplevel);
    win.set_title("Réglages - AllDebrid RS");
    win.set_default_size(380, 240);
    let box_ = gtk::Box::new(gtk::Orientation::Vertical, 10);
    box_.set_border_width(12);

    let cur = super::SETTINGS.lock().unwrap().lang.clone();
    win.set_title(tr(&cur, "title"));

    let session = gtk::CheckButton::with_label(tr(&cur, "session"));
    session.set_active(std::path::Path::new(&(std::env::var("HOME").unwrap_or_default() + "/.config/autostart/alldebrid.desktop")).exists());
    let srv = gtk::CheckButton::with_label(tr(&cur, "server"));
    srv.set_active(super::SETTINGS.lock().unwrap().auto_server);
    srv.set_sensitive(session.is_active());
    session.connect_toggled({ let srv = srv.clone(); move |c| { srv.set_sensitive(c.is_active()); } });

    let row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let port = gtk::Entry::new();
    port.set_text(&super::SETTINGS.lock().unwrap().port.to_string());
    let test = gtk::Button::with_label(tr(&cur, "test"));
    let res = gtk::Label::new(None);
    let cb0 = combo0(&cur);
    test.connect_clicked({ let port = port.clone(); let res = res.clone(); let cb = cb0.clone(); move |_| {
        let p: u16 = port.text().parse().unwrap_or(0);
        let l = cb.active_text().map(|s| s.to_string()).unwrap_or_else(|| "fr".to_string());
        res.set_text(match std::net::TcpListener::bind(("127.0.0.1", p)) { Ok(_) => tr(&l, "free"), Err(_) => tr(&l, "busy") });
    }});
    row.pack_start(&port, true, true, 0);
    row.pack_start(&test, false, false, 0);
    row.pack_start(&res, false, false, 0);

    let langrow = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let langlab = gtk::Label::new(Some(tr(&cur, "lang")));
    langrow.pack_start(&langlab, false, false, 0);
    let combo = cb0;
    langrow.pack_start(&combo, false, false, 0);

    let save = gtk::Button::with_label(tr(&cur, "save"));
    let ok = gtk::Label::new(None);
    let ses = session.clone();
    let sv = srv.clone();
    let cb = combo.clone();
    let ok2 = ok.clone();
    save.connect_clicked(move |_| {
        let dir = std::env::var("HOME").unwrap_or_default() + "/.config/autostart";
        let f = format!("{}/alldebrid.desktop", dir);
        if ses.is_active() && !std::path::Path::new(&f).exists() {
            let ico = std::env::var("HOME").unwrap_or_default() + "/.local/share/icons/hicolor/256x256/apps";
            let _ = std::fs::create_dir_all(&dir);
            let _ = std::fs::create_dir_all(&ico);
            let _ = std::fs::write(format!("{}/alldebrid.png", ico), ICON_PNG);
            let _ = std::fs::write(&f, format!("[Desktop Entry]\nType=Application\nName=AllDebrid RS\nExec={}\nIcon={}/alldebrid.png\nTerminal=false\nX-GNOME-Autostart-enabled=true\n", server_bin(), ico));
        } else if !ses.is_active() && std::path::Path::new(&f).exists() {
            let _ = std::fs::remove_file(&f);
        }
        {
            let mut s = super::SETTINGS.lock().unwrap();
            s.auto_server = sv.is_active();
            if let Ok(p) = port.text().parse::<u16>() { s.port = p; }
            if let Some(l) = cb.active_text() { s.lang = l.to_string(); }
        }
        super::save_settings();
        let l = cb.active_text().map(|s| s.to_string()).unwrap_or_else(|| "fr".to_string());
        ok2.set_text(tr(&l, "saved"));
    });

    // Re-translate the window when the language combo changes.
    combo.connect_changed({
        let win = win.clone(); let session = session.clone(); let srv = srv.clone();
        let test = test.clone(); let save = save.clone(); let langlab = langlab.clone();
        let mp = mp.clone(); let st = st.clone();
        move |c| {
            let l = c.active_text().map(|s| s.to_string()).unwrap_or_else(|| "fr".to_string());
            win.set_title(tr(&l, "title"));
            session.set_label(tr(&l, "session"));
            srv.set_label(tr(&l, "server"));
            test.set_label(tr(&l, "test"));
            save.set_label(tr(&l, "save"));
            langlab.set_text(tr(&l, "lang"));
            mp.lang(&l);
            if st.lock().unwrap().is_some() {
                let p = super::SETTINGS.lock().unwrap().port;
                let url = format!("http://127.0.0.1:{}/api/settings", p);
                let body = format!("{{\"lang\":\"{}\"}}", l);
                let _ = ureq::post(&url).send_string(&body);
            }
        }
    });

    box_.pack_start(&session, false, false, 0);
    box_.pack_start(&srv, false, false, 0);
    box_.pack_start(&row, false, false, 0);
    box_.pack_start(&langrow, false, false, 0);
    box_.pack_start(&save, false, false, 0);
    box_.pack_start(&ok, false, false, 0);
    win.add(&box_);
    win.show_all();
}
