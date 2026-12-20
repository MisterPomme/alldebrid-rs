# AllDebrid RS

A small download manager for AllDebrid. One Rust binary serves a web UI and
downloads files through the AllDebrid API. It also runs as a system tray app
and pairs with a browser extension.

## Features

- Paste links (one per line) or send them from the browser extension.
- Unlock links with the AllDebrid API v4.
- Parallel segmented downloads over 16 MB, resumable .part files.
- Pause, resume and cancel per download.
- Existing file handling: overwrite, rename or skip.
- Per-hoster subfolders, concurrency limit, speed and ETA per download.
- Download history kept across restarts.
- Web UI in six languages, dark theme.
- Tray app: start/stop the server, open the UI, toggle autostart.

## Build

    cargo build --release

The binary is `target/release/alldebrid` (server and tray in one).

## Run

- `alldebrid` starts the tray app (default).
- `alldebrid --server` runs the web server on http://127.0.0.1:8091.

The tray spawns the server itself with `--server` when you click Start.

## Desktop launcher

    ./install-desktop.sh

Installs a .desktop entry pointing at the built binary and copies the icon
into the hicolor theme. Re-run after moving the folder.

## Settings

The tray menu has a "Settings" entry opening a small window with:

- Start with the session: writes or removes the autostart .desktop entry.
- Start the server at launch: when the app starts with the session, also
  start the web server right away.
- Listen port: test it (free / busy) and change it; the server binds this
  port (default 8091).
- Language: default language of the web UI and of the tray menu
  (fr/en/es/de/it/pt); the tray pushes it to the running server.

## Configuration

Stored in `~/.config/alldebrid-rs/`:

- `settings.cfg` - download dir, concurrency, host subfolders, encrypted API key.
- `key.bin` - AES key used to encrypt the API key.
- `history.txt` - download history.

The API key can also come from the `ALLDEBRID_API_KEY` env var, and the
default download dir from `DOWNLOAD_DIR`.

## HTTP API

- `GET /` web UI
- `GET /api/health`, `GET /api/status`
- `GET/POST /api/settings`
- `POST /api/add`, `/api/remove`, `/api/clear`, `/api/purge`
- `POST /api/pause`, `/api/stopall`, `/api/overwrite`, `/api/readd`
- `GET /api/browse?path=`, `GET /api/links`, `POST /api/links/*`

## Screenshots

See `docs/` (UI shown in English).

## Browser extension

The extension lives in the sibling project `alldebrid-rs-extension`.