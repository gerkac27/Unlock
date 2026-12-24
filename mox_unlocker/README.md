# mox unlocker

Green GUI rebuild of the R1nderPest A12+ activation flow. PyQt5, single file, config-driven.

## What it does

1. Intro screen with animated shimmer bar, polls `ideviceinfo` until a device appears.
2. Home screen: device name, UDID, activation state, iOS version, live log, one big **Unlock** button with a green progress bar.
3. Unlock pipeline: reboot → collect syslog (`pymobiledevice3 syslog collect`) → scan `logdata.LiveData.tracev3` for the bookassetd SystemGroup GUID (RFC 4122 structure validation + occurrence-confidence scoring) → request stage URLs from your payload server → download and validate `downloads.28.sqlitedb` (sqlite `asset` table) → push over AFC → purge stale `iTunesMetadata.plist` / `asset.epub` / wal files → reboot → shuttle `iTunesMetadata.plist` through `/Books/` and back → final reboot → done.
4. `--only-find-guid` flag or a GUID passed as `sys.argv[1]` skips activation and stops after GUID extraction.

## Requirements

- Windows 10 / 11 (original toolchain paths are Windows; Linux works if you point `tools.*` at native binaries)
- iTunes / 3uTools installed
- `ideviceinfo.exe`, `idevicediagnostics.exe`, `pymobiledevice3.exe` in `bin/` next to the exe (or absolute paths in `config.json`)
- `pip install PyQt5`

## Config (`config.json`, hot-reloaded every stage)

| key | meaning |
| --- | --- |
| `api_url` | payload server endpoint. `// FILL:` → paste full URL, e.g. `http://192.168.1.10:8001/get2.php`. Contract: `GET ?prd=<ProductType>&guid=<GUID>&sn=<SerialNumber>&ver=<iOS>` → `{"success": true, "links": {"step1_fixedfile": ..., "step2_bldatabase": ..., "step3_final": ...}}` |
| `update_check_url` | optional JSON endpoint with `{"version": <number>}`; leave the `// FILL:` string to skip |
| `tool_dir` | folder next to the executable searched for tools (default `bin`) |
| `tools.*` | file names or absolute paths for `ideviceinfo`, `idevicediagnostics`, `pymobiledevice3` |
| `timeouts.*` | command / syslog / reboot / http / download seconds, post-connect delay, max GUID attempts |

Exact steps to fill `api_url`: stand up a server that speaks the R1nderPest `get2.php` contract above (same three `links` keys), copy its full URL from the browser address bar, paste it into `api_url`, save — the file is re-read on every pipeline stage, no restart.

## Build

```
pip install PyQt5 pyinstaller
pyinstaller --noconfirm --onefile --windowed --icon "assets/icon.ico" --name "moxunlocker" --add-data "assets;assets/" mox_unlocker.py
```

POSIX separator variant: `--add-data "assets:assets"`.

## Layout

```
mox_unlocker/
├── mox_unlocker.py   # UI + pipeline
├── config.json       # tools / endpoints / timeouts (hot reload)
├── assets/           # icon.ico, icon.png, logo.png, glow_phone.png
├── build.txt         # pyinstaller one-liner
└── bin/              # drop ideviceinfo.exe, idevicediagnostics.exe, pymobiledevice3.exe here
```
