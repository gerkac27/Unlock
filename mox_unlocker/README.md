# mox unlocker

Modern light GUI rebuild of the R1nderPest A12+ activation flow, plus a Path B session-activation stage (offline drmHandshake) for working SIM. Bright indigo/cyan accents, rounded cards, non-stretched app icon and phone artwork. PyQt5, single file, config-driven.

## Buttons

| button | what it runs |
| --- | --- |
| **UNLOCK MIXED** | signal stage (Path B, SIM-preserving) runs first; if it fails, file stage (R1nderPest payload pipeline, needs `api_url`) runs as fallback. If the signal stage lands, the file stage is skipped — device is activated with working SIM. The log states honestly which one landed. |
| **PATH B** | signal stage only: DFU → recovery → `PWND:[checkm8]` serial marker → reboot normal → offline drmHandshake → A12+ activation record (`SessionMode=true`, SEP fields empty) → `HandleActivationInfoWithSessionRequest` → best-effort afc2 cleanup → `GetActivationState` verify. |

Signal stage requirements: A12+, **iOS 12 – 26.1** (26.2+ removed the offline session path from `mobileactivationd`), device in DFU when the stage starts, `libusb-1.0.dll` in `bin/` (DFU/recovery USB backend). Path B is tethered per upstream — re-run after a reboot. Cellular (calls/SMS/data) is preserved because the record is a real session activation, not a file shuffle. The GUI logs `kSIMStatus` on connect, before and after every stage, so SIM survival is visible in the log — nothing in either stage writes baseband/NV/SEP data.

## Interface and toolchain status

The intro and device screens use a light background, white cards, indigo/cyan buttons and transparent image assets. The app icon is no longer stretched to fit the welcome layout.

If the intro says **Toolchain missing**, the GUI is working correctly but `ideviceinfo` is not installed/discoverable yet. Put `ideviceinfo.exe` in `bin/` next to the executable, or set an absolute path in `config.json -> tools.ideviceinfo`. The status card shows this instruction directly; it is not an icon or a device-detection error.

## File stage requirements

- Windows 10 / 11
- iTunes / 3uTools installed
- `ideviceinfo.exe`, `idevicediagnostics.exe`, `pymobiledevice3.exe` in `bin/` next to the exe (or absolute paths in `config.json`)
- `pip install PyQt5 pyinstaller pymobiledevice3` (build), `libusb-1.0.dll` in `bin/` for the signal stage

## Config (`config.json`, hot-reloaded every stage)

| key | meaning |
| --- | --- |
| `api_url` | payload server endpoint for the file stage. `// FILL:` → paste full URL, e.g. `http://192.168.1.10:8001/get2.php`. Contract: `GET ?prd=<ProductType>&guid=<GUID>&sn=<SerialNumber>&ver=<iOS>` → `{"success": true, "links": {"step1_fixedfile": ..., "step2_bldatabase": ..., "step3_final": ...}}`. Left as `// FILL:` → MIXED skips the file stage and runs the signal stage only. |
| `update_check_url` | optional JSON endpoint with `{"version": <number>}`; leave the `// FILL:` string to skip |
| `tool_dir` | folder next to the executable searched for tools (default `bin`) |
| `tools.*` | file names or absolute paths for `ideviceinfo`, `idevicediagnostics`, `pymobiledevice3` |
| `timeouts.signal_dfu` / `signal_recovery` / `signal_normal` | seconds to wait for DFU entry, recovery transition, normal-mode return during the signal stage |
| `timeouts.*` (rest) | command / syslog / reboot / http / download seconds, post-connect delay, max GUID attempts |

## Build

```
pip install PyQt5==5.15.10 pyinstaller pymobiledevice3
pyinstaller --noconfirm --onefile --windowed --icon "assets/icon.ico" --name "moxunlocker" --add-data "assets;assets/" mox_unlocker.py
```

POSIX separator variant: `--add-data "assets:assets"`.

## Layout

```
mox_unlocker/
├── mox_unlocker.py   # UI + file pipeline + Path B signal stage
├── config.json       # tools / endpoints / timeouts (hot reload)
├── assets/           # icon.ico, icon.png, logo.png, glow_phone.png
├── build.txt         # pyinstaller one-liner
└── bin/              # ideviceinfo.exe, idevicediagnostics.exe, pymobiledevice3.exe, libusb-1.0.dll
```
