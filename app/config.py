import base64
import ctypes
import json
import logging
import os
import shutil
import sys
import threading
from ctypes import wintypes
from pathlib import Path
from urllib.parse import urlparse

log = logging.getLogger("osint")

if getattr(sys, "frozen", False):
    # PyInstaller executable: packaged files live in _MEIPASS, data sits next to the .exe
    BUNDLE = Path(sys._MEIPASS)
    ROOT = Path(sys.executable).resolve().parent
    WEB_DIR = BUNDLE / "web"
    RESOURCES_DIR = BUNDLE / "app" / "resources"
else:
    ROOT = Path(__file__).resolve().parent.parent
    WEB_DIR = ROOT / "web"
    RESOURCES_DIR = Path(__file__).resolve().parent / "resources"


def _data_dir() -> Path:
    env_dir = os.environ.get("OSINT_DATA_DIR")
    candidates = [Path(env_dir)] if env_dir else [
        ROOT / "data",
        Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "OsintHunter" / "data",
    ]
    for d in candidates:
        try:
            d.mkdir(parents=True, exist_ok=True)
            probe = d / ".write-test"
            probe.write_text("ok")
            probe.unlink()
            return d
        except OSError:
            continue
    raise RuntimeError("No writable folder is available to store the data")


DATA_DIR = _data_dir()

SETTINGS_FILE = DATA_DIR / "settings.json"
KEYRING_SERVICE = os.environ.get("OSINT_KEYRING_SERVICE", "OsintHunter")

# key -> (display label, where to get it)
API_KEYS: dict[str, tuple[str, str]] = {
    "shodan": ("Shodan", "https://account.shodan.io/"),
    "virustotal": ("VirusTotal", "https://www.virustotal.com/gui/my-apikey"),
    "hunter": ("Hunter.io", "https://hunter.io/api-keys"),
    "abuseipdb": ("AbuseIPDB", "https://www.abuseipdb.com/account/api"),
    "abusech": ("abuse.ch Auth-Key (URLhaus, ThreatFox, MalwareBazaar)", "https://auth.abuse.ch/"),
    "urlscan": ("URLScan.io", "https://urlscan.io/user/profile/"),
    "greynoise": ("GreyNoise Community", "https://viz.greynoise.io/account/api-key"),
    "github": ("GitHub token (raises the limit from 60 to 5000 requests/h)", "https://github.com/settings/tokens"),
    "numverify": ("Numverify", "https://numverify.com/product"),
    "hibp": ("Have I Been Pwned (paid)", "https://haveibeenpwned.com/API/Key"),
    "serper": ("Serper.dev (Google; 2500 free searches, improves people search)", "https://serper.dev/api-key"),
    "brave": ("Brave Search API (alternative to Serper)", "https://api-dashboard.search.brave.com/app/keys"),
    "ai": ("AI provider key (not needed with local Ollama)", "https://console.groq.com/keys"),
}

DEFAULT_SETTINGS = {
    "api_keys": {},
    "ai_base_url": "",
    "ai_model": "",
    "default_region": "",
    "sherlock_db": True,
    "include_nsfw": False,
    "username_timeout": 15,
    "max_pivot_entities": 25,
    "http_proxy": "",
    "tor_proxy": "socks5://127.0.0.1:9050",
    "use_tor": False,
    "tor_modules": ["ahmia_onion"],
    "use_curl_cffi": True,
    "http_cache_ttl": 3600,
    "domain_rate_limit": 4.0,
    "use_wmn": True,
    "use_maigret": False,
    "scan_preset": "standard",
    "enable_ocr": True,
    "enable_whisper": True,
    "whisper_model": "base",
    "enable_clip_photos": False,
    "enable_face_match": False,
    "enable_playwright": False,
    "playwright_profile": False,
    "alert_discord_webhook": "",
    "alert_telegram_token": "",
    "alert_telegram_chat_id": "",
    "alert_windows_toast": True,
}


# ---------- DPAPI encryption (Windows fallback when keyring is unavailable) ----------

class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi_available() -> bool:
    return sys.platform == "win32" and hasattr(ctypes, "windll") and hasattr(ctypes.windll, "crypt32")


def _dpapi_encrypt(plaintext: str) -> str | None:
    if not _dpapi_available():
        return None
    try:
        raw = plaintext.encode("utf-8")
        buf = ctypes.create_string_buffer(raw, len(raw))
        blob_in = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        blob_out = _DATA_BLOB()
        crypt32 = ctypes.windll.crypt32
        crypt32.CryptProtectData.argtypes = [
            ctypes.POINTER(_DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(_DATA_BLOB),
            ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DATA_BLOB),
        ]
        crypt32.CryptProtectData.restype = wintypes.BOOL
        if not crypt32.CryptProtectData(ctypes.byref(blob_in), "OsintHunter", None, None, None, 0x01, ctypes.byref(blob_out)):
            return None
        try:
            enc = ctypes.string_at(blob_out.pbData, blob_out.cbData)
            return "dpapi:" + base64.b64encode(enc).decode("ascii")
        finally:
            ctypes.windll.kernel32.LocalFree(blob_out.pbData)
    except Exception:  # noqa: BLE001
        return None


def _dpapi_decrypt(token: str) -> str | None:
    if not token.startswith("dpapi:") or not _dpapi_available():
        return None
    try:
        raw = base64.b64decode(token[6:])
        buf = ctypes.create_string_buffer(raw, len(raw))
        blob_in = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        blob_out = _DATA_BLOB()
        crypt32 = ctypes.windll.crypt32
        crypt32.CryptUnprotectData.argtypes = [
            ctypes.POINTER(_DATA_BLOB), ctypes.c_void_p, ctypes.POINTER(_DATA_BLOB),
            ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DATA_BLOB),
        ]
        crypt32.CryptUnprotectData.restype = wintypes.BOOL
        if not crypt32.CryptUnprotectData(ctypes.byref(blob_in), None, None, None, None, 0x01, ctypes.byref(blob_out)):
            return None
        try:
            dec = ctypes.string_at(blob_out.pbData, blob_out.cbData)
            return dec.decode("utf-8")
        finally:
            ctypes.windll.kernel32.LocalFree(blob_out.pbData)
    except Exception:  # noqa: BLE001
        return None


# ---------- Keyring (Windows Credential Manager / SecretService / macOS Keychain) ----------

def _init_keyring():
    if os.environ.get("OSINT_DISABLE_KEYRING") == "1":
        return None
    try:
        import keyring
        kr = keyring.get_keyring()
        mod_name = type(kr).__module__.lower()
        if ("fail" in mod_name or "null" in mod_name) and sys.platform == "win32":
            from keyring.backends.Windows import WinVaultKeyring
            kr = WinVaultKeyring()
            keyring.set_keyring(kr)
            mod_name = type(kr).__module__.lower()
        if "fail" in mod_name or "null" in mod_name:
            return None
        return keyring
    except Exception:  # noqa: BLE001
        return None


class Settings:
    def __init__(self, path: Path = SETTINGS_FILE, service: str = KEYRING_SERVICE):
        self.path = path
        self.service = service
        self._lock = threading.Lock()
        self._keyring = _init_keyring()
        self.data = dict(DEFAULT_SETTINGS)
        self._keys: dict[str, str] = {}
        self.storage_backend = "keyring" if self._keyring else ("dpapi" if _dpapi_available() else "json")

        disk_data: dict = {}
        if path.exists():
            try:
                disk_data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(disk_data, dict):
                    for k, v in disk_data.items():
                        if k in DEFAULT_SETTINGS and k != "api_keys":
                            self.data[k] = v
            except (OSError, ValueError):
                disk_data = {}

        # 1. Load keys from keyring when it is available
        if self._keyring:
            for k in API_KEYS:
                try:
                    val = self._keyring.get_password(self.service, k)
                    if val:
                        self._keys[k] = val
                except Exception:  # noqa: BLE001
                    pass

        # 2. Process keys in settings.json (migration from plain text or reading DPAPI/fallback)
        raw_keys = disk_data.get("api_keys") if isinstance(disk_data.get("api_keys"), dict) else {}
        needs_migration_save = False
        has_plaintext_on_disk = False

        for k, raw_val in raw_keys.items():
            if k not in API_KEYS or not isinstance(raw_val, str) or not raw_val.strip():
                continue
            raw_val = raw_val.strip()
            if raw_val.startswith("dpapi:"):
                dec = _dpapi_decrypt(raw_val)
                if dec:
                    if self._keyring:
                        # Migrate from DPAPI to keyring
                        if self._store_in_keyring(k, dec):
                            self._keys[k] = dec
                            needs_migration_save = True
                        else:
                            self._keys[k] = dec
                    else:
                        self._keys[k] = dec
            else:
                has_plaintext_on_disk = True
                self._keys[k] = raw_val
                if self._keyring or _dpapi_available():
                    needs_migration_save = True

        if has_plaintext_on_disk and needs_migration_save:
            self._backup_and_migrate()
        elif needs_migration_save:
            self._write_disk()
        elif self.storage_backend == "json" and has_plaintext_on_disk:
            log.warning("Neither keyring nor DPAPI is available; API keys stay in plain text in %s", self.path)

        self.data["api_keys"] = dict(self._keys)

    def _store_in_keyring(self, k: str, v: str) -> bool:
        if not self._keyring:
            return False
        try:
            if v:
                self._keyring.set_password(self.service, k, v)
            else:
                try:
                    self._keyring.delete_password(self.service, k)
                except Exception:  # noqa: BLE001
                    pass
            return True
        except Exception as e:  # noqa: BLE001
            log.warning("Could not store the '%s' key in keyring (%s), using fallback.", k, e)
            return False

    def _backup_and_migrate(self) -> None:
        if self.path.exists():
            bak = self.path.with_name(self.path.name + ".bak")
            try:
                shutil.copy2(self.path, bak)
            except OSError as e:
                log.warning("Could not create backup %s: %s", bak, e)
        for k, v in list(self._keys.items()):
            if self._keyring:
                self._store_in_keyring(k, v)
        self._write_disk()

    def _serialize_keys_for_disk(self) -> dict[str, str]:
        if self._keyring:
            # With keyring active, no key is stored in settings.json
            return {}
        if _dpapi_available():
            out = {}
            for k, v in self._keys.items():
                if v:
                    enc = _dpapi_encrypt(v)
                    if enc:
                        out[k] = enc
                    else:
                        log.warning("Failed to encrypt the '%s' key with DPAPI; it will be stored in JSON.", k)
                        out[k] = v
            return out
        log.warning("Storing API keys in plain text in %s (keyring and DPAPI unavailable)", self.path)
        return dict(self._keys)

    def _write_disk(self) -> None:
        payload = {k: v for k, v in self.data.items() if k != "api_keys"}
        payload["api_keys"] = self._serialize_keys_for_disk()
        self.path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    def get(self, name: str, default=None):
        return self.data.get(name, default)

    def key(self, name: str) -> str | None:
        return self._keys.get(name) or None

    def update(self, changes: dict) -> None:
        changes = dict(changes)
        if "ai_base_url" in changes:
            val = (changes["ai_base_url"] or "").strip() if isinstance(changes["ai_base_url"], str) else ""
            if val:
                parsed = urlparse(val)
                if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc or any(c.isspace() for c in val):
                    raise ValueError("Invalid AI base URL: only the http and https schemes are allowed")
            changes["ai_base_url"] = val

        with self._lock:
            for k, v in (changes.pop("api_keys", None) or {}).items():
                if k not in API_KEYS:
                    continue
                v = (v or "").strip()
                if v:
                    self._keys[k] = v
                    if self._keyring and not self._store_in_keyring(k, v):
                        self._keyring = None
                        self.storage_backend = "dpapi" if _dpapi_available() else "json"
                else:
                    self._keys.pop(k, None)
                    if self._keyring:
                        self._store_in_keyring(k, "")
            self.data["api_keys"] = dict(self._keys)
            for k, v in changes.items():
                if k in DEFAULT_SETTINGS and k != "api_keys":
                    self.data[k] = v
            self._write_disk()

    def public(self) -> dict:
        keys = self._keys
        out = {k: v for k, v in self.data.items() if k != "api_keys"}
        out["api_keys"] = {
            k: {
                "label": label,
                "url": url,
                "set": bool(keys.get(k)),
                "masked": (keys[k][:3] + "…" + keys[k][-3:]) if len(keys.get(k) or "") > 8 else ("•••" if keys.get(k) else ""),
            }
            for k, (label, url) in API_KEYS.items()
        }
        return out


settings = Settings()
