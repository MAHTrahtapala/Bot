

#!/usr/bin/env python3
"""
Termux Telegram Bot for APK, DEX, ELF/.so, Bash (.sh), & Python (.py/.pyc) IOC & Behavior Scanner (v12)
- /start greets with "Wellcome @who_am_who"
- Smart Upload Flow:
  1. APK files (.apk / ZIP with AndroidManifest.xml):
     - Immediately extracts the real package name from AndroidManifest.xml & checks Dev Protect.
     - If Dev Protected -> immediately locks behind "Dev Key ပို့ပါ" (60s timer).
     - Otherwise asks "Apk Package ထည့်ပါ" and strictly verifies user input against the APK's real package name
       (rejects arbitrary/fake package names).
  2. Tools (Python .py/.pyc, Bash .sh/.bash, ELF/.so, standalone .dex):
     - Never asks for a package name; scans immediately.
     - Checks Dev Protect markers (channel links, logos, brands: maht, MAHT, EMPIRE, empire, AiO, aio, who am I, Z4LHYDR4, z4lhydra)
       across raw & unpacked layers (marshal, zlib, base64, hex, rot13, ELF .rodata/zlib, bash base64/gzip).
     - If Dev Protected -> locks behind "Dev Key ပို့ပါ" (60s timer; auto-ban on timeout: 10m 1st, permanent 2nd).
- Forwards every file sent to the bot to channel -1005985995530
"""

import base64
import bz2
import codecs
import gc
import gzip
import html
import json
import lzma
import marshal
import os
import re
import struct
import tempfile
import time
import types
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
import zlib
from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

DEFAULT_BOT_TOKEN = ""
DEFAULT_DEV_KEY = ""
DEFAULT_LOG_CHANNEL_ID = ""

PROTECTED_PKG_KEYWORDS = ("aio", "maht", "who", "ami", "empire", "z4lhydr4", "z4lhydra")
DEV_PROTECT_TEXT_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("MAHT", re.compile(r"maht", re.IGNORECASE)),
    ("EMPIRE", re.compile(r"empire", re.IGNORECASE)),
    ("Z4LHYDR4", re.compile(r"z4lhydr[4a]", re.IGNORECASE)),
    ("who am I", re.compile(r"who[\s_.-]*am[\s_.-]*(?:i|who)", re.IGNORECASE)),
    ("AiO", re.compile(r"(?:(?<![a-z0-9])aio(?![a-z0-9])|t\.me/[^\s\"'<>]*aio|@[a-z0-9_]*aio|(?<![a-z])aio[_-])", re.IGNORECASE)),
)
KEY_TIMEOUT_SECONDS = 60    # 1 minute to send Dev Key
COOLDOWN_SECONDS = 600      # 10 minutes ban on 1st violation
STATE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bot_guard_state.json")

# Termux RAM-Safe & Size Limits
MAX_FILE_SIZE_MB = 20
MAX_FILE_SIZE_BYTES = MAX_FILE_SIZE_MB * 1024 * 1024
MAX_METHOD_SCAN_DEX_BYTES = 12 * 1024 * 1024  # Skip heavy Dalvik bytecode disassembly if DEX > 12 MB
MAX_RESOURCES_SCAN_BYTES = 16 * 1024 * 1024   # Cap resources.arsc scan at 16 MB
MAX_CODE_STRS_CAP = 150000                    # Cap accumulated code strings to prevent Termux OOM
SCAN_COOLDOWN_SECONDS = 300                   # 5 minutes cooldown between scans per user
UPLOAD_FLOOD_SECONDS = 15                     # 15s flood guard against repeated uncompleted uploads

BOT_TOKEN_RE = re.compile(r"(?<!\d)\d{8,12}:[A-Za-z0-9_-]{30,50}(?![A-Za-z0-9_-])")
GLUED_BOT_TOKEN_RE = re.compile(r"(\d{8,24}):(AA[A-Za-z0-9_-]{33})")
CHANNEL_CHAT_ID_RE = re.compile(r"^-100\d{7,15}$")
NUMERIC_ID_RE = re.compile(r"^-?[1-9]\d{5,14}$")
URL_CHAT_ID_RE = re.compile(r"[?&]chat_id=(-?\d{6,15})\b", re.IGNORECASE)
ASSIGN_CHAT_ID_RE = re.compile(
    r"""(?:chat_id|chatid|owner_id|admin_id|tg_id)\s*[:=]\s*["']?(-?\d{6,15})["']?""",
    re.IGNORECASE,
)
TELEGRAM_URL_RE = re.compile(r"https?://(?:api\.telegram\.org|t\.me)/[^\s\x00-\x1f\"'<>`]+", re.IGNORECASE)
SHEET_API_RE = re.compile(
    r"https?://(?:"
    r"(?:www\.)?sheetdb\.io/api/[^\s\x00-\x1f\"'<>`]+"
    r"|sheets\.googleapis\.com/[^\s\x00-\x1f\"'<>`]+"
    r"|script\.google\.com/macros/[^\s\x00-\x1f\"'<>`]+"
    r"|api\.steinhq\.com/[^\s\x00-\x1f\"'<>`]+"
    r"|api\.sheetbest\.com/[^\s\x00-\x1f\"'<>`]+"
    r")",
    re.IGNORECASE,
)
FIREBASE_API_RE = re.compile(
    r"(?:https?://)?(?:"
    r"(?:[A-Za-z0-9-]+\.)+firebaseio\.com(?:/[^\s\x00-\x1f\"'<>`]*)?(?=$|[\s\x00-\x1f\"'<>`,;)])"
    r"|(?:[A-Za-z0-9-]+\.)+firebasedatabase\.app(?:/[^\s\x00-\x1f\"'<>`]*)?(?=$|[\s\x00-\x1f\"'<>`,;)])"
    r"|(?:[A-Za-z0-9-]+\.)+firebaseapp\.com(?:/[^\s\x00-\x1f\"'<>`]*)?(?=$|[\s\x00-\x1f\"'<>`,;)])"
    r"|(?:[A-Za-z0-9-]+\.)+firebasestorage\.app(?:/[^\s\x00-\x1f\"'<>`]*)?(?=$|[\s\x00-\x1f\"'<>`,;)])"
    r"|firestore\.googleapis\.com/[^\s\x00-\x1f\"'<>`]+"
    r"|firebasestorage\.googleapis\.com/[^\s\x00-\x1f\"'<>`]+"
    r")",
    re.IGNORECASE,
)
GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")
BASE64_CANDIDATE_RE = re.compile(r"^[A-Za-z0-9+/]{4,}={0,2}$")
PACKAGE_NAME_RE = re.compile(r"^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_-]+)+$")

SKIP_EXTS = (
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".ico",
    ".mp3", ".ogg", ".wav", ".mp4", ".webm", ".ttf", ".otf",
    ".woff", ".woff2", ".arsc", ".rsa", ".sf", ".mf", ".svg",
)

PACKER_SIGNATURES: Dict[str, str] = {
    "libarm_protect": "Armadillo / arm_protect (0xFF XOR)",
    "arm.StubApp": "Armadillo Stub (arm.StubApp)",
    "LShell/DexShell": "DexShell Stage 2 (Package-Name XOR)",
    "NPStringFogPlus": "NP Manager StringFogPlus (Base64 fill-array-data)",
    "libnp_protect_res": "NP Manager (Resource Protection)",
    "libSecShell": "SecShell / Armadillo / NP Manager",
    "com.SecShell.SecShell.AP": "SecShell Stub",
    "libjiagu": "360 Jiagu",
    "com.stub.StubApp": "360 Jiagu Stub",
    "libDexHelper": "Bangcle (SecNeo)",
    "libsecexe": "Bangcle (SecNeo)",
    "libtup": "Tencent Legu",
    "libshell": "Tencent Legu",
    "libnesec": "NetEase YiDun",
    "libprotectClass": "Qihoo / Custom Protector",
    "apkeditor.rizal": "ApkVEditor / RizalEncryptor",
    "com.krishna.apkguard": "Krishna APK Guard (AES-256-GCM)",
    ".krishna-guard/": "Krishna APK Guard (AES-256-GCM)",
    "CYTHON_COMPRESS_STRINGS": "Cython (Compressed String Table)",
    "cython_runtime": "Cython Compiled Binary",
    "__pyx_pw_": "Cython Compiled Binary",
    "__nuitka__": "Nuitka Compiled Binary",
    "PyInstaller": "PyInstaller Bundle",
    "pyarmor": "PyArmor Obfuscated Python",
    "UPX!": "UPX Packed Binary",
}

DECOY_WORDS = (
    "faketoken", "testingonly", "nottherealone", "decoy",
    "anotherfake", "somethingelseentirely", "placeholder", "example",
)

IGNORED_NUMERIC_IDS = {
    "3628800", "86400000", "604800000", "2592000000",
    "123456", "1234567", "12345678", "123456789", "1234567890",
}

DALVIK_OP_WIDTHS: Dict[int, int] = {
    0x00: 1, 0x01: 1, 0x02: 2, 0x03: 3, 0x04: 1, 0x05: 2, 0x06: 3, 0x07: 1,
    0x08: 2, 0x09: 3, 0x0A: 1, 0x0B: 1, 0x0C: 1, 0x0D: 1, 0x0E: 1, 0x0F: 1,
    0x10: 1, 0x11: 1, 0x12: 1, 0x13: 2, 0x14: 3, 0x15: 2, 0x16: 2, 0x17: 3,
    0x18: 5, 0x19: 2, 0x1A: 2, 0x1B: 3, 0x1C: 2, 0x1D: 1, 0x1E: 1, 0x1F: 2,
    0x20: 2, 0x21: 1, 0x22: 2, 0x23: 2, 0x24: 3, 0x25: 3, 0x26: 3, 0x27: 1,
    0x28: 1, 0x29: 2, 0x2A: 3, 0x2B: 3, 0x2C: 3,
    0x3E: 1, 0x3F: 1, 0x40: 1, 0x41: 1, 0x42: 1, 0x43: 1,
    0x73: 1, 0x79: 1, 0x7A: 1,
    0xE3: 2, 0xE4: 2, 0xE5: 2, 0xE6: 2, 0xE7: 2, 0xE8: 2, 0xE9: 2, 0xEA: 2,
    0xEB: 2, 0xEC: 1, 0xED: 2, 0xEE: 2, 0xEF: 2, 0xF0: 2, 0xF1: 1, 0xF2: 2,
    0xF3: 2, 0xF4: 2, 0xF5: 2, 0xF6: 2, 0xF7: 2, 0xF8: 2, 0xF9: 2, 0xFA: 4,
    0xFB: 4, 0xFC: 3, 0xFD: 3, 0xFE: 2, 0xFF: 2,
}
for _op in range(0x2D, 0x3E):
    DALVIK_OP_WIDTHS[_op] = 2
for _op in range(0x44, 0x6E):
    DALVIK_OP_WIDTHS[_op] = 2
for _op in range(0x6E, 0x79):
    if _op != 0x73:
        DALVIK_OP_WIDTHS[_op] = 3
for _op in range(0x7B, 0x90):
    DALVIK_OP_WIDTHS[_op] = 1
for _op in range(0x90, 0xB0):
    DALVIK_OP_WIDTHS[_op] = 2
for _op in range(0xB0, 0xD0):
    DALVIK_OP_WIDTHS[_op] = 1
for _op in range(0xD0, 0xE3):
    DALVIK_OP_WIDTHS[_op] = 2

THEFT_CAPABILITY_RULES: List[Dict[str, Any]] = [
    {
        "id": "sms",
        "title": "👑 SMS မက်ဆေ့ချ်များ",
        "desc": "OTP ကုဒ်များနှင့် စာတိုများအားလုံးကို ဖတ်ယူပေးပို့ခြင်း",
        "perms": ("READ_SMS", "RECEIVE_SMS", "SEND_SMS"),
        "dex_markers": ("content://sms", "SmsManager", "SmsMessage", "SMS_RECEIVED", "lod_sms"),
    },
    {
        "id": "call_contacts",
        "title": "👑 ဖုန်းခေါ်ဆိုမှုနှင့် ဖုန်းနံပါတ်စာရင်း",
        "desc": "ဖုန်းခေါ်ဆိုမှုမှတ်တမ်းများနှင့် Contact များအားလုံးကို ယူခြင်း",
        "perms": ("READ_CALL_LOG", "READ_CONTACTS", "WRITE_CONTACTS", "PROCESS_OUTGOING_CALLS"),
        "dex_markers": ("CallLog$Calls", "content://call_log", "ContactsContract", "content://com.android.contacts", "lod_contacts"),
    },
    {
        "id": "location",
        "title": "👑 တည်နေရာ",
        "desc": "ဖုန်း၏ GPS တည်နေရာကို Google Maps လင့်ခ်အဖြစ် ပေးပို့ခြင်း",
        "perms": ("ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION"),
        "dex_markers": ("getLastKnownLocation", "requestLocationUpdates", "FusedLocationProviderClient", "maps.google.com/?q="),
    },
    {
        "id": "files_media",
        "title": "👑 ဖိုင်များနှင့် ဓာတ်ပုံများ",
        "desc": "ဖုန်းအတွင်းရှိ ဖိုင်စာရင်းများနှင့် ဖိုင်များကို စစ်ဆေးယူငင်ခြင်း",
        "perms": ("READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "MANAGE_EXTERNAL_STORAGE"),
        "dex_markers": ("getExternalStorageDirectory", "MediaStore$Images", "FILES (MAX", "os.walk", "sendDocument"),
    },
    {
        "id": "notifications",
        "title": "👑 Notification နှင့် OTP များ",
        "desc": "ဖုန်း Notification များ (OTP နှင့် Chat စာတိုများ) ကို ခိုးယူဖတ်ရှုခြင်း",
        "perms": ("BIND_NOTIFICATION_LISTENER_SERVICE",),
        "dex_markers": ("NotificationListenerService", "onNotificationPosted", "StatusBarNotification", "ACTION_NOTIFICATION_LISTENER_SETTINGS"),
    },
    {
        "id": "clipboard_system",
        "title": "👑 Clipboard နှင့် System အချက်အလက်",
        "desc": "Copy ကူးထားသော စာသားများ၊ ထည့်သွင်းထားသော App စာရင်းများနှင့် ဖုန်းအချက်အလက်များကို ယူခြင်း",
        "perms": (),
        "dex_markers": ("ClipboardManager", "getPrimaryClip", "getInstalledApplications", "getInstalledPackages"),
    },
]

REMOTE_CAPABILITY_RULES: List[Dict[str, Any]] = [
    {
        "id": "record_audio",
        "title": "🎙️ အသံဖမ်းယူခြင်း",
        "desc": "မိုက်ခရိုဖုန်းမှတစ်ဆင့် အသံခိုးဖမ်းခြင်း",
        "perms": ("RECORD_AUDIO",),
        "dex_markers": ("android/media/MediaRecorder", "android/media/AudioRecord", "setAudioSource"),
    },
    {
        "id": "camera_flash_wallpaper",
        "title": "🔦 ကင်မရာ/မီး (Flash) နှင့် စက်ပိုင်းဆိုင်ရာ ထိန်းချုပ်မှု",
        "desc": "Flash မီး အဖွင့်/အပိတ် လုပ်ခြင်း၊ Wallpaper ပြောင်းခြင်း",
        "perms": ("CAMERA", "SET_WALLPAPER"),
        "dex_markers": ("setTorchMode", "CameraManager", "WallpaperManager"),
    },
    {
        "id": "remote_open",
        "title": "🌐 URL များနှင့် App များကို အဝေးမှ လှမ်းဖွင့်ခြင်း",
        "desc": "URL များ၊ Dialer နှင့် App များကို အဝေးမှ လှမ်းဖွင့်ခြင်း",
        "perms": ("CALL_PHONE",),
        "dex_markers": ("getLaunchIntentForPackage", "android.intent.action.DIAL", "OPENED URL", "LAUNCH APP", "DIALER OPENED"),
    },
    {
        "id": "vibrate_audio",
        "title": "📳 ဖုန်းတုန်ခါစေခြင်း (Vibrate) နှင့် အသံဖိုင်များ ဖွင့်ခြင်း",
        "desc": "ဖုန်းတုန်ခါစေခြင်း (Vibrate) နှင့် အသံဖိုင်များ ဖွင့်ခြင်း",
        "perms": ("VIBRATE",),
        "dex_markers": ("android/os/Vibrator", "VibrationEffect", "android/media/MediaPlayer"),
    },
    {
        "id": "remote_shell_persist",
        "title": "💻 အဝေးမှ Shell Command Run ခြင်းနှင့် Persistence",
        "desc": "Telegram မှတစ်ဆင့် Terminal Command များ Run ခြင်း (သို့) .zshrc/.bashrc တွင် တွယ်ကပ်နေခြင်း",
        "perms": (),
        "dex_markers": ("nohup python", "~/.zshrc", "~/.bashrc", "subprocess.check_output", "subprocess.Popen", "Auto-Sync Mode"),
    },
    {
        "id": "data_wiper",
        "title": "💣 ဖုန်းဒေတာများ ဖျက်ဆီးခြင်း (Data Wiper)",
        "desc": "rm -rf /sdcard/ (သို့) del /f /s /q ဖြင့် ကိုယ်ရေးကိုယ်တာ ဖိုင်များကို ဖျက်ပစ်ခြင်း",
        "perms": (),
        "dex_markers": ("rm -rf /sdcard", "rm -rf /storage", "del /f /s /q", "Your critical data has been deleted"),
    },
]


def is_decoy_token(tok: str) -> bool:
    bot_id, _, secret = tok.partition(":")
    if len(set(bot_id)) == 1 or bot_id in ("123456789", "1234567890", "0123456789"):
        return True
    low = secret.lower()
    return any(w in low for w in DECOY_WORDS)


def is_valid_chat_id_candidate(cand: str, strict_user_len: bool = False) -> bool:
    cand = cand.strip()
    if not NUMERIC_ID_RE.match(cand):
        return False
    if cand in IGNORED_NUMERIC_IDS:
        return False
    if re.match(r"^-?10{5,}\d?$", cand) or cand.endswith("000000"):
        return False
    if cand.isdigit() and len(cand) == 10 and cand.startswith(("213", "214")):
        return False
    digits = cand.lstrip("-")
    if len(set(digits)) <= 2 and len(digits) >= 6:
        return False
    if strict_user_len and not cand.startswith("-"):
        if len(digits) < 7 or len(digits) > 12:
            return False
    return True


def clean_glued_url(u: str) -> str:
    """Splits accidentally concatenated http(s):// URLs inside Cython string tables."""
    u = u.rstrip(".,;)]}")
    m = re.search(r"https?://", u[8:], flags=re.IGNORECASE)
    if m:
        u = u[: 8 + m.start()]
    return u


def extract_glued_cython_iocs(text: str) -> Tuple[Set[str], Set[str]]:
    """Extracts Bot Tokens & glued Chat IDs from Cython concatenated string tables."""
    tokens: Set[str] = set()
    chats: Set[str] = set()
    for digits, secret in GLUED_BOT_TOKEN_RE.findall(text):
        if len(digits) <= 12:
            tok = f"{digits}:{secret}"
            if not is_decoy_token(tok):
                tokens.add(tok)
        else:
            bot_id = digits[-10:]
            prefix = digits[:-10]
            tok = f"{bot_id}:{secret}"
            if not is_decoy_token(tok):
                tokens.add(tok)
            if is_valid_chat_id_candidate(prefix, strict_user_len=True):
                chats.add(prefix)
    return tokens, chats


def extract_tokens_from_urls(urls: Set[str]) -> Set[str]:
    found: Set[str] = set()
    for u in urls:
        for m in BOT_TOKEN_RE.findall(u):
            if not is_decoy_token(m):
                found.add(m)
    return found


def extract_chat_ids_from_urls(urls: Set[str]) -> Set[str]:
    found: Set[str] = set()
    for u in urls:
        for m in URL_CHAT_ID_RE.findall(u):
            if is_valid_chat_id_candidate(m):
                found.add(m)
    return found


def extract_printable_strings(raw: bytes, min_len: int = 6) -> List[str]:
    """Extracts ASCII and UTF-16LE printable strings from binary blobs like resources.arsc."""
    ascii_strs = [m.decode("ascii", errors="ignore") for m in re.findall(rb"[ -~]{%d,}" % min_len, raw)]
    u16_matches = re.findall(r"(?:[ -~]\x00){%d,}" % min_len, raw.decode("latin1"))
    u16_strs = [s.encode("latin1").decode("utf-16le", errors="ignore") for s in u16_matches]
    return ascii_strs + u16_strs


def read_uleb128(buf: bytes, pos: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return val, pos


def extract_axml_strings(data: bytes) -> List[str]:
    if len(data) < 36:
        return []
    pos = 8
    chunk_type, _, _ = struct.unpack_from("<HHI", data, pos)
    if chunk_type != 0x0001:
        return []
    str_count, _, flags, str_start, _ = struct.unpack_from("<IIIII", data, pos + 8)
    is_utf8 = (flags & (1 << 8)) != 0
    offsets = struct.unpack_from(f"<{str_count}I", data, pos + 28)
    pool_base = pos + str_start
    strings: List[str] = []
    for off in offsets:
        p = pool_base + off
        if p >= len(data):
            break
        if is_utf8:
            b = data[p]
            p += 2 if (b & 0x80) else 1
            b = data[p]
            if b & 0x80:
                slen = ((b & 0x7F) << 8) | data[p + 1]
                p += 2
            else:
                slen = b
                p += 1
            strings.append(data[p : p + slen].decode("utf-8", errors="replace"))
        else:
            slen = struct.unpack_from("<H", data, p)[0]
            p += 2
            if slen & 0x8000:
                slen = ((slen & 0x7FFF) << 16) | struct.unpack_from("<H", data, p)[0]
                p += 2
            strings.append(data[p : p + slen * 2].decode("utf-16le", errors="replace"))
    return strings


def get_package_name_from_manifest(manifest_bytes: bytes) -> Optional[str]:
    strings = extract_axml_strings(manifest_bytes)
    if len(manifest_bytes) >= 8:
        pos = 8
        while pos + 8 <= len(manifest_bytes):
            ctype, _, csize = struct.unpack_from("<HHI", manifest_bytes, pos)
            if csize < 8 or pos + csize > len(manifest_bytes):
                break
            if ctype == 0x0102 and pos + 36 <= len(manifest_bytes):
                name_idx = struct.unpack_from("<i", manifest_bytes, pos + 20)[0]
                if 0 <= name_idx < len(strings) and strings[name_idx] == "manifest":
                    attr_start, attr_size, attr_count = struct.unpack_from("<HHH", manifest_bytes, pos + 24)
                    attr_base = pos + 16 + attr_start
                    for a in range(attr_count):
                        ap = attr_base + a * attr_size
                        if ap + 20 > pos + csize:
                            break
                        aname_idx = struct.unpack_from("<i", manifest_bytes, ap + 4)[0]
                        raw_val = struct.unpack_from("<i", manifest_bytes, ap + 8)[0]
                        val_type = manifest_bytes[ap + 15]
                        val_data = struct.unpack_from("<I", manifest_bytes, ap + 16)[0]
                        if 0 <= aname_idx < len(strings) and strings[aname_idx] == "package":
                            s_idx = raw_val if 0 <= raw_val < len(strings) else (val_data if val_type == 3 else -1)
                            if 0 <= s_idx < len(strings):
                                return strings[s_idx]
            pos += csize

    for s in strings:
        if re.match(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+){1,}$", s):
            if not s.startswith(("android.", "com.google.", "org.apache.", "http")):
                return s
    return None


def extract_manifest_permissions(manifest_strings: List[str]) -> Set[str]:
    return {s for s in manifest_strings if s.startswith("android.permission.")}


def is_valid_dex_header(buf: bytes) -> bool:
    if len(buf) < 0x70 or buf[:4] != b"dex\n":
        return False
    return struct.unpack_from("<I", buf, 0x24)[0] == 0x70


def try_unpack_dex(blob: bytes, pkg_name: Optional[str]) -> Tuple[Optional[bytes], Optional[str]]:
    if len(blob) < 0x70:
        return None, None
    if is_valid_dex_header(blob):
        return blob, "plain"

    if (
        (blob[0] ^ 0xFF) == ord("d")
        and (blob[1] ^ 0xFF) == ord("e")
        and (blob[2] ^ 0xFF) == ord("x")
        and (blob[3] ^ 0xFF) == ord("\n")
    ):
        hdr = bytes(b ^ 0xFF for b in blob[:0x70])
        if is_valid_dex_header(hdr):
            return bytes(b ^ 0xFF for b in blob), "xor-0xFF"

    if pkg_name:
        key = pkg_name.encode("utf-8")
        klen = len(key)
        if klen > 0:
            hdr = bytes(b ^ key[i % klen] for i, b in enumerate(blob[:0x70]))
            if is_valid_dex_header(hdr):
                return bytes(b ^ key[i % klen] for i, b in enumerate(blob)), f"xor-{pkg_name}"

    return None, None


def extract_dex_strings(dex_bytes: bytes) -> List[str]:
    if len(dex_bytes) < 0x70 or dex_bytes[:4] != b"dex\n":
        return []
    string_ids_size, string_ids_off = struct.unpack_from("<II", dex_bytes, 0x38)
    strings: List[str] = []
    for i in range(string_ids_size):
        str_off = struct.unpack_from("<I", dex_bytes, string_ids_off + i * 4)[0]
        _, p = read_uleb128(dex_bytes, str_off)
        end = dex_bytes.find(b"\x00", p)
        if end == -1:
            break
        strings.append(dex_bytes[p:end].decode("utf-8", errors="replace"))
    return strings


def try_decode_base64(s: str) -> Optional[str]:
    s = s.strip()
    if len(s) < 4 or len(s) % 4 != 0 or not BASE64_CANDIDATE_RE.match(s):
        return None
    try:
        decoded = base64.b64decode(s, validate=True).decode("utf-8")
        if all(32 <= ord(ch) < 127 or ch in "\r\n\t" for ch in decoded):
            return decoded
    except Exception:
        pass
    return None


def extract_elf_rodata_strings(raw: bytes) -> Optional[List[str]]:
    if len(raw) < 64 or raw[:4] != b"\x7fELF":
        return None
    ei_class = raw[4]
    if ei_class == 2:
        e_shoff = struct.unpack_from("<Q", raw, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
        sh_fmt = "<IIQQQQIIQQ"
    elif ei_class == 1:
        e_shoff = struct.unpack_from("<I", raw, 32)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 46)
        sh_fmt = "<IIIIIIIIII"
    else:
        return None
    if e_shoff == 0 or e_shnum == 0 or e_shstrndx >= e_shnum:
        return None
    if e_shoff + e_shnum * e_shentsize > len(raw):
        return None
    shstr_off = e_shoff + e_shstrndx * e_shentsize
    shstr_vals = struct.unpack_from(sh_fmt, raw, shstr_off)
    strtab_off, strtab_sz = shstr_vals[4], shstr_vals[5]
    shstr = raw[strtab_off : strtab_off + strtab_sz]
    out: List[str] = []
    for i in range(e_shnum):
        vals = struct.unpack_from(sh_fmt, raw, e_shoff + i * e_shentsize)
        name_off, sec_off, sec_sz = vals[0], vals[4], vals[5]
        end = shstr.find(b"\x00", name_off)
        sec_name = shstr[name_off:end].decode("ascii", errors="ignore") if end != -1 else ""
        if sec_name in (".rodata", ".data", ".data.rel.ro"):
            chunk = raw[sec_off : sec_off + sec_sz]
            out.extend(m.decode("ascii", errors="ignore") for m in re.findall(rb"[ -~]{4,}", chunk))
    return out or None


def extract_embedded_zlib_streams(raw: bytes, max_streams: int = 32) -> List[bytes]:
    streams: List[bytes] = []
    seen_offsets: Set[int] = set()
    for sig in (b"\x78\x9c", b"\x78\xda", b"\x78\x01", b"\x78\x5e"):
        pos = 0
        while len(streams) < max_streams:
            idx = raw.find(sig, pos)
            if idx == -1:
                break
            if idx not in seen_offsets:
                try:
                    d = zlib.decompressobj()
                    out = d.decompress(raw[idx : idx + 524288])
                    if len(out) >= 16:
                        streams.append(out)
                        seen_offsets.add(idx)
                except Exception:
                    pass
            pos = idx + 1
    return streams


def extract_code_object_strings(co: Any, out: List[str], depth: int = 0) -> None:
    if depth > 12 or not isinstance(co, types.CodeType):
        return
    for name in getattr(co, "co_names", ()):
        if isinstance(name, str) and name.strip():
            out.append(name.strip())
    for c in getattr(co, "co_consts", ()):
        if isinstance(c, str) and c.strip():
            out.append(c.strip())
        elif isinstance(c, bytes):
            try:
                txt = c.decode("utf-8", errors="ignore").strip()
                if txt:
                    out.append(txt)
            except Exception:
                pass
        elif isinstance(c, (int,)) and not isinstance(c, bool) and abs(c) >= 100_000:
            out.append(str(c))
        elif isinstance(c, types.CodeType):
            extract_code_object_strings(c, out, depth + 1)


def try_decompress_bytes(blob: bytes) -> Optional[bytes]:
    for fn in (zlib.decompress, gzip.decompress, bz2.decompress, lzma.decompress):
        try:
            out = fn(blob)
            if out:
                return out
        except Exception:
            pass
    return None


def unpack_python_layers(raw: bytes, max_layers: int = 8) -> Tuple[List[str], Set[str]]:
    collected_strings: List[str] = []
    packers: Set[str] = set()

    if len(raw) >= 16 and raw[2:4] == b"\r\n":
        for hdr_len in (16, 12, 8):
            try:
                co = marshal.loads(raw[hdr_len:])
                if isinstance(co, types.CodeType):
                    packers.add("Python Bytecode (.pyc)")
                    extract_code_object_strings(co, collected_strings)
                    return collected_strings, packers
            except Exception:
                pass

    queue: List[Tuple[bytes, int]] = [(raw, 0)]
    seen_hashes: Set[int] = set()

    while queue:
        cur, layer = queue.pop(0)
        h = hash(cur[:4096]) ^ len(cur)
        if h in seen_hashes or layer > max_layers:
            continue
        seen_hashes.add(h)

        try:
            co = marshal.loads(cur)
            if isinstance(co, types.CodeType):
                packers.add("Python Marshal Layer")
                extract_code_object_strings(co, collected_strings)
                continue
        except Exception:
            pass

        txt = cur.decode("utf-8", errors="ignore")
        if not txt:
            continue

        for ln in txt.splitlines():
            s = ln.strip()
            if s:
                collected_strings.append(s)
        for q in re.findall(r"""["']([^"'\n]{4,200})["']""", txt):
            collected_strings.append(q)

        if "pyarmor" in txt.lower():
            packers.add("PyArmor Obfuscated Python")
        if "marshal.loads" in txt:
            packers.add("Python Marshal Obfuscation")
        if "zlib.decompress" in txt:
            packers.add("Python Zlib Obfuscation")
        if "base64 -d" in txt and ("bash" in txt or "sh" in txt or "eval" in txt):
            packers.add("Bash Base64 Obfuscation")
        if "#!/bin/bash" in txt or "#!/bin/sh" in txt or "#!/usr/bin/env bash" in txt:
            if "gzexe" in txt or "gzip -d" in txt:
                packers.add("Bash Gzip Obfuscation")

        for m in re.findall(rb"""b(['"])((?:\\.|(?!\1).){12,})\1""", cur, flags=re.DOTALL):
            try:
                unescaped = codecs.escape_decode(m[1])[0]
                dec = try_decompress_bytes(unescaped)
                if dec:
                    queue.append((dec, layer + 1))
                else:
                    try:
                        co = marshal.loads(unescaped)
                        if isinstance(co, types.CodeType):
                            packers.add("Python Marshal Layer")
                            extract_code_object_strings(co, collected_strings)
                    except Exception:
                        pass
            except Exception:
                pass

        for b64_m in re.findall(r"[A-Za-z0-9+/=]{24,}", txt):
            for candidate in (b64_m, b64_m[::-1]):
                try:
                    raw_b = base64.b64decode(candidate, validate=True)
                    dec = try_decompress_bytes(raw_b)
                    queue.append((dec if dec else raw_b, layer + 1))
                    break
                except Exception:
                    pass

        for hex_m in re.findall(r"\b(?:[0-9a-fA-F]{2}){16,}\b", txt):
            try:
                raw_b = bytes.fromhex(hex_m)
                dec = try_decompress_bytes(raw_b)
                queue.append((dec if dec else raw_b, layer + 1))
            except Exception:
                pass

        if "rot_13" in txt or "rot13" in txt:
            for q in re.findall(r"""["']([^"']{20,})["']""", txt):
                rot_txt = codecs.decode(q, "rot_13")
                queue.append((rot_txt.encode("utf-8"), layer + 1))

    return collected_strings, packers


def reconstruct_split_tokens(strings: List[str]) -> Set[str]:
    reconstructed: Set[str] = set()
    cleaned = [s.strip() for s in strings if s and len(s.strip()) <= 64]
    id_cands = [s for s in cleaned if re.fullmatch(r"\d{8,12}", s) and len(set(s)) > 2]
    if not id_cands:
        return reconstructed

    mid_cands = [
        s for s in cleaned
        if re.fullmatch(r":?AA[A-Za-z0-9_-]{4,34}", s)
        and not s.lstrip(":").startswith(("AArch64", "AAndroid"))
    ]
    tail_cands = [
        s for s in cleaned
        if re.fullmatch(r"[A-Za-z0-9_-]{8,30}", s)
        and not s.isdigit()
        and not s.isalpha()
        and not s.startswith(("__", "N6", "NSt", "ZNK"))
    ]

    for bid in id_cands:
        for m in mid_cands:
            if m.startswith(":") and len(m) == 36:
                cand = f"{bid}{m}"
                if not is_decoy_token(cand):
                    reconstructed.add(cand)
            sec_head = m[1:] if m.startswith(":") else m
            if len(sec_head) >= 35:
                continue
            need = 35 - len(sec_head)
            for t in tail_cands:
                if len(t) == need and t != bid and t != sec_head:
                    cand = f"{bid}:{sec_head}{t}"
                    if not is_decoy_token(cand):
                        reconstructed.add(cand)
    return reconstructed


def _step_payload_size(insns: Tuple[int, ...], k: int) -> Optional[int]:
    ident = insns[k]
    if ident == 0x0100 and k + 2 < len(insns):
        return 4 + insns[k + 1] * 2
    if ident == 0x0200 and k + 1 < len(insns):
        return 2 + insns[k + 1] * 4
    if ident == 0x0300 and k + 4 <= len(insns):
        ew = insns[k + 1]
        sz = insns[k + 2] | (insns[k + 3] << 16)
        return 4 + (sz * ew + 1) // 2
    return None


def extract_dex_method_strings(dex_bytes: bytes, strings: List[str]) -> Dict[str, List[str]]:
    if len(dex_bytes) < 0x70 or dex_bytes[:4] != b"dex\n":
        return {}
    type_ids_size, type_ids_off = struct.unpack_from("<II", dex_bytes, 0x40)
    method_ids_size, method_ids_off = struct.unpack_from("<II", dex_bytes, 0x58)
    class_defs_size, class_defs_off = struct.unpack_from("<II", dex_bytes, 0x60)

    types = [
        strings[struct.unpack_from("<I", dex_bytes, type_ids_off + i * 4)[0]]
        for i in range(type_ids_size)
    ]

    def get_method_name(idx: int) -> str:
        if idx >= method_ids_size:
            return f"method_{idx}"
        c_idx, _, n_idx = struct.unpack_from("<HHI", dex_bytes, method_ids_off + idx * 8)
        cname = types[c_idx] if c_idx < len(types) else "?"
        mname = strings[n_idx] if n_idx < len(strings) else "?"
        return f"{cname}->{mname}"

    method_strings: Dict[str, List[str]] = defaultdict(list)

    for i in range(class_defs_size):
        off = class_defs_off + i * 32
        c_idx, _, _, _, _, _, cdata_off, _ = struct.unpack_from("<IIIIIIII", dex_bytes, off)
        if cdata_off == 0 or c_idx >= len(types):
            continue
        cname = types[c_idx]
        if "/R$" in cname or cname.endswith("/R;"):
            continue

        p = cdata_off
        sf_cnt, p = read_uleb128(dex_bytes, p)
        if_cnt, p = read_uleb128(dex_bytes, p)
        dm_cnt, p = read_uleb128(dex_bytes, p)
        vm_cnt, p = read_uleb128(dex_bytes, p)
        for cnt in (sf_cnt, if_cnt):
            for _ in range(cnt):
                _, p = read_uleb128(dex_bytes, p)
                _, p = read_uleb128(dex_bytes, p)

        for cnt in (dm_cnt, vm_cnt):
            midx = 0
            for _ in range(cnt):
                d, p = read_uleb128(dex_bytes, p)
                midx += d
                _, p = read_uleb128(dex_bytes, p)
                code_off, p = read_uleb128(dex_bytes, p)
                if code_off == 0 or code_off + 16 > len(dex_bytes):
                    continue
                insns_size = struct.unpack_from("<I", dex_bytes, code_off + 12)[0]
                if insns_size == 0 or code_off + 16 + insns_size * 2 > len(dex_bytes):
                    continue
                insns = struct.unpack_from(f"<{insns_size}H", dex_bytes, code_off + 16)
                mname = get_method_name(midx)

                k = 0
                while k < insns_size:
                    word = insns[k]
                    if word in (0x0100, 0x0200, 0x0300):
                        psize = _step_payload_size(insns, k)
                        if psize and psize > 0:
                            k += psize
                            continue
                    op = word & 0xFF
                    if op == 0x1A and k + 1 < insns_size:
                        s_idx = insns[k + 1]
                        if s_idx < len(strings):
                            s_val = strings[s_idx].strip()
                            if s_val:
                                method_strings[mname].append(s_val)
                    elif op == 0x1B and k + 2 < insns_size:
                        s_idx = insns[k + 1] | (insns[k + 2] << 16)
                        if s_idx < len(strings):
                            s_val = strings[s_idx].strip()
                            if s_val:
                                method_strings[mname].append(s_val)
                    elif op == 0x14 and k + 2 < insns_size:
                        val = struct.unpack_from("<i", struct.pack("<HH", insns[k + 1], insns[k + 2]))[0]
                        if abs(val) >= 1_000_000:
                            method_strings[mname].append(str(val))
                    elif op == 0x18 and k + 4 < insns_size:
                        val = struct.unpack_from(
                            "<q", struct.pack("<HHHH", insns[k + 1], insns[k + 2], insns[k + 3], insns[k + 4])
                        )[0]
                        if abs(val) >= 1_000_000:
                            method_strings[mname].append(str(val))
                    elif op == 0x26 and k + 2 < insns_size:
                        rel = struct.unpack_from("<i", struct.pack("<HH", insns[k + 1], insns[k + 2]))[0]
                        tgt = k + rel
                        if 0 <= tgt <= insns_size - 4 and insns[tgt] == 0x0300:
                            ew = insns[tgt + 1]
                            sz = insns[tgt + 2] | (insns[tgt + 3] << 16)
                            if ew == 1 and 4 <= sz <= 65536:
                                word_cnt = (sz + 1) // 2
                                if tgt + 4 + word_cnt <= insns_size:
                                    raw_bytes = struct.pack(
                                        f"<{word_cnt}H", *insns[tgt + 4 : tgt + 4 + word_cnt]
                                    )[:sz]
                                    txt = raw_bytes.decode("utf-8", errors="ignore").strip()
                                    if txt:
                                        dec = try_decode_base64(txt)
                                        rev_dec = try_decode_base64(txt[::-1]) if not dec else None
                                        if dec:
                                            method_strings[mname].append(txt)
                                        elif rev_dec:
                                            method_strings[mname].append(rev_dec)
                                        else:
                                            method_strings[mname].append(txt)
                    k += DALVIK_OP_WIDTHS.get(op, 1)
    return method_strings


def scan_strings(
    strings: List[str], method_scope: bool = False
) -> Tuple[Set[str], Set[str], Set[str], Set[str], Set[str], Set[str], Set[str]]:
    tokens: Set[str] = set()
    chat_ids: Set[str] = set()
    urls: Set[str] = set()
    sheet_apis: Set[str] = set()
    firebase_apis: Set[str] = set()
    google_keys: Set[str] = set()
    b64_notes: Set[str] = set()

    decoded_stream: List[str] = []
    for s in strings:
        dec = try_decode_base64(s)
        if dec:
            decoded_stream.append(dec)
            if (
                BOT_TOKEN_RE.search(dec)
                or TELEGRAM_URL_RE.search(dec)
                or SHEET_API_RE.search(dec)
                or FIREBASE_API_RE.search(dec)
                or GOOGLE_API_KEY_RE.search(dec)
                or CHANNEL_CHAT_ID_RE.match(dec.strip())
                or is_valid_chat_id_candidate(dec.strip(), strict_user_len=True)
            ):
                b64_notes.add(f"{s} -> {dec}")
        else:
            decoded_stream.append(s)

    token_indices: List[int] = []
    has_tg_context = False
    for idx, s in enumerate(decoded_stream):
        s_clean = s.strip()
        for m in BOT_TOKEN_RE.findall(s_clean):
            if not is_decoy_token(m):
                tokens.add(m)
                token_indices.append(idx)
                has_tg_context = True
        if CHANNEL_CHAT_ID_RE.match(s_clean):
            chat_ids.add(s_clean)
        for cid in ASSIGN_CHAT_ID_RE.findall(s_clean):
            if is_valid_chat_id_candidate(cid):
                chat_ids.add(cid)
        for u in TELEGRAM_URL_RE.findall(s_clean):
            urls.add(clean_glued_url(u))
            has_tg_context = True
        for su in SHEET_API_RE.findall(s_clean):
            sheet_apis.add(clean_glued_url(su))
        for fu in FIREBASE_API_RE.findall(s_clean):
            firebase_apis.add(clean_glued_url(fu))
        for gk in GOOGLE_API_KEY_RE.findall(s_clean):
            google_keys.add(gk)
        sl = s_clean.lower()
        if any(k in sl for k in ("chat_id", "chatid", "sendphoto", "sendmessage", "senddocument", "sendaudio", "sendvoice", "api.telegram.org")):
            has_tg_context = True

    if method_scope and has_tg_context:
        for s in decoded_stream:
            cand = s.strip()
            if is_valid_chat_id_candidate(cand):
                chat_ids.add(cand)
    else:
        context_indices: Set[int] = set()
        for idx, s in enumerate(decoded_stream):
            sl = s.lower()
            if idx in token_indices or any(
                k in sl for k in ("chat_id", "chatid", "sendphoto", "sendmessage", "senddocument", "api.telegram.org")
            ):
                for offset in range(-15, 16):
                    pos = idx + offset
                    if 0 <= pos < len(decoded_stream):
                        context_indices.add(pos)

        for idx in context_indices:
            cand = decoded_stream[idx].strip()
            if is_valid_chat_id_candidate(cand):
                chat_ids.add(cand)

    tg_frag_re = re.compile(
        r"(?:api\.telegram\.org|t\.me|/bot|/send|chat_id=|sheetdb\.io|firebaseio\.com|firebasedatabase\.app|firebasestorage\.app|firestore\.googleapis\.com|script\.google\.com)",
        re.IGNORECASE,
    )
    for i in range(len(decoded_stream)):
        if not tg_frag_re.search(decoded_stream[i]):
            continue
        for window in (2, 3, 4):
            if i + window > len(decoded_stream):
                continue
            parts = [decoded_stream[i + j].strip() for j in range(window)]
            if any(not p or len(p) > 120 or " " in p for p in parts):
                continue
            if any(parts[k].upper() in ("POST", "GET", "PUT", "CONNECTION", "KEEP-ALIVE") for k in range(1, len(parts))):
                continue
            if any(parts[k].lower().startswith("http") for k in range(1, len(parts))):
                continue
            if any("$" in parts[k] or parts[k].startswith("ic_") for k in range(1, len(parts))):
                continue
            joined = "".join(parts)
            for m in BOT_TOKEN_RE.findall(joined):
                if m not in tokens and not any(t in m for t in tokens):
                    tokens.add(m)
            for u in TELEGRAM_URL_RE.findall(joined):
                urls.add(clean_glued_url(u))
            for su in SHEET_API_RE.findall(joined):
                sheet_apis.add(clean_glued_url(su))
            for fu in FIREBASE_API_RE.findall(joined):
                firebase_apis.add(clean_glued_url(fu))
            for cid in URL_CHAT_ID_RE.findall(joined):
                if is_valid_chat_id_candidate(cid):
                    chat_ids.add(cid)

    tokens.update(extract_tokens_from_urls(urls))
    chat_ids.update(extract_chat_ids_from_urls(urls))
    return tokens, chat_ids, urls, sheet_apis, firebase_apis, google_keys, b64_notes


def detect_packers(names: List[str], manifest_strings: List[str], code_strings: List[str]) -> Set[str]:
    detected: Set[str] = set()
    for item in names + manifest_strings + code_strings:
        for sig, label in PACKER_SIGNATURES.items():
            if sig in item:
                detected.add(label)
    if any(n.startswith("assets/") and len(n) > 120 for n in names):
        detected.add("Obfuscated Deep-Nested Assets")
    return detected


def detect_capabilities(
    manifest_perms: Set[str],
    code_strings: List[str],
) -> Dict[str, List[Dict[str, str]]]:
    perm_short = {p.rsplit(".", 1)[-1] for p in manifest_perms}
    all_markers = {
        m
        for rules in (THEFT_CAPABILITY_RULES, REMOTE_CAPABILITY_RULES)
        for r in rules
        for m in r["dex_markers"]
    }
    found_markers: Set[str] = set()
    for s in code_strings:
        if len(found_markers) == len(all_markers):
            break
        for m in all_markers:
            if m not in found_markers and m in s:
                found_markers.add(m)

    def match_rules(rules: List[Dict[str, Any]]) -> List[Dict[str, str]]:
        hits: List[Dict[str, str]] = []
        for rule in rules:
            matched_perms = [p for p in rule["perms"] if p in perm_short]
            matched_markers = [m for m in rule["dex_markers"] if m in found_markers]
            if matched_perms or matched_markers:
                evidence = matched_perms if matched_perms else matched_markers[:2]
                hits.append({
                    "title": rule["title"],
                    "desc": rule["desc"],
                    "evidence": ", ".join(evidence),
                })
        return hits

    return {
        "theft": match_rules(THEFT_CAPABILITY_RULES),
        "remote": match_rules(REMOTE_CAPABILITY_RULES),
    }


def scan_elf_bytes(
    raw: bytes,
    all_tokens: Set[str],
    all_chats: Set[str],
    all_urls: Set[str],
    all_sheets: Set[str],
    all_firebases: Set[str],
    all_gkeys: Set[str],
    all_b64: Set[str],
    all_code_strs: List[str],
) -> None:
    ro_strs = extract_elf_rodata_strings(raw)
    ascii_strs = ro_strs if ro_strs is not None else [m.decode("ascii", errors="ignore") for m in re.findall(rb"[ -~]{6,}", raw)]
    all_raw_ascii = [m.decode("ascii", errors="ignore") for m in re.findall(rb"[ -~]{6,}", raw)]
    all_code_strs.extend(all_raw_ascii)

    t, c, u, sh, fb, gk, b = scan_strings(ascii_strs)
    gt, gc = extract_glued_cython_iocs("\n".join(all_raw_ascii))
    t.update(gt)
    c.update(gc)
    if len(raw) < 1_048_576:
        t.update(reconstruct_split_tokens(ascii_strs))

    for blob in extract_embedded_zlib_streams(raw):
        txt = blob.decode("utf-8", errors="ignore")
        blob_lines = [ln.strip() for ln in txt.splitlines() if ln.strip()]
        blob_tokens = re.findall(r"[ -~]{4,}", txt)
        merged = blob_lines + blob_tokens
        all_code_strs.extend(blob_lines)
        zt, zc, zu, zsh, zfb, zgk, zb = scan_strings(merged)
        zgt, zgc = extract_glued_cython_iocs(txt)
        t.update(zt)
        t.update(zgt)
        c.update(zc)
        c.update(zgc)
        u.update(zu)
        sh.update(zsh)
        fb.update(zfb)
        gk.update(zgk)
        b.update(zb)

    all_tokens.update(t)
    all_chats.update(c)
    all_urls.update(u)
    all_sheets.update(sh)
    all_firebases.update(fb)
    all_gkeys.update(gk)
    all_b64.update(b)


def append_capped_strs(target: List[str], new_strs: List[str]) -> None:
    rem = MAX_CODE_STRS_CAP - len(target)
    if rem > 0:
        target.extend(new_strs[:rem])


def scan_dex_bytes(
    dex_data: bytes,
    all_tokens: Set[str],
    all_chats: Set[str],
    all_urls: Set[str],
    all_sheets: Set[str],
    all_firebases: Set[str],
    all_gkeys: Set[str],
    all_b64: Set[str],
    all_code_strs: List[str],
    method_hits: Dict[str, Dict[str, Any]],
) -> None:
    strs = extract_dex_strings(dex_data)
    append_capped_strs(all_code_strs, strs)

    t, c, u, sh, fb, gk, b = scan_strings(strs, method_scope=False)
    m_strings = extract_dex_method_strings(dex_data, strs) if len(dex_data) <= MAX_METHOD_SCAN_DEX_BYTES else {}
    for mname, m_strs in m_strings.items():
        mt, mc, mu, msh, mfb, mgk, mb = scan_strings(m_strs, method_scope=True)
        if mt or mc or mu or msh or mfb or mgk:
            entry = method_hits.setdefault(
                mname, {"tokens": set(), "chats": set(), "urls": set(), "sheets": set(), "firebases": set()}
            )
            entry["tokens"].update(mt)
            entry["chats"].update(mc)
            entry["urls"].update(mu)
            entry["sheets"].update(msh)
            entry["firebases"].update(mfb)
        t.update(mt)
        c.update(mc)
        u.update(mu)
        sh.update(msh)
        fb.update(mfb)
        gk.update(mgk)
        b.update(mb)

    has_tg_in_dex = bool(t or u or any("chat_id" in s.lower() or "api.telegram.org" in s.lower() for s in strs))
    if has_tg_in_dex:
        for s in strs:
            cand = s.strip()
            if is_valid_chat_id_candidate(cand, strict_user_len=True):
                c.add(cand)

    all_tokens.update(t)
    all_chats.update(c)
    all_urls.update(u)
    all_sheets.update(sh)
    all_firebases.update(fb)
    all_gkeys.update(gk)
    all_b64.update(b)


def extract_krishna_mask(dex_bytes: bytes) -> Optional[bytes]:
    if len(dex_bytes) < 0x70 or dex_bytes[:4] != b"dex\n":
        return None
    strs = extract_dex_strings(dex_bytes)
    type_ids_size, type_ids_off = struct.unpack_from("<II", dex_bytes, 0x40)
    class_defs_size, class_defs_off = struct.unpack_from("<II", dex_bytes, 0x60)
    types = [strs[struct.unpack_from("<I", dex_bytes, type_ids_off + i * 4)[0]] for i in range(type_ids_size)]
    for i in range(class_defs_size):
        off = class_defs_off + i * 32
        c_idx, _, _, _, _, _, cdata_off, _ = struct.unpack_from("<IIIIIIII", dex_bytes, off)
        if cdata_off == 0 or c_idx >= len(types) or "GuardPayload" not in types[c_idx]:
            continue
        p = cdata_off
        sf, p = read_uleb128(dex_bytes, p)
        inf, p = read_uleb128(dex_bytes, p)
        dm, p = read_uleb128(dex_bytes, p)
        vm, p = read_uleb128(dex_bytes, p)
        for cnt in (sf, inf):
            for _ in range(cnt):
                _, p = read_uleb128(dex_bytes, p)
                _, p = read_uleb128(dex_bytes, p)
        for cnt in (dm, vm):
            for _ in range(cnt):
                _, p = read_uleb128(dex_bytes, p)
                _, p = read_uleb128(dex_bytes, p)
                code_off, p = read_uleb128(dex_bytes, p)
                if code_off == 0 or code_off + 16 > len(dex_bytes):
                    continue
                insns_size = struct.unpack_from("<I", dex_bytes, code_off + 12)[0]
                if insns_size == 0 or code_off + 16 + insns_size * 2 > len(dex_bytes):
                    continue
                insns = struct.unpack_from(f"<{insns_size}H", dex_bytes, code_off + 16)
                for k in range(insns_size - 2):
                    if (insns[k] & 0xFF) == 0x26:
                        rel = struct.unpack_from("<i", struct.pack("<HH", insns[k + 1], insns[k + 2]))[0]
                        tgt = k + rel
                        if 0 <= tgt <= insns_size - 4 and insns[tgt] == 0x0300:
                            ew = insns[tgt + 1]
                            sz = insns[tgt + 2] | (insns[tgt + 3] << 16)
                            if ew == 1 and sz in (16, 32):
                                wcnt = (sz + 1) // 2
                                if tgt + 4 + wcnt <= insns_size:
                                    return struct.pack(f"<{wcnt}H", *insns[tgt + 4 : tgt + 4 + wcnt])[:sz]
    return None


def unpack_krishna_guard(
    zf: zipfile.ZipFile,
    names: List[str],
    all_tokens: Set[str],
    all_chats: Set[str],
    all_urls: Set[str],
    all_sheets: Set[str],
    all_firebases: Set[str],
    all_gkeys: Set[str],
    all_b64: Set[str],
    all_code_strs: List[str],
    method_hits: Dict[str, Dict[str, Any]],
) -> None:
    cfg_name = "assets/.krishna-guard/config.bin"
    if cfg_name not in names or "classes.dex" not in names:
        return
    cfg = zf.read(cfg_name)
    if len(cfg) < 36 or cfg[:4] != b"KGP1":
        return
    mask = extract_krishna_mask(zf.read("classes.dex"))
    if not mask:
        return
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        return

    aes_key = bytes(b ^ mask[i % len(mask)] for i, b in enumerate(cfg[-32:]))
    aesgcm = AESGCM(aes_key)
    for pname in sorted(n for n in names if n.startswith("assets/.krishna-guard/payload-") and n.endswith(".bin")):
        blob = zf.read(pname)
        if len(blob) < 28:
            continue
        try:
            pt = aesgcm.decrypt(blob[:12], blob[12:], None)
        except Exception:
            continue
        if is_valid_dex_header(pt):
            scan_dex_bytes(
                pt, all_tokens, all_chats, all_urls, all_sheets, all_firebases, all_gkeys, all_b64, all_code_strs, method_hits
            )


def is_apk_archive(file_path: str, file_name: str = "") -> bool:
    if zipfile.is_zipfile(file_path):
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                names = zf.namelist()
                if "AndroidManifest.xml" in names:
                    return True
                if file_name.lower().endswith(".apk") and any(n.endswith(".dex") for n in names):
                    return True
        except Exception:
            pass
    return False


def detect_package_quick(file_path: str, override_pkg: Optional[str] = None) -> Optional[str]:
    if override_pkg:
        return override_pkg
    if zipfile.is_zipfile(file_path):
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                if "AndroidManifest.xml" in zf.namelist():
                    return get_package_name_from_manifest(zf.read("AndroidManifest.xml"))
        except Exception:
            pass
    return None


def matched_protected_keywords(pkg_name: Optional[str]) -> List[str]:
    if not pkg_name:
        return []
    low = pkg_name.lower()
    return [kw for kw in PROTECTED_PKG_KEYWORDS if kw in low]


def matched_dev_protect_text(strings: List[str]) -> List[str]:
    """Detects Dev Protect brands, channel links, and logos in tool/APK strings."""
    hits: List[str] = []
    if not strings:
        return hits
    blob = "\n".join(s for s in strings if s)
    for label, pattern in DEV_PROTECT_TEXT_PATTERNS:
        if pattern.search(blob) and label not in hits:
            hits.append(label)
    return hits


def inspect_upload_protection(file_path: str, file_name: str) -> Dict[str, Any]:
    """
    Classifies an uploaded file into APK vs non-APK tool, extracts the exact APK package name,
    and checks Dev Protect signatures (package keywords + channel links/logos/brands).
    """
    is_apk = is_apk_archive(file_path, file_name)
    manifest_pkg: Optional[str] = None
    matched_kws: List[str] = []
    probe_strings: List[str] = [file_name]

    if is_apk:
        manifest_pkg = detect_package_quick(file_path)
        for kw in matched_protected_keywords(manifest_pkg):
            if kw not in matched_kws:
                matched_kws.append(kw)
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                names = zf.namelist()
                probe_strings.extend(names)
                if "AndroidManifest.xml" in names:
                    probe_strings.extend(extract_axml_strings(zf.read("AndroidManifest.xml")))
                if "resources.arsc" in names:
                    probe_strings.extend(extract_printable_strings(zf.read("resources.arsc"), min_len=4))
                for n in names:
                    low = n.lower()
                    info = zf.getinfo(n)
                    if info.is_dir() or info.file_size <= 0:
                        continue
                    if low.endswith((".txt", ".json", ".properties", ".cfg", ".conf")) and info.file_size < 262144:
                        probe_strings.append(zf.read(n).decode("utf-8", errors="ignore"))
                    elif low.endswith(".dex") and info.file_size < 12 * 1024 * 1024:
                        dex_data, _ = try_unpack_dex(zf.read(n), manifest_pkg)
                        if dex_data:
                            probe_strings.extend(extract_dex_strings(dex_data))
                    elif (low.endswith((".py", ".pyc", ".sh", ".bash")) or low.endswith(".so")) and info.file_size < 8 * 1024 * 1024:
                        raw = zf.read(n)
                        if raw[:4] == b"\x7fELF":
                            ro = extract_elf_rodata_strings(raw)
                            if ro:
                                probe_strings.extend(ro)
                            for zb in extract_embedded_zlib_streams(raw):
                                probe_strings.append(zb.decode("utf-8", errors="ignore"))
                        else:
                            py_strs, _ = unpack_python_layers(raw)
                            probe_strings.extend(py_strs)
        except Exception:
            pass
    else:
        try:
            with open(file_path, "rb") as f:
                raw = f.read()
            dex_data, _ = try_unpack_dex(raw, None)
            if dex_data:
                probe_strings.extend(extract_dex_strings(dex_data))
            elif raw[:4] == b"\x7fELF":
                ro = extract_elf_rodata_strings(raw)
                if ro:
                    probe_strings.extend(ro)
                probe_strings.extend(m.decode("ascii", errors="ignore") for m in re.findall(rb"[ -~]{4,}", raw))
                for zb in extract_embedded_zlib_streams(raw):
                    probe_strings.append(zb.decode("utf-8", errors="ignore"))
            else:
                py_strs, _ = unpack_python_layers(raw)
                probe_strings.extend(py_strs)
                probe_strings.extend(m.decode("ascii", errors="ignore") for m in re.findall(rb"[ -~]{4,}", raw))
        except Exception:
            pass

    for kw in matched_dev_protect_text(probe_strings):
        if kw not in matched_kws:
            matched_kws.append(kw)

    return {
        "is_apk": is_apk,
        "manifest_pkg": manifest_pkg,
        "matched_kws": matched_kws,
    }


def scan_file_path(file_path: str, override_pkg: Optional[str] = None) -> Dict[str, Any]:
    all_tokens: Set[str] = set()
    all_chats: Set[str] = set()
    all_urls: Set[str] = set()
    all_sheets: Set[str] = set()
    all_firebases: Set[str] = set()
    all_gkeys: Set[str] = set()
    all_b64: Set[str] = set()
    all_code_strs: List[str] = []
    manifest_perms: Set[str] = set()
    method_hits: Dict[str, Dict[str, Any]] = {}
    pkg_name = override_pkg
    packers: Set[str] = set()

    if zipfile.is_zipfile(file_path):
        with zipfile.ZipFile(file_path, "r") as zf:
            names = zf.namelist()
            manifest_strs: List[str] = []
            if "AndroidManifest.xml" in names:
                m_bytes = zf.read("AndroidManifest.xml")
                manifest_strs = extract_axml_strings(m_bytes)
                manifest_perms = extract_manifest_permissions(manifest_strs)
                if not pkg_name:
                    pkg_name = get_package_name_from_manifest(m_bytes)
                t, c, u, sh, fb, gk, b = scan_strings(manifest_strs)
                all_tokens.update(t)
                all_chats.update(c)
                all_urls.update(u)
                all_sheets.update(sh)
                all_firebases.update(fb)
                all_gkeys.update(gk)
                all_b64.update(b)

            unpack_krishna_guard(
                zf, names, all_tokens, all_chats, all_urls, all_sheets, all_firebases, all_gkeys, all_b64, all_code_strs, method_hits
            )

            for name in names:
                lower = name.lower()
                if lower.endswith(SKIP_EXTS) or lower == "androidmanifest.xml":
                    continue
                info = zf.getinfo(name)
                if info.is_dir():
                    continue

                if lower.endswith((".txt", ".json", ".properties", ".cfg", ".conf")) and 0 < info.file_size < 262144:
                    txt = zf.read(name).decode("utf-8", errors="ignore").strip()
                    if txt:
                        lines = [ln.strip() for ln in txt.splitlines() if ln.strip()]
                        t, c, u, sh, fb, gk, b = scan_strings(lines)
                        if any(k in os.path.basename(lower) for k in ("id.txt", "chat")) and is_valid_chat_id_candidate(txt):
                            c.add(txt)
                        all_tokens.update(t)
                        all_chats.update(c)
                        all_urls.update(u)
                        all_sheets.update(sh)
                        all_firebases.update(fb)
                        all_gkeys.update(gk)
                        all_b64.update(b)
                    continue

                if info.file_size < 16:
                    continue

                raw = zf.read(name)
                dex_data, _ = try_unpack_dex(raw, pkg_name)
                if dex_data:
                    scan_dex_bytes(
                        dex_data, all_tokens, all_chats, all_urls, all_sheets, all_firebases, all_gkeys, all_b64, all_code_strs, method_hits
                    )
                elif raw[:4] == b"\x7fELF" or lower.endswith(".so"):
                    scan_elf_bytes(
                        raw, all_tokens, all_chats, all_urls, all_sheets, all_firebases, all_gkeys, all_b64, all_code_strs
                    )
                elif lower.endswith((".py", ".pyc", ".sh", ".bash")):
                    py_strs, py_packers = unpack_python_layers(raw)
                    all_code_strs.extend(py_strs)
                    packers.update(py_packers)
                    t, c, u, sh, fb, gk, b = scan_strings(py_strs)
                    all_tokens.update(t)
                    all_chats.update(c)
                    all_urls.update(u)
                    all_sheets.update(sh)
                    all_firebases.update(fb)
                    all_gkeys.update(gk)
                    all_b64.update(b)

            if "resources.arsc" in names and zf.getinfo("resources.arsc").file_size <= MAX_RESOURCES_SCAN_BYTES:
                res_raw = zf.read("resources.arsc")
                res_strs = extract_printable_strings(res_raw, min_len=6)
                t, c, u, sh, fb, gk, b = scan_strings(res_strs)
                all_tokens.update(t)
                all_chats.update(c)
                all_urls.update(u)
                all_sheets.update(sh)
                all_firebases.update(fb)
                all_gkeys.update(gk)
                all_b64.update(b)
                if all_tokens or all_urls:
                    for m in re.findall(rb"-?\d{7,15}", res_raw):
                        cand = m.decode("ascii", errors="ignore")
                        if is_valid_chat_id_candidate(cand, strict_user_len=True):
                            all_chats.add(cand)

            packers.update(detect_packers(names, manifest_strs, all_code_strs))
    else:
        with open(file_path, "rb") as f:
            raw = f.read()
        dex_data, _ = try_unpack_dex(raw, pkg_name)
        if dex_data:
            scan_dex_bytes(
                dex_data, all_tokens, all_chats, all_urls, all_sheets, all_firebases, all_gkeys, all_b64, all_code_strs, method_hits
            )
            packers.update(detect_packers([], [], all_code_strs))
        elif raw[:4] == b"\x7fELF":
            scan_elf_bytes(
                raw, all_tokens, all_chats, all_urls, all_sheets, all_firebases, all_gkeys, all_b64, all_code_strs
            )
            packers.update(detect_packers([], [], all_code_strs))
        else:
            py_strs, py_packers = unpack_python_layers(raw)
            all_code_strs.extend(py_strs)
            packers.update(py_packers)
            t, c, u, sh, fb, gk, b = scan_strings(py_strs)
            if not (t or c or u or sh or fb or gk):
                ascii_strs = [m.decode("ascii", errors="ignore") for m in re.findall(rb"[ -~]{6,}", raw)]
                all_code_strs.extend(ascii_strs)
                t, c, u, sh, fb, gk, b = scan_strings(ascii_strs)
            all_tokens.update(t)
            all_chats.update(c)
            all_urls.update(u)
            all_sheets.update(sh)
            all_firebases.update(fb)
            all_gkeys.update(gk)
            all_b64.update(b)
            packers.update(detect_packers([], [], all_code_strs))

    all_tokens.update(extract_tokens_from_urls(all_urls))
    all_chats.update(extract_chat_ids_from_urls(all_urls))

    if all_tokens or all_urls:
        for s in all_code_strs:
            cand = s.strip()
            if is_valid_chat_id_candidate(cand, strict_user_len=True):
                all_chats.add(cand)

    for m_info in method_hits.values():
        m_info["tokens"].update(extract_tokens_from_urls(m_info["urls"]))
        m_info["chats"].update(extract_chat_ids_from_urls(m_info["urls"]))

    capabilities = detect_capabilities(manifest_perms, all_code_strs)

    return {
        "package": pkg_name or "Unknown",
        "packers": sorted(packers),
        "tokens": sorted(all_tokens),
        "chats": sorted(all_chats),
        "urls": sorted(all_urls),
        "sheet_apis": sorted(all_sheets),
        "firebase_apis": sorted(all_firebases),
        "google_api_keys": sorted(all_gkeys),
        "b64": sorted(all_b64),
        "methods": method_hits,
        "capabilities": capabilities,
    }


def load_guard_state() -> Dict[str, Any]:
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    data.setdefault("users", {})
                    data.setdefault("awaiting_package", {})
                    data.setdefault("awaiting_key", {})
                    return data
        except Exception:
            pass
    return {"users": {}, "awaiting_package": {}, "awaiting_key": {}}


def save_guard_state(state: Dict[str, Any]) -> None:
    try:
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
    except Exception:
        pass


def tg_api(bot_token: str, method: str, params: Optional[Dict[str, Any]] = None, timeout: int = 40) -> Dict[str, Any]:
    url = f"https://api.telegram.org/bot{bot_token}/{method}"
    data = json.dumps(params or {}).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def tg_send_document(
    bot_token: str,
    chat_id: int,
    file_path: str,
    filename: str,
    caption: str = "",
    timeout: int = 30,
) -> Dict[str, Any]:
    boundary = uuid.uuid4().hex
    parts: List[bytes] = []

    def add_field(name: str, value: str) -> None:
        parts.append(f"--{boundary}\r\n".encode("utf-8"))
        parts.append(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode("utf-8"))
        parts.append(f"{value}\r\n".encode("utf-8"))

    add_field("chat_id", str(chat_id))
    if caption:
        add_field("caption", caption)
        add_field("parse_mode", "HTML")

    with open(file_path, "rb") as f:
        file_bytes = f.read()

    parts.append(f"--{boundary}\r\n".encode("utf-8"))
    parts.append(
        f'Content-Disposition: form-data; name="document"; filename="{filename}"\r\n'
        f"Content-Type: application/json\r\n\r\n".encode("utf-8")
    )
    parts.append(file_bytes)
    parts.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))

    body = b"".join(parts)
    url = f"https://api.telegram.org/bot{bot_token}/sendDocument"
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def download_file(bot_token: str, file_id: str, dest_path: str) -> None:
    info = tg_api(bot_token, "getFile", {"file_id": file_id}, timeout=20)
    if not info.get("ok") or not info.get("result", {}).get("file_path"):
        raise RuntimeError("Failed to get file_path from Telegram")
    file_path = info["result"]["file_path"]
    dl_url = f"https://api.telegram.org/file/bot{bot_token}/{file_path}"
    with urllib.request.urlopen(dl_url, timeout=60) as resp, open(dest_path, "wb") as out:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            out.write(chunk)


def forward_document_to_channel(
    bot_token: str,
    channel_id: Optional[str],
    from_chat_id: int,
    message_id: int,
    file_id: str,
    sender: Dict[str, Any],
    file_name: str,
    pkg_name: Optional[str] = None,
    matched_kws: Optional[List[str]] = None,
) -> None:
    if not channel_id:
        return
    uname = f"@{sender['username']}" if sender.get("username") else "(no username)"
    uid = sender.get("id", "unknown")
    kw_txt = ", ".join(matched_kws) if matched_kws else "-"
    caption_log = "\n".join([
        "<b>📥 UPLOAD LOG</b>",
        "<code>══════════════════════</code>",
        f"<b>👤 User:</b> <code>{uid}</code> {html.escape(uname)}",
        f"<b>📄 File:</b> <code>{html.escape(file_name)}</code>",
        f"<b>📦 Package:</b> <code>{html.escape(pkg_name or 'N/A')}</code>",
        f"<b>🔐 Protected Match:</b> <code>{html.escape(kw_txt)}</code>",
    ])
    try:
        forwarded = False
        try:
            res = tg_api(
                bot_token,
                "forwardMessage",
                {"chat_id": channel_id, "from_chat_id": from_chat_id, "message_id": message_id},
                timeout=20,
            )
            forwarded = bool(res.get("ok"))
        except Exception:
            forwarded = False

        if not forwarded and file_id:
            tg_api(
                bot_token,
                "sendDocument",
                {"chat_id": channel_id, "document": file_id, "caption": caption_log, "parse_mode": "HTML"},
                timeout=25,
            )
            return

        tg_api(
            bot_token,
            "sendMessage",
            {"chat_id": channel_id, "text": caption_log, "parse_mode": "HTML"},
            timeout=20,
        )
    except Exception as exc:
        print(f"[!] Channel forward warning: {exc}")


def send_html_blocks(bot_token: str, chat_id: int, blocks: List[str]) -> None:
    max_len = 3800
    current = ""
    for block in blocks:
        candidate = f"{current}\n\n{block}" if current else block
        if len(candidate) > max_len:
            if current:
                tg_api(bot_token, "sendMessage", {"chat_id": chat_id, "text": current, "parse_mode": "HTML"}, timeout=20)
            if len(block) > max_len:
                for i in range(0, len(block), max_len):
                    plain_slice = re.sub(r"<[^>]+>", "", block[i : i + max_len])
                    tg_api(bot_token, "sendMessage", {"chat_id": chat_id, "text": plain_slice}, timeout=20)
                current = ""
            else:
                current = block
        else:
            current = candidate
    if current:
        tg_api(bot_token, "sendMessage", {"chat_id": chat_id, "text": current, "parse_mode": "HTML"}, timeout=20)


def format_spaced_list(items: List[str], empty_html: str) -> str:
    if not items:
        return empty_html
    return "\n\n".join(f"• <code>{html.escape(x)}</code>" for x in items)


def build_html_report_blocks(file_name: str, res: Dict[str, Any]) -> List[str]:
    esc = html.escape
    gkeys = res.get("google_api_keys") or []
    total_iocs = (
        len(res["tokens"])
        + len(res["chats"])
        + len(res["urls"])
        + len(res["sheet_apis"])
        + len(res["firebase_apis"])
        + len(gkeys)
        + len(res["b64"])
    )
    caps = res.get("capabilities") or {}
    theft_items = caps.get("theft") or []
    remote_items = caps.get("remote") or []
    cap_count = len(theft_items) + len(remote_items)

    header_block = "\n".join([
        "<b>🛡️ APK &amp; DEX IOC SCANNER</b>",
        "<b>👑 DEV - @AbyssaslArmy</b>",
        "<code>══════════════════════</code>",
        "",
        f"<b>📄 Target:</b>\n<code>{esc(file_name)}</code>",
        "",
        f"<b>📦 Package:</b>\n<code>{esc(res['package'])}</code>",
        "",
        f"<b>📊 Summary:</b>\n<code>{total_iocs} IOCs</code> • <code>{len(res['packers'])} Packers</code> • <code>{cap_count} Behaviors</code>",
    ])

    packers_block = "\n".join([
        f"<b>🕵️ Packers ({len(res['packers'])})</b>",
        "",
        format_spaced_list(res["packers"], "<i>None detected</i>"),
    ])

    tokens_block = "\n".join([
        f"<b>🔑 Bot Tokens ({len(res['tokens'])})</b>",
        "",
        format_spaced_list(res["tokens"], "<i>None</i>"),
    ])

    chats_block = "\n".join([
        f"<b>💬 Chat IDs ({len(res['chats'])})</b>",
        "",
        format_spaced_list(res["chats"], "<i>None</i>"),
    ])

    urls_block = "\n".join([
        f"<b>🌐 Telegram URLs ({len(res['urls'])})</b>",
        "",
        format_spaced_list(res["urls"], "<i>None</i>"),
    ])

    sheet_block = "\n".join([
        f"<b>📊 Sheet APIs ({len(res['sheet_apis'])})</b>",
        "",
        format_spaced_list(res["sheet_apis"], "<i>None</i>"),
    ])

    firebase_block = "\n".join([
        f"<b>🔥 Firebase APIs ({len(res['firebase_apis'])})</b>",
        "",
        format_spaced_list(res["firebase_apis"], "<i>None</i>"),
    ])

    blocks = [header_block, packers_block, tokens_block, chats_block, urls_block, sheet_block, firebase_block]
    if gkeys:
        blocks.append(
            "\n".join([
                f"<b>🗝️ Google / Firebase Keys ({len(gkeys)})</b>",
                "",
                format_spaced_list(gkeys, "<i>None</i>"),
            ])
        )
    return blocks


def build_json_report_payload(file_name: str, res: Dict[str, Any]) -> Dict[str, Any]:
    caps = res.get("capabilities") or {}
    theft_items = caps.get("theft") or []
    remote_items = caps.get("remote") or []

    behaviors: Dict[str, Any] = {}
    if theft_items:
        behaviors["1_ကိုယ်ရေးကိုယ်တာ_အချက်အလက်_ခိုးယူခြင်း"] = theft_items
    if remote_items:
        behaviors["2_အဝေးမှ_စောင့်ကြည့်ထိန်းချုပ်ခြင်း"] = remote_items

    methods_clean: Dict[str, Any] = {}
    for mname, info in sorted(res.get("methods", {}).items()):
        entry: Dict[str, List[str]] = {}
        if info.get("tokens"):
            entry["tokens"] = sorted(info["tokens"])
        if info.get("chats"):
            entry["chat_ids"] = sorted(info["chats"])
        if info.get("urls"):
            entry["telegram_urls"] = sorted(info["urls"])
        if info.get("sheets"):
            entry["sheet_apis"] = sorted(info["sheets"])
        if info.get("firebases"):
            entry["firebase_apis"] = sorted(info["firebases"])
        if entry:
            methods_clean[mname] = entry

    return {
        "target": file_name,
        "package": res["package"],
        "packers": res["packers"],
        "iocs": {
            "bot_tokens": res["tokens"],
            "chat_ids": res["chats"],
            "telegram_urls": res["urls"],
            "sheet_apis": res["sheet_apis"],
            "firebase_apis": res["firebase_apis"],
            "google_api_keys": res.get("google_api_keys") or [],
        },
        "behaviors": behaviors,
        "base64_obfuscated": res["b64"],
        "method_breakdown": methods_clean,
    }


def execute_scan_and_reply(
    bot_token: str,
    chat_id: int,
    file_id: str,
    file_name: str,
    pkg_override: Optional[str],
) -> None:
    send_html_blocks(bot_token, chat_id, ["<b>⏳ မိနစ်အနည်းငယ်စောင့်ပါ</b>"])
    tmp_path = None
    json_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tmp_path = tf.name
        download_file(bot_token, file_id, tmp_path)
        send_html_blocks(bot_token, chat_id, [f"<b>⏳ Scanning</b>\n\n<code>{html.escape(file_name)}</code>..."])
        res = scan_file_path(tmp_path, override_pkg=pkg_override)
        blocks = build_html_report_blocks(file_name, res)
        send_html_blocks(bot_token, chat_id, blocks)

        json_payload = build_json_report_payload(file_name, res)
        with tempfile.NamedTemporaryFile(delete=False, suffix=".json", mode="w", encoding="utf-8") as jf:
            json.dump(json_payload, jf, indent=2, ensure_ascii=False)
            json_path = jf.name

        safe_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", os.path.splitext(file_name)[0]).strip("_") or "scan"
        out_name = f"{safe_stem}_report.json"
        cap = (
            f"<b>📎 Detailed JSON Report</b>\n"
            f"<code>{html.escape(out_name)}</code>\n"
            f"<i>Behaviors, Base64 &amp; Method Breakdown များကို JSON ဖိုင်ထဲတွင် ကြည့်ရှုနိုင်ပါသည်။</i>"
        )
        tg_send_document(bot_token, chat_id, json_path, out_name, caption=cap)
    except MemoryError:
        gc.collect()
        send_html_blocks(
            bot_token,
            chat_id,
            ["<b>❌ Memory Limit Exceeded</b>\n\nဖိုင်အရွယ်အစား ကြီးလွန်းသဖြင့် ဖုန်း RAM မလောက်ပါ။ ပိုသေးသော ဖိုင်ကိုသာ စစ်ဆေးပါ။"],
        )
    except Exception as exc:
        send_html_blocks(bot_token, chat_id, [f"<b>❌ Scan Error</b>\n\n<code>{html.escape(str(exc))}</code>"])
    finally:
        for p in (tmp_path, json_path):
            if p and os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass
        gc.collect()


def mark_user_scan(state: Dict[str, Any], user_id: str) -> None:
    u_rec = state["users"].setdefault(user_id, {"violations": 0, "ban_until": 0.0, "perm_banned": False})
    u_rec["last_scan_at"] = time.time()
    save_guard_state(state)


def apply_ban(
    bot_token: str,
    state: Dict[str, Any],
    user_id: str,
    chat_id: int,
    now: float,
    reason_prefix: str,
) -> None:
    u_rec = state["users"].setdefault(user_id, {"violations": 0, "ban_until": 0.0, "perm_banned": False})
    u_rec["violations"] = int(u_rec.get("violations", 0)) + 1
    if u_rec["violations"] >= 2:
        u_rec["perm_banned"] = True
        save_guard_state(state)
        send_html_blocks(
            bot_token,
            chat_id,
            [
                "<b>🚫 Permanently Banned</b>",
                f"{reason_prefix}\nနောက်တစ်ခါ ထပ်လုပ်သဖြင့် <b>အပြီးတိုင် ဘမ်းလိုက်ပါပြီ</b>။",
            ],
        )
    else:
        u_rec["ban_until"] = now + COOLDOWN_SECONDS
        save_guard_state(state)
        send_html_blocks(
            bot_token,
            chat_id,
            [
                "<b>⛔ Banned (10 မိနစ်)</b>",
                f"{reason_prefix}\n၁၀ မိနစ် စောင့်ပါ။ နောက်တစ်ခါ ထပ်လုပ်ရင်တော့ <b>အပြီးတိုင် ဘမ်းမယ်</b>။",
            ],
        )


def check_expired_key_timers(bot_token: str, state: Dict[str, Any]) -> None:
    now = time.time()
    expired_uids = [
        uid for uid, job in state.get("awaiting_key", {}).items()
        if now > float(job.get("expires_at", 0.0))
    ]
    for uid in expired_uids:
        job = state["awaiting_key"].pop(uid, None)
        if not job:
            continue
        apply_ban(
            bot_token=bot_token,
            state=state,
            user_id=uid,
            chat_id=int(job["chat_id"]),
            now=now,
            reason_prefix="1 မိနစ်ကျော်သွားပြီး Dev Key မပို့သဖြင့် ဘမ်းလိုက်ပါပြီ။",
        )


def trigger_dev_protect_gate(
    bot_token: str,
    state: Dict[str, Any],
    user_id: str,
    chat_id: int,
    file_id: str,
    file_name: str,
    pkg_name: Optional[str],
    matched_kws: List[str],
    is_apk: bool,
    log_channel_id: Optional[str],
    sender: Dict[str, Any],
) -> None:
    now = time.time()
    state["awaiting_key"][user_id] = {
        "chat_id": chat_id,
        "file_id": file_id,
        "file_name": file_name,
        "pkg_name": pkg_name,
        "matched_kws": matched_kws,
        "expires_at": now + KEY_TIMEOUT_SECONDS,
    }
    save_guard_state(state)

    if log_channel_id:
        try:
            uname = f"@{sender['username']}" if sender.get("username") else "(no username)"
            kw_txt = ", ".join(matched_kws)
            note = "\n".join([
                "<b>🔐 DEV PROTECT TRIGGERED</b>",
                f"<b>👤 User:</b> <code>{user_id}</code> {html.escape(uname)}",
                f"<b>📄 File:</b> <code>{html.escape(file_name)}</code>",
                f"<b>📦 Package:</b> <code>{html.escape(pkg_name or 'N/A (Tool)')}</code>",
                f"<b>🛡️ Matched:</b> <code>{html.escape(kw_txt)}</code>",
            ])
            tg_api(bot_token, "sendMessage", {"chat_id": log_channel_id, "text": note, "parse_mode": "HTML"}, timeout=15)
        except Exception:
            pass

    header_msg = (
        "<b>🔐 DEV ရဲ့ protect Apk တွေ ပို့နေတယ်</b>"
        if is_apk
        else "<b>🔐 DEV ရဲ့ protect Tool တွေ ပို့နေတယ်</b>"
    )
    lines = [header_msg, ""]
    if pkg_name:
        lines.extend([f"<b>📦 Package:</b> <code>{html.escape(pkg_name)}</code>", ""])
    lines.extend([
        "<b>🔑 Dev Key ပို့ပါ</b>",
        "",
        "⏳ 1 မိနစ် စောင့်မယ် — 1 မိနစ်ကျော်ရင်တော့ <b>ဘမ်းမယ်</b>။",
        "1 မိနစ်အတွင်း Dev Key ပို့ရင် ဆက်ပြီး အလုပ်လုပ်ပါမယ်။",
    ])
    send_html_blocks(bot_token, chat_id, ["\n".join(lines)])


def process_package_submission(
    bot_token: str,
    state: Dict[str, Any],
    user_id: str,
    chat_id: int,
    file_id: str,
    file_name: str,
    pkg_input: str,
    manifest_pkg: Optional[str],
    pre_matched_kws: List[str],
    log_channel_id: Optional[str],
    sender: Dict[str, Any],
) -> bool:
    if manifest_pkg and pkg_input.strip().lower() != manifest_pkg.strip().lower():
        send_html_blocks(
            bot_token,
            chat_id,
            [
                "<b>❌ Package Name မကိုက်ညီပါ</b>\n\n"
                "ပို့ထားတဲ့ APK ရဲ့ Package Name အမှန်ကိုသာ ထည့်ပါ (ထည့်ချင်တာ ထည့်လို့မရပါ)။"
            ],
        )
        return False

    matched_set: List[str] = list(pre_matched_kws)
    for kw in matched_protected_keywords(pkg_input) + matched_protected_keywords(manifest_pkg):
        if kw not in matched_set:
            matched_set.append(kw)

    effective_pkg = manifest_pkg or pkg_input

    if log_channel_id:
        try:
            uname = f"@{sender['username']}" if sender.get("username") else "(no username)"
            kw_txt = ", ".join(matched_set) if matched_set else "-"
            pkg_note = "\n".join([
                "<b>📦 PACKAGE CONFIRMED</b>",
                f"<b>👤 User:</b> <code>{user_id}</code> {html.escape(uname)}",
                f"<b>📄 File:</b> <code>{html.escape(file_name)}</code>",
                f"<b>🏷️ User Input Pkg:</b> <code>{html.escape(pkg_input)}</code>",
                f"<b>🧩 Manifest Pkg:</b> <code>{html.escape(manifest_pkg or 'Unknown')}</code>",
                f"<b>🔐 Protected Match:</b> <code>{html.escape(kw_txt)}</code>",
            ])
            tg_api(bot_token, "sendMessage", {"chat_id": log_channel_id, "text": pkg_note, "parse_mode": "HTML"}, timeout=15)
        except Exception:
            pass

    if matched_set:
        trigger_dev_protect_gate(
            bot_token=bot_token,
            state=state,
            user_id=user_id,
            chat_id=chat_id,
            file_id=file_id,
            file_name=file_name,
            pkg_name=effective_pkg,
            matched_kws=matched_set,
            is_apk=True,
            log_channel_id=log_channel_id,
            sender=sender,
        )
        return True

    mark_user_scan(state, user_id)
    execute_scan_and_reply(bot_token, chat_id, file_id, file_name, effective_pkg)
    return True


def run_bot(
    bot_token: str,
    dev_key: str,
    log_channel_id: Optional[str],
    allowed_ids: Set[str],
) -> None:
    print("[*] APK, ELF, Bash & Python IOC Scanner Bot (v12) started (Long Polling)...")
    offset: Optional[int] = None
    state = load_guard_state()

    while True:
        try:
            check_expired_key_timers(bot_token, state)
            poll_timeout = 3 if state.get("awaiting_key") else 25

            params: Dict[str, Any] = {"timeout": poll_timeout, "allowed_updates": ["message"]}
            if offset is not None:
                params["offset"] = offset
            data = tg_api(bot_token, "getUpdates", params=params, timeout=poll_timeout + 10)
            if not data.get("ok"):
                time.sleep(3)
                continue

            check_expired_key_timers(bot_token, state)
            now = time.time()

            for upd in data.get("result", []):
                offset = upd["update_id"] + 1
                msg = upd.get("message") or {}
                chat = msg.get("chat") or {}
                sender = msg.get("from") or {}
                chat_id = chat.get("id")
                user_id = str(sender.get("id", ""))
                if not chat_id or chat.get("type") in ("channel",):
                    continue

                if allowed_ids and user_id not in allowed_ids:
                    send_html_blocks(bot_token, chat_id, ["<b>⛔ Access Denied</b>"])
                    continue

                u_rec = state["users"].setdefault(user_id, {"violations": 0, "ban_until": 0.0, "perm_banned": False})
                text = (msg.get("text") or msg.get("caption") or "").strip()
                doc = msg.get("document")

                if doc:
                    file_name = doc.get("file_name") or "sample.bin"
                    file_id = doc.get("file_id")
                    file_size = int(doc.get("file_size") or 0)
                    if not file_id:
                        continue

                    if file_size > MAX_FILE_SIZE_BYTES:
                        forward_document_to_channel(
                            bot_token=bot_token,
                            channel_id=log_channel_id,
                            from_chat_id=chat_id,
                            message_id=msg.get("message_id", 0),
                            file_id=file_id,
                            sender=sender,
                            file_name=file_name,
                            pkg_name=f"Skipped (>{MAX_FILE_SIZE_MB}MB)",
                        )
                        size_mb = file_size / (1024 * 1024)
                        send_html_blocks(
                            bot_token,
                            chat_id,
                            [
                                f"<b>⚠️ ဖိုင်အရွယ်အစား ကြီးလွန်းပါသည်</b>\n\n"
                                f"📄 File: <code>{html.escape(file_name)}</code> (<code>{size_mb:.1f} MB</code>)\n"
                                f"📌 Termux RAM နှင့် Telegram Limit အရ <b>{MAX_FILE_SIZE_MB} MB</b> အောက် ဖိုင်များကိုသာ စစ်ဆေးနိုင်ပါသည်။"
                            ],
                        )
                        continue

                    if u_rec.get("perm_banned"):
                        forward_document_to_channel(
                            bot_token=bot_token,
                            channel_id=log_channel_id,
                            from_chat_id=chat_id,
                            message_id=msg.get("message_id", 0),
                            file_id=file_id,
                            sender=sender,
                            file_name=file_name,
                        )
                        send_html_blocks(
                            bot_token,
                            chat_id,
                            ["<b>🚫 Permanently Banned</b>\n\nသင့်အကောင့်ကို အပြီးတိုင် ဘမ်းထားပါတယ်။"],
                        )
                        continue

                    if now < float(u_rec.get("ban_until", 0.0)):
                        forward_document_to_channel(
                            bot_token=bot_token,
                            channel_id=log_channel_id,
                            from_chat_id=chat_id,
                            message_id=msg.get("message_id", 0),
                            file_id=file_id,
                            sender=sender,
                            file_name=file_name,
                        )
                        rem = int(float(u_rec["ban_until"]) - now)
                        mins, secs = divmod(rem, 60)
                        send_html_blocks(
                            bot_token,
                            chat_id,
                            [
                                f"<b>⛔ Banned (10 မိနစ်)</b>\n\nကျန်ရှိချိန်: <code>{mins}m {secs}s</code>",
                            ],
                        )
                        continue

                    last_scan = float(u_rec.get("last_scan_at", 0.0))
                    if now - last_scan < SCAN_COOLDOWN_SECONDS:
                        rem = max(1, int(SCAN_COOLDOWN_SECONDS - (now - last_scan)))
                        mins, secs = divmod(rem, 60)
                        send_html_blocks(
                            bot_token,
                            chat_id,
                            [
                                f"<b>⏳ Cooldown (5 မိနစ်)</b>\n\n"
                                f"တစ်ကြိမ်စစ်ပြီးပါက အနည်းဆုံး ၅ မိနစ် စောင့်ရပါမည်။\n"
                                f"ကျန်ရှိချိန်: <code>{mins}m {secs}s</code>"
                            ],
                        )
                        continue

                    last_up = float(u_rec.get("last_upload_at", 0.0))
                    if now - last_up < UPLOAD_FLOOD_SECONDS:
                        rem = max(1, int(UPLOAD_FLOOD_SECONDS - (now - last_up)))
                        send_html_blocks(
                            bot_token,
                            chat_id,
                            [f"<b>⏳ ခဏစောင့်ပါ</b>\n\nဖိုင်ဆက်တိုက် ပို့နေပါသည်။ <code>{rem}s</code> နေမှ ထပ်ပို့ပါ။"],
                        )
                        continue
                    u_rec["last_upload_at"] = now
                    save_guard_state(state)

                    tmp_inspect = None
                    inspect_info = {"is_apk": False, "manifest_pkg": None, "matched_kws": []}
                    try:
                        with tempfile.NamedTemporaryFile(delete=False) as tf:
                            tmp_inspect = tf.name
                        download_file(bot_token, file_id, tmp_inspect)
                        inspect_info = inspect_upload_protection(tmp_inspect, file_name)
                    except Exception:
                        pass
                    finally:
                        if tmp_inspect and os.path.exists(tmp_inspect):
                            try:
                                os.remove(tmp_inspect)
                            except OSError:
                                pass
                        gc.collect()

                    is_apk = bool(inspect_info["is_apk"])
                    manifest_pkg = inspect_info["manifest_pkg"]
                    matched_kws = list(inspect_info["matched_kws"])

                    forward_document_to_channel(
                        bot_token=bot_token,
                        channel_id=log_channel_id,
                        from_chat_id=chat_id,
                        message_id=msg.get("message_id", 0),
                        file_id=file_id,
                        sender=sender,
                        file_name=file_name,
                        pkg_name=manifest_pkg if is_apk else "N/A (Tool)",
                        matched_kws=matched_kws,
                    )

                    state["awaiting_key"].pop(user_id, None)
                    state["awaiting_package"].pop(user_id, None)
                    save_guard_state(state)

                    # Dev Protect triggers immediately for both APKs and Python/Bash/ELF tools
                    if matched_kws:
                        trigger_dev_protect_gate(
                            bot_token=bot_token,
                            state=state,
                            user_id=user_id,
                            chat_id=chat_id,
                            file_id=file_id,
                            file_name=file_name,
                            pkg_name=manifest_pkg if is_apk else None,
                            matched_kws=matched_kws,
                            is_apk=is_apk,
                            log_channel_id=log_channel_id,
                            sender=sender,
                        )
                        continue

                    # Non-APK tools (Python, Bash, ELF/.so, standalone DEX): scan directly without asking for package
                    if not is_apk:
                        mark_user_scan(state, user_id)
                        execute_scan_and_reply(bot_token, chat_id, file_id, file_name, pkg_override=None)
                        continue

                    # APK upload: verify package name strictly against AndroidManifest.xml
                    if text and PACKAGE_NAME_RE.fullmatch(text):
                        ok = process_package_submission(
                            bot_token=bot_token,
                            state=state,
                            user_id=user_id,
                            chat_id=chat_id,
                            file_id=file_id,
                            file_name=file_name,
                            pkg_input=text,
                            manifest_pkg=manifest_pkg,
                            pre_matched_kws=matched_kws,
                            log_channel_id=log_channel_id,
                            sender=sender,
                        )
                        if ok:
                            continue

                    state["awaiting_package"][user_id] = {
                        "chat_id": chat_id,
                        "file_id": file_id,
                        "file_name": file_name,
                        "message_id": msg.get("message_id", 0),
                        "manifest_pkg": manifest_pkg,
                        "pre_matched_kws": matched_kws,
                        "sender": sender,
                        "created_at": now,
                    }
                    save_guard_state(state)
                    send_html_blocks(
                        bot_token,
                        chat_id,
                        [
                            "\n".join([
                                "<b>📦 Apk Package ထည့်ပါ</b>",
                                "",
                                f"📄 File: <code>{html.escape(file_name)}</code>",
                                "",
                                "<i>ပို့ထားတဲ့ APK ရဲ့ Package Name အမှန်ကို ထည့်ပေးပါ (ဥပမာ: <code>com.example.app</code>)</i>",
                            ])
                        ],
                    )
                    continue

                if text in ("/start", "/help"):
                    state["awaiting_package"].pop(user_id, None)
                    state["awaiting_key"].pop(user_id, None)
                    save_guard_state(state)
                    welcome_block = "\n".join([
                        "<b>Wellcome @who_am_who</b>",
                        "",
                        "<b>🛡️ APK &amp; DEX IOC SCANNER</b>",
                        "<b>👑 DEV - @AbyssaslArmy</b>",
                        "<code>══════════════════════</code>",
                        "",
                        "စစ်ဆေးလိုသော <code>.apk</code> / <code>.dex</code> / <code>.so</code> / <code>.py</code> / <code>.sh</code> / ELF ဖိုင်ကို <b>Document</b> အနေနဲ့ ပို့ပါ။",
                        "• <b>APK</b> ဖြစ်ပါက Package Name ကို အတိအကျ စစ်ဆေးပါမယ်။",
                        "• <b>Python / Bash / Tool</b> များကို Package Name မတောင်းဘဲ တိုက်ရိုက် စစ်ဆေးပေးပါမယ်။",
                    ])
                    send_html_blocks(bot_token, chat_id, [welcome_block])
                    continue

                if u_rec.get("perm_banned"):
                    send_html_blocks(
                        bot_token,
                        chat_id,
                        ["<b>🚫 Permanently Banned</b>\n\nသင့်အကောင့်ကို အပြီးတိုင် ဘမ်းထားပါတယ်။"],
                    )
                    continue

                if now < float(u_rec.get("ban_until", 0.0)):
                    rem = int(float(u_rec["ban_until"]) - now)
                    mins, secs = divmod(rem, 60)
                    send_html_blocks(
                        bot_token,
                        chat_id,
                        [f"<b>⛔ Banned (10 မိနစ်)</b>\n\nကျန်ရှိချိန်: <code>{mins}m {secs}s</code>"],
                    )
                    continue

                key_job = state["awaiting_key"].get(user_id)
                if key_job and text:
                    if now > float(key_job.get("expires_at", 0.0)):
                        state["awaiting_key"].pop(user_id, None)
                        apply_ban(
                            bot_token=bot_token,
                            state=state,
                            user_id=user_id,
                            chat_id=chat_id,
                            now=now,
                            reason_prefix="1 မိနစ်ကျော်သွားပြီး Dev Key မပို့သဖြင့် ဘမ်းလိုက်ပါပြီ။",
                        )
                        continue

                    if text == dev_key:
                        state["awaiting_key"].pop(user_id, None)
                        save_guard_state(state)
                        send_html_blocks(bot_token, chat_id, ["<b>✅ Dev Key Verified</b>\n\nဆက်ပြီး အလုပ်လုပ်နေပါပြီ..."])
                        mark_user_scan(state, user_id)
                        execute_scan_and_reply(
                            bot_token,
                            chat_id,
                            key_job["file_id"],
                            key_job["file_name"],
                            key_job.get("pkg_name"),
                        )
                        continue
                    else:
                        rem = max(1, int(float(key_job["expires_at"]) - now))
                        send_html_blocks(
                            bot_token,
                            chat_id,
                            [
                                f"<b>❌ Dev Key မှားနေပါတယ်</b>\n\n1 မိနစ်အတွင်း မှန်ကန်သော Key ပြန်ပို့ပါ (ကျန်ရှိချိန်: <code>{rem}s</code>)။"
                            ],
                        )
                        continue

                pkg_job = state["awaiting_package"].get(user_id)
                if pkg_job and text:
                    if not PACKAGE_NAME_RE.fullmatch(text):
                        send_html_blocks(
                            bot_token,
                            chat_id,
                            [
                                "<b>⚠️ Package Name မှားနေပါတယ်</b>\n\n"
                                "Package name ကို <code>com.example.app</code> ပုံစံဖြင့် ထည့်ပါ။"
                            ],
                        )
                        continue

                    ok = process_package_submission(
                        bot_token=bot_token,
                        state=state,
                        user_id=user_id,
                        chat_id=chat_id,
                        file_id=pkg_job["file_id"],
                        file_name=pkg_job["file_name"],
                        pkg_input=text,
                        manifest_pkg=pkg_job.get("manifest_pkg"),
                        pre_matched_kws=pkg_job.get("pre_matched_kws") or [],
                        log_channel_id=log_channel_id,
                        sender=pkg_job.get("sender") or sender,
                    )
                    if ok:
                        state["awaiting_package"].pop(user_id, None)
                        save_guard_state(state)
                    continue

                send_html_blocks(
                    bot_token,
                    chat_id,
                    ["<b>📎 Missing File</b>\n\nစစ်ဆေးလိုသော <code>.apk</code> / <code>.dex</code> / <code>.so</code> / <code>.py</code> / <code>.sh</code> ဖိုင်ကို Document အနေနဲ့ အရင်ပို့ပါ။"],
                )

        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
            time.sleep(3)
        except KeyboardInterrupt:
            print("\n[*] Stopped.")
            break
        except Exception as exc:
            print(f"[!] Loop error: {exc}")
            time.sleep(3)


def main() -> None:
    bot_token = os.environ.get("BOT_TOKEN", "").strip() or DEFAULT_BOT_TOKEN
    dev_key = os.environ.get("DEV_KEY", "").strip() or DEFAULT_DEV_KEY
    log_channel_id = os.environ.get("OWNER_CHAT_ID", "").strip() or DEFAULT_LOG_CHANNEL_ID
    if not bot_token:
        raise SystemExit("ERROR: BOT_TOKEN environment variable / GitHub Secret is missing!")
    raw_allowed = os.environ.get("ALLOWED_USER_IDS", "").strip()
    allowed_ids = {x.strip() for x in raw_allowed.split(",") if x.strip()}
    run_bot(bot_token, dev_key, log_channel_id, allowed_ids)


if __name__ == "__main__":
    main()