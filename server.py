#!/usr/bin/env python3
"""Local Web App server for SLOTH Forex Trader Control Center (Port 8794)."""

from __future__ import annotations

import concurrent.futures
import contextvars
import hashlib
import hmac
import json
import math
import os
import random
import re
import secrets
import smtplib
import threading
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
from email.message import EmailMessage
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from zoneinfo import ZoneInfo

import numpy as np

BKK_TZ = ZoneInfo("Asia/Bangkok")
NY_TZ = ZoneInfo("America/New_York")
LON_TZ = ZoneInfo("Europe/London")

HOST = os.environ.get("HOST", "0.0.0.0" if os.environ.get("PORT") else "127.0.0.1")
PORT = int(os.environ.get("PORT", 8794))

WEBAPP_DIR = Path(__file__).resolve().parent
WORKSPACE = WEBAPP_DIR.parent
GOLD_DIR = WORKSPACE / "fx_data"

SYMBOL_RE = re.compile(r"^[A-Za-z0-9.\-^=]{1,16}$")
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_\-]{3,24}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
ACTIVE_DATA_DIR: contextvars.ContextVar[Path] = contextvars.ContextVar("ACTIVE_DATA_DIR", default=GOLD_DIR)


def data_dir() -> Path:
    d = ACTIVE_DATA_DIR.get()
    d.mkdir(parents=True, exist_ok=True)
    return d


def get_session_secret() -> bytes:
    env_sec = os.environ.get("SESSION_SECRET")
    if env_sec:
        return env_sec.encode("utf-8")
    sec_path = GOLD_DIR / "secret.key"
    if _db_enabled():
        doc = read_json_safe(GOLD_DIR / "secret.json")
        if isinstance(doc, dict) and doc.get("secret"):
            return str(doc["secret"]).encode("utf-8")
        new_sec = sec_path.read_text(encoding="utf-8").strip() if sec_path.exists() else secrets.token_hex(32)
        write_json(GOLD_DIR / "secret.json", {"secret": new_sec})
        return new_sec.encode("utf-8")
    if sec_path.exists():
        return sec_path.read_text(encoding="utf-8").strip().encode("utf-8")
    GOLD_DIR.mkdir(parents=True, exist_ok=True)
    new_sec = secrets.token_hex(32)
    sec_path.write_text(new_sec, encoding="utf-8")
    return new_sec.encode("utf-8")


def sign_session(username: str, ttl_sec: int = 86400 * 7) -> str:
    exp = int(time.time()) + ttl_sec
    payload = f"{username}|{exp}"
    sig = hmac.new(get_session_secret(), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}|{sig}"


def verify_session(cookie_header: str | None) -> str | None:
    if not cookie_header:
        return None
    try:
        c = SimpleCookie()
        c.load(cookie_header)
        morsel = c.get("sloth_session")
        if not morsel:
            return None
        parts = morsel.value.split("|")
        if len(parts) != 3:
            return None
        username, exp_s, sig = parts
        if int(exp_s) < int(time.time()):
            return None
        expected = hmac.new(get_session_secret(), f"{username}|{exp_s}".encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        if USERNAME_RE.match(username) and username.lower() != "guest":
            return username
    except Exception:
        return None
    return None


def _hash_password(password: str, salt_hex: str) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 100_000)
    return dk.hex()


def _sha256(val: str) -> str:
    return hashlib.sha256(val.strip().encode("utf-8")).hexdigest()


def _find_user_key(users: dict, identifier: str) -> str | None:
    ident = (identifier or "").strip().lower()
    if not ident:
        return None
    if ident in users:
        return ident
    for k, rec in users.items():
        if (rec.get("email") or "").strip().lower() == ident:
            return k
    return None


def send_reset_email(to_email: str, username: str, otp: str) -> dict:
    subject = "SLOTH Forex Trader — รหัส OTP รีเซ็ตรหัสผ่าน"
    body = (
        f"สวัสดีคุณ {username},\n\n"
        f"รหัส OTP สำหรับรีเซ็ตรหัสผ่าน SLOTH Forex Trader ของคุณคือ: {otp}\n"
        f"(รหัสนี้มีอายุ 15 นาที)\n\n"
        f"หากคุณไม่ได้เป็นผู้ขอรีเซ็ตรหัสผ่าน สามารถเพิกเฉยอีเมลนี้ได้ทันที"
    )
    resend_key = (os.environ.get("RESEND_API_KEY") or "").strip()
    if resend_key:
        try:
            payload = json.dumps({
                "from": os.environ.get("RESEND_FROM", "SLOTH Forex Trader <onboarding@resend.dev>"),
                "to": [to_email],
                "subject": subject,
                "text": body,
            }).encode("utf-8")
            req = urllib.request.Request(
                "https://api.resend.com/emails",
                data=payload,
                headers={"Authorization": f"Bearer {resend_key}", "Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                return {"sent": r.status in (200, 201), "provider": "resend"}
        except Exception as exc:
            return {"sent": False, "reason": str(exc)}

    smtp_user = (os.environ.get("SMTP_USER") or "").strip()
    smtp_pass = (os.environ.get("SMTP_PASS") or "").strip()
    if smtp_user and smtp_pass:
        try:
            host = os.environ.get("SMTP_HOST", "smtp.gmail.com")
            port = int(os.environ.get("SMTP_PORT", "465"))
            msg = EmailMessage()
            msg["Subject"] = subject
            msg["From"] = smtp_user
            msg["To"] = to_email
            msg.set_content(body)
            with smtplib.SMTP_SSL(host, port, timeout=12) as srv:
                srv.login(smtp_user, smtp_pass)
                srv.send_message(msg)
            return {"sent": True, "provider": "smtp"}
        except Exception as exc:
            return {"sent": False, "reason": str(exc)}

    return {"sent": False, "reason": "no_email_config"}


def register_user(username: str, email: str, password: str) -> dict:
    username = (username or "").strip()
    email = (email or "").strip().lower()
    if not USERNAME_RE.match(username) or username.lower() == "guest":
        return {"ok": False, "error": "ชื่อผู้ใช้ต้องมี 3-24 ตัวอักษร (a-z, 0-9, _ หรือ -) และห้ามใช้คำว่า guest"}
    if not EMAIL_RE.match(email):
        return {"ok": False, "error": "กรุณากรอกอีเมลให้ถูกต้อง (เช่น name@example.com)"}
    if len(password or "") < 6:
        return {"ok": False, "error": "รหัสผ่านต้องมีอย่างน้อย 6 ตัวอักษร"}
    users_path = GOLD_DIR / "users.json"
    users = read_json_safe(users_path, {})
    if not isinstance(users, dict):
        users = {}
    key = username.lower()
    if key in users:
        return {"ok": False, "error": "ชื่อผู้ใช้นี้มีคนใช้แล้ว กรุณาเลือกชื่ออื่น"}
    if any((u.get("email") or "").lower() == email for u in users.values()):
        return {"ok": False, "error": "อีเมลนี้ถูกใช้สมัครสมาชิกแล้ว"}
    salt = secrets.token_hex(16)
    rec_code = f"SLOTH-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
    users[key] = {
        "username": username,
        "email": email,
        "salt": salt,
        "password_hash": _hash_password(password, salt),
        "recovery_hash": _sha256(rec_code),
        "created_bkk": datetime.now(BKK_TZ).strftime("%Y-%m-%d %H:%M:%S"),
    }
    write_json(users_path, users)
    return {"ok": True, "user": username, "email": email, "recovery_code": rec_code}


def request_password_reset(identifier: str) -> dict:
    users_path = GOLD_DIR / "users.json"
    users = read_json_safe(users_path, {})
    if not isinstance(users, dict):
        users = {}
    key = _find_user_key(users, identifier)
    if not key:
        return {"ok": False, "error": "ไม่พบบัญชีผู้ใช้หรืออีเมลนี้ในระบบ"}
    rec = users[key]
    to_email = rec.get("email") or ""
    if not to_email:
        return {"ok": False, "error": "บัญชีนี้ยังไม่ได้ผูกอีเมล กรุณาใช้ Recovery Code แทน"}
    otp = f"{secrets.randbelow(900000) + 100000}"
    rec["reset_otp_hash"] = _sha256(otp)
    rec["reset_otp_exp"] = int(time.time()) + 900
    write_json(users_path, users)
    mail_res = send_reset_email(to_email, rec["username"], otp)
    masked = to_email[:2] + "***@" + to_email.split("@")[-1]
    if mail_res.get("sent"):
        return {"ok": True, "email_sent": True, "message": f"ส่งรหัส OTP 6 หลักไปยัง {masked} แล้ว (อายุ 15 นาที)"}
    return {
        "ok": True,
        "email_sent": False,
        "message": f"ยังไม่ได้ตั้งค่า SMTP/Resend บนเซิร์ฟเวอร์ จึงส่งเมลถึง {masked} ไม่ได้ — สามารถใช้ Recovery Code กู้คืนได้ทันที",
    }


def reset_password_with_code(identifier: str, method: str, code: str, new_password: str) -> dict:
    if len(new_password or "") < 6:
        return {"ok": False, "error": "รหัสผ่านใหม่ต้องมีอย่างน้อย 6 ตัวอักษร"}
    users_path = GOLD_DIR / "users.json"
    users = read_json_safe(users_path, {})
    if not isinstance(users, dict):
        users = {}
    key = _find_user_key(users, identifier)
    if not key:
        return {"ok": False, "error": "ไม่พบบัญชีผู้ใช้หรืออีเมลนี้"}
    rec = users[key]
    code_clean = (code or "").strip().upper() if method == "recovery" else (code or "").strip()
    if method == "recovery":
        expected = rec.get("recovery_hash") or ""
        if not expected or not hmac.compare_digest(_sha256(code_clean), expected):
            return {"ok": False, "error": "Recovery Code ไม่ถูกต้อง"}
    else:
        expected = rec.get("reset_otp_hash") or ""
        exp = int(rec.get("reset_otp_exp") or 0)
        if not expected or time.time() > exp:
            return {"ok": False, "error": "รหัส OTP หมดอายุหรือยังไม่ได้ขอรหัส"}
        if not hmac.compare_digest(_sha256(code_clean), expected):
            return {"ok": False, "error": "รหัส OTP ไม่ถูกต้อง"}

    salt = secrets.token_hex(16)
    rec["salt"] = salt
    rec["password_hash"] = _hash_password(new_password, salt)
    rec.pop("reset_otp_hash", None)
    rec.pop("reset_otp_exp", None)
    write_json(users_path, users)
    return {"ok": True, "user": rec["username"], "message": "เปลี่ยนรหัสผ่านสำเร็จ! กรุณาเข้าสู่ระบบด้วยรหัสใหม่"}


def authenticate_user(username: str, password: str) -> dict:
    username = (username or "").strip()
    users = read_json_safe(GOLD_DIR / "users.json", {})
    if not isinstance(users, dict):
        return {"ok": False, "error": "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง"}
    rec = users.get(username.lower())
    if not rec:
        return {"ok": False, "error": "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง"}
    cand = _hash_password(password or "", rec["salt"])
    if not hmac.compare_digest(cand, rec["password_hash"]):
        return {"ok": False, "error": "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง"}
    return {"ok": True, "user": rec["username"]}

DEFAULT_CONFIG = {
    "symbol": "EURUSD=X",
    "mode": "fx_lot",
    "risk_profile": "balanced",
    "risk_pct_per_trade": 1.0,
    "daily_loss_pct": 3.0,
    "budget_usd": 5000,
    "cash_buffer_pct": 10,
    "max_position_pct": 75,
    "max_order_usd": 4000,
    "max_loss_per_trade_usd": 50,
    "max_daily_loss_usd": 150,
    "max_trades_per_day": 3,
    "min_reward_risk": 1.5,
    "require_stop": True,
    "contract_size_units": 100000,
    "min_lot": 0.01,
    "max_lot": 10.0,
    "flat_by_bkk": "03:45",
    "blocked": [],
    "telegram_bot_token": "",
    "telegram_chat_id": "",
    "discord_webhook_url": "",
    "line_channel_token": "",
    "line_user_id": "",
    "gemini_api_key": "",
    "display_name": "",
    "preferred_style": "daytrade",
    "news_alert_minutes": 30,
    "smart_alerts_enabled": True,
    "sound_enabled": True,
}


_DATABASE_URL = (os.environ.get("DATABASE_URL") or "").strip()
_DB_LOCK = threading.Lock()
_DB_READY = False
_DB_MEM_CACHE: dict[str, object] = {}
_DB_SKIP_FILES = {"calendar_cache.json", "cot_cache.json"}


def _db_enabled() -> bool:
    return bool(_DATABASE_URL)


def _db_doc_key(path: Path) -> str | None:
    if path.name in _DB_SKIP_FILES:
        return None
    try:
        return path.resolve().relative_to(GOLD_DIR.resolve()).as_posix()
    except Exception:
        return path.name


def _db_conn():
    import psycopg
    dsn = _DATABASE_URL
    if dsn.startswith("postgres://"):
        dsn = "postgresql://" + dsn[len("postgres://"):]
    return psycopg.connect(dsn, autocommit=True)


def _db_ensure_table() -> bool:
    global _DB_READY
    if not _db_enabled():
        return False
    if _DB_READY:
        return True
    with _DB_LOCK:
        if _DB_READY:
            return True
        try:
            with _db_conn() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS sloth_kv_store (
                        doc_key TEXT PRIMARY KEY,
                        payload TEXT NOT NULL,
                        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    )
                    """
                )
            _DB_READY = True
            return True
        except Exception:
            return False


def read_json_safe(path: Path, default=None):
    key = _db_doc_key(path) if _db_enabled() else None
    if key is not None:
        with _DB_LOCK:
            if key in _DB_MEM_CACHE:
                return json.loads(json.dumps(_DB_MEM_CACHE[key]))
        if _db_ensure_table():
            try:
                with _db_conn() as conn:
                    row = conn.execute("SELECT payload FROM sloth_kv_store WHERE doc_key = %s", (key,)).fetchone()
                if row and row[0] is not None:
                    val = json.loads(row[0])
                    with _DB_LOCK:
                        _DB_MEM_CACHE[key] = val
                    return json.loads(json.dumps(val))
            except Exception:
                pass
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(data, indent=2, ensure_ascii=False)
    path.write_text(raw + "\n", encoding="utf-8")
    key = _db_doc_key(path) if _db_enabled() else None
    if key is not None and _db_ensure_table():
        try:
            with _DB_LOCK:
                _DB_MEM_CACHE[key] = json.loads(raw)
            with _db_conn() as conn:
                conn.execute(
                    """
                    INSERT INTO sloth_kv_store (doc_key, payload, updated_at)
                    VALUES (%s, %s, NOW())
                    ON CONFLICT (doc_key) DO UPDATE SET payload = EXCLUDED.payload, updated_at = NOW()
                    """,
                    (key, raw),
                )
        except Exception:
            pass


FOREX_MAJORS = [
    "EURUSD=X", "GBPUSD=X", "USDJPY=X", "AUDUSD=X", "NZDUSD=X", "USDCHF=X", "USDCAD=X",
    "EURJPY=X", "GBPJPY=X", "AUDJPY=X", "EURGBP=X", "EURAUD=X", "GBPAUD=X", "CADJPY=X", "CHFJPY=X",
    "USDTHB=X",
]

FX_ALIAS_MAP = {
    "EURUSD": "EURUSD=X", "EUR/USD": "EURUSD=X", "OANDA:EURUSD": "EURUSD=X",
    "GBPUSD": "GBPUSD=X", "GBP/USD": "GBPUSD=X", "OANDA:GBPUSD": "GBPUSD=X",
    "USDJPY": "USDJPY=X", "USD/JPY": "USDJPY=X", "OANDA:USDJPY": "USDJPY=X",
    "AUDUSD": "AUDUSD=X", "AUD/USD": "AUDUSD=X", "OANDA:AUDUSD": "AUDUSD=X",
    "USDCHF": "USDCHF=X", "USD/CHF": "USDCHF=X", "OANDA:USDCHF": "USDCHF=X",
    "USDCAD": "USDCAD=X", "USD/CAD": "USDCAD=X", "OANDA:USDCAD": "USDCAD=X",
    "EURJPY": "EURJPY=X", "EUR/JPY": "EURJPY=X", "OANDA:EURJPY": "EURJPY=X",
    "GBPJPY": "GBPJPY=X", "GBP/JPY": "GBPJPY=X", "OANDA:GBPJPY": "GBPJPY=X",
    "NZDUSD": "NZDUSD=X", "NZD/USD": "NZDUSD=X", "OANDA:NZDUSD": "NZDUSD=X",
    "EURGBP": "EURGBP=X", "EUR/GBP": "EURGBP=X", "OANDA:EURGBP": "EURGBP=X",
    "AUDJPY": "AUDJPY=X", "AUD/JPY": "AUDJPY=X", "OANDA:AUDJPY": "AUDJPY=X",
    "EURAUD": "EURAUD=X", "EUR/AUD": "EURAUD=X", "OANDA:EURAUD": "EURAUD=X",
    "GBPAUD": "GBPAUD=X", "GBP/AUD": "GBPAUD=X", "OANDA:GBPAUD": "GBPAUD=X",
    "CADJPY": "CADJPY=X", "CAD/JPY": "CADJPY=X", "OANDA:CADJPY": "CADJPY=X",
    "CHFJPY": "CHFJPY=X", "CHF/JPY": "CHFJPY=X", "OANDA:CHFJPY": "CHFJPY=X",
    "USDTHB": "USDTHB=X", "USD/THB": "USDTHB=X",
    "DXY": "DX-Y.NYB", "US10Y": "^TNX", "SPX": "^GSPC", "SP500": "^GSPC",
}


def clean_symbol(raw: str, default: str = "EURUSD=X") -> str:
    s = (raw or "").strip().upper().replace(" ", "")
    if s in FX_ALIAS_MAP:
        return FX_ALIAS_MAP[s]
    if len(s) == 6 and s.isalpha() and s not in ("NASDAQ",):
        return f"{s}=X"
    if SYMBOL_RE.match(s):
        return s
    return default


def fx_decimals(symbol: str) -> int:
    s = (symbol or "").upper()
    if "JPY" in s:
        return 3
    if s in ("^TNX", "DX-Y.NYB"):
        return 3
    if s in ("^GSPC", "SPY", "QQQ", "BTC-USD", "GC=F", "SI=F", "CL=F", "USDTHB=X"):
        return 2
    return 5


def fx_pip_size(symbol: str) -> float:
    s = (symbol or "").upper()
    if "JPY" in s:
        return 0.01
    if s in ("^GSPC", "GC=F", "BTC-USD"):
        return 0.1
    return 0.0001


def fx_format(val: float | None, symbol: str = "EURUSD=X") -> str:
    if val is None:
        return "-"
    dec = fx_decimals(symbol)
    return f"{float(val):.{dec}f}"


def fx_pip_value_per_std_lot(symbol: str, price: float, usdjpy_px: float = 150.0) -> float:
    """Approximate USD pip value for 1.00 Standard Lot (100,000 units)."""
    s = (symbol or "EURUSD=X").upper().replace("=X", "")
    px = max(0.0001, float(price or 1.0))
    if s.endswith("USD"):
        return 10.0
    if s.endswith("JPY"):
        jpy_rate = px if s == "USDJPY" else max(1.0, float(usdjpy_px or 150.0))
        return round(1000.0 / jpy_rate, 4)
    if s.startswith("USD"):
        return round(10.0 / px, 4)
    return 10.0


_YAHOO_CACHE_LOCK = threading.Lock()
_YAHOO_CACHE: dict[tuple[str, str, str], tuple[float, dict]] = {}


def fetch_yahoo_chart(symbol: str, interval: str = "5m", range_str: str = "2d") -> dict | None:
    key = (symbol, interval, range_str)
    now_t = time.time()
    with _YAHOO_CACHE_LOCK:
        hit = _YAHOO_CACHE.get(key)
        if hit and (now_t - hit[0]) < 30.0:
            return hit[1]

    for host in ("query2.finance.yahoo.com", "query1.finance.yahoo.com"):
        url = (
            f"https://{host}/v8/finance/chart/{urllib.parse.quote(symbol)}"
            f"?interval={urllib.parse.quote(interval)}&range={urllib.parse.quote(range_str)}"
        )
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            res = (data.get("chart") or {}).get("result") or []
            if res:
                with _YAHOO_CACHE_LOCK:
                    _YAHOO_CACHE[key] = (time.time(), res[0])
                return res[0]
        except Exception:
            continue
    with _YAHOO_CACHE_LOCK:
        hit = _YAHOO_CACHE.get(key)
        if hit:
            return hit[1]
    return None


def parse_bars(res: dict, decimals: int = 5) -> list[dict]:
    ts_list = res.get("timestamp") or []
    quote = ((res.get("indicators") or {}).get("quote") or [{}])[0]
    opens = quote.get("open") or []
    highs = quote.get("high") or []
    lows = quote.get("low") or []
    closes = quote.get("close") or []
    vols = quote.get("volume") or []

    bars = []
    for i, ts in enumerate(ts_list):
        if i >= len(closes) or closes[i] is None or opens[i] is None or highs[i] is None or lows[i] is None:
            continue
        dt_bkk = datetime.fromtimestamp(ts, tz=BKK_TZ)
        bars.append({
            "ts": int(ts),
            "time_bkk": dt_bkk.strftime("%H:%M"),
            "date_bkk": dt_bkk.strftime("%Y-%m-%d"),
            "dt_bkk": dt_bkk.strftime("%Y-%m-%d %H:%M"),
            "open": round(float(opens[i]), decimals),
            "high": round(float(highs[i]), decimals),
            "low": round(float(lows[i]), decimals),
            "close": round(float(closes[i]), decimals),
            "volume": int(vols[i] or 0) if i < len(vols) else 0,
        })
    return bars


def compute_atr(bars: list[dict], period: int = 14, decimals: int = 5) -> float | None:
    if len(bars) < 2:
        return None
    trs = []
    for i in range(1, len(bars)):
        h = bars[i]["high"]
        l = bars[i]["low"]
        pc = bars[i - 1]["close"]
        tr = max(h - l, abs(h - pc), abs(l - pc))
        trs.append(tr)
    if not trs:
        return None
    recent = trs[-period:] if len(trs) >= period else trs
    return round(sum(recent) / len(recent), decimals)


def get_gold_session_clock() -> dict:
    """Forex 4-Session Clock in Thailand Time (BKK): Sydney, Tokyo, London, New York & London+NY Overlap."""
    now_bkk = datetime.now(BKK_TZ)
    now_ny = now_bkk.astimezone(NY_TZ)
    now_lon = now_bkk.astimezone(LON_TZ)
    hhmm = now_bkk.strftime("%H:%M")

    in_sydney = "05:00" <= hhmm < "14:00"
    in_tokyo = "07:00" <= hhmm < "16:00"
    in_london = "14:00" <= hhmm < "23:00"
    in_ny = ("19:00" <= hhmm <= "23:59") or ("00:00" <= hhmm < "04:00")
    in_overlap = "19:00" <= hhmm < "23:00"

    if in_overlap:
        session = "London + NY Overlap (19:00-23:00 น. • พีคสุดของวัน)"
        session_code = "OVERLAP"
        desc = "ตลาดลอนดอนซ้อนทับนิวยอร์ก + ช่วงข่าวสหรัฐฯ (NFP/CPI/Fed) วอลุ่มและสภาพคล่องสูงสุดของตลาด Forex"
        liquidity = "สูงสุด (Peak)"
    elif in_london:
        session = "London Session (14:00-23:00 น.)"
        session_code = "LONDON"
        desc = "ตลาดลอนดอนเปิดทำการ (14:00 น.+) คู่เงิน EUR/GBP/CHF วิ่งแรงและมักเบรกกรอบเอเชีย"
        liquidity = "สูง"
    elif in_ny:
        session = "New York Session (19:00-04:00 น.)"
        session_code = "NY"
        desc = "ตลาดนิวยอร์กช่วงดึก คู่ USD/CAD และข่าวสหรัฐฯ ขับเคลื่อนราคา ระวังปิดสถานะก่อน Rollover 04:00 น."
        liquidity = "ปานกลาง-สูง"
    elif in_tokyo:
        session = "Tokyo + Sydney Session (07:00-16:00 น.)"
        session_code = "TOKYO"
        desc = "ตลาดเอเชีย (โตเกียว-ซิดนีย์ซ้อนทับ) คู่ JPY/AUD วิ่งดี ส่วน EUR/GBP มักสร้างกรอบ Asia Range"
        liquidity = "ปานกลาง"
    elif in_sydney:
        session = "Sydney Early Session (05:00-14:00 น.)"
        session_code = "SYDNEY"
        desc = "ตลาดซิดนีย์เปิดเช้า (05:00 น.) คู่ AUD/NZD เริ่มเคลื่อนไหว รอโตเกียวเปิด 07:00 น. เพิ่มวอลุ่ม"
        liquidity = "ต่ำ-ปานกลาง"
    else:
        session = "Rollover / Dead Zone (04:00-05:00 น.)"
        session_code = "DEAD"
        desc = "ช่วงเปลี่ยนวันของตลาด Forex (04:00-05:00 น.) สเปรดกว้างและมีค่า Swap ควรหลีกเลี่ยงการเปิดไม้ใหม่"
        liquidity = "ต่ำมาก"

    return {
        "bkk_time": now_bkk.strftime("%H:%M:%S"),
        "bkk_date": now_bkk.strftime("%Y-%m-%d"),
        "ny_time": now_ny.strftime("%H:%M:%S"),
        "lon_time": now_lon.strftime("%H:%M:%S"),
        "session": session,
        "session_code": session_code,
        "desc": desc,
        "liquidity": liquidity,
        "sessions_schedule": [
            {"name": "🇦🇺 Sydney", "bkk": "05:00 - 14:00", "code": "SYDNEY", "active": in_sydney},
            {"name": "🇯🇵 Tokyo", "bkk": "07:00 - 16:00", "code": "TOKYO", "active": in_tokyo},
            {"name": "🇬🇧 London", "bkk": "14:00 - 23:00", "code": "LONDON", "active": in_london},
            {"name": "🔥 London+NY Overlap", "bkk": "19:00 - 23:00", "code": "OVERLAP", "active": in_overlap},
            {"name": "🇺🇸 New York", "bkk": "19:00 - 04:00", "code": "NY", "active": in_ny},
            {"name": "🌙 Rollover (พัก)", "bkk": "04:00 - 05:00", "code": "DEAD", "active": session_code == "DEAD"},
        ],
    }


def fetch_quote_summary(symbol: str) -> dict:
    dec = fx_decimals(symbol)
    res = fetch_yahoo_chart(symbol, interval="5m", range_str="1d")
    if not res:
        return {"symbol": symbol, "ok": False, "error": "ไม่สามารถดึงข้อมูลได้"}
    meta = res.get("meta") or {}
    bars = parse_bars(res, decimals=dec)
    price = meta.get("regularMarketPrice")
    if price is None and bars:
        price = bars[-1]["close"]
    prev = meta.get("chartPreviousClose") or meta.get("previousClose")
    if price is not None:
        price = round(float(price), dec)
    if prev is not None:
        prev = round(float(prev), dec)
    chg = round(price - prev, dec) if (price is not None and prev is not None) else 0.0
    chg_pct = round((chg / prev) * 100, 2) if (prev and prev != 0) else 0.0
    day_high = round(max((b["high"] for b in bars), default=price or 0), dec)
    day_low = round(min((b["low"] for b in bars), default=price or 0), dec)
    pip = fx_pip_size(symbol)
    chg_pips = round(chg / pip, 1) if pip > 0 else 0.0
    return {
        "symbol": symbol,
        "ok": True,
        "decimals": dec,
        "price": price,
        "prev_close": prev,
        "change": chg,
        "change_pips": chg_pips,
        "change_pct": chg_pct,
        "day_high": day_high,
        "day_low": day_low,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def get_macro_overview() -> dict:
    syms = ["EURUSD=X", "GBPUSD=X", "USDJPY=X", "AUDUSD=X", "DX-Y.NYB", "^TNX", "^GSPC", "USDTHB=X"]
    quotes = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(syms)) as ex:
        futs = {ex.submit(fetch_quote_summary, s): s for s in syms}
        for fut in concurrent.futures.as_completed(futs):
            s = futs[fut]
            try:
                quotes[s] = fut.result()
            except Exception:
                quotes[s] = {"symbol": s, "ok": False}

    eur = quotes.get("EURUSD=X") or {}
    jpy = quotes.get("USDJPY=X") or {}
    dxy = quotes.get("DX-Y.NYB") or {}
    tnx = quotes.get("^TNX") or {}
    spx = quotes.get("^GSPC") or {}

    dxy_pct = dxy.get("change_pct", 0) if dxy.get("ok") else 0
    tnx_pct = tnx.get("change_pct", 0) if tnx.get("ok") else 0
    spx_pct = spx.get("change_pct", 0) if spx.get("ok") else 0
    eur_pct = eur.get("change_pct", 0) if eur.get("ok") else 0

    if dxy_pct > 0.12 and tnx_pct >= 0:
        macro_bias = "USD แข็งค่า (DXY + US10Y หนุนดอลลาร์)"
        macro_tone = "err"
        macro_reason = "ดอลลาร์แข็งค่าพร้อมบอนด์ยีลด์หนุน — กดดัน EUR/USD, GBP/USD, AUD/USD และหนุน USD/JPY, USD/CAD"
    elif dxy_pct < -0.12 and tnx_pct <= 0.15:
        macro_bias = "USD อ่อนค่า (หนุนสกุลเงินหลัก EUR/GBP/AUD)"
        macro_tone = "ok"
        macro_reason = "ดอลลาร์อ่อนค่าและบอนด์ยีลด์ชะลอ — หนุน EUR/USD, GBP/USD, AUD/USD และกดดัน USD/JPY"
    elif spx_pct >= 0.35:
        macro_bias = "โหมด Risk-On (หนุน AUD / GBP / EUR)"
        macro_tone = "ok"
        macro_reason = "ตลาดหุ้นโลกบวก (S&P 500 เขียว) นักลงทุนเปิดรับความเสี่ยง หนุนสกุลเงิน Risk-On และคู่ XXX/JPY"
    elif spx_pct <= -0.35:
        macro_bias = "โหมด Risk-Off (เงินไหลเข้า JPY / CHF / USD)"
        macro_tone = "warn"
        macro_reason = "ตลาดหุ้นโลกย่อตัว นักลงทุนถือสินทรัพย์ปลอดภัย (JPY, CHF, USD) ระวังแรงขาย AUD/GBP"
    else:
        macro_bias = "ผสม / แกว่งตัวรอข่าว (Mixed)"
        macro_tone = "warn"
        macro_reason = "DXY, US10Y และตลาดหุ้นเคลื่อนไหวทรงตัว ตลาดรอตัวเลขเศรษฐกิจธนาคารกลาง"

    return {
        "ok": True,
        "quotes": quotes,
        "macro_bias": macro_bias,
        "macro_headline": macro_bias,
        "macro_tone": macro_tone,
        "macro_reason": macro_reason,
        "eur_change_pct": eur_pct,
        "jpy_change_pct": jpy.get("change_pct", 0) if jpy.get("ok") else 0,
        "clock": get_gold_session_clock(),
    }


def _get_shared_tg_token() -> str:
    env_tok = (os.environ.get("TELEGRAM_BOT_TOKEN") or "").strip()
    if env_tok:
        return env_tok
    bot_cfg = read_json_safe(GOLD_DIR / "telegram_bot.json", {})
    if isinstance(bot_cfg, dict):
        return str(bot_cfg.get("bot_token") or "").strip()
    return ""


def _tg_reply(chat_id: str, text: str) -> None:
    tok = _get_shared_tg_token()
    if not tok or not chat_id:
        return
    try:
        url = f"https://api.telegram.org/bot{tok}/sendMessage"
        payload = json.dumps({"chat_id": chat_id, "text": text[:4000]}).encode("utf-8")
        req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=8).close()
    except Exception:
        pass


def handle_telegram_webhook(body: dict) -> dict:
    msg = body.get("message") or body.get("edited_message") or {}
    chat_id = str((msg.get("chat") or {}).get("id") or "")
    txt = (msg.get("text") or "").strip()
    if not chat_id or not txt:
        return {"ok": True}
    low = txt.lower().lstrip("/")
    if low == "start":
        _tg_reply(
            chat_id,
            "สวัสดีครับ! 🦥 ยินดีต้อนรับสู่ SLOTH Forex Trader (Telegram)\n"
            "• พิมพ์: /bind ชื่อผู้ใช้ (เพื่อผูกแจ้งเตือนเข้าบัญชีของคุณ)\n"
            "• พิมพ์: /myid (เพื่อดู Chat ID ของคุณ)",
        )
        return {"ok": True}
    if low == "myid":
        _tg_reply(chat_id, f"🆔 Telegram Chat ID ของคุณคือ:\n{chat_id}")
        return {"ok": True}
    if low.startswith("bind "):
        uname = txt.lstrip("/")[5:].strip()
        users = read_json_safe(GOLD_DIR / "users.json", {}) or {}
        if uname.lower() == "guest":
            gdir = GOLD_DIR / "users" / "guest"
            cfg = read_json_safe(gdir / "config.json") or dict(DEFAULT_CONFIG)
            cfg["telegram_chat_id"] = chat_id
            cfg["smart_alerts_enabled"] = True
            write_json(gdir / "config.json", cfg)
            _tg_reply(chat_id, "✅ ผูก Telegram กับโหมดผู้มาเยือน (Guest) เรียบร้อยแล้ว!")
            return {"ok": True}
        rec = users.get(uname.lower())
        if not rec:
            _tg_reply(chat_id, f"❌ ไม่พบชื่อผู้ใช้ '{uname}' กรุณาสมัครสมาชิกบนหน้าเว็บก่อนนะครับ")
            return {"ok": True}
        real_user = rec["username"]
        udir = GOLD_DIR / "users" / real_user
        cfg = read_json_safe(udir / "config.json") or dict(DEFAULT_CONFIG)
        cfg["telegram_chat_id"] = chat_id
        cfg["smart_alerts_enabled"] = True
        write_json(udir / "config.json", cfg)
        _tg_reply(chat_id, f"✅ ผูก Telegram กับบัญชี '{real_user}' เรียบร้อยแล้ว!\nระบบจะส่งสัญญาณแจ้งเตือน Forexให้ฟรีไม่จำกัดข้อความครับ 🦥✨")
    return {"ok": True}


def _get_shared_line_token() -> str:
    env_tok = (os.environ.get("LINE_CHANNEL_TOKEN") or "").strip()
    if env_tok:
        return env_tok
    bot_cfg = read_json_safe(GOLD_DIR / "line_bot.json", {})
    if isinstance(bot_cfg, dict):
        return str(bot_cfg.get("channel_token") or "").strip()
    return ""


def _line_reply(reply_token: str, text: str) -> None:
    tok = _get_shared_line_token()
    if not tok or not reply_token:
        return
    try:
        payload = json.dumps({
            "replyToken": reply_token,
            "messages": [{"type": "text", "text": text[:4500]}],
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://api.line.me/v2/bot/message/reply",
            data=payload,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"},
        )
        urllib.request.urlopen(req, timeout=8).close()
    except Exception:
        pass


def handle_line_webhook(body: dict) -> dict:
    events = body.get("events") or []
    users = read_json_safe(GOLD_DIR / "users.json", {})
    if not isinstance(users, dict):
        users = {}

    for ev in events:
        etype = ev.get("type")
        reply_tok = ev.get("replyToken") or ""
        src = ev.get("source") or {}
        target_id = src.get("groupId") or src.get("roomId") or src.get("userId") or ""

        if etype == "follow":
            _line_reply(
                reply_tok,
                "สวัสดีครับ! 🦥 ยินดีต้อนรับสู่ SLOTH Forex Trader\n"
                "• พิมพ์: bind ชื่อผู้ใช้ (เพื่อผูกแจ้งเตือนเข้าบัญชีของคุณ)\n"
                "• พิมพ์: myid (เพื่อดู LINE ID ของคุณ)",
            )
            continue

        if etype == "message":
            msg = ev.get("message") or {}
            if msg.get("type") != "text":
                continue
            txt = (msg.get("text") or "").strip()
            low = txt.lower()

            if low == "myid":
                _line_reply(reply_tok, f"🆔 LINE ID ของคุณคือ:\n{target_id}")
                continue

            if low.startswith("bind "):
                uname = txt[5:].strip()
                if uname.lower() == "guest":
                    gdir = GOLD_DIR / "users" / "guest"
                    cfg = read_json_safe(gdir / "config.json") or dict(DEFAULT_CONFIG)
                    cfg["line_user_id"] = target_id
                    cfg["smart_alerts_enabled"] = True
                    write_json(gdir / "config.json", cfg)
                    _line_reply(reply_tok, "✅ ผูก LINE กับโหมดผู้มาเยือน (Guest) เรียบร้อยแล้ว!")
                    continue

                rec = users.get(uname.lower())
                if not rec:
                    _line_reply(reply_tok, f"❌ ไม่พบชื่อผู้ใช้ '{uname}' กรุณาสมัครสมาชิกบนหน้าเว็บก่อนนะครับ")
                    continue
                real_user = rec["username"]
                udir = GOLD_DIR / "users" / real_user
                cfg = read_json_safe(udir / "config.json") or dict(DEFAULT_CONFIG)
                cfg["line_user_id"] = target_id
                cfg["smart_alerts_enabled"] = True
                write_json(udir / "config.json", cfg)
                _line_reply(reply_tok, f"✅ ผูก LINE กับบัญชี '{real_user}' เรียบร้อยแล้ว!\nระบบจะส่งสัญญาณแจ้งเตือน Forexให้อัตโนมัติครับ 🦥✨")

    return {"ok": True, "processed": len(events)}


def send_external_notifications(message: str) -> dict:
    cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
    results = {"line": "skipped", "telegram": "skipped", "discord": "skipped"}

    line_tok = str(cfg.get("line_channel_token") or "").strip() or _get_shared_line_token()
    line_uid = str(cfg.get("line_user_id") or "").strip()
    if line_tok and line_uid:
        try:
            url = "https://api.line.me/v2/bot/message/push"
            payload = json.dumps({
                "to": line_uid,
                "messages": [{"type": "text", "text": message[:4500]}],
            }).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=payload,
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {line_tok}"},
            )
            with urllib.request.urlopen(req, timeout=8) as r:
                results["line"] = "sent" if r.status == 200 else f"http_{r.status}"
        except Exception as exc:
            results["line"] = f"error: {exc}"

    tg_token = str(cfg.get("telegram_bot_token") or "").strip() or _get_shared_tg_token()
    tg_chat = str(cfg.get("telegram_chat_id") or "").strip()
    if tg_token and tg_chat:
        try:
            url = f"https://api.telegram.org/bot{tg_token}/sendMessage"
            payload = json.dumps({"chat_id": tg_chat, "text": message}).encode("utf-8")
            req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=8) as r:
                results["telegram"] = "sent" if r.status == 200 else f"http_{r.status}"
        except Exception as exc:
            results["telegram"] = f"error: {exc}"

    dc_url = str(cfg.get("discord_webhook_url") or "").strip()
    if dc_url:
        try:
            payload = json.dumps({"content": message}).encode("utf-8")
            req = urllib.request.Request(dc_url, data=payload, headers={"Content-Type": "application/json", "User-Agent": "GoldTraderBot/1.0"})
            with urllib.request.urlopen(req, timeout=8) as r:
                results["discord"] = "sent" if r.status in (200, 204) else f"http_{r.status}"
        except Exception as exc:
            results["discord"] = f"error: {exc}"

    return results


def _parse_num_val(s: str) -> float | None:
    if not s or s == "-":
        return None
    m = re.search(r"-?\d+(?:\.\d+)?", str(s).replace(",", ""))
    return float(m.group(0)) if m else None


def _analyze_cal_event(title: str, country: str, actual: str, forecast: str) -> tuple[str, str, str]:
    t = title.lower()
    inverted = False  # True when higher number = weaker currency
    th_note = f"ตัวเลขเศรษฐกิจ {country}"

    if any(k in t for k in ("unemployment claims", "jobless claims", "unemployment rate")):
        th_note = f"อัตราว่างงาน {country} (ยิ่งสูง = สกุลเงิน {country} อ่อน)"
        inverted = True
    elif any(k in t for k in ("non-farm", "nonfarm", "adp", "payroll", "employment change")):
        th_note = f"การจ้างงาน {country} (สูงกว่าคาด = {country} แข็งค่า)"
    elif any(k in t for k in ("cpi", "pce", "ppi", "inflation")):
        th_note = f"เงินเฟ้อ {country} (สูงกว่าคาด = ธนาคารกลางคง/ขึ้นดอกเบี้ย → {country} แข็ง)"
    elif any(k in t for k in ("fomc", "federal funds", "interest rate", "powell", "fed ", "ecb", "boe", "boj", "rba", "boc", "snb", "rate statement", "monetary policy")):
        th_note = f"ดอกเบี้ย/นโยบายธนาคารกลาง {country} (Forex สวิงแรงมาก)"
    elif any(k in t for k in ("gdp", "retail sales", "pmi", "ism")):
        th_note = f"ความแข็งแกร่งเศรษฐกิจ {country} (สูงกว่าคาด = {country} แข็ง)"
    elif "holiday" in t:
        th_note = f"วันหยุดธนาคาร {country} (สภาพคล่องอาจเบาบาง)"

    a_num = _parse_num_val(actual)
    f_num = _parse_num_val(forecast)
    if a_num is None or f_num is None:
        return th_note, "-", "warn"
    if abs(a_num - f_num) < 1e-6:
        return th_note, "ตามคาด (Neutral)", "warn"
    higher = a_num > f_num
    bull_ccy = (higher and not inverted) or (not higher and inverted)
    if bull_ccy:
        return th_note, f"หนุน {country} แข็งค่า (Bullish {country} 📈)", "ok"
    return th_note, f"กดดัน {country} อ่อนค่า (Bearish {country} 📉)", "err"


def _fetch_ff_calendar_cached() -> list[dict]:
    cache_path = GOLD_DIR / "calendar_cache.json"
    cached = read_json_safe(cache_path)
    now_ts = time.time()
    if isinstance(cached, dict) and now_ts - float(cached.get("ts") or 0) < 900 and cached.get("data"):
        return cached["data"]
    try:
        req = urllib.request.Request(
            "https://nfs.faireconomy.media/ff_calendar_thisweek.json",
            headers={"User-Agent": "Mozilla/5.0"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if isinstance(data, list) and data:
            write_json(cache_path, {"ts": now_ts, "data": data})
            return data
    except Exception:
        pass
    if isinstance(cached, dict) and isinstance(cached.get("data"), list):
        return cached["data"]
    return []


def get_economic_calendar(countries_str: str = "USD,EUR,GBP,JPY,AUD,CAD,CHF", alert_minutes: int = 30) -> dict:
    now_bkk = datetime.now(BKK_TZ)
    allowed_c = {c.strip().upper() for c in (countries_str or "USD,EUR,GBP,JPY,AUD,CAD,CHF").split(",") if c.strip()}
    events = []
    seen = set()
    source = "ForexFactory (Cached 15m)"
    raw = _fetch_ff_calendar_cached()
    for item in raw:
        ctry = (item.get("country") or "").upper()
        if ctry not in allowed_c:
            continue
        impact = (item.get("impact") or "").strip()
        if impact not in ("High", "Medium", "Low", "Holiday"):
            continue
        date_str = item.get("date") or ""
        try:
            dt = datetime.fromisoformat(date_str).astimezone(BKK_TZ)
        except Exception:
            continue
        diff_min = int((dt - now_bkk).total_seconds() // 60)
        if diff_min < -720:
            continue
        title = item.get("title", "")
        key = f"{ctry}|{title}|{date_str}"
        if key in seen:
            continue
        seen.add(key)

        if diff_min < 0:
            cd_text = f"ออกแล้ว {-diff_min // 60} ชม. {-diff_min % 60} น." if diff_min <= -60 else f"ออกแล้ว {-diff_min} นาที"
        elif diff_min < 60:
            cd_text = f"อีก {diff_min} นาที"
        elif diff_min < 1440:
            cd_text = f"อีก {diff_min // 60} ชม. {diff_min % 60} น."
        else:
            cd_text = f"อีก {diff_min // 1440} วัน {(diff_min % 1440) // 60} ชม."

        actual = item.get("actual") or "-"
        forecast = item.get("forecast") or "-"
        previous = item.get("previous") or "-"
        th_note, fx_impact, impact_tone = _analyze_cal_event(title, ctry, actual, forecast)

        events.append({
            "title": title,
            "country": ctry,
            "impact": impact,
            "time_bkk": dt.strftime("%d/%m %H:%M น."),
            "actual": actual,
            "forecast": forecast,
            "previous": previous,
            "th_note": th_note,
            "gold_impact": fx_impact,
            "fx_impact": fx_impact,
            "impact_tone": impact_tone,
            "diff_min": diff_min,
            "countdown": cd_text,
            "danger_30m": 0 <= diff_min <= int(alert_minutes),
        })

    if not events:
        source = "ForexFactory (No events)"
    events.sort(key=lambda x: x["diff_min"])
    has_danger = any(e["danger_30m"] and e["impact"] == "High" for e in events)
    return {
        "ok": True,
        "source": source,
        "alert_minutes": int(alert_minutes),
        "has_danger_30m": has_danger,
        "events": events[:30],
        "updated_bkk": now_bkk.strftime("%H:%M:%S"),
    }


def build_broker_ticket() -> dict:
    plan = read_json_safe(data_dir() / "plan.json")
    order = read_json_safe(data_dir() / "orders.json")
    if not isinstance(plan, dict) or not isinstance(order, dict):
        return {"ok": False, "error": "กรุณาวางแผน Exit Plan และคำนวณ Lot Size ก่อนสร้าง Order Ticket"}

    side = plan.get("side", "buy").lower()
    sym = plan.get("symbol", "EURUSD=X")
    entry = plan.get("entry")
    stop = plan.get("stop")
    target = plan.get("target")

    mt_sym = sym.replace("=X", "")
    lot = order.get("lot_size")
    pips_sl = order.get("sl_pips", "-")

    mt_text = (
        f"Symbol: {mt_sym}\n"
        f"Action: {side.upper()} (Market / Breakout)\n"
        f"Volume: {lot} Lot ({order.get('units', '-'):,} units)\n"
        f"Entry: {entry}\n"
        f"Stop Loss: {stop} ({pips_sl} pips)\n"
        f"Take Profit: {target}\n"
        f"Max Risk: ${order.get('risk_usd')} | R:R = {plan.get('rr')}R"
    )

    alpaca_json = {
        "symbol": mt_sym,
        "qty": str(order.get("units") or 1000),
        "lot_size": lot,
        "side": side,
        "type": "market",
        "time_in_force": "gtc",
        "order_class": "bracket",
        "take_profit": {"limit_price": str(target)},
        "stop_loss": {"stop_price": str(stop)},
    }
    ticket = {
        "ok": True,
        "mt_text": mt_text,
        "alpaca_paper_json": alpaca_json,
        "created_bkk": datetime.now(BKK_TZ).strftime("%Y-%m-%d %H:%M:%S"),
    }
    write_json(data_dir() / "paper_ticket.json", ticket)
    return ticket


def get_mtf_confluence(symbol: str = "EURUSD=X") -> dict:
    tfs = [("5m", "5 นาที (สั้น)"), ("15m", "15 นาที (Session)"), ("1h", "1 ชั่วโมง (กลาง)"), ("4h", "4 ชั่วโมง (เทรนด์)"), ("1d", "1 วัน (ภาพใหญ่)")]
    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        futs = {ex.submit(get_chart_data, symbol, tf): tf for tf, _ in tfs}
        for fut in concurrent.futures.as_completed(futs):
            tf = futs[fut]
            try:
                results[tf] = fut.result()
            except Exception:
                results[tf] = {"ok": False}

    rows = []
    bull_cnt = 0
    bear_cnt = 0
    neut_cnt = 0
    dirs = {}

    for tf, label in tfs:
        c = results.get(tf) or {}
        if not c.get("ok"):
            rows.append({"tf": tf, "label": label, "ok": False})
            dirs[tf] = 0
            continue
        ind = c.get("indicators") or {}
        sc = int(ind.get("score") or 0)
        if sc >= 1:
            d = 1
            bull_cnt += 1
        elif sc <= -1:
            d = -1
            bear_cnt += 1
        else:
            d = 0
            neut_cnt += 1
        dirs[tf] = d

        items = {it["name"]: it for it in (ind.get("items") or [])}
        ema_it = items.get("EMA 20 / 50 / 200", {})
        rsi_it = items.get("RSI (14) & Divergence", {})
        macd_it = items.get("MACD (12,26,9)", {})
        adx_it = items.get("ADX (14) ความแรงเทรนด์", {})

        rows.append({
            "tf": tf,
            "label": label,
            "ok": True,
            "price": c.get("latest_price"),
            "atr14": c.get("atr14"),
            "overall": ind.get("overall", "-"),
            "overall_tone": ind.get("overall_tone", "warn"),
            "score": sc,
            "ema_status": ema_it.get("status", "-"),
            "ema_tone": ema_it.get("tone", "warn"),
            "rsi_level": rsi_it.get("level", "-"),
            "rsi_tone": rsi_it.get("tone", "warn"),
            "macd_status": macd_it.get("status", "-"),
            "macd_tone": macd_it.get("tone", "warn"),
            "adx_status": adx_it.get("status", "-"),
            "adx_tone": adx_it.get("tone", "warn"),
        })

    total_valid = max(1, bull_cnt + bear_cnt + neut_cnt)
    align_pct = round((max(bull_cnt, bear_cnt) / total_valid) * 100)
    htf_sum = dirs.get("1h", 0) + dirs.get("4h", 0) + dirs.get("1d", 0)
    ltf_sum = dirs.get("5m", 0) + dirs.get("15m", 0)

    if bull_cnt >= 4:
        headline = "🟢 ขาขึ้นสอดคล้องทั้งกระดาน (Strong Bullish Alignment)"
        tone = "ok"
        advice = "ทุกไทม์เฟรมชี้ขึ้นตรงกัน เหมาะกับการ Follow Trend ฝั่ง Buy (รอแท่งย่อหรือ Breakout)"
    elif bear_cnt >= 4:
        headline = "🔴 ขาลงสอดคล้องทั้งกระดาน (Strong Bearish Alignment)"
        tone = "err"
        advice = "ทุกไทม์เฟรมชี้ลงตรงกัน เหมาะกับการ Follow Trend ฝั่ง Sell (ห้ามสวนเทรนด์)"
    elif htf_sum >= 2 and ltf_sum <= 0:
        headline = "🎯 จังหวะย่อซื้อตามเทรนด์ใหญ่ (Buy on Dip Setup)"
        tone = "ok"
        advice = "ภาพใหญ่ (1h/4h/1d) เป็นขาขึ้น แต่กราฟสั้น (5m/15m) กำลังย่อพักตัว — รอ 5m กลับตัวขึ้นเพื่อเข้า Buy จะได้เปรียบมาก!"
    elif htf_sum <= -2 and ltf_sum >= 0:
        headline = "🎯 จังหวะเด้งขายตามเทรนด์ใหญ่ (Sell on Rally Setup)"
        tone = "err"
        advice = "ภาพใหญ่ (1h/4h/1d) เป็นขาลง แต่กราฟสั้น (5m/15m) กำลังเด้งขึ้น — รอ 5m หมดแรงเพื่อเข้า Sell ตามเทรนด์ใหญ่!"
    else:
        headline = "🟡 ไทม์เฟรมขัดแย้งกัน (Mixed / Wait for Alignment)"
        tone = "warn"
        advice = f"ความสอดคล้องเพียง {align_pct}% (ขึ้น {bull_cnt} / ลง {bear_cnt} / กลาง {neut_cnt}) — ตลาดกำลังเลือกทาง ควรลดขนาดไม้หรือรอให้ 1h + 15m ชี้ทางเดียวกันก่อน"

    return {
        "ok": True,
        "symbol": symbol,
        "bull_count": bull_cnt,
        "bear_count": bear_cnt,
        "neutral_count": neut_cnt,
        "alignment_pct": align_pct,
        "headline": headline,
        "tone": tone,
        "advice": advice,
        "rows": rows,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def _classify_bkk_session(hour: int) -> str:
    if 5 <= hour <= 6:
        return "🇦🇺 Sydney"
    if 7 <= hour <= 13:
        return "🇯🇵 Tokyo+Sydney"
    if 14 <= hour <= 18:
        return "🇬🇧 London"
    if 19 <= hour <= 22:
        return "🔥 London+NY Overlap"
    if hour >= 23 or hour <= 3:
        return "🇺🇸 NY Late"
    return "🌙 Rollover"


def get_gold_edge_heatmap(symbol: str = "EURUSD=X") -> dict:
    dec = fx_decimals(symbol)
    pip = fx_pip_size(symbol)
    res = fetch_yahoo_chart(symbol, interval="1h", range_str="3mo")
    if not res:
        return {"ok": False, "error": f"ไม่สามารถดึงข้อมูลสถิติรายชั่วโมงของ {symbol} ได้"}
    bars = parse_bars(res, decimals=dec)
    if not bars or len(bars) < 20:
        return {"ok": False, "error": f"ข้อมูลไม่เพียงพอสำหรับ {symbol}"}

    hour_buckets = {h: [] for h in range(24)}
    day_names = ["จันทร์", "อังคาร", "พุธ", "พฤหัสบดี", "ศุกร์"]
    day_buckets = {d: [] for d in range(5)}

    for b in bars:
        op = b.get("open") or 0
        hi = b.get("high") or 0
        lo = b.get("low") or 0
        cl = b.get("close") or 0
        if op <= 0:
            continue
        dt = datetime.fromtimestamp(b["ts"], tz=BKK_TZ)
        rng = hi - lo
        rng_pips = rng / pip if pip > 0 else rng
        rng_pct = (rng / op) * 100.0
        ret_pct = ((cl - op) / op) * 100.0
        is_bull = 1 if cl > op else 0
        rec = (rng_pips, rng_pct, ret_pct, is_bull)
        hour_buckets[dt.hour].append(rec)
        if dt.weekday() < 5:
            day_buckets[dt.weekday()].append(rec)

    hours = []
    for h in range(24):
        items = hour_buckets[h]
        n = len(items)
        if n == 0:
            hours.append({
                "hour": h,
                "label": f"{h:02d}:00",
                "session": _classify_bkk_session(h),
                "samples": 0,
                "avg_range": 0.0,
                "avg_range_pct": 0.0,
                "avg_ret_pct": 0.0,
                "bull_rate": 0.0,
                "bias": "ไม่มีข้อมูล",
            })
            continue
        avg_pips = sum(x[0] for x in items) / n
        avg_rng_pct = sum(x[1] for x in items) / n
        avg_ret_pct = sum(x[2] for x in items) / n
        bull_rate = (sum(x[3] for x in items) / n) * 100.0
        if bull_rate >= 57 and avg_ret_pct > 0:
            bias = "🟢 เด่นฝั่งขึ้น"
        elif bull_rate <= 43 and avg_ret_pct < 0:
            bias = "🔴 เด่นฝั่งลง"
        else:
            bias = "🟡 สองทาง"
        hours.append({
            "hour": h,
            "label": f"{h:02d}:00",
            "session": _classify_bkk_session(h),
            "samples": n,
            "avg_range": round(avg_pips, 1),
            "avg_range_pips": round(avg_pips, 1),
            "avg_range_pct": round(avg_rng_pct, 3),
            "avg_ret_pct": round(avg_ret_pct, 4),
            "bull_rate": round(bull_rate, 1),
            "bias": bias,
        })

    days = []
    for d in range(5):
        items = day_buckets[d]
        n = len(items)
        if n == 0:
            days.append({"day": d, "name": day_names[d], "samples": 0, "avg_range": 0.0, "avg_range_pct": 0.0, "avg_ret_pct": 0.0, "bull_rate": 0.0})
            continue
        avg_pips = sum(x[0] for x in items) / n
        avg_rng_pct = sum(x[1] for x in items) / n
        avg_ret_pct = sum(x[2] for x in items) / n
        bull_rate = (sum(x[3] for x in items) / n) * 100.0
        days.append({
            "day": d,
            "name": day_names[d],
            "samples": n,
            "avg_range": round(avg_pips, 1),
            "avg_range_pips": round(avg_pips, 1),
            "avg_range_pct": round(avg_rng_pct, 3),
            "avg_ret_pct": round(avg_ret_pct, 4),
            "bull_rate": round(bull_rate, 1),
        })

    valid_hours = [x for x in hours if x["samples"] >= 10]
    best_vol_hour = max(valid_hours, key=lambda x: x["avg_range"], default=None)
    quiet_hour = min(valid_hours, key=lambda x: x["avg_range"], default=None)
    best_bull_hour = max(valid_hours, key=lambda x: (x["bull_rate"], x["avg_ret_pct"]), default=None)
    best_bear_hour = min(valid_hours, key=lambda x: (x["bull_rate"], x["avg_ret_pct"]), default=None)

    valid_days = [x for x in days if x["samples"] > 0]
    best_vol_day = max(valid_days, key=lambda x: x["avg_range"], default=None)
    best_bull_day = max(valid_days, key=lambda x: x["bull_rate"], default=None)

    now_bkk = datetime.now(BKK_TZ)
    cur_h = now_bkk.hour
    cur_info = hours[cur_h]
    max_avg_rng = max((x["avg_range"] for x in valid_hours), default=1.0) or 1.0

    if cur_info["samples"] >= 5 and cur_info["avg_range"] >= max_avg_rng * 0.72:
        now_advice = f"⚡ ชั่วโมงนี้ ({cur_h:02d}:00 น. • {cur_info['session']}) เป็นช่วงตลาดวิ่งแรงระดับ Top (แกว่งเฉลี่ย {cur_info['avg_range']} pips/ชม.) เหมาะกับการเทรด Breakout และ Follow Trend"
        now_tone = "ok"
    elif cur_info["samples"] >= 5 and cur_info["avg_range"] <= max_avg_rng * 0.35:
        now_advice = f"😴 ชั่วโมงนี้ ({cur_h:02d}:00 น. • {cur_info['session']}) ตลาดค่อนข้างเงียบ (แกว่งเฉลี่ย {cur_info['avg_range']} pips/ชม.) ระวังสเปรด/โดนหลอกในกรอบแคบ"
        now_tone = "warn"
    else:
        now_advice = f"⚖️ ชั่วโมงนี้ ({cur_h:02d}:00 น. • {cur_info['session']}) ความผันผวนปานกลาง (แกว่งเฉลี่ย {cur_info['avg_range']} pips/ชม. • โอกาสปิดเขียว {cur_info['bull_rate']}%) เทรดตามแผนหลักได้ปกติ"
        now_tone = "ok"

    def _sess_stat(h_list):
        sub = [hours[h] for h in h_list if hours[h]["samples"] > 0]
        if not sub:
            return {"avg_pips": 0.0, "bull_rate": 50.0, "samples": 0}
        tot_s = sum(x["samples"] for x in sub)
        avg_p = sum(x["avg_range"] * x["samples"] for x in sub) / max(1, tot_s)
        avg_b = sum(x["bull_rate"] * x["samples"] for x in sub) / max(1, tot_s)
        return {"avg_pips": round(avg_p, 1), "bull_rate": round(avg_b, 1), "samples": tot_s}

    session_summary = [
        {"name": "🇦🇺 Sydney (05-14)", **_sess_stat(range(5, 14))},
        {"name": "🇯🇵 Tokyo (07-16)", **_sess_stat(range(7, 16))},
        {"name": "🇬🇧 London (14-23)", **_sess_stat(range(14, 23))},
        {"name": "🔥 Overlap (19-23)", **_sess_stat(range(19, 23))},
        {"name": "🇺🇸 NY Late (23-04)", **_sess_stat([23, 0, 1, 2, 3])},
    ]

    return {
        "ok": True,
        "symbol": symbol,
        "unit": "pips",
        "session_summary": session_summary,
        "total_bars": len(bars),
        "range_label": "ย้อนหลัง 3 เดือน (แท่ง 1 ชั่วโมง • หน่วย Pips • เวลาไทย BKK)",
        "current_hour": cur_h,
        "now_advice": now_advice,
        "now_tone": now_tone,
        "max_avg_range": round(max_avg_rng, 1),
        "hours": hours,
        "days": days,
        "insights": {
            "best_vol_hour": best_vol_hour,
            "quiet_hour": quiet_hour,
            "best_bull_hour": best_bull_hour,
            "best_bear_hour": best_bear_hour,
            "best_vol_day": best_vol_day,
            "best_bull_day": best_bull_day,
        },
        "updated_bkk": now_bkk.strftime("%H:%M:%S"),
    }


def _pearson_corr(xs: list[float], ys: list[float]) -> float | None:
    n = min(len(xs), len(ys))
    if n < 8:
        return None
    xs = xs[-n:]
    ys = ys[-n:]
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    dx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    dy = math.sqrt(sum((y - my) ** 2 for y in ys))
    if dx == 0 or dy == 0:
        return 0.0
    return round(num / (dx * dy), 3)


def get_gold_correlation_matrix(symbol: str = "EURUSD=X") -> dict:
    benchmarks = [
        ("DX-Y.NYB", "💵 ดอลลาร์สหรัฐฯ (DXY)", "ดัชนี USD — ตัวกำหนดทิศทางหลักของคู่เงิน"),
        ("^TNX", "🏛️ บอนด์ยีลด์ 10 ปี (US10Y)", "สะท้อนดอกเบี้ยเฟด (มักหนุน USDJPY)"),
        ("EURUSD=X", "🇪🇺 ยูโร/ดอลลาร์ (EUR/USD)", "คู่เงินหลักสภาพคล่องสูงสุดของโลก"),
        ("USDJPY=X", "🇯🇵 ดอลลาร์/เยน (USD/JPY)", "อ่อนไหวต่อ US10Y และนโยบาย BOJ"),
        ("^GSPC", "📈 หุ้นสหรัฐฯ (S&P 500)", "บอกโหมด Risk-On / Risk-Off ของตลาดโลก"),
        ("GBPUSD=X", "🇬🇧 ปอนด์/ดอลลาร์ (GBP/USD)", "มักเคลื่อนไหวสอดคล้องกับ EUR/USD"),
    ]
    all_syms = list(dict.fromkeys([symbol] + [b[0] for b in benchmarks]))
    series_map = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(all_syms)) as ex:
        futs = {ex.submit(fetch_yahoo_chart, s, "1d", "6mo"): s for s in all_syms}
        for fut in concurrent.futures.as_completed(futs):
            s = futs[fut]
            try:
                res = fut.result()
                bars = parse_bars(res, decimals=fx_decimals(s)) if res else []
                by_date = {}
                for b in bars:
                    d_str = (b.get("dt_bkk") or "")[:10]
                    if d_str and (b.get("close") or 0) > 0:
                        by_date[d_str] = float(b["close"])
                series_map[s] = by_date
            except Exception:
                series_map[s] = {}

    base_dates = sorted(series_map.get(symbol, {}).keys())
    if len(base_dates) < 20:
        return {"ok": False, "error": f"ข้อมูลรายวันของ {symbol} ไม่เพียงพอสำหรับคำนวณ Correlation"}

    base_prices = series_map[symbol]
    base_rets = {}
    for i in range(1, len(base_dates)):
        d0, d1 = base_dates[i - 1], base_dates[i]
        base_rets[d1] = (base_prices[d1] - base_prices[d0]) / base_prices[d0]

    rows = []
    corr_map = {}
    for b_sym, b_name, b_note in benchmarks:
        b_prices = series_map.get(b_sym, {})
        b_dates = sorted(b_prices.keys())
        b_rets = {}
        for i in range(1, len(b_dates)):
            d0, d1 = b_dates[i - 1], b_dates[i]
            b_rets[d1] = (b_prices[d1] - b_prices[d0]) / b_prices[d0]

        common = sorted(d for d in base_rets if d in b_rets)
        xs = [base_rets[d] for d in common]
        ys = [b_rets[d] for d in common]
        r30 = _pearson_corr(xs[-30:], ys[-30:]) if len(common) >= 15 else None
        r90 = _pearson_corr(xs[-90:], ys[-90:]) if len(common) >= 30 else _pearson_corr(xs, ys)
        corr_map[b_sym] = r30

        latest_p = round(b_prices[b_dates[-1]], fx_decimals(b_sym)) if b_dates else None
        chg_30d = None
        if len(b_dates) >= 22:
            p_old = b_prices[b_dates[-22]]
            chg_30d = round(((b_prices[b_dates[-1]] - p_old) / p_old) * 100.0, 2)

        if r30 is None:
            rel_label, rel_tone = "ข้อมูลไม่พอ", "warn"
        elif r30 >= 0.6:
            rel_label, rel_tone = "🟢 วิ่งตามกันแรง (+)", "ok"
        elif r30 >= 0.25:
            rel_label, rel_tone = "🟢 วิ่งตามกันปานกลาง", "ok"
        elif r30 <= -0.6:
            rel_label, rel_tone = "🔴 สวนทางกันแรง (-)", "err"
        elif r30 <= -0.25:
            rel_label, rel_tone = "🔴 สวนทางกันปานกลาง", "err"
        else:
            rel_label, rel_tone = "🟡 ไร้ทิศทาง / Decoupled", "warn"

        rows.append({
            "symbol": b_sym,
            "name": b_name,
            "normal_note": b_note,
            "latest_price": latest_p,
            "chg_30d": chg_30d,
            "r30": r30,
            "r90": r90,
            "samples": len(common),
            "rel_label": rel_label,
            "rel_tone": rel_tone,
        })

    r_dxy = corr_map.get("DX-Y.NYB")
    r_tnx = corr_map.get("^TNX")
    r_eur = corr_map.get("EURUSD=X")
    r_jpy = corr_map.get("USDJPY=X")
    r_spx = corr_map.get("^GSPC")

    insights = []
    if r_dxy is not None:
        if r_dxy <= -0.55:
            insights.append(f"💵 {symbol} สวนทาง DXY ชัดเจน (r = {r_dxy}) — จับตา DXY เป็นตัวนำจังหวะเข้า")
        elif r_dxy >= 0.55:
            insights.append(f"💵 {symbol} วิ่งตาม DXY ชัดเจน (r = {r_dxy}) — เมื่อ DXY แข็งค่า คู่นี้มักปรับขึ้นตาม")
        else:
            insights.append(f"⚖️ ความสัมพันธ์กับ DXY ระดับปานกลาง/อ่อน (r = {r_dxy}) — คู่เงินขับเคลื่อนด้วยปัจจัยข้ามสกุล")
    if r_tnx is not None and abs(r_tnx) >= 0.35:
        insights.append(f"🏛️ บอนด์ยีลด์ US10Y มีผลต่อ {symbol} (r = {r_tnx}) — ติดตามการประมูลพันธบัตร/ถ้อยแถลง Fed")
    if r_spx is not None and abs(r_spx) >= 0.35:
        insights.append(f"📈 สัมพันธ์กับ S&P 500 (r = {r_spx}) — สะท้อนกระแส Risk-On / Risk-Off")
    if r_eur is not None and symbol != "EURUSD=X":
        insights.append(f"🇪🇺 เทียบ EUR/USD: r = {r_eur}")
    if r_jpy is not None and symbol != "USDJPY=X":
        insights.append(f"🇯🇵 เทียบ USD/JPY: r = {r_jpy}")

    headline = f"📊 โครงสร้างความสัมพันธ์ของ {symbol} เทียบ DXY, US10Y, S&P 500 และคู่เงินหลัก"
    tone = "ok" if (r_dxy is not None and abs(r_dxy) >= 0.5) else "warn"

    return {
        "ok": True,
        "symbol": symbol,
        "headline": headline,
        "tone": tone,
        "insights": insights,
        "rows": rows,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def simulate_compound_and_streaks(body: dict) -> dict:
    capital = max(10.0, float(body.get("capital") or 1000.0))
    win_rate = min(95.0, max(5.0, float(body.get("win_rate") or 45.0)))
    rr = min(15.0, max(0.2, float(body.get("rr") or 2.0)))
    risk_pct = min(50.0, max(0.1, float(body.get("risk_pct") or 1.0)))
    trades = min(1000, max(20, int(float(body.get("trades") or 200))))
    ruin_dd_pct = min(95.0, max(5.0, float(body.get("ruin_dd_pct") or 30.0)))
    sims = min(2000, max(200, int(float(body.get("simulations") or 1000))))

    p_win = win_rate / 100.0
    p_loss = 1.0 - p_win
    r_frac = risk_pct / 100.0
    expectancy_r = (p_win * rr) - p_loss
    kelly_pct = (((p_win * (rr + 1.0)) - 1.0) / rr) * 100.0
    safe_kelly_pct = max(0.25, kelly_pct * 0.25) if kelly_pct > 0 else 0.0

    # Sample checkpoints for Fan Chart (~25 steps)
    step = max(1, trades // 24)
    checkpoints = list(range(0, trades + 1, step))
    if checkpoints[-1] != trades:
        checkpoints.append(trades)

    rng = random.Random()
    cp_values = {cp: [] for cp in checkpoints}
    end_equities = []
    max_dds = []
    max_streaks = []
    ruin_hits = 0

    for _ in range(sims):
        eq = capital
        peak = capital
        max_dd = 0.0
        cur_streak = 0
        worst_streak = 0
        hit_ruin = False
        cp_set_idx = 0
        if checkpoints[0] == 0:
            cp_values[0].append(eq)
            cp_set_idx = 1

        for t in range(1, trades + 1):
            if rng.random() < p_win:
                eq = eq * (1.0 + r_frac * rr)
                cur_streak = 0
            else:
                eq = eq * (1.0 - r_frac)
                cur_streak += 1
                if cur_streak > worst_streak:
                    worst_streak = cur_streak
            if eq > peak:
                peak = eq
            dd = ((peak - eq) / peak) * 100.0 if peak > 0 else 100.0
            if dd > max_dd:
                max_dd = dd
            if dd >= ruin_dd_pct:
                hit_ruin = True
            if cp_set_idx < len(checkpoints) and t == checkpoints[cp_set_idx]:
                cp_values[t].append(eq)
                cp_set_idx += 1

        end_equities.append(eq)
        max_dds.append(max_dd)
        max_streaks.append(worst_streak)
        if hit_ruin:
            ruin_hits += 1

    def _pct(vals: list[float], q: float) -> float:
        s = sorted(vals)
        idx = min(len(s) - 1, max(0, int(round((len(s) - 1) * q))))
        return s[idx]

    fan_chart = []
    for cp in checkpoints:
        vals = cp_values[cp]
        fan_chart.append({
            "trade": cp,
            "p10": round(_pct(vals, 0.10), 2),
            "p50": round(_pct(vals, 0.50), 2),
            "p90": round(_pct(vals, 0.90), 2),
        })

    med_eq = round(_pct(end_equities, 0.50), 2)
    p10_eq = round(_pct(end_equities, 0.10), 2)
    p90_eq = round(_pct(end_equities, 0.90), 2)
    med_dd = round(_pct(max_dds, 0.50), 1)
    p95_dd = round(_pct(max_dds, 0.95), 1)
    med_streak = int(_pct(max_streaks, 0.50))
    p95_streak = int(_pct(max_streaks, 0.95))
    ruin_prob = round((ruin_hits / sims) * 100.0, 1)

    streak_table = []
    for k in [3, 5, 8, 10, 12]:
        eq_left = capital * ((1.0 - r_frac) ** k)
        dd_k = (1.0 - ((1.0 - r_frac) ** k)) * 100.0
        # Approximate probability of seeing at least one streak of length k in `trades` trials
        prob_at_least_one = (1.0 - (1.0 - (p_loss ** k)) ** max(1, trades - k + 1)) * 100.0
        streak_table.append({
            "losses": k,
            "prob_pct": round(min(99.9, prob_at_least_one), 1),
            "dd_pct": round(dd_k, 1),
            "eq_left": round(eq_left, 2),
        })

    if expectancy_r <= 0:
        headline = f"🔴 ระบบขาดทุนเชิงคณิตศาสตร์ (Expectancy {expectancy_r:+.2f}R/ไม้)"
        tone = "err"
        advice = "Win Rate และ R:R ชุดนี้มีค่าคาดหวังติดลบ — ยิ่งเทรดนานพอร์ตยิ่งลด ควรเพิ่ม R:R หรือคัดจุดเข้าให้ Win Rate สูงขึ้นก่อนลงเงินจริง"
    elif ruin_prob >= 25.0 or p95_dd >= 50.0:
        headline = f"⚠️ เสี่ยงล้างพอร์ต/DD หนักสูงมาก ({ruin_prob}% ของรอบจำลองชน DD ≥ {ruin_dd_pct:.0f}%)"
        tone = "err"
        advice = f"แม้ระบบจะกำไรในระยะยาว แต่ Risk {risk_pct:.1f}% ต่อไม้สูงเกินไปสำหรับ Losing Streak {p95_streak} ไม้ติด! แนะนำลด Risk เหลือ ~{min(risk_pct, max(0.5, safe_kelly_pct)):.2f}% ต่อไม้"
    elif ruin_prob >= 8.0:
        headline = f"🟡 พอร์ตโตได้แต่ยังแกว่งแรง (โอกาสโดน DD ≥ {ruin_dd_pct:.0f}% อยู่ที่ {ruin_prob}%)"
        tone = "warn"
        advice = f"พอร์ตกลางคาดว่าจะโตเป็น ${med_eq:,.2f} แต่มีโอกาสเจอแพ้ติดกัน {p95_streak} ไม้ — หากลด Risk ลงเล็กน้อยเหลือ ~{max(0.5, safe_kelly_pct):.2f}% จะนุ่มนวลขึ้นมาก"
    else:
        headline = f"🟢 พอร์ตเติบโตยั่งยืนระดับกองทุน (โอกาสโดน DD หนักเพียง {ruin_prob}%)"
        tone = "ok"
        advice = f"Expectancy {expectancy_r:+.2f}R/ไม้ + Risk {risk_pct:.1f}% คุม Drawdown ได้ดีเยี่ยม! พอร์ตกลางคาดว่าจะโตจาก ${capital:,.0f} → ${med_eq:,.2f} ใน {trades} ไม้"

    return {
        "ok": True,
        "params": {
            "capital": capital,
            "win_rate": win_rate,
            "rr": rr,
            "risk_pct": risk_pct,
            "trades": trades,
            "ruin_dd_pct": ruin_dd_pct,
            "simulations": sims,
        },
        "expectancy_r": round(expectancy_r, 3),
        "kelly_pct": round(kelly_pct, 2),
        "safe_kelly_pct": round(safe_kelly_pct, 2),
        "median_equity": med_eq,
        "p10_equity": p10_eq,
        "p90_equity": p90_eq,
        "median_dd_pct": med_dd,
        "p95_dd_pct": p95_dd,
        "median_streak": med_streak,
        "p95_streak": p95_streak,
        "ruin_prob_pct": ruin_prob,
        "headline": headline,
        "tone": tone,
        "advice": advice,
        "fan_chart": fan_chart,
        "streak_table": streak_table,
    }


def get_executive_dashboard(symbol: str = "EURUSD=X", interval: str = "5m") -> dict:
    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        futs = {
            ex.submit(get_action_signal, symbol, interval): "signal",
            ex.submit(get_mtf_confluence, symbol): "mtf",
            ex.submit(get_gold_edge_heatmap, symbol): "edge",
            ex.submit(get_macro_overview): "macro",
            ex.submit(get_gold_news, True, True): "news",
        }
        for fut in concurrent.futures.as_completed(futs):
            k = futs[fut]
            try:
                results[k] = fut.result()
            except Exception as exc:
                results[k] = {"ok": False, "error": str(exc)}

    sig = results.get("signal") or {}
    mtf = results.get("mtf") or {}
    edge = results.get("edge") or {}
    macro = results.get("macro") or {}
    news = results.get("news") or {}

    plan = read_json_safe(data_dir() / "plan.json")
    orders = read_json_safe(data_dir() / "orders.json")
    risk = read_json_safe(data_dir() / "risk.json")
    cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
    journal = read_json_safe(data_dir() / "journal.json")
    if not isinstance(journal, list):
        journal = []

    j_wins = sum(1 for t in journal if float(t.get("r_multiple") or 0) > 0)
    j_total = len(journal)
    j_wr = round((j_wins / j_total) * 100.0, 1) if j_total > 0 else 0.0
    j_net_r = round(sum(float(t.get("r_multiple") or 0) for t in journal), 2)

    cur_h = edge.get("current_hour")
    cur_h_info = None
    if isinstance(cur_h, int) and isinstance(edge.get("hours"), list) and 0 <= cur_h < len(edge["hours"]):
        cur_h_info = edge["hours"][cur_h]

    # Pre-Flight 5-point checklist
    mtf_align = int(mtf.get("alignment_pct") or 0)
    macro_tone = macro.get("macro_tone", "warn")
    edge_tone = edge.get("now_tone", "warn")
    danger_min = sig.get("danger_minutes")
    has_plan = isinstance(plan, dict) and bool(plan.get("entry")) and bool(plan.get("stop"))
    risk_verdict = (risk or {}).get("verdict") if isinstance(risk, dict) else None

    checklist = [
        {
            "title": "1. ทิศทาง Multi-Timeframe (MTF)",
            "ok": mtf_align >= 60,
            "tone": "ok" if mtf_align >= 80 else ("warn" if mtf_align >= 60 else "err"),
            "detail": f"สอดคล้อง {mtf_align}% — {mtf.get('headline', '-')}",
        },
        {
            "title": "2. ปัจจัย Macro (DXY / US10Y)",
            "ok": macro_tone == "ok",
            "tone": macro_tone,
            "detail": macro.get("macro_headline", "ทรงตัว / รอปัจจัยใหม่"),
        },
        {
            "title": "3. จังหวะเวลา & ความแรงชั่วโมงนี้",
            "ok": edge_tone == "ok",
            "tone": edge_tone,
            "detail": (f"{cur_h_info.get('label')} น. ({cur_h_info.get('session')}) แกว่งเฉลี่ย {cur_h_info.get('avg_range')} pips" if cur_h_info else edge.get("now_advice", "-")),
        },
        {
            "title": "4. ความปลอดภัยจากข่าวแดงธนาคารกลาง",
            "ok": danger_min is None or int(danger_min) > 30,
            "tone": "err" if (danger_min is not None and int(danger_min) <= 30) else "ok",
            "detail": (f"⚠️ มีข่าวแรงในอีก {danger_min} นาที! ระวังสวิง" if (danger_min is not None and int(danger_min) <= 30) else "ไม่มีข่าวแดง Fed/ECB/BOE/BOJ ใน 30 นาที"),
        },
        {
            "title": "5. แผน SL/TP & ตรวจความเสี่ยง (Risk)",
            "ok": has_plan and risk_verdict == "PASS",
            "tone": "ok" if (has_plan and risk_verdict == "PASS") else ("err" if risk_verdict == "BLOCK" else "warn"),
            "detail": (f"PASS • Plan {plan.get('side','BUY')} @ {plan.get('entry')} | SL {plan.get('stop')} | TP {plan.get('target')}" if (has_plan and risk_verdict == "PASS") else "ยังไม่มีแผน/หรือยังไม่ผ่าน Risk Check"),
        },
    ]

    news_items = ((news.get("th_items") or [])[:2] + (news.get("en_items") or [])[:2]) if isinstance(news, dict) else []

    return {
        "ok": True,
        "symbol": symbol,
        "interval": interval,
        "signal": sig,
        "mtf": mtf,
        "macro": macro,
        "cur_hour": cur_h_info,
        "edge_now_advice": edge.get("now_advice", ""),
        "edge_now_tone": edge_tone,
        "news_sentiment": news.get("summary", {}) if isinstance(news, dict) else {},
        "news_items": news_items,
        "plan": plan if isinstance(plan, dict) else None,
        "orders": orders if isinstance(orders, dict) else None,
        "risk": risk if isinstance(risk, dict) else None,
        "config": {
            "budget": cfg.get("budget", 1000),
            "risk_pct": cfg.get("risk_pct", 1.0),
            "style": cfg.get("style_name", "Balanced"),
        },
        "journal_stats": {"total": j_total, "win_rate": j_wr, "net_r": j_net_r},
        "checklist": checklist,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def _default_demo_portfolio() -> dict:
    return {
        "cash_usd": 10000.0,
        "cash_thb": 350000.0,
        "start_usd": 10000.0,
        "start_thb": 350000.0,
        "positions": [],
        "history": [],
    }


def _load_demo_portfolio() -> dict:
    d = read_json_safe(data_dir() / "demo_portfolio.json")
    if not isinstance(d, dict) or "cash_usd" not in d:
        d = _default_demo_portfolio()
        write_json(data_dir() / "demo_portfolio.json", d)
    d.setdefault("positions", [])
    d.setdefault("history", [])
    d.setdefault("start_usd", 10000.0)
    d.setdefault("start_thb", 350000.0)
    return d


def _get_demo_live_prices() -> dict:
    syms = list(FOREX_MAJORS)
    out = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(syms)) as ex:
        futs = {ex.submit(fetch_quote_summary, s): s for s in syms}
        for fut in concurrent.futures.as_completed(futs):
            s = futs[fut]
            try:
                out[s] = fut.result() or {}
            except Exception:
                out[s] = {}
    fallbacks = {
        "EURUSD=X": 1.08500, "GBPUSD=X": 1.27000, "USDJPY=X": 152.000, "AUDUSD=X": 0.65000,
        "NZDUSD=X": 0.59000, "USDCHF=X": 0.88000, "USDCAD=X": 1.38000,
        "EURJPY=X": 165.000, "GBPJPY=X": 193.000, "AUDJPY=X": 99.000,
        "EURGBP=X": 0.85000, "EURAUD=X": 1.66000, "GBPAUD=X": 1.95000,
        "CADJPY=X": 110.000, "CHFJPY=X": 172.000, "USDTHB=X": 34.000,
    }
    prices = {}
    for s in syms:
        px = (out.get(s) or {}).get("price")
        prices[s] = round(float(px if px is not None else fallbacks[s]), fx_decimals(s))
    return prices


def _calc_pos_pnl(pos: dict, prices: dict) -> tuple[float, float, str, float]:
    sym = clean_symbol(pos.get("symbol") or pos.get("instrument_type") or "EURUSD=X")
    side = (pos.get("side") or "BUY").upper()
    lot = float(pos.get("qty") or 0)
    entry = float(pos.get("entry_price") or 0)
    sgn = 1.0 if side == "BUY" else -1.0
    cur = float(prices.get(sym) or entry)
    pip = fx_pip_size(sym)
    pips = ((cur - entry) / pip) * sgn
    usdjpy_px = float(prices.get("USDJPY=X") or 150.0)
    pip_val_std = fx_pip_value_per_std_lot(sym, cur, usdjpy_px)
    pnl = pips * pip_val_std * lot
    return round(cur, fx_decimals(sym)), round(pnl, 2), "USD", round(pips, 1)


def get_demo_portfolio() -> dict:
    p = _load_demo_portfolio()
    prices = _get_demo_live_prices()
    eval_pos = []
    unreal_usd = 0.0
    locked_usd = 0.0

    for pos in p["positions"]:
        cur_px, pnl, ccy, pips = _calc_pos_pnl(pos, prices)
        m_used = float(pos.get("margin_used") or 0)
        unreal_usd += pnl
        locked_usd += m_used
        eval_pos.append({**pos, "current_price": cur_px, "unrealized_pnl": pnl, "pips": pips, "currency": "USD"})

    eq_usd = round(float(p["cash_usd"]) + locked_usd + unreal_usd, 2)
    return {
        "ok": True,
        "prices": prices,
        "cash_usd": round(float(p["cash_usd"]), 2),
        "locked_usd": round(locked_usd, 2),
        "unrealized_usd": round(unreal_usd, 2),
        "equity_usd": eq_usd,
        "start_usd": p["start_usd"],
        "positions": eval_pos,
        "history": list(reversed(p["history"][-25:])),
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def demo_portfolio_trade(body: dict) -> dict:
    raw_sym = str(body.get("symbol") or body.get("instrument_type") or "EURUSD=X").strip()
    sym = clean_symbol(raw_sym, default="EURUSD=X")
    side = str(body.get("side") or "BUY").strip().upper()
    if side not in ("BUY", "SELL"):
        side = "BUY"
    lot = round(float(body.get("qty") or 0), 2)
    if lot < 0.01:
        return {"ok": False, "error": "กรุณาระบุขนาดไม้ตั้งแต่ 0.01 Lot ขึ้นไป"}

    p = _load_demo_portfolio()
    prices = _get_demo_live_prices()
    if sym not in prices:
        q = fetch_quote_summary(sym)
        if not q.get("ok") or not q.get("price"):
            return {"ok": False, "error": f"ไม่สามารถดึงราคาสดของ {sym} ได้"}
        prices[sym] = float(q["price"])

    entry = float(prices[sym])
    # Demo 1:100 leverage: $1,000 margin per 1.00 Standard Lot ($10 per 0.01 lot)
    margin_cost = round(lot * 1000.0, 2)
    if margin_cost > float(p["cash_usd"]):
        return {"ok": False, "error": f"Margin USD ไม่พอ (ต้องใช้ ${margin_cost:,.2f} สำหรับ {lot} Lot แต่มี Free Margin ${p['cash_usd']:,.2f})"}

    p["cash_usd"] = round(float(p["cash_usd"]) - margin_cost, 2)
    pos = {
        "id": f"fx-{int(time.time()*1000)}",
        "symbol": sym,
        "instrument_type": sym,
        "label": sym.replace("=X", ""),
        "side": side,
        "qty": lot,
        "units": int(round(lot * 100000)),
        "entry_price": entry,
        "margin_used": margin_cost,
        "currency": "USD",
        "opened_bkk": datetime.now(BKK_TZ).strftime("%d/%m %H:%M"),
    }
    p["positions"].append(pos)
    write_json(data_dir() / "demo_portfolio.json", p)
    return get_demo_portfolio()


def demo_portfolio_close(body: dict) -> dict:
    pid = str(body.get("id") or "")
    p = _load_demo_portfolio()
    prices = _get_demo_live_prices()
    idx = next((i for i, x in enumerate(p["positions"]) if x.get("id") == pid), None)
    if idx is None:
        return {"ok": False, "error": "ไม่พบออเดอร์ที่ต้องการปิด"}
    pos = p["positions"].pop(idx)
    sym = clean_symbol(pos.get("symbol") or pos.get("instrument_type") or "EURUSD=X")
    if sym not in prices:
        q = fetch_quote_summary(sym)
        if q.get("ok") and q.get("price"):
            prices[sym] = float(q["price"])
    cur_px, pnl, ccy, pips = _calc_pos_pnl(pos, prices)
    returned = float(pos.get("margin_used") or 0) + pnl
    p["cash_usd"] = round(max(0.0, float(p["cash_usd"]) + returned), 2)

    p["history"].append({
        "label": pos.get("label"),
        "symbol": sym,
        "side": pos.get("side"),
        "qty": pos.get("qty"),
        "entry_price": pos.get("entry_price"),
        "close_price": cur_px,
        "pips": pips,
        "pnl": pnl,
        "currency": "USD",
        "closed_bkk": datetime.now(BKK_TZ).strftime("%d/%m %H:%M"),
    })
    write_json(data_dir() / "demo_portfolio.json", p)
    return get_demo_portfolio()


def demo_portfolio_reset(body: dict) -> dict:
    d = _default_demo_portfolio()
    write_json(data_dir() / "demo_portfolio.json", d)
    return get_demo_portfolio()


def run_tv_strategy_backtest(body: dict) -> dict:
    symbol = clean_symbol(body.get("symbol") or "EURUSD=X")
    interval = str(body.get("interval") or "15m")
    iv_map = {"5m": ("5m", "1mo"), "15m": ("15m", "1mo"), "1h": ("1h", "3mo"), "1d": ("1d", "1y")}
    fetch_iv, rng = iv_map.get(interval, ("15m", "1mo"))
    res = fetch_yahoo_chart(symbol, interval=fetch_iv, range_str=rng)
    if not res:
        return {"ok": False, "error": f"ไม่สามารถดึงข้อมูลย้อนหลัง {symbol} ({interval}) ได้"}
    bars = parse_bars(res)
    if not bars or len(bars) < 60:
        return {"ok": False, "error": f"ข้อมูลแท่งเทียนไม่เพียงพอ ({len(bars) if bars else 0} แท่ง)"}

    closes = [float(b["close"]) for b in bars]
    highs = [float(b["high"]) for b in bars]
    lows = [float(b["low"]) for b in bars]
    vols = [float(b.get("volume") or 1.0) for b in bars]
    n = len(bars)

    def _ema(vals, period):
        out = [vals[0]]
        k = 2.0 / (period + 1)
        for v in vals[1:]:
            out.append(v * k + out[-1] * (1 - k))
        return out

    ema20 = _ema(closes, 20)
    ema50 = _ema(closes, 50)
    ema200 = _ema(closes, min(200, max(50, n // 3)))

    # ATR(14)
    trs = [highs[0] - lows[0]]
    for i in range(1, n):
        trs.append(max(highs[i] - lows[i], abs(highs[i] - closes[i - 1]), abs(lows[i] - closes[i - 1])))
    atr = _ema(trs, 14)

    # RSI(14)
    rsi = [50.0] * n
    gains, losses = [0.0], [0.0]
    for i in range(1, n):
        d = closes[i] - closes[i - 1]
        gains.append(max(0.0, d))
        losses.append(max(0.0, -d))
    ag = _ema(gains, 14)
    al = _ema(losses, 14)
    for i in range(14, n):
        rs = ag[i] / max(1e-9, al[i])
        rsi[i] = 100.0 - (100.0 / (1.0 + rs))

    # Rolling VWAP(20) & Bollinger(20, 2)
    vwap20 = list(closes)
    bb_up = list(closes)
    bb_lo = list(closes)
    bb_w = [0.0] * n
    for i in range(19, n):
        sl_c = closes[i - 19 : i + 1]
        sl_v = vols[i - 19 : i + 1]
        sv = sum(sl_v) or 1.0
        vwap20[i] = sum(c * v for c, v in zip(sl_c, sl_v)) / sv
        mean = sum(sl_c) / 20.0
        std = math.sqrt(sum((x - mean) ** 2 for x in sl_c) / 20.0)
        bb_up[i] = mean + 2.0 * std
        bb_lo[i] = mean - 2.0 * std
        bb_w[i] = (bb_up[i] - bb_lo[i]) / max(1e-6, mean)

    def _sim(signal_fn):
        eq = 100.0
        peak = 100.0
        max_dd = 0.0
        wins, losses_cnt = 0, 0
        gross_win, gross_loss = 0.0, 0.0
        i = 30
        while i < n - 2:
            sig = signal_fn(i)
            if sig == 0:
                i += 1
                continue
            entry = closes[i]
            a = max(fx_pip_size(symbol) * 3.0, atr[i])
            sl_dist = a * 1.5
            tp_dist = a * 2.5
            sl = entry - sig * sl_dist
            tp = entry + sig * tp_dist
            res_r = 0.0
            exit_j = i + 1
            for j in range(i + 1, min(n, i + 40)):
                exit_j = j
                if sig == 1:
                    if lows[j] <= sl:
                        res_r = -1.0
                        break
                    if highs[j] >= tp:
                        res_r = tp_dist / sl_dist
                        break
                else:
                    if highs[j] >= sl:
                        res_r = -1.0
                        break
                    if lows[j] <= tp:
                        res_r = tp_dist / sl_dist
                        break
            else:
                res_r = ((closes[exit_j] - entry) * sig) / sl_dist

            ret_pct = res_r * 1.0  # 1% risk per trade
            eq *= (1.0 + ret_pct / 100.0)
            if eq > peak:
                peak = eq
            dd = ((peak - eq) / peak) * 100.0
            if dd > max_dd:
                max_dd = dd
            if res_r > 0:
                wins += 1
                gross_win += res_r
            else:
                losses_cnt += 1
                gross_loss += abs(res_r)
            i = exit_j + 1

        total = wins + losses_cnt
        wr = round((wins / total) * 100.0, 1) if total > 0 else 0.0
        pf = round(gross_win / max(0.01, gross_loss), 2) if total > 0 else 0.0
        net_pct = round(eq - 100.0, 2)
        return {
            "trades": total,
            "wins": wins,
            "losses": losses_cnt,
            "win_rate": wr,
            "profit_factor": pf,
            "net_return_pct": net_pct,
            "max_dd_pct": round(max_dd, 1),
        }

    # Strategy 1: Trend Following (EMA20/50 + EMA200)
    def sig_supertrend_ema(i):
        if closes[i] > ema200[i] and ema20[i] > ema50[i] and closes[i - 1] <= ema20[i - 1] and closes[i] > ema20[i]:
            return 1
        if closes[i] < ema200[i] and ema20[i] < ema50[i] and closes[i - 1] >= ema20[i - 1] and closes[i] < ema20[i]:
            return -1
        return 0

    # Strategy 2: VWAP + RSI Pullback
    def sig_vwap_rsi(i):
        if closes[i] > vwap20[i] and rsi[i - 1] < 42 and rsi[i] >= 42:
            return 1
        if closes[i] < vwap20[i] and rsi[i - 1] > 58 and rsi[i] <= 58:
            return -1
        return 0

    # Strategy 3: Bollinger Squeeze Breakout
    def sig_bb_squeeze(i):
        avg_w = sum(bb_w[max(19, i - 10) : i]) / max(1, min(10, i - 19))
        if bb_w[i - 1] <= avg_w * 0.92:
            if closes[i] > bb_up[i] and closes[i - 1] <= bb_up[i - 1]:
                return 1
            if closes[i] < bb_lo[i] and closes[i - 1] >= bb_lo[i - 1]:
                return -1
        return 0

    # Strategy 4: London Open Breakout (Break 10-bar range during London/NY 14:00-22:00 BKK)
    def sig_london_breakout(i):
        if i < 12:
            return 0
        dt_b = datetime.fromtimestamp(bars[i]["ts"], tz=BKK_TZ)
        if not (14 <= dt_b.hour <= 21):
            return 0
        prev_hi = max(highs[i - 10 : i])
        prev_lo = min(lows[i - 10 : i])
        if closes[i] > prev_hi and closes[i - 1] <= prev_hi:
            return 1
        if closes[i] < prev_lo and closes[i - 1] >= prev_lo:
            return -1
        return 0

    strategies = [
        {"id": "supertrend_ema", "name": "🔥 Trend EMA 20/50 + EMA 200", "desc": "เทรดตามเทรนด์ใหญ่เมื่อราคาเหนือ EMA200 และตัด EMA20", **_sim(sig_supertrend_ema)},
        {"id": "vwap_rsi", "name": "⚖️ VWAP + RSI Pullback", "desc": "ดักย่อซื้อ/เด้งขายตามแนว VWAP เมื่อ RSI กลับตัว", **_sim(sig_vwap_rsi)},
        {"id": "bb_squeeze", "name": "💥 Bollinger Squeeze Breakout", "desc": "จับจังหวะกรอบบีบตัวแคบแล้วระเบิดทะลุ Bollinger Band", **_sim(sig_bb_squeeze)},
        {"id": "london_bo", "name": "🇬🇧 London Open Breakout", "desc": "เบรกกรอบเอเชียช่วงตลาด London/NY (14:00–22:00 น.)", **_sim(sig_london_breakout)},
    ]
    best = max(strategies, key=lambda x: (x["net_return_pct"], x["profit_factor"]))
    return {
        "ok": True,
        "symbol": symbol,
        "interval": interval,
        "bars_tested": n,
        "best_strategy": best["name"],
        "strategies": strategies,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def get_tv_webhooks() -> dict:
    logs = read_json_safe(data_dir() / "tv_webhooks.json")
    if not isinstance(logs, list):
        logs = []
    cfg = read_json_safe(data_dir() / "config.json") or {}
    tok = cfg.get("tv_webhook_token")
    if not tok:
        tok = secrets.token_hex(8)
        cfg["tv_webhook_token"] = tok
        write_json(data_dir() / "config.json", cfg)
    return {
        "ok": True,
        "token": tok,
        "logs": list(reversed(logs[-20:])),
    }


def receive_tv_webhook(body: dict, query_token: str = "") -> dict:
    logs = read_json_safe(data_dir() / "tv_webhooks.json")
    if not isinstance(logs, list):
        logs = []
    sym = str(body.get("symbol") or body.get("ticker") or "EURUSD")
    act = str(body.get("action") or body.get("side") or "ALERT").upper()
    px = body.get("price") or body.get("close") or "-"
    note = str(body.get("msg") or body.get("message") or "สัญญาณแจ้งเตือนจาก TradingView")
    entry = {
        "time_bkk": datetime.now(BKK_TZ).strftime("%d/%m %H:%M:%S"),
        "symbol": sym,
        "action": act,
        "price": px,
        "msg": note,
    }
    logs.append(entry)
    write_json(data_dir() / "tv_webhooks.json", logs[-50:])
    txt = (
        f"📺 TradingView Alert → SLOTH Forex Trader\n"
        f"🪙 สินทรัพย์: {sym}\n"
        f"📣 สัญญาณ: {act} @ {px}\n"
        f"📝 รายละเอียด: {note}\n"
        f"⏰ เวลา: {entry['time_bkk']} น."
    )
    notify_res = send_external_notifications(txt)
    return {"ok": True, "saved": entry, "notified": notify_res}


def get_briefing_config() -> dict:
    cfg = read_json_safe(data_dir() / "config.json") or {}
    return {
        "ok": True,
        "morning_enabled": bool(cfg.get("briefing_morning_enabled", False)),
        "morning_time": str(cfg.get("briefing_morning_time") or "08:30"),
        "ny_enabled": bool(cfg.get("briefing_ny_enabled", False)),
        "ny_time": str(cfg.get("briefing_ny_time") or "19:00"),
        "killzone_enabled": bool(cfg.get("killzone_enabled", False)),
        "killzone_pairs": str(cfg.get("killzone_pairs") or "EURUSD=X,GBPUSD=X,USDJPY=X"),
    }


def save_briefing_config(body: dict) -> dict:
    cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
    cfg["briefing_morning_enabled"] = bool(body.get("morning_enabled", False))
    cfg["briefing_morning_time"] = str(body.get("morning_time") or "08:30")
    cfg["briefing_ny_enabled"] = bool(body.get("ny_enabled", False))
    cfg["briefing_ny_time"] = str(body.get("ny_time") or "19:00")
    cfg["killzone_enabled"] = bool(body.get("killzone_enabled", False))
    cfg["killzone_pairs"] = str(body.get("killzone_pairs") or "EURUSD=X,GBPUSD=X,USDJPY=X")
    write_json(data_dir() / "config.json", cfg)
    return get_briefing_config()


def build_gold_briefing_text(slot: str = "สรุปตลาด Forex") -> str:
    macro = get_macro_overview()
    sig = get_action_signal("EURUSD=X", "15m")
    quotes = macro.get("quotes") or {}
    eur = quotes.get("EURUSD=X") or {}
    jpy = quotes.get("USDJPY=X") or {}
    dxy = quotes.get("DX-Y.NYB") or {}
    tnx = quotes.get("^TNX") or {}
    now_str = datetime.now(BKK_TZ).strftime("%d/%m/%Y %H:%M น.")
    sug = (sig.get("suggested") or {}) if sig.get("ok") else {}
    return (
        f"🦥 SLOTH Forex Briefing ({slot})\n"
        f"⏰ {now_str}\n"
        f"🇪🇺 EUR/USD: {eur.get('price', '--')} ({eur.get('change_pct', 0):+}%) | 🇯🇵 USD/JPY: {jpy.get('price', '--')} ({jpy.get('change_pct', 0):+}%)\n"
        f"💵 DXY: {dxy.get('price', '--')} | 🏛️ US10Y: {tnx.get('price', '--')}%\n"
        f"📊 Macro: {macro.get('macro_headline', '-')}\n"
        f"🎯 สัญญาณ EURUSD 15m: {sig.get('action_th', sig.get('action', 'WAIT'))}\n"
        f"📍 แผนอ้างอิง: Entry {sug.get('entry', '-')} | SL {sug.get('stop', '-')} | TP {sug.get('target', '-')}"
    )


def send_briefing_now(slot: str = "สรุปตลาด Forex") -> dict:
    txt = build_gold_briefing_text(slot)
    res = send_external_notifications(txt)
    return {"ok": True, "message": txt, "results": res}


def get_journal_review() -> dict:
    journal = read_json_safe(data_dir() / "journal.json")
    if not isinstance(journal, list):
        journal = []
    n = len(journal)
    if n == 0:
        return {
            "ok": True,
            "total": 0,
            "headline": "ยังไม่มีบันทึกเทรดใน Journal",
            "tips": ["เริ่มบันทึกผลการเทรดในตารางด้านล่างอย่างน้อย 5–10 ไม้ เพื่อให้ AI วิเคราะห์จุดแข็ง-จุดอ่อนของคุณได้แม่นยำ"],
        }
    wins = [t for t in journal if float(t.get("r_multiple") or 0) > 0]
    losses = [t for t in journal if float(t.get("r_multiple") or 0) <= 0]
    wr = round((len(wins) / n) * 100.0, 1)
    net_r = round(sum(float(t.get("r_multiple") or 0) for t in journal), 2)
    gw = sum(float(t.get("r_multiple") or 0) for t in wins)
    gl = abs(sum(float(t.get("r_multiple") or 0) for t in losses))
    pf = round(gw / max(0.01, gl), 2) if gl > 0 else round(gw, 2)

    by_side = {"BUY": [], "SELL": []}
    for t in journal:
        s = str(t.get("side") or "BUY").upper()
        if s in by_side:
            by_side[s].append(float(t.get("r_multiple") or 0))

    tips = []
    if wr < 40 and pf < 1.0:
        tips.append("⚠️ Win Rate และ Profit Factor ยังต่ำกว่าเกณฑ์ — แนะนำใช้หน้า 🧭 MTF เช็คให้ 1h/4h/1d ตรงกันก่อนเข้าทุกครั้ง")
    elif pf >= 1.5:
        tips.append(f"🏆 ระบบของคุณมี Profit Factor {pf} (ยอดเยี่ยม!) — รักษาวินัยคุม Risk ต่อไม้ให้คงที่")
    else:
        tips.append(f"⚖️ Profit Factor {pf} (พอใช้ได้) — ลองขยับเป้าหมายจาก 1.5R เป็น 2.0R เพื่อเพิ่มค่าเฉลี่ยกำไร")

    for s, vals in by_side.items():
        if len(vals) >= 3:
            swr = round((sum(1 for v in vals if v > 0) / len(vals)) * 100.0, 1)
            tips.append(f"📊 ฝั่ง {s}: เทรด {len(vals)} ไม้ • ชนะ {swr}% • รวม {sum(vals):+.2f}R")

    by_sess = {}
    by_mistake = {}
    for t in journal:
        r_val = float(t.get("r_multiple") or 0)
        sess = str(t.get("session") or "ไม่ระบุ")
        by_sess.setdefault(sess, []).append(r_val)
        mk = str(t.get("mistake") or "✅ ทำตามแผน")
        by_mistake.setdefault(mk, []).append(r_val)

    for sess, vals in by_sess.items():
        if sess != "ไม่ระบุ" and len(vals) >= 2:
            swr = round((sum(1 for v in vals if v > 0) / len(vals)) * 100.0, 1)
            tips.append(f"🕒 ช่วง {sess}: {len(vals)} ไม้ • ชนะ {swr}% • รวม {sum(vals):+.2f}R")

    for mk, vals in by_mistake.items():
        if "❌" in mk and len(vals) >= 1:
            tips.append(f"🚨 ต้นทุนจาก {mk}: {len(vals)} ไม้ • รวม {sum(vals):+.2f}R (แก้ไขจุดนี้เพื่อกำไรสม่ำเสมอ)")

    return {
        "ok": True,
        "total": n,
        "win_rate": wr,
        "net_r": net_r,
        "profit_factor": pf,
        "headline": f"วิเคราะห์จาก {n} ไม้: Win Rate {wr}% • Net {net_r:+.2f}R • PF {pf}",
        "tips": tips,
    }


def export_journal_csv_bytes() -> bytes:
    import csv, io
    journal = read_json_safe(data_dir() / "journal.json")
    if not isinstance(journal, list):
        journal = []
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Date", "Symbol", "Side", "Setup", "Entry", "Stop", "Target", "Exit", "R_Multiple", "PnL_USD", "Note"])
    for t in journal:
        w.writerow([
            t.get("date", ""),
            t.get("symbol", ""),
            t.get("side", ""),
            t.get("setup", ""),
            t.get("entry", ""),
            t.get("stop", ""),
            t.get("target", ""),
            t.get("exit_price", ""),
            t.get("r_multiple", ""),
            t.get("pnl_usd", ""),
            t.get("note", ""),
        ])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


def get_gold_intelligence(symbol: str = "EURUSD=X") -> dict:
    dec = fx_decimals(symbol)
    pip = fx_pip_size(symbol)
    eur = fetch_quote_summary("EURUSD=X")
    gbp = fetch_quote_summary("GBPUSD=X")
    jpy = fetch_quote_summary("USDJPY=X")
    dxy = fetch_quote_summary("DX-Y.NYB")

    res_1d = fetch_yahoo_chart(symbol, interval="1d", range_str="1mo")
    bars_1d = parse_bars(res_1d, decimals=dec) if res_1d else []
    levels = []
    cur_px = None
    if len(bars_1d) >= 2:
        cur_px = bars_1d[-1]["close"]
        prev = bars_1d[-2]
        pdh, pdl, pdc = round(prev["high"], dec), round(prev["low"], dec), round(prev["close"], dec)
        pp = round((pdh + pdl + pdc) / 3.0, dec)
        r1 = round(2 * pp - pdl, dec)
        s1 = round(2 * pp - pdh, dec)
        r2 = round(pp + (pdh - pdl), dec)
        s2 = round(pp - (pdh - pdl), dec)

        week_bars = bars_1d[-6:-1] if len(bars_1d) >= 6 else bars_1d[:-1]
        pwh = round(max(b["high"] for b in week_bars), dec)
        pwl = round(min(b["low"] for b in week_bars), dec)

        raw_lvls = [
            ("R2 (Pivot ต้าน 2)", r2),
            ("PWH (High สัปดาห์ก่อน)", pwh),
            ("R1 (Pivot ต้าน 1)", r1),
            ("PDH (High เมื่อวาน)", pdh),
            ("PP (Pivot กลาง)", pp),
            ("PDC (Close เมื่อวาน)", pdc),
            ("PDL (Low เมื่อวาน)", pdl),
            ("S1 (Pivot รับ 1)", s1),
            ("PWL (Low สัปดาห์ก่อน)", pwl),
            ("S2 (Pivot รับ 2)", s2),
        ]

        step = 0.5 if "JPY" in symbol.upper() else 0.005
        base_round = math.floor(cur_px / step) * step
        for mul in (-1, 0, 1, 2):
            rnd = round(base_round + mul * step, dec)
            raw_lvls.append((f"แนวเลขกลม ({rnd:.{dec}f})", rnd))

        for name, px in raw_lvls:
            diff = round(px - cur_px, dec)
            diff_pips = round(diff / pip, 1) if pip > 0 else 0.0
            levels.append({
                "name": name,
                "price": px,
                "diff": diff,
                "diff_pips": diff_pips,
                "diff_pct": round((diff / cur_px) * 100, 2) if cur_px else 0.0,
                "role": "แนวต้าน" if diff > 0 else ("แนวรับ" if diff < 0 else "ราคาปัจจุบัน"),
            })
        levels.sort(key=lambda x: abs(x["diff"]))

    etf_flows = []
    for etf in ("UUP", "FXE", "FXY"):
        r_etf = fetch_yahoo_chart(etf, interval="1d", range_str="1mo")
        b_etf = parse_bars(r_etf, decimals=2) if r_etf else []
        if len(b_etf) >= 6:
            vols = [b["volume"] for b in b_etf[:-1] if b["volume"] > 0]
            avg_v = sum(vols) / len(vols) if vols else 1
            last_v = b_etf[-1]["volume"]
            v_ratio = round(last_v / avg_v, 2) if avg_v > 0 else 1.0
            chg_5d = round(((b_etf[-1]["close"] - b_etf[-6]["close"]) / b_etf[-6]["close"]) * 100, 2)
            if chg_5d > 0.25 and v_ratio >= 1.0:
                flow_lbl = "เงินทุนไหลเข้า (Accumulation)"
                tone = "ok"
            elif chg_5d < -0.25 and v_ratio >= 1.0:
                flow_lbl = "เงินทุนไหลออก (Distribution)"
                tone = "err"
            else:
                flow_lbl = "ทรงตัว (Neutral)"
                tone = "warn"
            etf_flows.append({
                "symbol": etf,
                "price": b_etf[-1]["close"],
                "chg_5d_pct": chg_5d,
                "vol_ratio": v_ratio,
                "flow": flow_lbl,
                "tone": tone,
            })

    dxy_chg = dxy.get("change_pct") or 0
    eur_chg = eur.get("change_pct") or 0
    gbp_chg = gbp.get("change_pct") or 0
    jpy_chg = jpy.get("change_pct") or 0
    strength_note = f"DXY {dxy_chg:+}% • EUR {eur_chg:+}% • GBP {gbp_chg:+}% • USD/JPY {jpy_chg:+}%"

    return {
        "ok": True,
        "symbol": symbol,
        "decimals": dec,
        "current_price": cur_px,
        "ratios": {
            "eur": eur, "gbp": gbp, "jpy": jpy, "dxy": dxy,
            "strength_note": strength_note,
        },
        "key_levels": levels[:14],
        "etf_flows": etf_flows,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def get_action_signal(symbol: str = "EURUSD=X", interval: str = "5m") -> dict:
    dec = fx_decimals(symbol)
    pip = fx_pip_size(symbol)
    macro = get_macro_overview()
    chart = get_chart_data(symbol, interval)
    cal = get_economic_calendar()
    cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)

    if not chart.get("ok"):
        return {"ok": False, "error": chart.get("error", "ไม่สามารถโหลดกราฟได้")}

    clock = macro.get("clock") or {}
    sess_code = clock.get("session_code", "")
    px = float(chart.get("latest_price") or 0)
    atr = float(chart.get("atr14") or (0.15 if "JPY" in symbol else 0.0012))
    ind = chart.get("indicators") or {}
    tech_score = int(ind.get("score") or 0)
    asia = (chart.get("sessions") or {}).get("asia") or {}
    asia_hi = asia.get("high")
    asia_lo = asia.get("low")

    s_clean = symbol.upper().replace("=X", "")
    usd_is_base = s_clean.startswith("USD")
    raw_macro = 1 if macro.get("macro_tone") == "ok" else (-1 if macro.get("macro_tone") == "err" else 0)
    macro_score = -raw_macro if usd_is_base else raw_macro
    total_score = tech_score + macro_score

    bo_note = "ยังแกว่งในกรอบ Asia (Sydney/Tokyo)"
    if asia_hi and px > float(asia_hi):
        total_score += 1
        bo_note = f"ราคาทะลุกรอบบน Asia High ({asia_hi:.{dec}f}) แล้ว"
    elif asia_lo and px < float(asia_lo):
        total_score -= 1
        bo_note = f"ราคาหลุดกรอบล่าง Asia Low ({asia_lo:.{dec}f}) แล้ว"

    danger_news = cal.get("has_danger_30m", False)
    is_dead = sess_code == "DEAD"

    if is_dead:
        action = "WAIT"
        action_th = "🟡 หยุดรอ (Rollover 04:00-05:00 น.)"
        tone = "warn"
        timing_note = "ช่วงเปลี่ยนวัน Spread กว้างและมี Swap ควรรอเปิดตลาด Sydney 05:00 น. / Tokyo 07:00 น."
    elif danger_news:
        action = "WAIT"
        action_th = "🟡 ทับมือรอ (มีข่าวแดงใน 30 นาที)"
        tone = "warn"
        timing_note = "ใกล้เวลาประกาศตัวเลขธนาคารกลาง/เศรษฐกิจสำคัญ ควรรอข่าวออกจบก่อนเพื่อป้องกัน Slippage"
    elif total_score >= 2:
        action = "BUY"
        action_th = "🟢 น่าเข้าซื้อ (BUY)"
        tone = "ok"
        timing_note = f"{clock.get('session')} — สภาพคล่อง{clock.get('liquidity')} เหมาะกับการเข้าเทรดตามเทรนด์"
    elif total_score <= -2:
        action = "SELL"
        action_th = "🔴 น่าเข้าขาย (SELL)"
        tone = "err"
        timing_note = f"{clock.get('session')} — สภาพคล่อง{clock.get('liquidity')} เหมาะกับการเข้าเทรดตามแรงขาย"
    else:
        action = "WAIT"
        action_th = "🟡 รอจังหวะชัดกว่านี้ (WAIT)"
        tone = "warn"
        timing_note = f"{clock.get('session')} — ปัจจัยยังไม่สอดคล้องกัน 100% รอแท่งเทียนปิดทะลุแนวสำคัญ"

    rec_side = "sell" if action == "SELL" else "buy"
    risk_dist = round(max(pip * 5, atr * 1.5), dec)
    entry_px = round(px, dec)
    if rec_side == "buy":
        sl_px = round(entry_px - risk_dist, dec)
        tp_px = round(entry_px + risk_dist * 2.0, dec)
        trigger_hint = f"ยืนเหนือ {asia_hi:.{dec}f}" if (asia_hi and px <= float(asia_hi)) else f"ราคาปัจจุบัน {entry_px:.{dec}f}"
    else:
        sl_px = round(entry_px + risk_dist, dec)
        tp_px = round(entry_px - risk_dist * 2.0, dec)
        trigger_hint = f"หลุดต่ำกว่า {asia_lo:.{dec}f}" if (asia_lo and px >= float(asia_lo)) else f"ราคาปัจจุบัน {entry_px:.{dec}f}"

    sl_pips = max(1.0, round(risk_dist / pip, 1))
    usdjpy_px = float(((macro.get("quotes") or {}).get("USDJPY=X") or {}).get("price") or 150.0)
    pip_val_std = fx_pip_value_per_std_lot(symbol, entry_px, usdjpy_px)
    base_max_loss = float(cfg.get("max_loss_per_trade_usd", 50))
    sg = get_streak_guard()
    sg_mult = float(sg.get("risk_multiplier") or 1.0)
    max_loss = round(base_max_loss * sg_mult, 2)
    lot = math.floor((max_loss / max(0.01, sl_pips * pip_val_std)) * 100) / 100.0
    size_text = f"{max(0.01, lot):.2f} Lot (SL {sl_pips} pips)"

    return {
        "ok": True,
        "symbol": symbol,
        "decimals": dec,
        "interval": interval,
        "action": action,
        "action_th": action_th,
        "tone": tone,
        "score": total_score,
        "price": entry_px,
        "rec_side": rec_side,
        "suggested": {
            "entry": entry_px,
            "stop": sl_px,
            "target": tp_px,
            "rr": 2.0,
            "sl_pips": sl_pips,
            "size_text": size_text,
            "trigger_hint": trigger_hint,
        },
        "reasons": {
            "timing": timing_note,
            "macro": f"{macro.get('macro_bias')} — {macro.get('macro_reason')}",
            "technical": f"{ind.get('overall', '-')} (คะแนนเทคนิค {tech_score:+d})",
            "breakout": bo_note,
        },
        "best_windows_bkk": "14:00-17:00 น. (London Open) และ 19:00-23:00 น. (London+NY Overlap วอลุ่มสูงสุด)",
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def extract_session_ranges(bars: list[dict], decimals: int = 5) -> dict:
    if not bars:
        return {}
    last_dt = datetime.fromtimestamp(bars[-1]["ts"], tz=BKK_TZ)
    cycle_date = (last_dt - timedelta(hours=5)).strftime("%Y-%m-%d")

    asia_bars = []
    london_bars = []
    ny_bars = []

    for b in bars:
        dt = datetime.fromtimestamp(b["ts"], tz=BKK_TZ)
        b_cycle = (dt - timedelta(hours=5)).strftime("%Y-%m-%d")
        if b_cycle != cycle_date:
            continue
        hhmm = dt.strftime("%H:%M")
        if "05:00" <= hhmm < "14:00":
            asia_bars.append(b)
        if "14:00" <= hhmm < "23:00":
            london_bars.append(b)
        if hhmm >= "19:00" or hhmm < "04:00":
            ny_bars.append(b)

    def summarize(arr):
        if not arr:
            return {"high": None, "low": None, "mid": None, "count": 0}
        hi = round(max(x["high"] for x in arr), decimals)
        lo = round(min(x["low"] for x in arr), decimals)
        return {"high": hi, "low": lo, "mid": round((hi + lo) / 2, decimals), "count": len(arr)}

    return {
        "cycle_date_bkk": cycle_date,
        "asia": summarize(asia_bars),
        "london": summarize(london_bars),
        "ny": summarize(ny_bars),
    }


def _ema_series(arr: np.ndarray, period: int) -> np.ndarray:
    out = np.full_like(arr, np.nan, dtype=np.float64)
    if len(arr) == 0:
        return out
    alpha = 2.0 / (period + 1.0)
    out[0] = arr[0]
    for i in range(1, len(arr)):
        out[i] = alpha * arr[i] + (1.0 - alpha) * out[i - 1]
    return out


def compute_gold_indicators(bars: list[dict], symbol: str = "EURUSD=X") -> tuple[list[dict], dict]:
    if len(bars) < 5:
        return bars, {}
    closes = np.array([b["close"] for b in bars], dtype=np.float64)
    highs = np.array([b["high"] for b in bars], dtype=np.float64)
    lows = np.array([b["low"] for b in bars], dtype=np.float64)
    vols = np.array([max(1.0, float(b["volume"])) for b in bars], dtype=np.float64)

    ema20 = _ema_series(closes, 20)
    ema50 = _ema_series(closes, 50)
    ema200 = _ema_series(closes, 200)

    # Bollinger Bands (20, 2)
    n = len(closes)
    bb_mid = np.full(n, np.nan)
    bb_up = np.full(n, np.nan)
    bb_lo = np.full(n, np.nan)
    for i in range(19, n):
        win = closes[i - 19:i + 1]
        m = np.mean(win)
        s = np.std(win)
        bb_mid[i] = m
        bb_up[i] = m + 2.0 * s
        bb_lo[i] = m - 2.0 * s

    # Intraday VWAP (resets per cycle_date_bkk or cumulative if daily)
    vwap = np.full(n, np.nan)
    cum_pv = 0.0
    cum_v = 0.0
    prev_day = None
    for i in range(n):
        day = bars[i]["date_bkk"]
        if day != prev_day:
            cum_pv = 0.0
            cum_v = 0.0
            prev_day = day
        tp = (highs[i] + lows[i] + closes[i]) / 3.0
        cum_pv += tp * vols[i]
        cum_v += vols[i]
        vwap[i] = cum_pv / cum_v if cum_v > 0 else closes[i]

    # RSI (14)
    rsi = np.full(n, 50.0)
    if n > 14:
        deltas = np.diff(closes)
        gains = np.where(deltas > 0, deltas, 0.0)
        losses = np.where(deltas < 0, -deltas, 0.0)
        avg_g = np.mean(gains[:14])
        avg_l = np.mean(losses[:14])
        for i in range(14, n - 1):
            avg_g = (avg_g * 13.0 + gains[i]) / 14.0
            avg_l = (avg_l * 13.0 + losses[i]) / 14.0
            rs = avg_g / avg_l if avg_l > 1e-12 else 100.0
            rsi[i + 1] = 100.0 - (100.0 / (1.0 + rs))
        rs0 = np.mean(gains[:14]) / max(1e-12, np.mean(losses[:14]))
        rsi[14] = 100.0 - (100.0 / (1.0 + rs0))

    # MACD (12, 26, 9)
    macd_line = _ema_series(closes, 12) - _ema_series(closes, 26)
    macd_sig = _ema_series(macd_line, 9)
    macd_hist = macd_line - macd_sig

    # ADX (14)
    adx_val = 20.0
    if n > 28:
        tr = np.maximum(highs[1:] - lows[1:], np.maximum(np.abs(highs[1:] - closes[:-1]), np.abs(lows[1:] - closes[:-1])))
        up_move = highs[1:] - highs[:-1]
        dn_move = lows[:-1] - lows[1:]
        pdm = np.where((up_move > dn_move) & (up_move > 0), up_move, 0.0)
        ndm = np.where((dn_move > up_move) & (dn_move > 0), dn_move, 0.0)
        atr_s = _ema_series(tr, 14)
        pdi = 100.0 * _ema_series(pdm, 14) / np.maximum(atr_s, 1e-9)
        ndi = 100.0 * _ema_series(ndm, 14) / np.maximum(atr_s, 1e-9)
        dx = 100.0 * np.abs(pdi - ndi) / np.maximum(pdi + ndi, 1e-9)
        adx_s = _ema_series(dx, 14)
        adx_val = float(adx_s[-1])

    dec = fx_decimals(symbol)
    m_dec = max(dec, 5)
    enriched = []
    for i, b in enumerate(bars):
        nb = dict(b)
        nb["ema20"] = round(float(ema20[i]), dec) if np.isfinite(ema20[i]) else None
        nb["ema50"] = round(float(ema50[i]), dec) if np.isfinite(ema50[i]) else None
        nb["ema200"] = round(float(ema200[i]), dec) if np.isfinite(ema200[i]) else None
        nb["bb_up"] = round(float(bb_up[i]), dec) if np.isfinite(bb_up[i]) else None
        nb["bb_mid"] = round(float(bb_mid[i]), dec) if np.isfinite(bb_mid[i]) else None
        nb["bb_lo"] = round(float(bb_lo[i]), dec) if np.isfinite(bb_lo[i]) else None
        nb["vwap"] = round(float(vwap[i]), dec) if np.isfinite(vwap[i]) else None
        nb["rsi14"] = round(float(rsi[i]), 1)
        nb["macd"] = round(float(macd_line[i]), m_dec) if np.isfinite(macd_line[i]) else 0.0
        nb["macd_sig"] = round(float(macd_sig[i]), m_dec) if np.isfinite(macd_sig[i]) else 0.0
        nb["macd_hist"] = round(float(macd_hist[i]), m_dec) if np.isfinite(macd_hist[i]) else 0.0
        enriched.append(nb)

    px = float(closes[-1])
    e20, e50, e200 = float(ema20[-1]), float(ema50[-1]), float(ema200[-1])
    r_now = float(rsi[-1])
    m_now, ms_now, mh_now = float(macd_line[-1]), float(macd_sig[-1]), float(macd_hist[-1])
    bbu = float(bb_up[-1]) if np.isfinite(bb_up[-1]) else px
    bbl = float(bb_lo[-1]) if np.isfinite(bb_lo[-1]) else px
    bbm = float(bb_mid[-1]) if np.isfinite(bb_mid[-1]) else px
    bw_pct = round(((bbu - bbl) / bbm) * 100, 2) if bbm > 0 else 0.0
    vw_now = float(vwap[-1])
    atr_now = compute_atr(bars, 14, decimals=dec) or 0.0
    pip = fx_pip_size(symbol)

    # Interpretations
    score = 0
    if px > e20 > e50:
        ema_st = "ขาขึ้นเรียงตัวสวย (Bullish Alignment)"
        ema_tone = "ok"
        ema_desc = f"ราคา ({px:.{dec}f}) ยืนเหนือ EMA20 ({e20:.{dec}f}) และ EMA50 ({e50:.{dec}f}) แรงซื้อคุมตลาด"
        score += 1
    elif px < e20 < e50:
        ema_st = "ขาลงเรียงตัว (Bearish Alignment)"
        ema_tone = "err"
        ema_desc = f"ราคา ({px:.{dec}f}) ต่ำกว่า EMA20 ({e20:.{dec}f}) และ EMA50 ({e50:.{dec}f}) แรงขายคุมตลาด"
        score -= 1
    else:
        ema_st = "แกว่งตัว / ตัดกัน (Mixed)"
        ema_tone = "warn"
        ema_desc = f"ราคากำลังทดสอบเส้นค่าเฉลี่ย EMA20 ({e20:.{dec}f}) / EMA50 ({e50:.{dec}f})"

    if r_now >= 70:
        rsi_st = f"Overbought ({r_now:.1f})"
        rsi_tone = "warn"
        rsi_desc = "ซื้อมากเกินไป (>70) — โมเมนตัมแรงแต่อาจย่อพักฐาน ระวังไล่ซื้อบนยอด"
    elif r_now >= 55:
        rsi_st = f"Bullish Momentum ({r_now:.1f})"
        rsi_tone = "ok"
        rsi_desc = "แรงซื้อแข็งแกร่ง (55-70) — เหมาะกับการถือฝั่ง Buy / Follow Trend"
        score += 1
    elif r_now <= 30:
        rsi_st = f"Oversold ({r_now:.1f})"
        rsi_tone = "warn"
        rsi_desc = "ขายมากเกินไป (<30) — อาจเกิดแรงดีดกลับ (Bounce) ระยะสั้น"
    elif r_now <= 45:
        rsi_st = f"Bearish Momentum ({r_now:.1f})"
        rsi_tone = "err"
        rsi_desc = "แรงขายคุมเกม (30-45) — โมเมนตัมเอียงลง"
        score -= 1
    else:
        rsi_st = f"Neutral ({r_now:.1f})"
        rsi_tone = "warn"
        rsi_desc = "อยู่โซนกลาง (45-55) — ตลาดยังไร้ทิศทางชัดเจน"

    if m_now > ms_now and mh_now > 0:
        macd_st = "Bullish (MACD > Signal)"
        macd_tone = "ok"
        macd_desc = f"MACD ({m_now:.{m_dec}f}) อยู่เหนือ Signal ({ms_now:.{m_dec}f}) โมเมนตัมฝั่งขึ้นได้เปรียบ"
        score += 1
    else:
        macd_st = "Bearish (MACD < Signal)"
        macd_tone = "err"
        macd_desc = f"MACD ({m_now:.{m_dec}f}) ต่ำกว่า Signal ({ms_now:.{m_dec}f}) โมเมนตัมฝั่งลงได้เปรียบ"
        score -= 1

    if adx_val < 20:
        adx_st = f"Sideways ({adx_val:.1f})"
        adx_tone = "warn"
        adx_desc = "ADX < 20: ตลาดไม่มีเทรนด์ (ไซด์เวย์) ระวังสัญญาณหลอก Breakout"
    elif adx_val < 25:
        adx_st = f"กำลังเริ่มเทรนด์ ({adx_val:.1f})"
        adx_tone = "warn"
        adx_desc = "ADX 20-25: เทรนด์เริ่มก่อตัว เตรียมพร้อมจับจังหวะเข้า"
    else:
        adx_st = f"เทรนด์แข็งแกร่ง ({adx_val:.1f})"
        adx_tone = "ok"
        adx_desc = "ADX > 25: มีเทรนด์ชัดเจน เหมาะกับกลยุทธ์ Follow Trend"

    if bw_pct < 0.35:
        bb_st = f"Squeeze บีบตัว ({bw_pct}%)"
        bb_tone = "warn"
        bb_desc = f"Bollinger Bands บีบแคบ ({bbl:.{dec}f} - {bbu:.{dec}f}) มักตามมาด้วยการระเบิดราคาแรง"
    elif px >= bbu:
        bb_st = "ชนขอบบน (Upper Band)"
        bb_tone = "ok"
        bb_desc = f"ราคาแตะขอบบน ({bbu:.{dec}f}) แรงซื้อดันกรอบบน"
    elif px <= bbl:
        bb_st = "ชนขอบล่าง (Lower Band)"
        bb_tone = "err"
        bb_desc = f"ราคาแตะขอบล่าง ({bbl:.{dec}f}) แรงขายกดกรอบล่าง"
    else:
        bb_st = f"แกว่งในกรอบ ({bw_pct}%)"
        bb_tone = "warn"
        bb_desc = f"ราคาเคลื่อนไหวระหว่างขอบล่าง {bbl:.{dec}f} และขอบบน {bbu:.{dec}f}"

    vwap_st = "เหนือ VWAP (แรงซื้อคุม)" if px >= vw_now else "ต่ำกว่า VWAP (แรงขายคุม)"
    vwap_tone = "ok" if px >= vw_now else "err"
    if px >= vw_now:
        score += 1
    else:
        score -= 1

    # Fibonacci Retracement (38.2%, 50.0%, 61.8%) from recent swing window (last 80 bars)
    win_bars = bars[-80:] if len(bars) >= 20 else bars
    sw_hi = max(b["high"] for b in win_bars)
    sw_lo = min(b["low"] for b in win_bars)
    sw_hi_idx = max(i for i, b in enumerate(win_bars) if b["high"] == sw_hi)
    sw_lo_idx = max(i for i, b in enumerate(win_bars) if b["low"] == sw_lo)
    fibo_trend = "up" if sw_hi_idx > sw_lo_idx else "down"
    diff_sw = max(1e-6, sw_hi - sw_lo)
    if fibo_trend == "up":
        fib_382 = round(sw_hi - 0.382 * diff_sw, dec)
        fib_500 = round(sw_hi - 0.500 * diff_sw, dec)
        fib_618 = round(sw_hi - 0.618 * diff_sw, dec)
    else:
        fib_382 = round(sw_lo + 0.382 * diff_sw, dec)
        fib_500 = round(sw_lo + 0.500 * diff_sw, dec)
        fib_618 = round(sw_lo + 0.618 * diff_sw, dec)

    near_fib = min(
        [("38.2%", fib_382), ("50.0%", fib_500), ("61.8%", fib_618)],
        key=lambda x: abs(px - x[1]),
    )
    fibo_st = f"Swing {'ขึ้น' if fibo_trend == 'up' else 'ลง'} (ใกล้ {near_fib[0]})"
    fibo_desc = (
        f"กรอบ Swing {sw_lo:.{dec}f}–{sw_hi:.{dec}f} | แนวพักตัวสำคัญ: 38.2% ({fib_382}) • 50% ({fib_500}) • 61.8% ({fib_618}) — "
        f"ราคาอยู่ใกล้โซน {near_fib[0]} ({near_fib[1]})"
    )

    # RSI Divergence Detection (compare 1st half vs 2nd half of last 30 bars)
    div_st = "ยังไม่พบ Divergence"
    div_tone = "warn"
    div_desc = "ราคาและ RSI(14) เคลื่อนไหวสอดคล้องกัน ยังไม่เกิดสัญญาณขัดแย้ง"
    if n >= 30:
        p1 = closes[-30:-15]
        p2 = closes[-15:]
        r1 = rsi[-30:-15]
        r2 = rsi[-15:]
        if float(np.min(p2)) < float(np.min(p1)) and float(np.min(r2)) > float(np.min(r1)) + 2.0:
            div_st = "Bullish Divergence (กลับตัวขึ้น)"
            div_tone = "ok"
            div_desc = "ราคาทำจุดต่ำใหม่ต่ำลง แต่ RSI ยกตัวสูงขึ้น — สัญญาณแรงขายเริ่มอ่อน อาจดีดตัวขึ้น"
            score += 1
        elif float(np.max(p2)) > float(np.max(p1)) and float(np.max(r2)) < float(np.max(r1)) - 2.0:
            div_st = "Bearish Divergence (กลับตัวลง)"
            div_tone = "err"
            div_desc = "ราคาทำจุดสูงใหม่สูงขึ้น แต่ RSI อ่อนแรงลง — ระวังแรงเทขายหรือย่อตัว"
            score -= 1

    if score >= 3:
        overall = "ขาขึ้นแข็งแกร่ง (Strong Bullish)"
        overall_tone = "ok"
    elif score >= 1:
        overall = "เอียงขึ้น (Mild Bullish)"
        overall_tone = "ok"
    elif score <= -3:
        overall = "ขาลงแข็งแกร่ง (Strong Bearish)"
        overall_tone = "err"
    elif score <= -1:
        overall = "เอียงลง (Mild Bearish)"
        overall_tone = "err"
    else:
        overall = "ไซด์เวย์ / รอเลือกทาง (Neutral)"
        overall_tone = "warn"

    analysis = {
        "overall": overall,
        "overall_tone": overall_tone,
        "score": score,
        "fibo": {
            "trend": fibo_trend,
            "swing_high": round(sw_hi, dec),
            "swing_low": round(sw_lo, dec),
            "f382": fib_382,
            "f500": fib_500,
            "f618": fib_618,
        },
        "items": [
            {"name": "EMA 20 / 50 / 200", "level": f"{e20:.{dec}f} / {e50:.{dec}f} / {e200:.{dec}f}", "status": ema_st, "tone": ema_tone, "meaning": ema_desc},
            {"name": "RSI (14) & Divergence", "level": f"RSI {r_now:.1f} | {div_st}", "status": rsi_st, "tone": div_tone if "Divergence" in div_st else rsi_tone, "meaning": f"{rsi_desc} • {div_desc}"},
            {"name": "MACD (12,26,9)", "level": f"{m_now:.{dec}f} (Hist {mh_now:+.2f})", "status": macd_st, "tone": macd_tone, "meaning": macd_desc},
            {"name": "Fibonacci (38.2 / 50 / 61.8%)", "level": f"{fib_382} / {fib_500} / {fib_618}", "status": fibo_st, "tone": "ok" if fibo_trend == "up" else "err", "meaning": fibo_desc},
            {"name": "ADX (14) ความแรงเทรนด์", "level": f"{adx_val:.1f}", "status": adx_st, "tone": adx_tone, "meaning": adx_desc},
            {"name": "Bollinger Bands (20,2)", "level": f"{bbl:.{dec}f} – {bbu:.{dec}f}", "status": bb_st, "tone": bb_tone, "meaning": bb_desc},
            {"name": "VWAP & ATR (14)", "level": f"VWAP {vw_now:.{dec}f} | ATR {atr_now:.{dec}f}", "status": vwap_st, "tone": vwap_tone, "meaning": f"ระยะ Stop แนะนำ 1.5x ATR = {round(atr_now * 1.5, dec)} ({round((atr_now * 1.5) / pip, 1)} pips)"},
        ],
    }
    return enriched, analysis


def _resample_4h(bars: list[dict]) -> list[dict]:
    if not bars:
        return []
    out = []
    for i in range(0, len(bars), 4):
        grp = bars[i:i + 4]
        out.append({
            "ts": grp[0]["ts"],
            "time_bkk": grp[0]["time_bkk"],
            "date_bkk": grp[0]["date_bkk"],
            "dt_bkk": grp[0]["dt_bkk"],
            "open": grp[0]["open"],
            "high": max(x["high"] for x in grp),
            "low": min(x["low"] for x in grp),
            "close": grp[-1]["close"],
            "volume": sum(x["volume"] for x in grp),
        })
    return out


def get_chart_data(symbol: str, interval: str = "5m") -> dict:
    dec = fx_decimals(symbol)
    iv_map = {
        "1m": ("1m", "1d"),
        "5m": ("5m", "5d"),
        "15m": ("15m", "5d"),
        "30m": ("30m", "1mo"),
        "1h": ("1h", "1mo"),
        "4h": ("1h", "3mo"),
        "1d": ("1d", "1y"),
    }
    iv = interval if interval in iv_map else "5m"
    fetch_iv, rng = iv_map[iv]
    res = fetch_yahoo_chart(symbol, interval=fetch_iv, range_str=rng)
    if not res:
        return {"ok": False, "error": f"ไม่สามารถดึงกราฟ {symbol} ({iv}) ได้"}
    bars = parse_bars(res, decimals=dec)
    if iv == "4h":
        bars = _resample_4h(bars)
    if not bars:
        return {"ok": False, "error": f"ไม่มีข้อมูลแท่งเทียนสำหรับ {symbol}"}

    sessions = extract_session_ranges(bars, decimals=dec)
    atr14 = compute_atr(bars, 14, decimals=dec)
    enriched, indicators_analysis = compute_gold_indicators(bars, symbol=symbol)
    display_bars = enriched[-110:]

    plan = read_json_safe(data_dir() / "plan.json")
    return {
        "ok": True,
        "symbol": symbol,
        "decimals": dec,
        "pip_size": fx_pip_size(symbol),
        "interval": iv,
        "bars": display_bars,
        "latest_price": bars[-1]["close"],
        "latest_time_bkk": bars[-1]["dt_bkk"],
        "atr14": atr14,
        "sessions": sessions,
        "indicators": indicators_analysis,
        "plan": plan if isinstance(plan, dict) and plan.get("symbol") == symbol else None,
    }


def check_entry_signal(symbol: str, setup: str = "asia_breakout", interval: str = "5m", level: float | None = None, side: str = "auto") -> dict:
    dec = fx_decimals(symbol)
    chart = get_chart_data(symbol, interval)
    if not chart.get("ok"):
        return chart

    bars = chart["bars"]
    sessions = chart["sessions"]
    latest = bars[-1]
    prev_bar = bars[-2] if len(bars) >= 2 else latest
    vols = [b["volume"] for b in bars[-20:] if b["volume"] > 0]
    avg_vol = (sum(vols) / len(vols)) if vols else 0
    vol_ok = True if avg_vol == 0 else (latest["volume"] >= avg_vol * 0.8)

    hi_level = None
    lo_level = None
    setup_label = setup

    if setup == "asia_breakout":
        asia = sessions.get("asia") or {}
        hi_level = asia.get("high")
        lo_level = asia.get("low")
        setup_label = "Asia Range Breakout"
    elif setup == "london_breakout":
        lon = sessions.get("london") or {}
        hi_level = lon.get("high")
        lo_level = lon.get("low")
        setup_label = "London Range Breakout"
    elif setup == "ny_breakout":
        ny = sessions.get("ny") or {}
        hi_level = ny.get("high")
        lo_level = ny.get("low")
        setup_label = "NY Range Breakout"
    elif setup == "level" and level is not None:
        hi_level = float(level)
        lo_level = float(level)
        setup_label = f"Level {hi_level:.{dec}f}"

    if hi_level is None and lo_level is None:
        return {
            "ok": True,
            "symbol": symbol,
            "status": "NO_RANGE",
            "message": f"ยังไม่มีกรอบราคาของ {setup_label} ในรอบวันนี้ (ลองสลับกรอบ หรือใช้ Level กำหนดเอง)",
            "latest_price": latest["close"],
            "time_bkk": latest["dt_bkk"],
        }

    px = latest["close"]
    status = "WAITING"
    triggered_side = None
    trigger_price = None
    dist_info = ""

    if side in ("auto", "buy") and hi_level is not None and px > hi_level:
        status = "TRIGGERED"
        triggered_side = "buy"
        trigger_price = px
        dist_info = f"แท่งปิดเหนือแนวต้าน {hi_level:.{dec}f} (+{px - hi_level:.{dec}f})"
    elif side in ("auto", "sell") and lo_level is not None and px < lo_level and setup != "level":
        status = "TRIGGERED"
        triggered_side = "sell"
        trigger_price = px
        dist_info = f"แท่งปิดหลุดแนวรับ {lo_level:.{dec}f} (-{lo_level - px:.{dec}f})"
    elif side == "sell" and lo_level is not None and px < lo_level:
        status = "TRIGGERED"
        triggered_side = "sell"
        trigger_price = px
        dist_info = f"แท่งปิดต่ำกว่าแนว {lo_level:.{dec}f} (-{lo_level - px:.{dec}f})"
    else:
        parts = []
        if hi_level is not None:
            parts.append(f"ห่างแนวบน ({hi_level:.{dec}f}) อีก {hi_level - px:+.{dec}f}")
        if lo_level is not None and lo_level != hi_level:
            parts.append(f"ห่างแนวล่าง ({lo_level:.{dec}f}) อีก {px - lo_level:+.{dec}f}")
        dist_info = " | ".join(parts)

    entry_doc = {
        "symbol": symbol,
        "interval": interval,
        "setup": setup,
        "setup_label": setup_label,
        "status": status,
        "side": triggered_side or ("buy" if side == "auto" else side),
        "entry": round(trigger_price or px, dec),
        "latest_price": px,
        "prev_close": prev_bar["close"],
        "hi_level": hi_level,
        "lo_level": lo_level,
        "atr14": chart.get("atr14"),
        "vol_ok": vol_ok,
        "time_bkk": latest["dt_bkk"],
        "message": dist_info,
        "sessions": sessions,
    }
    write_json(data_dir() / "entry.json", entry_doc)
    return {"ok": True, **entry_doc}


def build_exit_plan(params: dict) -> dict:
    entry_doc = read_json_safe(data_dir() / "entry.json") or {}
    symbol = clean_symbol(params.get("symbol") or entry_doc.get("symbol") or "EURUSD=X")
    dec = fx_decimals(symbol)
    pip = fx_pip_size(symbol)
    side = (params.get("side") or entry_doc.get("side") or "buy").lower()
    if side not in ("buy", "sell"):
        side = "buy"

    chart = get_chart_data(symbol, params.get("interval") or "5m")
    atr = chart.get("atr14") or (0.15 if "JPY" in symbol else 0.0012)
    sessions = chart.get("sessions") or {}
    asia = sessions.get("asia") or {}

    entry_px = params.get("entry")
    if entry_px in (None, ""):
        entry_px = entry_doc.get("entry") or chart.get("latest_price")
    entry_px = round(float(entry_px), dec)

    stop_rule = str(params.get("stop_rule") or "atr").strip()
    stop_val = params.get("stop_val")

    if stop_rule == "session_mid" and asia.get("mid"):
        stop_px = float(asia["mid"])
        stop_desc = "Asia Mid"
    elif stop_rule == "session_edge":
        if side == "buy" and asia.get("low"):
            stop_px = float(asia["low"])
            stop_desc = "Asia Low"
        elif side == "sell" and asia.get("high"):
            stop_px = float(asia["high"])
            stop_desc = "Asia High"
        else:
            stop_px = entry_px - atr * 1.5 if side == "buy" else entry_px + atr * 1.5
            stop_desc = "ATR 1.5x (Fallback)"
    elif stop_rule == "pct":
        pct = float(stop_val or 0.5) / 100.0
        stop_px = entry_px * (1 - pct) if side == "buy" else entry_px * (1 + pct)
        stop_desc = f"{float(stop_val or 0.5):.2f}%"
    elif stop_rule == "price" and stop_val not in (None, ""):
        stop_px = float(stop_val)
        stop_desc = "กำหนดราคาเอง"
    else:
        mult = float(stop_val or 1.5)
        stop_px = entry_px - atr * mult if side == "buy" else entry_px + atr * mult
        stop_desc = f"ATR(14) x {mult}"

    stop_px = round(stop_px, dec)
    risk = abs(entry_px - stop_px)
    if risk <= pip:
        return {"ok": False, "error": "ระยะ Stop Loss แคบเกินไปหรือเท่ากับราคาเข้า กรุณาปรับ Stop ใหม่"}
    if side == "buy" and stop_px >= entry_px:
        return {"ok": False, "error": f"ฝั่ง Buy: Stop Loss ({stop_px}) ต้องต่ำกว่าราคาเข้า ({entry_px})"}
    if side == "sell" and stop_px <= entry_px:
        return {"ok": False, "error": f"ฝั่ง Sell: Stop Loss ({stop_px}) ต้องสูงกว่าราคาเข้า ({entry_px})"}

    target_rule = str(params.get("target_rule") or "2R").strip().upper()
    if target_rule == "PRICE" and params.get("target_val") not in (None, ""):
        target_px = round(float(params["target_val"]), dec)
        rr = round(abs(target_px - entry_px) / risk, 2)
    else:
        rr = float(target_rule.replace("R", "") or 2.0)
        target_px = round(entry_px + risk * rr if side == "buy" else entry_px - risk * rr, dec)

    if side == "buy" and target_px <= entry_px:
        return {"ok": False, "error": "ฝั่ง Buy: Target ต้องสูงกว่าราคาเข้า"}
    if side == "sell" and target_px >= entry_px:
        return {"ok": False, "error": "ฝั่ง Sell: Target ต้องต่ำกว่าราคาเข้า"}

    plan = {
        "symbol": symbol,
        "side": side,
        "entry": entry_px,
        "stop": stop_px,
        "target": target_px,
        "risk_distance": round(risk, dec),
        "sl_pips": round(risk / pip, 1),
        "reward_distance": round(abs(target_px - entry_px), dec),
        "tp_pips": round(abs(target_px - entry_px) / pip, 1),
        "rr": rr,
        "atr14": atr,
        "stop_rule": stop_rule,
        "stop_desc": stop_desc,
        "target_rule": target_rule,
        "created_bkk": datetime.now(BKK_TZ).strftime("%Y-%m-%d %H:%M:%S"),
    }
    write_json(data_dir() / "plan.json", plan)
    return {"ok": True, "plan": plan}


def translate_en_to_th(text: str) -> str:
    text = (text or "").strip()
    if not text:
        return ""
    lines = text.splitlines()
    chunks = []
    cur = []
    cur_len = 0
    for ln in lines:
        if cur_len + len(ln) + 1 > 1400 and cur:
            chunks.append("\n".join(cur))
            cur = [ln]
            cur_len = len(ln)
        else:
            cur.append(ln)
            cur_len += len(ln) + 1
    if cur:
        chunks.append("\n".join(cur))

    out = []
    for ch in chunks:
        url = (
            "https://translate.googleapis.com/translate_a/single?client=gtx&sl=en&tl=th&dt=t&q="
            + urllib.parse.quote(ch)
        )
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            out.append("".join(p[0] for p in (data[0] or []) if p and p[0]))
        except Exception:
            out.append(ch)
    return "\n".join(out)


def fetch_rss_news(query: str, hl: str = "en-US", gl: str = "US", ceid: str = "US:en", limit: int = 8) -> list[dict]:
    url = (
        "https://news.google.com/rss/search?q="
        + urllib.parse.quote(query)
        + f"&hl={hl}&gl={gl}&ceid={ceid}"
    )
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    items = []
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            root = ET.fromstring(resp.read())
        for el in root.findall("./channel/item")[:limit]:
            title = (el.findtext("title") or "").strip().splitlines()[0]
            link = (el.findtext("link") or "").strip()
            pub = (el.findtext("pubDate") or "").strip()
            src = (el.findtext("source") or "").strip()
            if title:
                items.append({"title": title, "link": link, "pubDate": pub, "source": src})
    except Exception:
        pass
    return items


def get_gold_news(include_summary: bool = True, auto_translate: bool = True) -> dict:
    en_items = fetch_rss_news(
        "forex OR EURUSD OR USDJPY OR GBPUSD OR Federal Reserve OR ECB OR BOE OR BOJ OR NFP OR CPI",
        hl="en-US", gl="US", ceid="US:en", limit=8,
    )
    th_items = fetch_rss_news(
        "ค่าเงินดอลลาร์ OR ค่าเงินบาท OR ฟอเร็กซ์ OR เฟด ดอกเบี้ย OR ยูโร เยน",
        hl="th", gl="TH", ceid="TH:th", limit=8,
    )

    if auto_translate and en_items:
        joined = "\n".join(it["title"] for it in en_items)
        translated = translate_en_to_th(joined).splitlines()
        for i, it in enumerate(en_items):
            it["title_th"] = translated[i].strip() if i < len(translated) else it["title"]

    bull_kw = (
        "surge", "rally", "rate hike", "hawkish", "strong dollar", "beat", "jobs",
        "แข็งค่า", "ปรับขึ้น", "คงดอกเบี้ย", "หนุนดอลลาร์", "พุ่ง",
    )
    bear_kw = (
        "drop", "fall", "slide", "dovish", "rate cut", "weak dollar", "miss", "recession",
        "อ่อนค่า", "ร่วง", "ลดดอกเบี้ย", "กดดันดอลลาร์", "ย่อตัว",
    )

    all_titles = [x["title"] for x in en_items] + [x["title"] for x in th_items]
    bull_cnt = sum(1 for t in all_titles if any(k in t.lower() for k in bull_kw))
    bear_cnt = sum(1 for t in all_titles if any(k in t.lower() for k in bear_kw))

    if bull_cnt > bear_cnt + 1:
        sentiment = "หนุน USD แข็งค่า (USD Bullish)"
        tone = "ok"
    elif bear_cnt > bull_cnt + 1:
        sentiment = "กดดัน USD อ่อนค่า (USD Bearish)"
        tone = "err"
    elif bull_cnt > 0 and bear_cnt > 0:
        sentiment = "ผสม / สองฝั่ง (Mixed)"
        tone = "warn"
    else:
        sentiment = "กลาง / รอตัวเลขเศรษฐกิจ (Neutral)"
        tone = "warn"

    summary = None
    if include_summary:
        bullets = []
        for it in en_items[:3]:
            bullets.append(f"[ข่าวโลก] {it.get('title_th') or it['title']}")
        for it in th_items[:3]:
            bullets.append(f"[สื่อไทย] {it['title']}")
        caution = (
            "ช่วงมีข่าว Fed / ECB / BOE / BOJ / NFP / CPI คู่เงินมักสวิงแรงทั้งสองฝั่ง ควรรอแท่งเทียนปิดยืนยันและตั้ง Stop Loss เสมอ"
            if any(k in " ".join(all_titles).lower() for k in ("fed", "ecb", "boe", "boj", "cpi", "nfp", "fomc", "เฟด"))
            else "ติดตามทิศทาง DXY, US10Y และช่วง London+NY Overlap (19:00-23:00 น.)"
        )
        summary = {
            "sentiment": sentiment,
            "tone": tone,
            "bull_cnt": bull_cnt,
            "bear_cnt": bear_cnt,
            "bullets": bullets,
            "caution": caution,
        }

    return {
        "ok": True,
        "en_items": en_items,
        "th_items": th_items,
        "summary": summary,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def run_gold_timemachine(params: dict) -> dict:
    plan = read_json_safe(data_dir() / "plan.json") or {}
    symbol = clean_symbol(params.get("symbol") or plan.get("symbol") or "EURUSD=X")
    dec = fx_decimals(symbol)
    interval = params.get("interval") or "5m"
    if interval not in ("5m", "15m"):
        interval = "5m"

    side = (params.get("side") or plan.get("side") or "buy").lower()
    entry = float(params.get("entry") or plan.get("entry") or 0)
    stop = float(params.get("stop") or plan.get("stop") or 0)
    target = float(params.get("target") or plan.get("target") or 0)

    res = fetch_yahoo_chart(symbol, interval=interval, range_str="60d")
    if not res:
        return {"ok": False, "error": f"ไม่สามารถดึงข้อมูลย้อนหลัง 60 วันของ {symbol} ได้"}
    bars = parse_bars(res, decimals=dec)
    if len(bars) < 100:
        return {"ok": False, "error": "ข้อมูลย้อนหลังไม่เพียงพอสำหรับการจำลอง"}

    if entry <= 0 or stop <= 0 or target <= 0:
        atr = compute_atr(bars, 14, decimals=dec) or (0.15 if 'JPY' in symbol else 0.0012)
        entry = bars[-1]["close"]
        stop = round(entry - 1.5 * atr, dec) if side == "buy" else round(entry + 1.5 * atr, dec)
        target = round(entry + 3.0 * atr, dec) if side == "buy" else round(entry - 3.0 * atr, dec)

    risk_dist = abs(entry - stop)
    reward_dist = abs(target - entry)
    if risk_dist <= 0:
        return {"ok": False, "error": "ระยะ Stop ต้องมากกว่า 0"}

    closes = np.array([b["close"] for b in bars], dtype=np.float64)
    rets = np.diff(closes) / closes[:-1]
    rets = rets[np.isfinite(rets)]

    n_sims = 10000
    horizon = 48 if interval == "5m" else 24  # 4h on 5m, 6h on 15m
    rng = np.random.default_rng(42)
    sampled_rets = rng.choice(rets, size=(n_sims, horizon), replace=True)
    paths = entry * np.cumprod(1.0 + sampled_rets, axis=1)
    paths = np.hstack([np.full((n_sims, 1), entry), paths])

    # Determine first hit
    if side == "buy":
        hit_t = paths >= target
        hit_s = paths <= stop
    else:
        hit_t = paths <= target
        hit_s = paths >= stop

    t_any = hit_t.any(axis=1)
    s_any = hit_s.any(axis=1)
    t_idx = np.where(t_any, np.argmax(hit_t, axis=1), horizon + 1)
    s_idx = np.where(s_any, np.argmax(hit_s, axis=1), horizon + 1)

    win_mask = (t_idx < s_idx) & t_any
    loss_mask = (s_idx < t_idx) & s_any
    timeout_mask = ~(win_mask | loss_mask)

    wins = int(win_mask.sum())
    losses = int(loss_mask.sum())
    timeouts = int(timeout_mask.sum())

    rr = reward_dist / risk_dist
    end_prices = paths[:, -1]
    timeout_r = ((end_prices - entry) / risk_dist) if side == "buy" else ((entry - end_prices) / risk_dist)

    r_outcomes = np.zeros(n_sims)
    r_outcomes[win_mask] = rr
    r_outcomes[loss_mask] = -1.0
    r_outcomes[timeout_mask] = timeout_r[timeout_mask]

    avg_r = float(np.mean(r_outcomes))
    win_pct = round(wins / n_sims * 100, 1)
    loss_pct = round(losses / n_sims * 100, 1)
    timeout_pct = round(timeouts / n_sims * 100, 1)

    # Fan chart percentiles
    p10 = np.percentile(paths, 10, axis=0).round(dec).tolist()
    p25 = np.percentile(paths, 25, axis=0).round(dec).tolist()
    p50 = np.percentile(paths, 50, axis=0).round(dec).tolist()
    p75 = np.percentile(paths, 75, axis=0).round(dec).tolist()
    p90 = np.percentile(paths, 90, axis=0).round(dec).tolist()

    # Historical 60d replay (every non-overlapping horizon window)
    hist_wins = 0
    hist_losses = 0
    hist_total = 0
    step = max(12, horizon // 2)
    for start in range(0, len(bars) - horizon, step):
        e0 = bars[start]["close"]
        if side == "buy":
            tp = e0 * (1 + reward_dist / entry)
            sp = e0 * (1 - risk_dist / entry)
        else:
            tp = e0 * (1 - reward_dist / entry)
            sp = e0 * (1 + risk_dist / entry)
        outcome = None
        for k in range(start + 1, start + horizon + 1):
            hi = bars[k]["high"]
            lo = bars[k]["low"]
            if side == "buy":
                if lo <= sp:
                    outcome = "loss"
                    break
                if hi >= tp:
                    outcome = "win"
                    break
            else:
                if hi >= sp:
                    outcome = "loss"
                    break
                if lo <= tp:
                    outcome = "win"
                    break
        hist_total += 1
        if outcome == "win":
            hist_wins += 1
        elif outcome == "loss":
            hist_losses += 1

    if avg_r >= 0.25:
        verdict = "ได้เปรียบทางสถิติ (Positive Expectancy)"
        verdict_tone = "ok"
    elif avg_r >= 0.0:
        verdict = "ก้ำกึ่ง / พอเทรดได้ (Marginal)"
        verdict_tone = "warn"
    else:
        verdict = "เสียเปรียบทางสถิติ (Negative Expectancy — ควรปรับ R:R หรือ Stop)"
        verdict_tone = "err"

    tm_doc = {
        "ok": True,
        "symbol": symbol,
        "interval": interval,
        "side": side,
        "entry": round(entry, dec),
        "stop": round(stop, dec),
        "target": round(target, dec),
        "rr": round(rr, 2),
        "n_sims": n_sims,
        "horizon_bars": horizon,
        "bars_used": len(bars),
        "win_pct": win_pct,
        "loss_pct": loss_pct,
        "timeout_pct": timeout_pct,
        "avg_r": round(avg_r, 3),
        "verdict": verdict,
        "verdict_tone": verdict_tone,
        "historical": {
            "sessions": hist_total,
            "wins": hist_wins,
            "losses": hist_losses,
            "win_pct": round((hist_wins / hist_total) * 100, 1) if hist_total else 0.0,
        },
        "fan": {"p10": p10, "p25": p25, "p50": p50, "p75": p75, "p90": p90},
        "created_bkk": datetime.now(BKK_TZ).strftime("%Y-%m-%d %H:%M:%S"),
    }
    write_json(data_dir() / "timemachine.json", tm_doc)
    return tm_doc


def calculate_gold_sizing(params: dict) -> dict:
    cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
    plan = read_json_safe(data_dir() / "plan.json") or {}

    symbol = clean_symbol(params.get("symbol") or plan.get("symbol") or cfg.get("symbol") or "EURUSD=X")
    dec = fx_decimals(symbol)
    pip = fx_pip_size(symbol)
    entry = float(params.get("entry") or plan.get("entry") or 0)
    stop = float(params.get("stop") or plan.get("stop") or 0)
    target = float(params.get("target") or plan.get("target") or 0)

    if entry <= 0 or stop <= 0:
        return {"ok": False, "error": "กรุณาวางแผน Exit Plan (Entry/Stop) ก่อนคำนวณขนาดไม้ Lot Size"}

    risk_dist = abs(entry - stop)
    reward_dist = abs(target - entry) if target > 0 else risk_dist * 2.0
    if risk_dist <= 0:
        return {"ok": False, "error": "ระยะ Stop Loss ต้องมากกว่า 0"}

    sl_pips = round(risk_dist / pip, 1)
    tp_pips = round(reward_dist / pip, 1)
    usdjpy_q = fetch_quote_summary("USDJPY=X") if ("JPY" in symbol and symbol != "USDJPY=X") else {}
    usdjpy_px = float(usdjpy_q.get("price") or 150.0)
    pip_val_std = fx_pip_value_per_std_lot(symbol, entry, usdjpy_px)

    base_max_loss = float(cfg.get("max_loss_per_trade_usd", 50))
    use_sg = bool(params.get("streak_guard", True))
    sg = get_streak_guard() if use_sg else {"risk_multiplier": 1.0, "loss_streak": 0}
    sg_mult = float(sg.get("risk_multiplier") or 1.0)
    max_loss = round(base_max_loss * sg_mult, 2)
    raw_lot = max_loss / max(0.01, sl_pips * pip_val_std)
    lot = math.floor(raw_lot * 100.0) / 100.0
    min_lot = float(cfg.get("min_lot", 0.01))
    max_lot = float(cfg.get("max_lot", 10.0))

    if lot < min_lot:
        return {
            "ok": False,
            "error": f"ระยะ Stop กว้างเกินไป ({sl_pips:.1f} pips) สำหรับงบเสี่ยงสูงสุด ${max_loss:.2f}/ไม้ (ต้องใช้ < {min_lot} lot)",
        }
    lot = min(lot, max_lot)
    units = int(round(lot * 100000))
    actual_risk_usd = round(sl_pips * pip_val_std * lot, 2)
    est_profit_usd = round(tp_pips * pip_val_std * lot, 2)
    pip_val_trade = round(pip_val_std * lot, 2)

    order = {
        "ok": True,
        "mode": "fx_lot",
        "mode_label": "Forex Standard/Mini/Micro Lot",
        "symbol": symbol,
        "side": plan.get("side", "buy"),
        "entry": round(entry, dec),
        "stop": round(stop, dec),
        "target": round(target, dec),
        "lot_size": round(lot, 2),
        "units": units,
        "sl_pips": sl_pips,
        "tp_pips": tp_pips,
        "pip_value_std": round(pip_val_std, 2),
        "pip_value_lot": pip_val_trade,
        "risk_usd": actual_risk_usd,
        "est_profit_usd": est_profit_usd,
        "limiting_factor": f"Max Loss/ไม้ (${max_loss:.0f}" + (f" • Streak Guard {int(sg_mult*100)}%" if sg_mult < 1.0 else "") + f") • {sl_pips:.1f} pips",
        "streak_multiplier": sg_mult,
        "created_bkk": datetime.now(BKK_TZ).strftime("%Y-%m-%d %H:%M:%S"),
    }
    write_json(data_dir() / "orders.json", order)
    return order


def run_risk_check() -> dict:
    cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
    plan = read_json_safe(data_dir() / "plan.json")
    order = read_json_safe(data_dir() / "orders.json")
    journal = read_json_safe(data_dir() / "journal.json") or []
    clock = get_gold_session_clock()

    if not isinstance(plan, dict) or not isinstance(order, dict):
        return {"ok": False, "verdict": "BLOCK", "error": "ยังไม่มี Exit Plan หรือ Sizing Order — กรุณาคำนวณขนาดไม้ก่อน"}

    today_bkk = datetime.now(BKK_TZ).strftime("%Y-%m-%d")
    today_trades = [t for t in journal if t.get("date") == today_bkk]
    today_loss = sum(abs(float(t.get("pnl", 0))) for t in today_trades if float(t.get("pnl", 0)) < 0)

    checks = []
    passed = True

    # 1. Stop required
    has_stop = bool(plan.get("stop"))
    checks.append({
        "rule": "ต้องมี Stop Loss เสมอ",
        "ok": has_stop or not cfg.get("require_stop", True),
        "detail": f"Stop @ {plan.get('stop')}" if has_stop else "ไม่พบ Stop Loss",
    })
    if cfg.get("require_stop", True) and not has_stop:
        passed = False

    # 2. Max loss per trade
    risk_usd = float(order.get("risk_usd", 0))
    max_loss_lim = float(cfg.get("max_loss_per_trade_usd", 50))
    ok_loss = risk_usd <= max_loss_lim + 0.01
    checks.append({
        "rule": f"ขาดทุนต่อไม้ <= ${max_loss_lim:.2f}",
        "ok": ok_loss,
        "detail": f"ความเสี่ยงไม้นี้ ${risk_usd:.2f}",
    })
    if not ok_loss:
        passed = False

    # 3. Min R:R
    rr = float(plan.get("rr", 0))
    min_rr = float(cfg.get("min_reward_risk", 1.5))
    ok_rr = rr >= min_rr
    checks.append({
        "rule": f"Reward:Risk >= {min_rr:.1f}R",
        "ok": ok_rr,
        "detail": f"แผนนี้ {rr:.2f}R",
    })
    if not ok_rr:
        passed = False

    # 4. Daily loss limit
    max_daily = float(cfg.get("max_daily_loss_usd", 150))
    ok_daily = (today_loss + risk_usd) <= max_daily + 0.01
    checks.append({
        "rule": f"ขาดทุนสะสมวันนี้ + ไม้นี้ <= ${max_daily:.2f}",
        "ok": ok_daily,
        "detail": f"เสียแล้ว ${today_loss:.2f} + ไม้นี้ ${risk_usd:.2f} = ${today_loss + risk_usd:.2f}",
    })
    if not ok_daily:
        passed = False

    # 5. Max trades per day
    max_trades = int(cfg.get("max_trades_per_day", 3))
    ok_cnt = len(today_trades) < max_trades
    checks.append({
        "rule": f"จำนวนไม้ต่อวัน < {max_trades} ไม้",
        "ok": ok_cnt,
        "detail": f"วันนี้เทรดไปแล้ว {len(today_trades)} ไม้",
    })
    if not ok_cnt:
        passed = False

    # 6. Session liquidity check
    ok_sess = clock.get("session_code") != "DEAD"
    checks.append({
        "rule": "ไม่อยู่ในช่วง Rollover (04:00-05:00 น.)",
        "ok": ok_sess,
        "detail": clock.get("session", ""),
    })
    if not ok_sess:
        passed = False

    # 7. High-Impact Central Bank News Filter (30m)
    try:
        cal = get_economic_calendar()
        has_danger = bool(cal.get("has_danger_30m", False))
    except Exception:
        has_danger = False
    checks.append({
        "rule": "ไม่มีข่าวแดงธนาคารกลางใน 30 นาที (News Filter)",
        "ok": not has_danger,
        "detail": "⚠️ มีข่าว High Impact ใน 30 นาที! ระวังสเปรดถ่าง" if has_danger else "ปลอดภัยจากข่าวแดงระยะประชิด",
    })
    if has_danger:
        passed = False

    # 8. Currency Exposure Guard
    try:
        exp = get_fx_currency_exposure()
        exp_warns = exp.get("warnings") or []
    except Exception:
        exp_warns = []
    checks.append({
        "rule": "ไม่ Over-Exposed ในสกุลเงินเดียวกัน (< 0.50 Lot)",
        "ok": len(exp_warns) == 0,
        "detail": exp_warns[0] if exp_warns else "การกระจายความเสี่ยงสกุลเงินสมดุลดี",
    })
    if exp_warns:
        passed = False

    verdict = "PASS" if passed else "BLOCK"
    doc = {
        "ok": True,
        "verdict": verdict,
        "symbol": plan.get("symbol"),
        "checks": checks,
        "checked_bkk": datetime.now(BKK_TZ).strftime("%Y-%m-%d %H:%M:%S"),
    }
    write_json(data_dir() / "risk.json", doc)
    return doc


def compute_journal_stats(entries: list[dict]) -> dict:
    if not entries:
        return {
            "total_trades": 0, "wins": 0, "losses": 0, "win_rate": 0.0,
            "avg_r": 0.0, "profit_factor": 0.0, "total_pnl": 0.0,
            "equity_curve": [0.0], "by_session": [], "by_setup": [],
        }
    wins = [e for e in entries if float(e.get("pnl", 0)) > 0]
    losses = [e for e in entries if float(e.get("pnl", 0)) < 0]
    gross_win = sum(float(e.get("pnl", 0)) for e in wins)
    gross_loss = abs(sum(float(e.get("pnl", 0)) for e in losses))
    pf = round(gross_win / gross_loss, 2) if gross_loss > 0 else (99.9 if gross_win > 0 else 0.0)
    avg_r = round(sum(float(e.get("r_multiple", 0)) for e in entries) / len(entries), 2)
    total_pnl = round(sum(float(e.get("pnl", 0)) for e in entries), 2)
    eq = [0.0]
    cur = 0.0
    sess_map = {}
    setup_map = {}
    for e in entries:
        pnl = float(e.get("pnl", 0))
        cur += pnl
        eq.append(round(cur, 2))
        sk = str(e.get("session") or "Other")
        st = str(e.get("setup") or "Other")
        for mp, k in ((sess_map, sk), (setup_map, st)):
            if k not in mp:
                mp[k] = {"name": k, "trades": 0, "wins": 0, "pnl": 0.0}
            mp[k]["trades"] += 1
            if pnl > 0:
                mp[k]["wins"] += 1
            mp[k]["pnl"] = round(mp[k]["pnl"] + pnl, 2)

    def _finalize(mp):
        out = []
        for v in mp.values():
            v["win_rate"] = round((v["wins"] / v["trades"]) * 100, 1) if v["trades"] else 0.0
            out.append(v)
        out.sort(key=lambda x: x["pnl"], reverse=True)
        return out

    return {
        "total_trades": len(entries),
        "wins": len(wins),
        "losses": len(losses),
        "win_rate": round((len(wins) / len(entries)) * 100, 1),
        "avg_r": avg_r,
        "profit_factor": pf,
        "total_pnl": total_pnl,
        "equity_curve": eq,
        "by_session": _finalize(sess_map),
        "by_setup": _finalize(setup_map),
    }


def run_scorecard(symbol: str = "EURUSD=X", interval: str = "5m") -> dict:
    macro = get_macro_overview()
    news = get_gold_news(include_summary=True, auto_translate=True)
    entry = check_entry_signal(symbol, setup="asia_breakout", interval=interval)
    cal = get_economic_calendar()
    intel = get_gold_intelligence(symbol)
    signal = get_action_signal(symbol, interval=interval)
    chart = get_chart_data(symbol, interval=interval)

    plan = read_json_safe(data_dir() / "plan.json")
    if isinstance(plan, dict) and plan.get("symbol") == symbol:
        tm = run_gold_timemachine({"symbol": symbol, "interval": interval})
    else:
        tm = run_gold_timemachine({"symbol": symbol, "interval": interval, "side": signal.get("rec_side", "buy")})

    score = 50
    checklist = []

    clock = macro.get("clock") or {}
    sess_ok = clock.get("session_code") != "DEAD"
    if sess_ok:
        score += 5
        checklist.append({"label": "เวลาตลาดเอื้ออำนวย", "ok": True})
    else:
        score -= 20
        checklist.append({"label": "ช่วง Rollover พักตลาด (ควรเลี่ยง)", "ok": False})

    danger_30m = cal.get("has_danger_30m", False)
    if not danger_30m:
        score += 5
        checklist.append({"label": "ไม่มีข่าวแรงใน 30 นาที", "ok": True})
    else:
        score -= 15
        checklist.append({"label": "มีข่าว USD แรงใน 30 นาที!", "ok": False})

    if macro.get("macro_tone") == "ok":
        score += 12
        checklist.append({"label": "Macro (DXY/US10Y) สนับสนุนทิศทาง", "ok": True})
    elif macro.get("macro_tone") == "err":
        score -= 10
        checklist.append({"label": "Macro (DXY/US10Y) สวนทาง/กดดัน", "ok": False})

    ind = chart.get("indicators") or {}
    tech_score = int(ind.get("score") or 0)
    score += max(-15, min(15, tech_score * 4))
    checklist.append({"label": f"เทคนิค: {ind.get('overall', '-')}", "ok": tech_score > 0})

    news_sum = news.get("summary") or {}
    if news_sum.get("tone") == "ok":
        score += 8
    elif news_sum.get("tone") == "err":
        score -= 8

    if entry.get("status") == "TRIGGERED":
        score += 12
        checklist.append({"label": "Entry Breakout ยืนยันแล้ว", "ok": True})
    else:
        checklist.append({"label": "Entry ยังรอทะลุกรอบ", "ok": False})

    if tm.get("ok") and float(tm.get("avg_r", 0)) > 0.10:
        score += 8
        checklist.append({"label": f"Time Machine บวก ({tm.get('avg_r')}R)", "ok": True})
    elif tm.get("ok") and float(tm.get("avg_r", 0)) < 0:
        score -= 8
        checklist.append({"label": f"Time Machine ลบ ({tm.get('avg_r')}R)", "ok": False})

    score = max(0, min(100, score))
    if score >= 75:
        verdict = "พร้อมเทรดสูง (High Conviction)"
        tone = "ok"
    elif score >= 55:
        verdict = "พอเทรดได้ / รอจังหวะคมๆ (Moderate)"
        tone = "warn"
    else:
        verdict = "ยังไม่ชัด / ควรทับมือรอ (Wait)"
        tone = "err"

    # Nearest Resistance & Support from key_levels
    lvls = intel.get("key_levels") or []
    nearest_res = next((l for l in lvls if l.get("diff", 0) > 0), None)
    nearest_sup = next((l for l in lvls if l.get("diff", 0) < 0), None)

    return {
        "ok": True,
        "symbol": symbol,
        "interval": interval,
        "score": score,
        "verdict": verdict,
        "tone": tone,
        "checklist": checklist,
        "signal": signal,
        "macro": macro,
        "calendar": {"has_danger_30m": danger_30m, "next_event": (cal.get("events") or [None])[0]},
        "indicators": ind,
        "intel": {
            "gold_silver_ratio": (intel.get("ratios") or {}).get("gold_silver_ratio"),
            "gs_note": (intel.get("ratios") or {}).get("gs_note"),
            "nearest_res": nearest_res,
            "nearest_sup": nearest_sup,
            "etf_flows": intel.get("etf_flows") or [],
        },
        "news_summary": news_sum,
        "entry": entry,
        "timemachine": tm,
        "checked_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }




PROP_FIRM_PRESETS = {
    "ftmo": {"name": "FTMO 2-Step", "account_size": 10000.0, "profit_target_pct": 10.0, "max_daily_dd_pct": 5.0, "max_overall_dd_pct": 10.0, "min_days": 4},
    "fundingpips": {"name": "FundingPips 2-Step", "account_size": 10000.0, "profit_target_pct": 8.0, "max_daily_dd_pct": 5.0, "max_overall_dd_pct": 10.0, "min_days": 3},
    "the5ers": {"name": "The5ers High Stakes", "account_size": 10000.0, "profit_target_pct": 8.0, "max_daily_dd_pct": 5.0, "max_overall_dd_pct": 10.0, "min_days": 3},
}



def get_market_regime(symbol: str = "EURUSD=X", interval: str = "1h") -> dict:
    dec = fx_decimals(symbol)
    iv_map = {"5m": ("5m", "5d"), "15m": ("15m", "1mo"), "1h": ("1h", "3mo"), "4h": ("1h", "3mo"), "1d": ("1d", "1y")}
    fetch_iv, rng = iv_map.get(interval, ("1h", "3mo"))
    res = fetch_yahoo_chart(symbol, interval=fetch_iv, range_str=rng)
    if not res:
        return {"ok": False, "error": f"ไม่สามารถดึงข้อมูล Regime ของ {symbol} ได้"}
    bars = parse_bars(res, decimals=dec)
    if interval == "4h":
        bars = _resample_4h(bars)
    if len(bars) < 35:
        return {"ok": False, "error": "ข้อมูลไม่เพียงพอสำหรับคำนวณ Market Regime"}

    closes = np.array([b["close"] for b in bars], dtype=np.float64)
    highs = np.array([b["high"] for b in bars], dtype=np.float64)
    lows = np.array([b["low"] for b in bars], dtype=np.float64)

    tr = np.maximum(highs[1:] - lows[1:], np.maximum(np.abs(highs[1:] - closes[:-1]), np.abs(lows[1:] - closes[:-1])))
    atr14_s = _ema_series(tr, 14)
    atr50_s = _ema_series(tr, 50)
    atr14 = float(atr14_s[-1]) if np.isfinite(atr14_s[-1]) else 0.0
    atr50 = float(atr50_s[-1]) if np.isfinite(atr50_s[-1]) else max(1e-9, atr14)
    vol_ratio = round(atr14 / max(1e-9, atr50), 2)

    up_move = highs[1:] - highs[:-1]
    dn_move = lows[:-1] - lows[1:]
    pdm = np.where((up_move > dn_move) & (up_move > 0), up_move, 0.0)
    ndm = np.where((dn_move > up_move) & (dn_move > 0), dn_move, 0.0)
    pdi = 100.0 * _ema_series(pdm, 14) / np.maximum(atr14_s, 1e-9)
    ndi = 100.0 * _ema_series(ndm, 14) / np.maximum(atr14_s, 1e-9)
    dx = 100.0 * np.abs(pdi - ndi) / np.maximum(pdi + ndi, 1e-9)
    adx_s = _ema_series(dx, 14)
    adx = round(float(adx_s[-1]) if np.isfinite(adx_s[-1]) else 20.0, 1)

    win20 = closes[-20:]
    bb_mid = float(np.mean(win20))
    bb_std = float(np.std(win20))
    bb_width_pct = round(((4.0 * bb_std) / max(1e-9, bb_mid)) * 100.0, 2)

    if vol_ratio >= 1.55:
        regime = "SHOCK"
        regime_th = "⚡ ผันผวนสูงผิดปกติ (High-Volatility Shock)"
        strategy = "ลดขนาด Lot เหลือ 0.5x และขยาย Stop Loss ตาม ATR — หลีกเลี่ยงการไล่ราคา"
        lot_mult = 0.5
        tone = "err"
    elif adx >= 25.0:
        regime = "TRENDING"
        regime_th = "🔥 ตลาดมีเทรนด์ชัด (Trending Regime)"
        strategy = "เหมาะกับกลยุทธ์ Follow Trend / London Open Breakout / EMA Pullback (ใช้ Lot ปกติ 1.0x)"
        lot_mult = 1.0
        tone = "ok"
    elif adx < 20.0:
        regime = "RANGING"
        regime_th = "🌊 ตลาดแกว่งในกรอบ (Sideways / Ranging)"
        strategy = "เหมาะกับ Mean Reversion (ซื้อแนวรับ-ขายแนวต้าน / VWAP+RSI) — ระวังโดนหลอก Breakout"
        lot_mult = 0.75
        tone = "warn"
    else:
        regime = "TRANSITION"
        regime_th = "⚖️ กำลังเปลี่ยนผ่าน (Transition)"
        strategy = "เทรนด์เริ่มก่อตัว รอแท่งเทียนปิดทะลุแนวสำคัญพร้อมวอลุ่มยืนยัน"
        lot_mult = 1.0
        tone = "warn"

    return {
        "ok": True,
        "symbol": symbol,
        "interval": interval,
        "regime": regime,
        "regime_th": regime_th,
        "strategy": strategy,
        "lot_multiplier": lot_mult,
        "tone": tone,
        "adx": adx,
        "vol_ratio": vol_ratio,
        "bb_width_pct": bb_width_pct,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def get_cot_report() -> dict:
    cache_path = GOLD_DIR / "cot_cache.json"
    cached = read_json_safe(cache_path)
    now_ts = time.time()
    if isinstance(cached, dict) and now_ts - float(cached.get("ts") or 0) < 21600 and cached.get("rows"):
        return {**cached, "cached": True}

    cftc_map = {
        "099741": ("EUR", "Euro FX (CME)"),
        "096742": ("GBP", "British Pound (CME)"),
        "097741": ("JPY", "Japanese Yen (CME)"),
        "232741": ("AUD", "Australian Dollar (CME)"),
        "112741": ("NZD", "New Zealand Dollar (CME)"),
        "090741": ("CAD", "Canadian Dollar (CME)"),
        "092741": ("CHF", "Swiss Franc (CME)"),
        "098662": ("USD", "U.S. Dollar Index (ICE)"),
    }
    rows = []
    source = "CFTC Commitments of Traders (Live)"
    try:
        codes = ",".join(f"'{k}'" for k in cftc_map.keys())
        url = (
            "https://publicreporting.cftc.gov/resource/6dca-aqww.json"
            f"?$where=cftc_contract_market_code%20in({urllib.parse.quote(codes)})"
            "&$order=report_date_as_yyyy_mm_dd%20DESC&$limit=32"
        )
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        seen_ccy = set()
        for item in data:
            code = str(item.get("cftc_contract_market_code") or "")
            if code not in cftc_map:
                continue
            ccy, cname = cftc_map[code]
            if ccy in seen_ccy:
                continue
            seen_ccy.add(ccy)
            nc_long = int(float(item.get("noncomm_positions_long_all") or 0))
            nc_short = int(float(item.get("noncomm_positions_short_all") or 0))
            oi = max(1, int(float(item.get("open_interest_all") or 1)))
            net = nc_long - nc_short
            net_pct = round((net / oi) * 100.0, 1)
            rdate = str(item.get("report_date_as_yyyy_mm_dd") or "")[:10]
            rows.append({
                "currency": ccy,
                "contract": cname,
                "long": nc_long,
                "short": nc_short,
                "net": net,
                "net_oi_pct": net_pct,
                "report_date": rdate,
                "bias": "🟢 กองทุน Net LONG" if net > 0 else "🔴 กองทุน Net SHORT",
                "tone": "ok" if net > 0 else "err",
            })
    except Exception:
        rows = []

    if not rows:
        if isinstance(cached, dict) and cached.get("rows"):
            return {**cached, "cached": True}
        source = "CFTC Snapshot (Fallback)"
        fallback_rows = [
            ("USD", "U.S. Dollar Index (ICE)", 34200, 18900, 82000),
            ("EUR", "Euro FX (CME)", 168400, 194200, 645000),
            ("GBP", "British Pound (CME)", 84500, 61200, 224000),
            ("JPY", "Japanese Yen (CME)", 62100, 108400, 265000),
            ("AUD", "Australian Dollar (CME)", 49200, 74800, 182000),
            ("NZD", "New Zealand Dollar (CME)", 16400, 31900, 68000),
            ("CAD", "Canadian Dollar (CME)", 32100, 114500, 215000),
            ("CHF", "Swiss Franc (CME)", 11200, 39800, 79000),
        ]
        for ccy, cname, lg, sh, oi in fallback_rows:
            net = lg - sh
            rows.append({
                "currency": ccy,
                "contract": cname,
                "long": lg,
                "short": sh,
                "net": net,
                "net_oi_pct": round((net / oi) * 100.0, 1),
                "report_date": "ล่าสุด",
                "bias": "🟢 กองทุน Net LONG" if net > 0 else "🔴 กองทุน Net SHORT",
                "tone": "ok" if net > 0 else "err",
            })

    rows.sort(key=lambda x: x["net_oi_pct"], reverse=True)
    out = {
        "ok": True,
        "source": source,
        "rows": rows,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
        "ts": now_ts,
    }
    write_json(cache_path, out)
    return out


def get_streak_guard() -> dict:
    journal = read_json_safe(data_dir() / "journal.json")
    if not isinstance(journal, list):
        journal = []
    # Also include demo closed history if journal is empty
    trades = list(journal)
    source = "Trade Journal"
    if not trades:
        demo = _load_demo_portfolio()
        hist = demo.get("history") or []
        if hist:
            trades = [{"pnl": h.get("pnl", 0), "r_multiple": 1.0 if float(h.get("pnl") or 0) > 0 else -1.0} for h in hist]
            source = "Demo History"

    loss_streak = 0
    for t in reversed(trades):
        val = float(t.get("r_multiple") if t.get("r_multiple") not in (None, "") else (t.get("pnl") or 0))
        if val <= 0:
            loss_streak += 1
        else:
            break

    win_streak = 0
    for t in reversed(trades):
        val = float(t.get("r_multiple") if t.get("r_multiple") not in (None, "") else (t.get("pnl") or 0))
        if val > 0:
            win_streak += 1
        else:
            break

    if loss_streak >= 3:
        mult = 0.5
        status_th = f"🛡️ Losing-Streak Guard ทำงาน! (แพ้ติดกัน {loss_streak} ไม้ → ลด Lot เหลือ 50%)"
        tone = "err"
    elif loss_streak == 2:
        mult = 0.75
        status_th = "🟡 โหมดระมัดระวัง (แพ้ติดกัน 2 ไม้ → ลด Lot เหลือ 75%)"
        tone = "warn"
    else:
        mult = 1.0
        status_th = f"🟢 ปกติ (ใช้ Risk 100% ของแผน • Win Streak {win_streak})"
        tone = "ok"

    return {
        "ok": True,
        "source": source,
        "total_trades": len(trades),
        "loss_streak": loss_streak,
        "win_streak": win_streak,
        "risk_multiplier": mult,
        "status_th": status_th,
        "tone": tone,
    }


def get_prop_firm_status() -> dict:
    cfg = read_json_safe(data_dir() / "propfirm.json")
    if not isinstance(cfg, dict):
        cfg = {
            "preset": "ftmo",
            "account_size": 10000.0,
            "profit_target_pct": 10.0,
            "max_daily_dd_pct": 5.0,
            "max_overall_dd_pct": 10.0,
            "min_days": 4,
            "data_source": "demo",
        }
        write_json(data_dir() / "propfirm.json", cfg)

    acct_sz = max(100.0, float(cfg.get("account_size") or 10000.0))
    tgt_pct = max(1.0, float(cfg.get("profit_target_pct") or 10.0))
    daily_dd_pct = max(0.5, float(cfg.get("max_daily_dd_pct") or 5.0))
    overall_dd_pct = max(1.0, float(cfg.get("max_overall_dd_pct") or 10.0))
    min_days = max(1, int(cfg.get("min_days") or 4))
    source = str(cfg.get("data_source") or "demo")

    today_bkk = datetime.now(BKK_TZ).strftime("%Y-%m-%d")
    today_dd_prefix = datetime.now(BKK_TZ).strftime("%d/%m")

    if source == "journal":
        journal = read_json_safe(data_dir() / "journal.json")
        if not isinstance(journal, list):
            journal = []
        total_pnl = sum(float(t.get("pnl_usd") or t.get("pnl") or 0.0) for t in journal)
        today_pnl = sum(float(t.get("pnl_usd") or t.get("pnl") or 0.0) for t in journal if t.get("date") == today_bkk)
        days_traded = len({t.get("date") for t in journal if t.get("date")})
        cur_equity = acct_sz + total_pnl
    else:
        demo = get_demo_portfolio()
        start_usd = float(demo.get("start_usd") or 10000.0)
        raw_pnl = float(demo.get("equity_usd") or start_usd) - start_usd
        cur_equity = acct_sz + raw_pnl
        total_pnl = raw_pnl
        hist = demo.get("history") or []
        unreal = float(demo.get("unrealized_usd") or 0.0)
        today_closed = sum(float(h.get("pnl") or 0.0) for h in hist if str(h.get("closed_bkk") or "").startswith(today_dd_prefix))
        today_pnl = today_closed + unreal
        days_set = {str(h.get("closed_bkk") or "")[:5] for h in hist if h.get("closed_bkk")}
        if demo.get("positions"):
            days_set.add(today_dd_prefix)
        days_traded = len(days_set)

    target_usd = acct_sz * (tgt_pct / 100.0)
    daily_limit_usd = acct_sz * (daily_dd_pct / 100.0)
    overall_limit_usd = acct_sz * (overall_dd_pct / 100.0)

    daily_loss_used = max(0.0, -today_pnl)
    overall_loss_used = max(0.0, acct_sz - cur_equity)
    daily_rem_usd = max(0.0, daily_limit_usd - daily_loss_used)
    overall_rem_usd = max(0.0, overall_limit_usd - overall_loss_used)

    progress_pct = round(max(0.0, min(100.0, (total_pnl / target_usd) * 100.0)), 1) if target_usd > 0 else 0.0

    if overall_loss_used >= overall_limit_usd:
        status = "BREACHED_OVERALL"
        status_th = "🔴 สอบไม่ผ่าน (เกิน Max Overall Drawdown)"
        status_tone = "err"
    elif daily_loss_used >= daily_limit_usd:
        status = "BREACHED_DAILY"
        status_th = "🔴 เกิน Daily Drawdown วันนี้"
        status_tone = "err"
    elif total_pnl >= target_usd and days_traded >= min_days:
        status = "PASSED"
        status_th = "🏆 ผ่านเกณฑ์ Challenge แล้ว!"
        status_tone = "ok"
    elif daily_loss_used >= daily_limit_usd * 0.7:
        status = "WARNING"
        status_th = "🟡 ระวังใกล้ชน Daily Loss Limit"
        status_tone = "warn"
    else:
        status = "ACTIVE"
        status_th = "🟢 กำลังเทรดอยู่ในเกณฑ์ปลอดภัย"
        status_tone = "ok"

    return {
        "ok": True,
        "config": cfg,
        "presets": PROP_FIRM_PRESETS,
        "equity": round(cur_equity, 2),
        "total_pnl": round(total_pnl, 2),
        "total_pnl_pct": round((total_pnl / acct_sz) * 100.0, 2),
        "today_pnl": round(today_pnl, 2),
        "target_usd": round(target_usd, 2),
        "progress_pct": progress_pct,
        "daily_limit_usd": round(daily_limit_usd, 2),
        "daily_loss_used": round(daily_loss_used, 2),
        "daily_rem_usd": round(daily_rem_usd, 2),
        "overall_limit_usd": round(overall_limit_usd, 2),
        "overall_loss_used": round(overall_loss_used, 2),
        "overall_rem_usd": round(overall_rem_usd, 2),
        "days_traded": days_traded,
        "min_days": min_days,
        "status": status,
        "status_th": status_th,
        "status_tone": status_tone,
    }


def save_prop_firm_config(body: dict) -> dict:
    preset = str(body.get("preset") or "custom").strip().lower()
    p_def = PROP_FIRM_PRESETS.get(preset, {})
    cfg = {
        "preset": preset,
        "account_size": float(body.get("account_size") or p_def.get("account_size", 10000.0)),
        "profit_target_pct": float(body.get("profit_target_pct") or p_def.get("profit_target_pct", 10.0)),
        "max_daily_dd_pct": float(body.get("max_daily_dd_pct") or p_def.get("max_daily_dd_pct", 5.0)),
        "max_overall_dd_pct": float(body.get("max_overall_dd_pct") or p_def.get("max_overall_dd_pct", 10.0)),
        "min_days": int(body.get("min_days") or p_def.get("min_days", 4)),
        "data_source": str(body.get("data_source") or "demo"),
    }
    write_json(data_dir() / "propfirm.json", cfg)
    return get_prop_firm_status()


def get_central_bank_rates() -> dict:
    banks = [
        {"ccy": "USD", "bank": "Federal Reserve (Fed)", "rate": 4.25, "stance": "Neutral / Data-Dependent", "tone": "warn", "note": "จับตาเงินเฟ้อ Core PCE และตัวเลขจ้างงาน NFP"},
        {"ccy": "GBP", "bank": "Bank of England (BOE)", "rate": 4.50, "stance": "Gradual Cut / Sticky CPI", "tone": "ok", "note": "ดอกเบี้ยยังสูง หนุน GBP ในฝั่ง Carry"},
        {"ccy": "AUD", "bank": "Reserve Bank of Australia (RBA)", "rate": 4.10, "stance": "Cautious / Hawkish Tilt", "tone": "ok", "note": "อ่อนไหวต่อเศรษฐกิจจีนและราคาสินค้าโภคภัณฑ์"},
        {"ccy": "NZD", "bank": "Reserve Bank of New Zealand (RBNZ)", "rate": 3.75, "stance": "Easing Cycle", "tone": "warn", "note": "ทยอยลดดอกเบี้ยตามเงินเฟ้อที่ชะลอลง"},
        {"ccy": "CAD", "bank": "Bank of Canada (BOC)", "rate": 3.00, "stance": "Dovish / Growth Support", "tone": "warn", "note": "ดอกเบี้ยต่ำกว่า USD และอิงราคาน้ำมันดิบ"},
        {"ccy": "EUR", "bank": "European Central Bank (ECB)", "rate": 2.75, "stance": "Dovish / Cut Bias", "tone": "err", "note": "เน้นกระตุ้นเศรษฐกิจยูโรโซนที่โตช้า"},
        {"ccy": "JPY", "bank": "Bank of Japan (BOJ)", "rate": 0.50, "stance": "Hawkish Normalization", "tone": "ok", "note": "ดอกเบี้ยต่ำสุดในกลุ่ม G8 แต่มีโอกาสขึ้นดอกเบี้ยเพิ่ม"},
        {"ccy": "CHF", "bank": "Swiss National Bank (SNB)", "rate": 0.50, "stance": "Low Rate / Safe-Haven", "tone": "err", "note": "ดอกเบี้ยต่ำมาก มักแข็งค่าเฉพาะช่วง Risk-Off"},
    ]
    rate_map = {b["ccy"]: b["rate"] for b in banks}
    carry_pairs = []
    for base, quote in [("USD", "JPY"), ("GBP", "JPY"), ("AUD", "JPY"), ("EUR", "JPY"), ("GBP", "CHF"), ("USD", "CHF"), ("EUR", "USD"), ("GBP", "USD")]:
        diff = round(rate_map[base] - rate_map[quote], 2)
        favored = "BUY (Long ได้ Swap+)" if diff > 0.25 else ("SELL (Short ได้ Swap+)" if diff < -0.25 else "เป็นกลาง (Swap ใกล้เคียง)")
        tone = "ok" if diff > 0.25 else ("err" if diff < -0.25 else "warn")
        carry_pairs.append({
            "pair": f"{base}/{quote}",
            "base_rate": rate_map[base],
            "quote_rate": rate_map[quote],
            "diff": diff,
            "favored": favored,
            "tone": tone,
        })
    return {
        "ok": True,
        "banks": banks,
        "carry_pairs": carry_pairs,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def get_fx_currency_exposure() -> dict:
    p = _load_demo_portfolio()
    positions = p.get("positions") or []
    exp = {c: 0.0 for c in ("USD", "EUR", "GBP", "JPY", "AUD", "NZD", "CAD", "CHF", "THB")}
    total_lots = 0.0
    pos_details = []

    for pos in positions:
        sym = clean_symbol(pos.get("symbol") or pos.get("instrument_type") or "EURUSD=X").replace("=X", "")
        if len(sym) < 6:
            continue
        base, quote = sym[:3], sym[3:6]
        lot = float(pos.get("qty") or 0.0)
        side = str(pos.get("side") or "BUY").upper()
        sgn = 1.0 if side == "BUY" else -1.0
        total_lots += lot
        if base in exp:
            exp[base] = round(exp[base] + lot * sgn, 2)
        if quote in exp:
            exp[quote] = round(exp[quote] - lot * sgn, 2)
        pos_details.append({"pair": f"{base}/{quote}", "side": side, "lot": lot})

    rows = []
    warnings = []
    for ccy, net in exp.items():
        if abs(net) < 0.001:
            continue
        direction = "Net LONG (ซื้อสุทธิ)" if net > 0 else "Net SHORT (ขายสุทธิ)"
        over = abs(net) >= 0.50
        if over:
            warnings.append(f"⚠️ ความเสี่ยงกระจุกตัวใน {ccy}: {net:+.2f} Lot (เกินเกณฑ์แนะนำ 0.50 Lot)")
        rows.append({
            "currency": ccy,
            "net_lot": round(net, 2),
            "abs_lot": round(abs(net), 2),
            "direction": direction,
            "tone": "err" if over else ("ok" if net > 0 else "warn"),
        })
    rows.sort(key=lambda x: x["abs_lot"], reverse=True)

    return {
        "ok": True,
        "total_open_positions": len(positions),
        "total_lots": round(total_lots, 2),
        "rows": rows,
        "warnings": warnings,
        "status_text": warnings[0] if warnings else ("✅ การกระจายความเสี่ยงสกุลเงินสมดุลดี" if rows else "ยังไม่มีออเดอร์เปิดอยู่ในพอร์ตเดโม่"),
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def build_killzone_briefing_text(slot: str = "Killzone Alert") -> str:
    cfg = read_json_safe(data_dir() / "config.json") or {}
    raw_pairs = str(cfg.get("killzone_pairs") or "EURUSD=X,GBPUSD=X,USDJPY=X")
    pairs = [clean_symbol(x) for x in raw_pairs.split(",") if x.strip()][:4]
    lines = [
        f"⚡ SLOTH Forex {slot}",
        f"⏰ {datetime.now(BKK_TZ).strftime('%d/%m/%Y %H:%M น.')}",
    ]
    for s in pairs:
        ch = get_chart_data(s, "5m")
        if not ch.get("ok"):
            continue
        dec = int(ch.get("decimals") or 5)
        px = ch.get("latest_price")
        asia = (ch.get("sessions") or {}).get("asia") or {}
        hi, lo = asia.get("high"), asia.get("low")
        bias = "ในกรอบ Asia"
        if hi and px and px > hi:
            bias = "🟢 ทะลุ Asia High"
        elif lo and px and px < lo:
            bias = "🔴 หลุด Asia Low"
        lines.append(f"• {s.replace('=X','')}: {px:.{dec}f} | Asia {lo or '-'}–{hi or '-'} ({bias})")
    return "\n".join(lines)


def send_killzone_now(slot: str = "Killzone Alert") -> dict:
    txt = build_killzone_briefing_text(slot)
    res = send_external_notifications(txt)
    return {"ok": True, "message": txt, "results": res}


def get_prop_firm_route_hook():
    pass



SCANNER_10_PAIRS = [
    ("EURUSD=X", "🇪🇺 EUR/USD"),
    ("GBPUSD=X", "🇬🇧 GBP/USD"),
    ("USDJPY=X", "🇯🇵 USD/JPY"),
    ("AUDUSD=X", "🇦🇺 AUD/USD"),
    ("NZDUSD=X", "🇳🇿 NZD/USD"),
    ("USDCHF=X", "🇨🇭 USD/CHF"),
    ("USDCAD=X", "🇨🇦 USD/CAD"),
    ("EURJPY=X", "🇪🇺🇯🇵 EUR/JPY"),
    ("GBPJPY=X", "🇬🇧🇯🇵 GBP/JPY"),
    ("EURGBP=X", "🇪🇺🇬🇧 EUR/GBP"),
]


def get_fx_10pair_scanner(interval: str = "15m") -> dict:
    iv_map = {"5m": ("5m", "5d"), "15m": ("15m", "5d"), "1h": ("1h", "1mo"), "4h": ("1h", "3mo"), "1d": ("1d", "1y")}
    iv = interval if interval in iv_map else "15m"
    fetch_iv, rng = iv_map[iv]

    cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
    base_max_loss = float(cfg.get("max_loss_per_trade_usd", 50))
    sg = get_streak_guard()
    max_loss = round(base_max_loss * float(sg.get("risk_multiplier") or 1.0), 2)
    macro = get_macro_overview()
    usdjpy_px = float(((macro.get("quotes") or {}).get("USDJPY=X") or {}).get("price") or 155.0)
    raw_macro = 1 if macro.get("macro_tone") == "ok" else (-1 if macro.get("macro_tone") == "err" else 0)

    def _scan_one(sym: str, label: str) -> dict:
        dec = fx_decimals(sym)
        pip = fx_pip_size(sym)
        res = fetch_yahoo_chart(sym, interval=fetch_iv, range_str=rng)
        if not res:
            return {"symbol": sym, "label": label, "ok": False, "action": "WAIT", "score": 0}
        bars = parse_bars(res, decimals=dec)
        if iv == "4h":
            bars = _resample_4h(bars)
        if len(bars) < 25:
            return {"symbol": sym, "label": label, "ok": False, "action": "WAIT", "score": 0}

        px = float(bars[-1]["close"])
        prev_px = float(bars[-2]["close"]) if len(bars) >= 2 else px
        chg_pct = round(((px - prev_px) / max(1e-9, prev_px)) * 100.0, 2)
        atr = float(compute_atr(bars, 14, decimals=dec) or (pip * 12))
        _, ind = compute_gold_indicators(bars, symbol=sym)
        sessions = extract_session_ranges(bars, decimals=dec)
        asia = sessions.get("asia") or {}
        tech_score = int(ind.get("score") or 0)

        s_clean = sym.replace("=X", "")
        usd_base = s_clean.startswith("USD")
        usd_quote = s_clean.endswith("USD")
        m_adj = (-raw_macro if usd_base else (raw_macro if usd_quote else 0))
        total_score = tech_score + m_adj

        reasons = [ind.get("overall", "-")]
        if asia.get("high") and px > float(asia["high"]):
            total_score += 1
            reasons.append("ทะลุ Asia High")
        elif asia.get("low") and px < float(asia["low"]):
            total_score -= 1
            reasons.append("หลุด Asia Low")

        if total_score >= 2:
            action = "BUY"
            action_th = "🟢 BUY (ซื้อ)"
            tone = "ok"
            side = "buy"
        elif total_score <= -2:
            action = "SELL"
            action_th = "🔴 SELL (ขาย)"
            tone = "err"
            side = "sell"
        else:
            action = "WAIT"
            action_th = "🟡 WAIT (รอ)"
            tone = "warn"
            side = "buy" if total_score >= 0 else "sell"

        risk_dist = round(max(pip * 5, atr * 1.5), dec)
        entry_px = round(px, dec)
        if side == "buy":
            sl_px = round(entry_px - risk_dist, dec)
            tp1_px = round(entry_px + risk_dist * 1.5, dec)
            tp2_px = round(entry_px + risk_dist * 2.0, dec)
            tp3_px = round(entry_px + risk_dist * 3.0, dec)
        else:
            sl_px = round(entry_px + risk_dist, dec)
            tp1_px = round(entry_px - risk_dist * 1.5, dec)
            tp2_px = round(entry_px - risk_dist * 2.0, dec)
            tp3_px = round(entry_px - risk_dist * 3.0, dec)

        sl_pips = max(1.0, round(risk_dist / pip, 1))
        tp1_pips = round(sl_pips * 1.5, 1)
        tp2_pips = round(sl_pips * 2.0, 1)
        tp3_pips = round(sl_pips * 3.0, 1)
        pip_val_std = fx_pip_value_per_std_lot(sym, entry_px, usdjpy_px)
        lot = max(0.01, math.floor((max_loss / max(0.01, sl_pips * pip_val_std)) * 100.0) / 100.0)
        conf = min(95, max(40, 50 + abs(total_score) * 8))

        return {
            "ok": True,
            "symbol": sym,
            "label": label,
            "decimals": dec,
            "price": entry_px,
            "chg_pct": chg_pct,
            "action": action,
            "action_th": action_th,
            "tone": tone,
            "side": side,
            "score": total_score,
            "confidence": conf,
            "entry": entry_px,
            "stop": sl_px,
            "target": tp2_px,
            "tp1": tp1_px,
            "tp2": tp2_px,
            "tp3": tp3_px,
            "sl_pips": sl_pips,
            "tp_pips": tp2_pips,
            "tp1_pips": tp1_pips,
            "tp2_pips": tp2_pips,
            "tp3_pips": tp3_pips,
            "rr": 2.0,
            "lot_size": round(lot, 2),
            "reason": " • ".join(reasons),
        }

    rows = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        futs = [ex.submit(_scan_one, sym, lbl) for sym, lbl in SCANNER_10_PAIRS]
        for fut in concurrent.futures.as_completed(futs):
            try:
                rows.append(fut.result())
            except Exception:
                pass

    rows.sort(key=lambda r: (0 if r.get("action") in ("BUY", "SELL") else 1, -abs(int(r.get("score") or 0))))
    buys = [r for r in rows if r.get("action") == "BUY"]
    sells = [r for r in rows if r.get("action") == "SELL"]
    waits = [r for r in rows if r.get("action") == "WAIT"]
    best = rows[0] if rows else None

    return {
        "ok": True,
        "interval": iv,
        "rows": rows,
        "buys": buys,
        "sells": sells,
        "buy_count": len(buys),
        "sell_count": len(sells),
        "wait_count": len(waits),
        "best": best,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def get_fx_currency_strength() -> dict:
    pairs = [
        ("EURUSD=X", "EUR", "USD"),
        ("GBPUSD=X", "GBP", "USD"),
        ("USDJPY=X", "USD", "JPY"),
        ("AUDUSD=X", "AUD", "USD"),
        ("NZDUSD=X", "NZD", "USD"),
        ("USDCAD=X", "USD", "CAD"),
        ("USDCHF=X", "USD", "CHF"),
    ]
    quotes = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(pairs)) as ex:
        futs = {ex.submit(fetch_quote_summary, s): s for s, _, _ in pairs}
        for fut in concurrent.futures.as_completed(futs):
            s = futs[fut]
            try:
                quotes[s] = fut.result() or {}
            except Exception:
                quotes[s] = {}

    scores = {c: [] for c in ("USD", "EUR", "GBP", "JPY", "AUD", "NZD", "CAD", "CHF")}
    for sym, base, quote in pairs:
        q = quotes.get(sym) or {}
        if not q.get("ok"):
            continue
        pct = float(q.get("change_pct") or 0.0)
        scores[base].append(pct)
        scores[quote].append(-pct)

    ranked = []
    for ccy, vals in scores.items():
        avg = sum(vals) / len(vals) if vals else 0.0
        # Map roughly -1.0%..+1.0% into 0..100 meter score
        meter = max(5, min(95, round(50 + avg * 40)))
        ranked.append({
            "currency": ccy,
            "avg_pct": round(avg, 3),
            "meter": meter,
            "tone": "ok" if avg >= 0.05 else ("err" if avg <= -0.05 else "warn"),
        })
    ranked.sort(key=lambda x: x["avg_pct"], reverse=True)

    best_pair = None
    if len(ranked) >= 2:
        strong = ranked[0]
        weak = ranked[-1]
        s_ccy, w_ccy = strong["currency"], weak["currency"]
        # Standard FX pair naming order
        order = ["EUR", "GBP", "AUD", "NZD", "USD", "CAD", "CHF", "JPY"]
        if order.index(s_ccy) < order.index(w_ccy):
            best_pair = {"pair": f"{s_ccy}{w_ccy}=X", "label": f"{s_ccy}/{w_ccy}", "side": "BUY", "reason": f"{s_ccy} แข็งสุด ({strong['avg_pct']:+}%) vs {w_ccy} อ่อนสุด ({weak['avg_pct']:+}%)"}
        else:
            best_pair = {"pair": f"{w_ccy}{s_ccy}=X", "label": f"{w_ccy}/{s_ccy}", "side": "SELL", "reason": f"{w_ccy} อ่อนสุด ({weak['avg_pct']:+}%) vs {s_ccy} แข็งสุด ({strong['avg_pct']:+}%)"}

    return {
        "ok": True,
        "ranked": ranked,
        "best_pair": best_pair,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


def get_gold_vault() -> dict:
    items = read_json_safe(data_dir() / "vault.json", [])
    if not isinstance(items, list):
        items = []
    thb = fetch_quote_summary("USDTHB=X")
    eur = fetch_quote_summary("EURUSD=X")
    gbp = fetch_quote_summary("GBPUSD=X")
    jpy = fetch_quote_summary("USDJPY=X")
    aud = fetch_quote_summary("AUDUSD=X")

    usd_thb = float(thb.get("price") or 34.5)
    eur_thb = round(usd_thb * float(eur.get("price") or 1.08), 2)
    gbp_thb = round(usd_thb * float(gbp.get("price") or 1.27), 2)
    jpy_thb = round(usd_thb / max(1.0, float(jpy.get("price") or 150.0)), 4)
    aud_thb = round(usd_thb * float(aud.get("price") or 0.65), 2)

    rate_map = {"USD": usd_thb, "EUR": eur_thb, "GBP": gbp_thb, "JPY": jpy_thb, "AUD": aud_thb}
    total_cost_thb = 0.0
    total_val_thb = 0.0
    enriched = []
    for it in items:
        utype = str(it.get("unit_type") or "USD").upper()
        if utype in ("THAI_965", "THAI_9999", "OUNCE", "GLD"):
            utype = "USD"
        qty = float(it.get("qty") or 0)
        avg = float(it.get("avg_cost") or 0)
        cur_unit_thb = rate_map.get(utype, usd_thb)
        cost_thb = qty * avg
        val_thb = round(qty * cur_unit_thb, 0)
        pnl_thb = round(val_thb - cost_thb, 0)
        pnl_pct = round((pnl_thb / cost_thb) * 100, 2) if cost_thb > 0 else 0.0
        total_cost_thb += cost_thb
        total_val_thb += val_thb
        enriched.append({
            **it,
            "unit_type": utype,
            "cur_unit_thb": cur_unit_thb,
            "val_thb": val_thb,
            "cost_thb": round(cost_thb, 0),
            "pnl_thb": pnl_thb,
            "pnl_pct": pnl_pct,
        })

    tot_pnl = round(total_val_thb - total_cost_thb, 0)
    tot_pct = round((tot_pnl / total_cost_thb) * 100, 2) if total_cost_thb > 0 else 0.0
    return {
        "ok": True,
        "rates": {
            "usd_thb": round(usd_thb, 2),
            "eur_thb": eur_thb,
            "gbp_thb": gbp_thb,
            "jpy_thb": jpy_thb,
            "aud_thb": aud_thb,
        },
        "items": enriched,
        "summary": {
            "total_cost_thb": int(round(total_cost_thb, 0)),
            "total_val_thb": int(round(total_val_thb, 0)),
            "total_pnl_thb": int(tot_pnl),
            "total_pnl_pct": tot_pct,
        },
    }


def simulate_gold_dca(monthly_thb: float = 5000.0, months: int = 24) -> dict:
    months = max(3, min(int(months), 60))
    monthly_thb = max(500.0, float(monthly_thb))
    res_thb = fetch_yahoo_chart("USDTHB=X", interval="1mo", range_str="5y")
    b_thb = parse_bars(res_thb, decimals=3) if res_thb else []
    if len(b_thb) < 4:
        return {"ok": False, "error": "ไม่สามารถดึงข้อมูลรายเดือนย้อนหลังของ USDTHB ได้"}

    slice_b = b_thb[-months:]
    tot_inv = 0.0
    tot_usd = 0.0
    curve = []
    for b in slice_b:
        ym = b["date_bkk"][:7]
        fx = max(10.0, float(b["close"]))
        tot_inv += monthly_thb
        tot_usd += monthly_thb / fx
        cur_val = tot_usd * fx
        curve.append({
            "ym": ym,
            "invested": round(tot_inv, 0),
            "value": round(cur_val, 0),
            "px_baht": round(fx, 2),
        })

    final_px = curve[-1]["px_baht"]
    final_val = round(tot_usd * final_px, 0)
    profit = round(final_val - tot_inv, 0)
    ret_pct = round((profit / tot_inv) * 100, 2) if tot_inv > 0 else 0.0
    return {
        "ok": True,
        "months_simulated": len(slice_b),
        "monthly_thb": monthly_thb,
        "total_invested_thb": int(tot_inv),
        "total_usd_saved": round(tot_usd, 2),
        "avg_cost_thb_per_usd": round(tot_inv / tot_usd, 2) if tot_usd > 0 else 0,
        "current_value_thb": int(final_val),
        "profit_thb": int(profit),
        "return_pct": ret_pct,
        "curve": curve,
    }


def search_gold_knowledge(query: str = "วิเคราะห์ Forex ค่าเงิน") -> dict:
    q = (query or "วิเคราะห์ Forex").strip()
    articles = fetch_rss_news(f"{q} Forex", hl="th", gl="TH", ceid="TH:th", limit=8)
    yt_url = "https://www.youtube.com/results?search_query=" + urllib.parse.quote(f"{q} Forex")
    gg_url = "https://www.google.com/search?q=" + urllib.parse.quote(f"{q} Forex")
    return {
        "ok": True,
        "query": q,
        "articles": articles,
        "youtube_search_url": yt_url,
        "google_search_url": gg_url,
    }


def run_ai_gold_analyst(question: str, symbol: str = "EURUSD=X", interval: str = "5m", history: list | None = None) -> dict:
    q = (question or "วิเคราะห์คู่เงินนี้ตอนนี้ควร Buy หรือ Sell?").strip()
    sig = get_action_signal(symbol, interval)
    macro = get_macro_overview()
    chart_cur = get_chart_data(symbol, interval)
    chart_1h = get_chart_data(symbol, "1h") if interval != "1h" else chart_cur
    chart_1d = get_chart_data(symbol, "1d") if interval != "1d" else chart_cur
    cal = get_economic_calendar()
    intel = get_gold_intelligence(symbol)
    news = get_gold_news(include_summary=True, auto_translate=False)
    cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
    journal = read_json_safe(data_dir() / "journal.json", []) or []
    j_stats = compute_journal_stats(journal if isinstance(journal, list) else [])
    tm = read_json_safe(data_dir() / "timemachine.json") or {}

    ind = chart_cur.get("indicators") or {}
    ind_1h = chart_1h.get("indicators") or {}
    ind_1d = chart_1d.get("indicators") or {}
    sug = sig.get("suggested") or {}
    quotes = macro.get("quotes") or {}
    th_gold = (macro.get("thai_gold") or {}).get("est_price_thb")
    lvls = intel.get("key_levels") or []
    nearest_res = next((l for l in lvls if l.get("diff", 0) > 0), None)
    nearest_sup = next((l for l in lvls if l.get("diff", 0) < 0), None)
    news_sum = news.get("summary") or {}

    context_summary = {
        "time_bkk": datetime.now(BKK_TZ).strftime("%Y-%m-%d %H:%M น."),
        "symbol": symbol,
        "interval": interval,
        "price": sig.get("price"),
        "usdjpy_rate": (macro.get("quotes") or {}).get("USDJPY=X", {}).get("price"),
        "session": (macro.get("clock") or {}).get("session"),
        "dxy": (quotes.get("DX-Y.NYB") or {}).get("price"),
        "us10y": (quotes.get("^TNX") or {}).get("price"),
        "macro_bias": macro.get("macro_bias"),
        "action_signal": sig.get("action_th"),
        "suggested_plan": sug,
        "multi_timeframe": {
            interval: ind.get("overall"),
            "1h": ind_1h.get("overall"),
            "1d": ind_1d.get("overall"),
        },
        "indicators": [{k: it[k] for k in ("name", "level", "status")} for it in (ind.get("items") or [])],
        "key_levels": {"nearest_res": nearest_res, "nearest_sup": nearest_sup, "gold_silver_ratio": (intel.get("ratios") or {}).get("gold_silver_ratio")},
        "news_sentiment": news_sum.get("sentiment"),
        "news_bullets": news_sum.get("bullets", [])[:4],
        "danger_news_30m": cal.get("has_danger_30m"),
        "next_event": (cal.get("events") or [None])[0],
        "timemachine": {"win_pct": tm.get("win_pct"), "avg_r": tm.get("avg_r")} if tm.get("ok") else None,
        "user_risk_profile": cfg.get("risk_profile", "balanced"),
        "user_budget_usd": cfg.get("budget_usd", 5000),
        "user_max_loss_usd": cfg.get("max_loss_per_trade_usd", 50),
        "journal_stats": {k: j_stats[k] for k in ("total_trades", "win_rate", "avg_r", "profit_factor", "total_pnl")},
    }

    gemini_key = str(cfg.get("gemini_api_key") or os.environ.get("GEMINI_API_KEY") or "").strip()
    if gemini_key:
        try:
            hist_txt = ""
            if history:
                hist_txt = "\nประวัติสนทนาล่าสุด:\n" + "\n".join(f"- {h.get('role')}: {h.get('text')}" for h in history[-4:])
            prompt = (
                "คุณคือ SLOTH Forex Analyst AI ผู้เชี่ยวชาญการเทรด Forex ระดับสถาบัน ตอบเป็นภาษาไทยที่เป็นระบบ ชัดเจน ใช้ข้อมูลจริงด้านล่างนี้เท่านั้น ห้ามแต่งตัวเลขเอง:\n"
                f"ข้อมูลตลาดสด Multi-Timeframe: {json.dumps(context_summary, ensure_ascii=False)}\n"
                f"{hist_txt}\n\n"
                f"คำถามล่าสุดจากผู้ใช้: {q}"
            )
            url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={urllib.parse.quote(gemini_key)}"
            payload = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
            req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=20) as r:
                resp = json.loads(r.read().decode("utf-8"))
            txt = resp["candidates"][0]["content"]["parts"][0]["text"]
            return {"ok": True, "mode": "gemini", "answer": txt.strip(), "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S")}
        except Exception:
            pass

    # Built-in Multi-TF Smart Analysis fallback
    res_txt = f"{nearest_res['name']} ({nearest_res['price']})" if nearest_res else "-"
    sup_txt = f"{nearest_sup['name']} ({nearest_sup['price']})" if nearest_sup else "-"
    lines = [
        f"🦥 บทวิเคราะห์ Multi-Timeframe ({symbol}) เวลา {context_summary['time_bkk']}",
        f"1) 🎯 สรุปสัญญาณตอนนี้: {sig.get('action_th')} (ราคา {sig.get('price')})",
        f"2) 🧭 ภาพรวม 3 ไทม์เฟรม: [{interval}: {ind.get('overall')}] | [1h: {ind_1h.get('overall')}] | [1d: {ind_1d.get('overall')}]",
        f"3) 🌐 Macro Forex: {macro.get('macro_bias')} | DXY {context_summary['dxy']} | US10Y {context_summary['us10y']}" + (f" | ทองไทย ~฿{int(th_gold):,}" if th_gold else ""),
        f"4) 📐 แนวรับ-ต้านสำคัญ: ต้านใกล้สุด {res_txt} | รับใกล้สุด {sup_txt} | { (intel.get('ratios') or {}).get('strength_note', '') }",
        f"5) 📰 ข่าว & ปฏิทิน: {news_sum.get('sentiment', '-')} | " + ("⚠️ มีข่าว USD แรงใน 30 นาที!" if cal.get("has_danger_30m") else "ไม่มีข่าวแรงใน 30 นาที"),
        f"6) 🛡️ แผนเทรดตามความเสี่ยง ({cfg.get('risk_profile', 'balanced')}, Max Loss ${cfg.get('max_loss_per_trade_usd', 50)}): Entry/Trigger {sug.get('trigger_hint')} | SL {sug.get('stop')} | TP {sug.get('target')} ({sug.get('rr')}R) | ขนาดไม้ {sug.get('size_text')}",
    ]
    if tm.get("ok"):
        lines.append(f"7) ⏳ Time Machine ล่าสุด: โอกาสถึง TP {tm.get('win_pct')}% | ค่าคาดหวัง {tm.get('avg_r')}R")
    if "journal" in q.lower() or "ผลงาน" in q or "พลาด" in q or "โค้ช" in q:
        lines.append(
            f"8) 📒 โค้ชรีวิว Trade Journal: เทรดแล้ว {j_stats['total_trades']} ไม้ | Win Rate {j_stats['win_rate']}% | Avg {j_stats['avg_r']}R | Profit Factor {j_stats['profit_factor']} | PnL ${j_stats['total_pnl']}"
        )
    lines.append("💡 หมายเหตุ: ใส่ Gemini API Key ในหน้า '👤 โปรไฟล์สมาชิก' เพื่อปลดล็อกการถาม-ตอบเชิงลึกแบบจำบทสนทนาด้วย Gemini AI")
    return {"ok": True, "mode": "builtin", "answer": "\n".join(lines), "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S")}


def get_member_profile(user: str | None) -> dict:
    if not user:
        return {"ok": False, "error": "กรุณาเข้าสู่ระบบสมาชิกก่อนเพื่อดูโปรไฟล์ส่วนตัว"}
    users = read_json_safe(GOLD_DIR / "users.json", {}) or {}
    rec = users.get(user.lower()) or {}
    cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
    journal = read_json_safe(data_dir() / "journal.json", []) or []
    vault = read_json_safe(data_dir() / "vault.json", []) or []
    return {
        "ok": True,
        "username": rec.get("username", user),
        "email": rec.get("email", "-"),
        "created_bkk": rec.get("created_bkk", "-"),
        "display_name": cfg.get("display_name") or rec.get("username", user),
        "preferred_style": cfg.get("preferred_style", "daytrade"),
        "risk_profile": cfg.get("risk_profile", "balanced"),
        "line_bound": bool(cfg.get("line_user_id")),
        "tg_bound": bool(cfg.get("telegram_chat_id")),
        "has_gemini_key": bool(cfg.get("gemini_api_key")),
        "journal_count": len(journal) if isinstance(journal, list) else 0,
        "vault_count": len(vault) if isinstance(vault, list) else 0,
    }


def run_strategy_backtest(strategy: str = "ema_cross", symbol: str = "EURUSD=X", interval: str = "15m", rr: float = 2.0) -> dict:
    iv = interval if interval in ("15m", "1h") else "15m"
    res = fetch_yahoo_chart(symbol, interval=iv, range_str="60d")
    if not res:
        return {"ok": False, "error": "ไม่สามารถดึงข้อมูลย้อนหลัง 60 วันได้"}
    bars = parse_bars(res)
    if len(bars) < 60:
        return {"ok": False, "error": "ข้อมูลไม่เพียงพอสำหรับการทดสอบย้อนหลัง"}

    enriched, _ = compute_gold_indicators(bars, symbol=symbol)
    closes = np.array([b["close"] for b in enriched], dtype=np.float64)
    trs = np.maximum(
        np.array([b["high"] for b in enriched[1:]]) - np.array([b["low"] for b in enriched[1:]]),
        np.maximum(
            np.abs(np.array([b["high"] for b in enriched[1:]]) - closes[:-1]),
            np.abs(np.array([b["low"] for b in enriched[1:]]) - closes[:-1]),
        ),
    )

    trades = []
    i = 55
    while i < len(enriched) - 2:
        b = enriched[i]
        pb = enriched[i - 1]
        atr = float(np.mean(trs[max(0, i - 14):i])) if i >= 14 else 5.0
        atr = max(0.5, atr)
        signal_side = None

        if strategy == "ema_cross":
            if pb.get("ema20") and pb.get("ema50") and b.get("ema20") and b.get("ema50"):
                if pb["ema20"] <= pb["ema50"] and b["ema20"] > b["ema50"]:
                    signal_side = "buy"
                elif pb["ema20"] >= pb["ema50"] and b["ema20"] < b["ema50"]:
                    signal_side = "sell"
        elif strategy == "rsi_bounce":
            if pb.get("rsi14", 50) <= 32 and b.get("rsi14", 50) > 32:
                signal_side = "buy"
            elif pb.get("rsi14", 50) >= 68 and b.get("rsi14", 50) < 68:
                signal_side = "sell"
        else:  # asia_breakout / momentum breakout
            hi20 = max(x["high"] for x in enriched[i - 20:i])
            lo20 = min(x["low"] for x in enriched[i - 20:i])
            if b["close"] > hi20:
                signal_side = "buy"
            elif b["close"] < lo20:
                signal_side = "sell"

        if not signal_side:
            i += 1
            continue

        entry_px = b["close"]
        risk_d = atr * 1.5
        sl = entry_px - risk_d if signal_side == "buy" else entry_px + risk_d
        tp = entry_px + risk_d * rr if signal_side == "buy" else entry_px - risk_d * rr

        outcome_r = 0.0
        exit_idx = min(len(enriched) - 1, i + 32)
        for k in range(i + 1, min(len(enriched), i + 33)):
            hk, lk = enriched[k]["high"], enriched[k]["low"]
            if signal_side == "buy":
                if lk <= sl:
                    outcome_r = -1.0
                    exit_idx = k
                    break
                if hk >= tp:
                    outcome_r = rr
                    exit_idx = k
                    break
            else:
                if hk >= sl:
                    outcome_r = -1.0
                    exit_idx = k
                    break
                if lk <= tp:
                    outcome_r = rr
                    exit_idx = k
                    break
        if outcome_r == 0.0:
            ex_c = enriched[exit_idx]["close"]
            outcome_r = round(((ex_c - entry_px) / risk_d) if signal_side == "buy" else ((entry_px - ex_c) / risk_d), 2)

        trades.append(round(outcome_r, 2))
        i = exit_idx + 1

    if not trades:
        return {"ok": True, "strategy": strategy, "symbol": symbol, "interval": iv, "trades": 0, "win_rate": 0, "profit_factor": 0, "total_r": 0, "max_drawdown_r": 0, "equity_r": [0]}

    wins = sum(1 for r in trades if r > 0)
    gw = sum(r for r in trades if r > 0)
    gl = abs(sum(r for r in trades if r < 0))
    pf = round(gw / gl, 2) if gl > 0 else 99.9
    eq = [0.0]
    cur = 0.0
    peak = 0.0
    max_dd = 0.0
    for r in trades:
        cur = round(cur + r, 2)
        eq.append(cur)
        if cur > peak:
            peak = cur
        dd = round(peak - cur, 2)
        if dd > max_dd:
            max_dd = dd

    return {
        "ok": True,
        "strategy": strategy,
        "symbol": symbol,
        "interval": iv,
        "rr": rr,
        "trades": len(trades),
        "wins": wins,
        "losses": len(trades) - wins,
        "win_rate": round((wins / len(trades)) * 100, 1),
        "profit_factor": pf,
        "total_r": round(sum(trades), 2),
        "max_drawdown_r": max_dd,
        "equity_r": eq,
    }


def export_user_backup() -> dict:
    return {
        "app": "SLOTH Forex Trader",
        "exported_bkk": datetime.now(BKK_TZ).strftime("%Y-%m-%d %H:%M:%S"),
        "config": read_json_safe(data_dir() / "config.json"),
        "journal": read_json_safe(data_dir() / "journal.json", []),
        "vault": read_json_safe(data_dir() / "vault.json", []),
        "alerts": read_json_safe(data_dir() / "alerts.json", []),
        "plan": read_json_safe(data_dir() / "plan.json"),
    }


def restore_user_backup(data: dict) -> dict:
    if not isinstance(data, dict) or data.get("app") != "SLOTH Forex Trader":
        return {"ok": False, "error": "ไฟล์ Backup ไม่ถูกต้อง (ต้องเป็นไฟล์จาก SLOTH Forex Trader)"}
    restored = []
    for key, fname in [("config", "config.json"), ("journal", "journal.json"), ("vault", "vault.json"), ("alerts", "alerts.json"), ("plan", "plan.json")]:
        if data.get(key) is not None:
            write_json(data_dir() / fname, data[key])
            restored.append(key)
    return {"ok": True, "restored": restored}


def export_csv_bytes(kind: str) -> tuple[str, bytes]:
    import csv
    import io
    buf = io.StringIO()
    writer = csv.writer(buf)
    if kind == "vault":
        items = read_json_safe(data_dir() / "vault.json", []) or []
        writer.writerow(["ID", "Label", "UnitType", "Qty", "AvgCost", "Note"])
        for it in items:
            writer.writerow([it.get("id"), it.get("label"), it.get("unit_type"), it.get("qty"), it.get("avg_cost"), it.get("note", "")])
        fname = "sloth_fx_export.csv"
    else:
        items = read_json_safe(data_dir() / "journal.json", []) or []
        writer.writerow(["Date", "Symbol", "Side", "Session", "Setup", "Qty", "Entry", "Exit", "R", "PnL", "Note"])
        for it in items:
            writer.writerow([it.get("date"), it.get("symbol"), it.get("side"), it.get("session"), it.get("setup"), it.get("qty"), it.get("entry"), it.get("exit"), it.get("r_multiple"), it.get("pnl"), it.get("note", "")])
        fname = "sloth_trade_journal.csv"
    return fname, ("\ufeff" + buf.getvalue()).encode("utf-8")


def get_global_comparison() -> dict:
    assets = [
        ("EURUSD=X", "🇪🇺 EUR/USD"),
        ("GBPUSD=X", "🇬🇧 GBP/USD"),
        ("USDJPY=X", "🇯🇵 USD/JPY"),
        ("AUDUSD=X", "🇦🇺 AUD/USD"),
        ("DX-Y.NYB", "💵 DXY (Dollar Index)"),
        ("^GSPC", "📈 S&P 500"),
    ]
    rows = []
    series = {}
    eur_px = None
    dxy_px = None

    for sym, label in assets:
        dec = fx_decimals(sym)
        r = fetch_yahoo_chart(sym, interval="1d", range_str="1y")
        bars = parse_bars(r, decimals=dec) if r else []
        if len(bars) < 22:
            continue
        cur = bars[-1]["close"]
        if sym == "EURUSD=X":
            eur_px = cur
        if sym == "DX-Y.NYB":
            dxy_px = cur

        def pct_ago(idx_back):
            ref = bars[-min(len(bars), idx_back)]["close"]
            return round(((cur - ref) / ref) * 100, 2) if ref else 0.0

        rows.append({
            "symbol": sym,
            "label": label,
            "price": round(cur, dec),
            "r1m": pct_ago(22),
            "r3m": pct_ago(64),
            "r6m": pct_ago(126),
            "r1y": pct_ago(len(bars)),
        })
        step = max(1, len(bars) // 60)
        sampled = bars[::step]
        base = sampled[0]["close"] or 1.0
        series[sym] = [round((b["close"] / base) * 100, 2) for b in sampled]

    return {
        "ok": True,
        "rows": rows,
        "series": series,
        "eur_dxy_ratio": round(eur_px / dxy_px, 4) if (eur_px and dxy_px) else None,
        "updated_bkk": datetime.now(BKK_TZ).strftime("%H:%M:%S"),
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        pass

    def send_json(self, payload: dict, status: int = 200, set_cookie: str | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.end_headers()
        self.wfile.write(body)

    def _bind_user_context(self) -> tuple[str | None, str]:
        user = verify_session(self.headers.get("Cookie"))
        if user:
            ACTIVE_DATA_DIR.set(GOLD_DIR / "users" / user)
            return user, "member"
        ACTIVE_DATA_DIR.set(GOLD_DIR / "users" / "guest")
        return None, "guest"

    def read_body_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8")
        return json.loads(raw)

    def do_GET(self) -> None:
        user, mode = self._bind_user_context()
        parsed = urlparse(self.path)
        if parsed.path in ("/game", "/game/"):
            html = (WEBAPP_DIR / "game.html").read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if parsed.path in ("/", "/index.html"):
            html = (WEBAPP_DIR / "index.html").read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if parsed.path in ("/sloth-fx-bg.svg", "/sloth-gold-bg.svg"):
            svg_bytes = (WEBAPP_DIR / "sloth-fx-bg.svg").read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "image/svg+xml; charset=utf-8")
            self.send_header("Content-Length", str(len(svg_bytes)))
            self.end_headers()
            self.wfile.write(svg_bytes)
            return

        if parsed.path == "/sloth-fx-icon.svg":
            icon_bytes = (WEBAPP_DIR / "sloth-fx-icon.svg").read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "image/svg+xml; charset=utf-8")
            self.send_header("Content-Length", str(len(icon_bytes)))
            self.end_headers()
            self.wfile.write(icon_bytes)
            return

        if parsed.path == "/sw.js":
            sw_bytes = (WEBAPP_DIR / "sw.js").read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/javascript; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Content-Length", str(len(sw_bytes)))
            self.end_headers()
            self.wfile.write(sw_bytes)
            return

        if parsed.path in ("/manifest.json", "/manifest.webmanifest"):
            manifest = {
                "name": "SLOTH Forex Trader",
                "short_name": "SLOTH FX",
                "description": "ศูนย์ควบคุมเทรด Forex ระดับมืออาชีพ พร้อมสแกน 10 คู่เงินและคุมความเสี่ยงอัตโนมัติ",
                "start_url": "/",
                "scope": "/",
                "display": "standalone",
                "background_color": "#030712",
                "theme_color": "#030712",
                "icons": [
                    {"src": "/sloth-fx-icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any maskable"}
                ],
            }
            self.send_json(manifest)
            return

        if parsed.path == "/api/health":
            self.send_json({"ok": True, "storage": "postgres" if _db_enabled() else "local_json", "db_ready": _db_ensure_table() if _db_enabled() else False})
            return
        if parsed.path == "/api/auth/me":
            self.send_json({"ok": True, "user": user, "mode": mode})
            return

        if parsed.path == "/api/state":
            journal = read_json_safe(data_dir() / "journal.json", [])
            if not isinstance(journal, list):
                journal = []
            cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
            self.send_json({
                "ok": True,
                "auth": {"user": user, "mode": mode},
                "workspace": str(WORKSPACE),
                "clock": get_gold_session_clock(),
                "config": cfg,
                "entry": read_json_safe(data_dir() / "entry.json"),
                "plan": read_json_safe(data_dir() / "plan.json"),
                "timemachine": read_json_safe(data_dir() / "timemachine.json"),
                "orders": read_json_safe(data_dir() / "orders.json"),
                "risk": read_json_safe(data_dir() / "risk.json"),
                "alerts": read_json_safe(data_dir() / "alerts.json", []),
                "journal": journal,
                "journal_stats": compute_journal_stats(journal),
            })
            return

        if parsed.path == "/api/macro":
            self.send_json(get_macro_overview())
            return

        if parsed.path == "/api/chart":
            qs = parse_qs(parsed.query)
            sym = clean_symbol((qs.get("symbol") or ["EURUSD=X"])[0])
            iv = (qs.get("interval") or ["5m"])[0]
            self.send_json(get_chart_data(sym, iv))
            return

        if parsed.path == "/api/news":
            qs = parse_qs(parsed.query)
            auto_tr = (qs.get("translate") or ["1"])[0] != "0"
            self.send_json(get_gold_news(include_summary=True, auto_translate=auto_tr))
            return

        if parsed.path == "/api/calendar":
            qs = parse_qs(parsed.query)
            countries = (qs.get("countries") or ["USD,CNY,EUR"])[0]
            cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
            mins = int((qs.get("minutes") or [cfg.get("news_alert_minutes", 30)])[0])
            self.send_json(get_economic_calendar(countries, mins))
            return

        if parsed.path == "/api/broker/ticket":
            self.send_json(build_broker_ticket())
            return

        if parsed.path == "/api/gold/intelligence":
            qs = parse_qs(parsed.query)
            sym = clean_symbol((qs.get("symbol") or ["EURUSD=X"])[0])
            self.send_json(get_gold_intelligence(sym))
            return

        if parsed.path == "/api/mtf":
            qs = parse_qs(parsed.query)
            sym = clean_symbol((qs.get("symbol") or ["EURUSD=X"])[0])
            self.send_json(get_mtf_confluence(sym))
            return

        if parsed.path == "/api/edge-heatmap":
            qs = parse_qs(parsed.query)
            sym = clean_symbol((qs.get("symbol") or ["EURUSD=X"])[0])
            self.send_json(get_gold_edge_heatmap(sym))
            return

        if parsed.path == "/api/correlation":
            qs = parse_qs(parsed.query)
            sym = clean_symbol((qs.get("symbol") or ["EURUSD=X"])[0])
            self.send_json(get_gold_correlation_matrix(sym))
            return

        if parsed.path == "/api/dashboard":
            qs = parse_qs(parsed.query)
            sym = clean_symbol((qs.get("symbol") or ["EURUSD=X"])[0])
            iv = (qs.get("interval") or ["5m"])[0]
            self.send_json(get_executive_dashboard(sym, iv))
            return

        if parsed.path == "/api/demo-portfolio":
            self.send_json(get_demo_portfolio())
            return

        if parsed.path == "/api/tv-webhooks":
            self.send_json(get_tv_webhooks())
            return

        if parsed.path == "/api/briefing/config":
            self.send_json(get_briefing_config())
            return

        if parsed.path == "/api/journal/review":
            self.send_json(get_journal_review())
            return

        if parsed.path == "/api/journal/export.csv":
            data = export_journal_csv_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="sloth_fx_journal.csv"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if parsed.path == "/api/signal":
            qs = parse_qs(parsed.query)
            sym = clean_symbol((qs.get("symbol") or ["EURUSD=X"])[0])
            iv = (qs.get("interval") or ["5m"])[0]
            self.send_json(get_action_signal(sym, iv))
            return

        if parsed.path == "/api/fx/scanner":
            qs = parse_qs(parsed.query)
            iv = (qs.get("interval") or ["15m"])[0]
            self.send_json(get_fx_10pair_scanner(iv))
            return
        if parsed.path == "/api/fx/strength":
            self.send_json(get_fx_currency_strength())
            return
        if parsed.path == "/api/fx/propfirm":
            self.send_json(get_prop_firm_status())
            return
        if parsed.path == "/api/fx/central-banks":
            self.send_json(get_central_bank_rates())
            return
        if parsed.path == "/api/fx/exposure":
            self.send_json(get_fx_currency_exposure())
            return
        if parsed.path == "/api/fx/regime":
            qs = parse_qs(parsed.query)
            sym = clean_symbol((qs.get("symbol") or ["EURUSD=X"])[0])
            iv = (qs.get("interval") or ["1h"])[0]
            self.send_json(get_market_regime(sym, iv))
            return
        if parsed.path == "/api/fx/cot":
            self.send_json(get_cot_report())
            return
        if parsed.path == "/api/fx/streak-guard":
            self.send_json(get_streak_guard())
            return
        if parsed.path == "/api/vault":
            self.send_json(get_gold_vault())
            return

        if parsed.path == "/api/compare":
            self.send_json(get_global_comparison())
            return

        if parsed.path == "/api/knowledge/search":
            qs = parse_qs(parsed.query)
            q = (qs.get("q") or ["วิเคราะห์ Forex"])[0]
            self.send_json(search_gold_knowledge(q))
            return

        if parsed.path == "/api/member/profile":
            self.send_json(get_member_profile(user), status=200 if user else 401)
            return

        if parsed.path == "/api/export/csv":
            qs = parse_qs(parsed.query)
            kind = (qs.get("kind") or ["journal"])[0]
            fname, csv_bytes = export_csv_bytes(kind)
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
            self.send_header("Content-Length", str(len(csv_bytes)))
            self.end_headers()
            self.wfile.write(csv_bytes)
            return

        if parsed.path == "/api/member/backup":
            bdata = json.dumps(export_user_backup(), indent=2, ensure_ascii=False).encode("utf-8")
            fname = f"sloth_backup_{user or 'guest'}.json"
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
            self.send_header("Content-Length", str(len(bdata)))
            self.end_headers()
            self.wfile.write(bdata)
            return

        self.send_json({"error": "Not found"}, status=404)

    def do_POST(self) -> None:
        user, mode = self._bind_user_context()
        parsed = urlparse(self.path)
        try:
            body = self.read_body_json()
        except Exception as exc:
            self.send_json({"ok": False, "error": f"Invalid JSON: {exc}"}, status=400)
            return

        if parsed.path == "/api/line/webhook":
            self.send_json(handle_line_webhook(body))
            return

        if parsed.path == "/api/telegram/webhook":
            self.send_json(handle_telegram_webhook(body))
            return

        if parsed.path == "/api/auth/register":
            res = register_user(body.get("username", ""), body.get("email", ""), body.get("password", ""))
            if not res.get("ok"):
                self.send_json(res, status=400)
                return
            tok = sign_session(res["user"])
            cookie = f"sloth_session={tok}; Path=/; Max-Age=604800; HttpOnly; SameSite=Lax"
            self.send_json(
                {"ok": True, "user": res["user"], "email": res["email"], "recovery_code": res["recovery_code"], "mode": "member"},
                set_cookie=cookie,
            )
            return

        if parsed.path == "/api/auth/forgot":
            res = request_password_reset(body.get("identifier", ""))
            self.send_json(res, status=200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/auth/reset":
            res = reset_password_with_code(
                body.get("identifier", ""),
                body.get("method", "otp"),
                body.get("code", ""),
                body.get("new_password", ""),
            )
            self.send_json(res, status=200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/auth/login":
            res = authenticate_user(body.get("username", ""), body.get("password", ""))
            if not res.get("ok"):
                self.send_json(res, status=401)
                return
            tok = sign_session(res["user"])
            cookie = f"sloth_session={tok}; Path=/; Max-Age=604800; HttpOnly; SameSite=Lax"
            self.send_json({"ok": True, "user": res["user"], "mode": "member"}, set_cookie=cookie)
            return

        if parsed.path == "/api/auth/logout":
            cookie = "sloth_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"
            self.send_json({"ok": True, "user": None, "mode": "guest"}, set_cookie=cookie)
            return

        if parsed.path == "/api/config":
            cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
            allowed = set(DEFAULT_CONFIG.keys())
            for k, v in body.items():
                if k in allowed:
                    cfg[k] = v
            write_json(data_dir() / "config.json", cfg)
            self.send_json({"ok": True, "config": cfg})
            return

        if parsed.path == "/api/entry/check":
            sym = clean_symbol(body.get("symbol") or "EURUSD=X")
            setup = str(body.get("setup") or "asia_breakout")
            iv = str(body.get("interval") or "5m")
            side = str(body.get("side") or "auto")
            lvl = float(body["level"]) if body.get("level") not in (None, "") else None
            res = check_entry_signal(sym, setup=setup, interval=iv, level=lvl, side=side)
            if res.get("status") == "TRIGGERED" and body.get("notify"):
                send_external_notifications(f"🚨 Gold Entry TRIGGERED ({res['symbol']}): {res['side'].upper()} @ {res['entry']} | {res['message']}")
            self.send_json(res)
            return

        if parsed.path == "/api/exit/plan":
            self.send_json(build_exit_plan(body))
            return

        if parsed.path == "/api/alerts/add":
            alerts = read_json_safe(data_dir() / "alerts.json", [])
            if not isinstance(alerts, list):
                alerts = []
            mode = body.get("mode", "custom")
            if mode == "from_plan":
                plan = read_json_safe(data_dir() / "plan.json")
                if not isinstance(plan, dict):
                    self.send_json({"ok": False, "error": "ยังไม่มี Exit Plan สำหรับสร้าง Alert"}, status=400)
                    return
                sym = plan["symbol"]
                now_id = int(time.time() * 1000)
                alerts.append({"id": now_id, "symbol": sym, "type": "target", "value": plan["target"], "triggered": False, "note": f"Target {plan['target']}"})
                alerts.append({"id": now_id + 1, "symbol": sym, "type": "stop", "value": plan["stop"], "triggered": False, "note": f"Stop {plan['stop']}"})
                write_json(data_dir() / "alerts.json", alerts)
                self.send_json({"ok": True, "alerts": alerts})
                return

            sym = clean_symbol(body.get("symbol") or "EURUSD=X")
            rtype = body.get("rule_type", "above")
            val = float(body.get("value") or 0)
            alerts.append({
                "id": int(time.time() * 1000),
                "symbol": sym,
                "type": rtype,
                "value": val,
                "triggered": False,
                "note": f"{sym} {rtype} {val}",
            })
            write_json(data_dir() / "alerts.json", alerts)
            self.send_json({"ok": True, "alerts": alerts})
            return

        if parsed.path == "/api/alerts/check":
            alerts = read_json_safe(data_dir() / "alerts.json", [])
            if not isinstance(alerts, list):
                alerts = []
            syms = sorted({a["symbol"] for a in alerts if not a.get("triggered")})
            quotes = {s: fetch_quote_summary(s) for s in syms}
            newly_triggered = []
            for a in alerts:
                if a.get("triggered"):
                    continue
                q = quotes.get(a["symbol"]) or {}
                px = q.get("price")
                if px is None:
                    continue
                hit = False
                if a["type"] in ("above", "target") and px >= float(a["value"]):
                    hit = True
                elif a["type"] in ("below", "stop") and px <= float(a["value"]):
                    hit = True
                if hit:
                    a["triggered"] = True
                    a["hit_price"] = px
                    a["hit_bkk"] = datetime.now(BKK_TZ).strftime("%H:%M:%S")
                    newly_triggered.append(a)
            write_json(data_dir() / "alerts.json", alerts)
            if newly_triggered:
                msg = "🔔 Gold Price Alert:\n" + "\n".join(f"- {a['note']} (ราคา {a['hit_price']})" for a in newly_triggered)
                send_external_notifications(msg)
            self.send_json({"ok": True, "alerts": alerts, "newly_triggered": newly_triggered, "quotes": quotes})
            return

        if parsed.path == "/api/notify/test":
            res = send_external_notifications("✅ ทดสอบการแจ้งเตือนจาก SLOTH Forex Trader (LINE / Telegram / Discord)")
            self.send_json({"ok": True, "results": res})
            return

        if parsed.path == "/api/notify/signal":
            sym = clean_symbol(body.get("symbol") or "EURUSD=X")
            iv = str(body.get("interval") or "5m")
            sig = get_action_signal(sym, iv)
            if not sig.get("ok"):
                self.send_json(sig, status=400)
                return
            sug = sig["suggested"]
            msg = (
                f"🦥 SLOTH Forex Trader ({sig['symbol']} • {sig['interval']})\n"
                f"สัญญาณ: {sig['action_th']}\n"
                f"ราคา: {sig['price']} | Trigger: {sug['trigger_hint']}\n"
                f"SL: {sug['stop']} | TP ({sug['rr']}R): {sug['target']}\n"
                f"ขนาดไม้แนะนำ: {sug['size_text']}\n"
                f"เวลา: {sig['updated_bkk']} น."
            )
            res = send_external_notifications(msg)
            self.send_json({"ok": True, "results": res, "message": msg})
            return

        if parsed.path == "/api/alerts/reset":
            write_json(data_dir() / "alerts.json", [])
            self.send_json({"ok": True, "alerts": []})
            return

        if parsed.path == "/api/timemachine/run":
            self.send_json(run_gold_timemachine(body))
            return

        if parsed.path == "/api/compound-sim":
            self.send_json(simulate_compound_and_streaks(body))
            return

        if parsed.path == "/api/demo-portfolio/trade":
            self.send_json(demo_portfolio_trade(body))
            return

        if parsed.path == "/api/demo-portfolio/close":
            self.send_json(demo_portfolio_close(body))
            return

        if parsed.path == "/api/demo-portfolio/reset":
            self.send_json(demo_portfolio_reset(body))
            return

        if parsed.path == "/api/tv-backtest":
            self.send_json(run_tv_strategy_backtest(body))
            return

        if parsed.path == "/api/webhook/tradingview":
            qs = parse_qs(parsed.query)
            qtok = (qs.get("token") or [""])[0]
            self.send_json(receive_tv_webhook(body, qtok))
            return

        if parsed.path == "/api/briefing/config":
            self.send_json(save_briefing_config(body))
            return

        if parsed.path == "/api/briefing/send-now":
            slot = str(body.get("slot") or "สรุปตลาด Forex ทันที")
            self.send_json(send_briefing_now(slot))
            return

        if parsed.path == "/api/fx/propfirm":
            self.send_json(save_prop_firm_config(body))
            return

        if parsed.path == "/api/fx/killzone/send-now":
            slot = str(body.get("slot") or "Killzone Alert (Asia Range)")
            self.send_json(send_killzone_now(slot))
            return

        if parsed.path == "/api/budget/size":
            self.send_json(calculate_gold_sizing(body))
            return

        if parsed.path == "/api/risk/check":
            self.send_json(run_risk_check())
            return

        if parsed.path == "/api/scorecard":
            sym = clean_symbol(body.get("symbol") or "EURUSD=X")
            iv = str(body.get("interval") or "5m")
            self.send_json(run_scorecard(sym, interval=iv))
            return

        if parsed.path == "/api/journal/add":
            entries = read_json_safe(data_dir() / "journal.json", [])
            if not isinstance(entries, list):
                entries = []
            sym = clean_symbol(body.get("symbol") or "EURUSD=X")
            entry_px = float(body.get("entry") or 0)
            exit_px = float(body.get("exit") or 0)
            qty = float(body.get("qty") or 0.01)
            side = (body.get("side") or "buy").lower()
            pnl = body.get("pnl")
            if pnl in (None, ""):
                mult = 10000.0 if "JPY" not in sym else 100.0
                pnl = ((exit_px - entry_px) * qty * mult) if side == "buy" else ((entry_px - exit_px) * qty * mult)
            else:
                pnl = float(pnl)
            item = {
                "id": int(time.time() * 1000),
                "date": body.get("date") or datetime.now(BKK_TZ).strftime("%Y-%m-%d"),
                "session": str(body.get("session") or ""),
                "mistake": str(body.get("mistake") or "✅ ทำตามแผน"),
                "symbol": sym,
                "side": side,
                "session": str(body.get("session") or "London/NY"),
                "setup": str(body.get("setup") or "Asia Breakout")[:40],
                "qty": qty,
                "entry": round(entry_px, 2),
                "exit": round(exit_px, 2),
                "r_multiple": round(float(body.get("r_multiple") or 0), 2),
                "pnl": round(float(pnl), 2),
                "note": str(body.get("note") or "")[:300],
            }
            entries.append(item)
            write_json(data_dir() / "journal.json", entries)
            self.send_json({"ok": True, "item": item, "stats": compute_journal_stats(entries)})
            return

        if parsed.path == "/api/journal/delete":
            entries = read_json_safe(data_dir() / "journal.json", [])
            if not isinstance(entries, list):
                entries = []
            del_id = body.get("id")
            entries = [e for e in entries if e.get("id") != del_id]
            write_json(data_dir() / "journal.json", entries)
            self.send_json({"ok": True, "stats": compute_journal_stats(entries)})
            return

        if parsed.path == "/api/vault/add":
            items = read_json_safe(data_dir() / "vault.json", [])
            if not isinstance(items, list):
                items = []
            items.append({
                "id": int(time.time() * 1000),
                "label": str(body.get("label") or "เงินสำรอง USD")[:50],
                "unit_type": str(body.get("unit_type") or "thai_965"),
                "qty": float(body.get("qty") or 0),
                "avg_cost": float(body.get("avg_cost") or 0),
                "note": str(body.get("note") or "")[:120],
            })
            write_json(data_dir() / "vault.json", items)
            self.send_json(get_gold_vault())
            return

        if parsed.path == "/api/vault/delete":
            items = read_json_safe(data_dir() / "vault.json", [])
            if not isinstance(items, list):
                items = []
            del_id = body.get("id")
            items = [e for e in items if e.get("id") != del_id]
            write_json(data_dir() / "vault.json", items)
            self.send_json(get_gold_vault())
            return

        if parsed.path == "/api/dca/simulate":
            m_thb = float(body.get("monthly_thb") or 5000)
            mos = int(body.get("months") or 24)
            self.send_json(simulate_gold_dca(m_thb, mos))
            return

        if parsed.path == "/api/ai/analyze":
            sym = clean_symbol(body.get("symbol") or "EURUSD=X")
            iv = str(body.get("interval") or "5m")
            q = str(body.get("question") or "")
            hist = body.get("history") if isinstance(body.get("history"), list) else None
            self.send_json(run_ai_gold_analyst(q, sym, iv, hist))
            return

        if parsed.path == "/api/member/profile":
            if not user:
                self.send_json({"ok": False, "error": "กรุณาเข้าสู่ระบบก่อน"}, status=401)
                return
            cfg = read_json_safe(data_dir() / "config.json") or dict(DEFAULT_CONFIG)
            if "display_name" in body:
                cfg["display_name"] = str(body["display_name"])[:40]
            if "preferred_style" in body:
                cfg["preferred_style"] = str(body["preferred_style"])[:20]
            if body.get("gemini_api_key"):
                cfg["gemini_api_key"] = str(body["gemini_api_key"]).strip()
            write_json(data_dir() / "config.json", cfg)
            self.send_json(get_member_profile(user))
            return

        if parsed.path == "/api/member/change-password":
            if not user:
                self.send_json({"ok": False, "error": "กรุณาเข้าสู่ระบบก่อน"}, status=401)
                return
            auth_chk = authenticate_user(user, body.get("old_password", ""))
            if not auth_chk.get("ok"):
                self.send_json({"ok": False, "error": "รหัสผ่านเดิมไม่ถูกต้อง"}, status=400)
                return
            new_pw = str(body.get("new_password") or "")
            if len(new_pw) < 6:
                self.send_json({"ok": False, "error": "รหัสผ่านใหม่ต้องมีอย่างน้อย 6 ตัวอักษร"}, status=400)
                return
            users_path = GOLD_DIR / "users.json"
            users = read_json_safe(users_path, {}) or {}
            rec = users.get(user.lower())
            if rec:
                salt = secrets.token_hex(16)
                rec["salt"] = salt
                rec["password_hash"] = _hash_password(new_pw, salt)
                write_json(users_path, users)
            self.send_json({"ok": True, "message": "เปลี่ยนรหัสผ่านเรียบร้อยแล้ว"})
            return

        if parsed.path == "/api/member/recovery-regen":
            if not user:
                self.send_json({"ok": False, "error": "กรุณาเข้าสู่ระบบก่อน"}, status=401)
                return
            users_path = GOLD_DIR / "users.json"
            users = read_json_safe(users_path, {}) or {}
            rec = users.get(user.lower())
            if not rec:
                self.send_json({"ok": False, "error": "ไม่พบบัญชี"}, status=404)
                return
            new_code = f"SLOTH-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
            rec["recovery_hash"] = _sha256(new_code)
            write_json(users_path, users)
            self.send_json({"ok": True, "recovery_code": new_code})
            return

        if parsed.path == "/api/backtest":
            strat = str(body.get("strategy") or "ema_cross")
            sym = clean_symbol(body.get("symbol") or "EURUSD=X")
            iv = str(body.get("interval") or "15m")
            rr = float(body.get("rr") or 2.0)
            self.send_json(run_strategy_backtest(strat, sym, iv, rr))
            return

        if parsed.path == "/api/member/restore":
            res = restore_user_backup(body)
            self.send_json(res, status=200 if res.get("ok") else 400)
            return

        self.send_json({"error": "Not found"}, status=404)


def _run_smart_watcher_tick() -> None:
    users_root = GOLD_DIR / "users"
    if not users_root.exists():
        return
    # Collect user dirs that have at least one notification target & smart_alerts_enabled
    targets = []
    for udir in users_root.iterdir():
        if not udir.is_dir():
            continue
        cfg = read_json_safe(udir / "config.json") or dict(DEFAULT_CONFIG)
        if not cfg.get("smart_alerts_enabled", True):
            continue
        has_chan = bool(
            ((cfg.get("line_channel_token") or _get_shared_line_token()) and cfg.get("line_user_id"))
            or ((cfg.get("telegram_bot_token") or _get_shared_tg_token()) and cfg.get("telegram_chat_id"))
            or cfg.get("discord_webhook_url")
        )
        if has_chan:
            targets.append((udir, cfg))
    if not targets:
        return

    # Fetch shared market data once per tick
    clock = get_gold_session_clock()
    if clock.get("session_code") == "DEAD":
        return  # Skip spam during rollover 04:00-07:00 BKK

    cal = get_economic_calendar()
    sig_gc = get_action_signal("EURUSD=X", "5m")
    quotes_cache = {}

    for udir, cfg in targets:
        token = ACTIVE_DATA_DIR.set(udir)
        try:
            state_path = udir / "notify_state.json"
            nstate = read_json_safe(state_path, {})
            if not isinstance(nstate, dict):
                nstate = {}
            now_ts = int(time.time())
            changed = False

            # 1. Price Alerts (once per alert)
            alerts = read_json_safe(udir / "alerts.json", [])
            if isinstance(alerts, list) and alerts:
                newly_hit = []
                for a in alerts:
                    if a.get("triggered"):
                        continue
                    s = a.get("symbol", "EURUSD=X")
                    if s not in quotes_cache:
                        quotes_cache[s] = fetch_quote_summary(s)
                    px = (quotes_cache[s] or {}).get("price")
                    if px is None:
                        continue
                    hit = (a["type"] in ("above", "target") and px >= float(a["value"])) or (
                        a["type"] in ("below", "stop") and px <= float(a["value"])
                    )
                    if hit:
                        a["triggered"] = True
                        a["hit_price"] = px
                        a["hit_bkk"] = datetime.now(BKK_TZ).strftime("%H:%M:%S")
                        newly_hit.append(a)
                if newly_hit:
                    write_json(udir / "alerts.json", alerts)
                    msg = "🎯 SLOTH Price Alert:\n" + "\n".join(f"- {a['note']} (ราคา {a['hit_price']})" for a in newly_hit)
                    send_external_notifications(msg)

            # 2. High-impact USD News warning (configurable 15/30/60 mins, once per event)
            alert_mins = int(cfg.get("news_alert_minutes") or 30)
            alerted_ev = set(nstate.get("alerted_events") or [])
            for ev in cal.get("events") or []:
                if ev.get("country") == "USD" and ev.get("impact") == "High" and 0 <= int(ev.get("diff_min", 999)) <= alert_mins:
                    ekey = f"{ev.get('title')}|{ev.get('time_bkk')}"
                    if ekey not in alerted_ev:
                        alerted_ev.add(ekey)
                        changed = True
                        send_external_notifications(
                            f"🚨 เตือนข่าวแรงใน {ev.get('diff_min')} นาที!\n{ev.get('title')} ({ev.get('time_bkk')})\nคาดการณ์: {ev.get('forecast')} | เดิม: {ev.get('previous')}"
                        )
            if changed:
                nstate["alerted_events"] = list(alerted_ev)[-30:]

            # 3. Session Breakout (London/NY only, once per cycle+direction)
            if clock.get("session_code") in ("LONDON", "OVERLAP", "NY"):
                entry = check_entry_signal("EURUSD=X", setup="asia_breakout", interval="5m")
                if entry.get("status") == "TRIGGERED":
                    cycle = (entry.get("sessions") or {}).get("cycle_date_bkk", datetime.now(BKK_TZ).strftime("%Y-%m-%d"))
                    bkey = f"{cycle}_{entry.get('side')}"
                    if bkey != nstate.get("last_breakout_key"):
                        nstate["last_breakout_key"] = bkey
                        changed = True
                        send_external_notifications(
                            f"🚀 SLOTH Session Breakout (EURUSD=X)\nฝั่ง: {entry.get('side', '').upper()} @ {entry.get('entry')}\n{entry.get('message')}"
                        )

            # 4. High-Conviction Signal / Direction Flip with 60-min Cooldown
            if sig_gc.get("ok") and sig_gc.get("action") in ("BUY", "SELL"):
                act = sig_gc["action"]
                last_act = nstate.get("last_signal_action")
                last_ts = int(nstate.get("last_signal_ts") or 0)
                if act != last_act or (now_ts - last_ts >= 3600):
                    nstate["last_signal_action"] = act
                    nstate["last_signal_ts"] = now_ts
                    changed = True
                    sug = sig_gc["suggested"]
                    send_external_notifications(
                        f"⚡ SLOTH สัญญาณฟันธง: {sig_gc['action_th']}\nราคา: {sig_gc['price']} | SL: {sug['stop']} | TP: {sug['target']}\nขนาดไม้แนะนำ: {sug['size_text']}"
                    )

            if changed:
                write_json(state_path, nstate)
        except Exception:
            pass
        finally:
            ACTIVE_DATA_DIR.reset(token)


_BRIEFING_SENT_DATES: set[str] = set()


def _check_daily_briefing_tick() -> None:
    now = datetime.now(BKK_TZ)
    hhmm = now.strftime("%H:%M")
    today = now.strftime("%Y-%m-%d")
    cfg = read_json_safe(GOLD_DIR / "config.json") or {}
    slots = []
    if cfg.get("briefing_morning_enabled"):
        slots.append(("Morning 08:30", str(cfg.get("briefing_morning_time") or "08:30")))
    if cfg.get("briefing_ny_enabled"):
        slots.append(("NY Open 19:00", str(cfg.get("briefing_ny_time") or "19:00")))
    for name, target_hm in slots:
        key = f"{today}:{name}"
        if hhmm == target_hm and key not in _BRIEFING_SENT_DATES:
            _BRIEFING_SENT_DATES.add(key)
            send_briefing_now(name)
    if cfg.get("killzone_enabled"):
        if hhmm == "13:55" and f"{today}:kz_lon" not in _BRIEFING_SENT_DATES:
            _BRIEFING_SENT_DATES.add(f"{today}:kz_lon")
            send_killzone_now("London Killzone (14:00 น.)")
        if hhmm == "18:55" and f"{today}:kz_ny" not in _BRIEFING_SENT_DATES:
            _BRIEFING_SENT_DATES.add(f"{today}:kz_ny")
            send_killzone_now("London+NY Overlap Killzone (19:00 น.)")


def start_smart_watcher_thread() -> None:
    def _loop():
        time.sleep(15)
        while True:
            try:
                _run_smart_watcher_tick()
                _check_daily_briefing_tick()
            except Exception:
                pass
            time.sleep(60)

    t = threading.Thread(target=_loop, daemon=True, name="sloth-smart-watcher")
    t.start()


if __name__ == "__main__":
    WORKSPACE.mkdir(parents=True, exist_ok=True)
    GOLD_DIR.mkdir(parents=True, exist_ok=True)
    start_smart_watcher_thread()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"SLOTH Forex Trader Control Center running at http://{HOST}:{PORT}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
