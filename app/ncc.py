#!/usr/bin/env python3
"""Network Command Center - single-process collector + web UI.

Standard library only. Binds to 127.0.0.1 by default. Read-only by default:
Pi-hole changes are off unless PIHOLE_CONTROLS=1 (blocking toggle) or
PIHOLE_LISTS=1 (allow/deny lists) or PIHOLE_BLOCK=1 (per-device internet block); restart buttons need SYSTEM_CONTROLS=1. Every POST requires a per-process CSRF token.
"""
import base64
import collections
import hashlib
import hmac
import html
import io
import ipaddress
import json
import http.cookiejar
import os
import re
import secrets
import shutil
import signal
import smtplib
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import socket
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
STATIC = BASE / "app" / "static"
DATA = BASE / "data"
DATA.mkdir(exist_ok=True)
WIN = os.name == "nt"
sys.path.insert(0, str(Path(__file__).resolve().parent))  # -I leaves the script's own folder off the path
import doctor  # noqa: E402  (the "ncc doctor" health report, also behind "Copy for my AI")
if WIN:
    import ncc_win as W
    _ts = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Tailscale"
    if _ts.is_dir() and str(_ts).lower() not in os.environ.get("PATH", "").lower():
        os.environ["PATH"] += os.pathsep + str(_ts)  # installed after this sign-in started: not on our PATH yet
    if sys.stdout is None:  # pythonw (no console): keep a small log file instead
        _lf = DATA / "ncc.log"
        if _lf.exists() and _lf.stat().st_size > 2_000_000:
            _lf.replace(DATA / "ncc.log.1")
        sys.stdout = sys.stderr = open(_lf, "a", buffering=1, encoding="utf-8")


def load_env(path):
    out = {}
    try:
        for line in Path(path).read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
    except FileNotFoundError:
        pass
    return out


CFG = {
    "BIND": "127.0.0.1", "PORT": "8088", "LAN_BIND": "", "INTERVAL": "60", "DEVICE_INTERVAL": "60",
    "GATEWAY": "", "WAN_TARGET": "1.1.1.1", "HTTPS_URL": "https://www.google.com/generate_204",
    "DNS_TEST_NAME": "example.com", "PIHOLE_URL": "", "PIHOLE_CONTROLS": "0", "PIHOLE_LISTS": "0", "PIHOLE_BLOCK": "0", "SYSTEM_CONTROLS": "0", "UPDATE_BUTTON": "1",
    "AI_ENABLED": "0", "AI_ASSISTANT": "", "AI_MODEL": "", "NTFY_URL": "", "DESKTOP_NOTIFY": "1", "SPEEDTEST_EVERY_MIN": "60",
    "RETENTION_DAYS": "30", "ADGUARD_URL": "", "ROUTER": "generic", "STYLE": "scifi", "REMOTE_DESKTOP": "0", "RDP_KIND": "gnome", "RDP_USER": "remote",
    "HA_URL": "", "HA_MAC": "", "HA_FAIL_N": "3", "HA_EVERY": "15", "HA_SSH": "", "HA_RESTART_CMD": "", "HA_FIX_AFTER": "240", "SLIP_COLLECTOR": "https://collector.ncc-blocklist.workers.dev", "SLIP_PULL": "0", "HA_ANNOUNCE_SCRIPT": "alexa_announcement",
}
CFG.update(load_env(BASE / "config" / "ncc.env"))
SECRETS = load_env(Path.home() / ".config" / "ncc" / "secrets.env")


def load_csrf():
    """Keep the CSRF token across restarts so an open dashboard window can still save (file is chmod 600)."""
    f = DATA / ".csrf"
    try:
        t = f.read_text().strip()
        if len(t) >= 32:
            return t
    except OSError:
        pass
    t = secrets.token_urlsafe(24)
    fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(t)
    return t


CSRF = load_csrf()
STOP = threading.Event()
LOCK = threading.Lock()
VERSION = "2.2.0"  # 2026-12-31: NCC Blocklist for new Pi-hole installs, slipped-ad catcher with opt-in sharing, solid phone header (2.1.0: 2026-12-27: home Wi-Fi link (PIN, no guests), Private/Guest tags, Home Assistant auto-fix (2.0.3: phone alerts with emoji in the title arrive (2.0.2: button fixes (block/unblock false error, restarts verify, clear errors) (2.0.1: internet-provider report for any company (2.0: 2026-12-27: offline alerts, internet-provider report, Wi-Fi channel advisor, bedtime + downtime groups, Alexa announcements, friend ad blocker controls, AT&T gateway tools (sign-in, speed test, connections, channel + band restarts), live list folds repeats, 4 new looks, what's-new intro (2026-12-22: Home Assistant alerts within about a minute (1.9.2: 2026-12-21: Home Assistant up/down alerts, "Connected by" column, live device list, clearer network map (1.9.1: 2026-11-30: deleted and long-gone devices stay out of the inventory (1.9: 2026-11-29: live lookups for one device, delete devices from the inventory (1.8: 2026-11-18: AI answers on your own signed-in devices (1.7: 2026-11-18, Pi-hole DNS activity panel stacks on phones (1.6: 2026-11-16, phone menu button says Menu, LIVE text on phones (1.5: 2026-11-16, battery chip by LIVE, true battery %, iPad fixes; 1.4: 2026-11-13, phone layout with a ☰ menu, remote desktop sign-in steps, ports list; 1.2: 2026-11-04, default look, Display mode live DNS lookups + light theme (1.1: 2026-10-30, Pause, Debian/Pi remote desktop; 1.0: first official version, 2026-10-26))))))))))))))
STATE = {"started": time.time(), "last": {}, "pihole": {"configured": False}, "devices": [],
         "gateway": {}, "security": {}, "listeners": []}


_SSL = {}


def ssl_ctx(insecure=False):
    """Build each SSL context once; creating one per request churns memory."""
    if insecure not in _SSL:
        c = ssl.create_default_context()
        if insecure:
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
        _SSL[insecure] = c
    return _SSL[insecure]


def log(*a):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), *a, flush=True)


def run(cmd, timeout=10):
    if WIN:
        return W.run(cmd, timeout)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return -1, ""


# ---------------------------------------------------------------- database
@contextmanager
def db():
    """Commit and *close* - `with sqlite3.connect()` alone leaves the connection (and its page cache) open."""
    c = sqlite3.connect(DATA / "ncc.db", timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA cache_size=-256")
    try:
        with c:
            yield c
    finally:
        c.close()


def init_db():
    with db() as c:
        c.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS checks(ts INTEGER PRIMARY KEY, internet INTEGER, gw_ok INTEGER,
          gw_ms REAL, gw_loss REAL, wan_ms REAL, wan_loss REAL, https_ok INTEGER, https_ms REAL,
          dns_ok INTEGER, dns_ms REAL, pihole_ok INTEGER, cpu REAL, mem REAL, temp REAL,
          rx_bps REAL, tx_bps REAL);
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER,
          level TEXT, kind TEXT, msg TEXT);
        CREATE TABLE IF NOT EXISTS devices(mac TEXT PRIMARY KEY, ip TEXT, name TEXT, vendor TEXT,
          conn TEXT, gw_status TEXT, gw_last TEXT, first_seen INTEGER, last_seen INTEGER,
          ping_ok INTEGER, ping_ts INTEGER, baseline INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
        CREATE TABLE IF NOT EXISTS usage(day TEXT PRIMARY KEY, rx INTEGER DEFAULT 0, tx INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS speedtests(ts INTEGER PRIMARY KEY, down_mbps REAL, up_mbps REAL,
          ping_ms REAL, jitter_ms REAL, colo TEXT, trigger TEXT);
        """)
        cols = {r[1] for r in c.execute("PRAGMA table_info(devices)")}
        if "label" not in cols:
            c.execute("ALTER TABLE devices ADD COLUMN label TEXT")
        if "dtype" not in cols:
            c.execute("ALTER TABLE devices ADD COLUMN dtype TEXT")
        if "maker" not in cols:
            c.execute("ALTER TABLE devices ADD COLUMN maker TEXT")
        if "net" not in cols:  # which network: "private" (home Wi-Fi or cable) or "guest" (guest Wi-Fi)
            c.execute("ALTER TABLE devices ADD COLUMN net TEXT")


def kv_get(k, default=None):
    with db() as c:
        r = c.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
    return json.loads(r["v"]) if r else default


# ---------------------------------------------------------------- user settings (Tools & settings tab)
WEEKLY_SECTIONS = ("internet", "speed", "data", "pihole", "devices", "signins", "sites", "laptop")
SESSION_HOURS = (1, 12, 24, 168, 720)       # how long a sign-in lasts: 1 h, 12 h, 1 day, 7 days, 30 days
LIVE_PERIODS = (1, 2, 5, 10)                 # seconds between live dashboard updates
SPEED_EVERY = (10, 30, 60, 120, 180, 360, 720)  # minutes between scheduled speed tests
# The lists above are the menu choices; "Custom…" in the dashboard can pick any whole number in these ranges.
CUSTOM = {"live_period": (1, 60, "Update speed must be 1 to 60 seconds."),
          "speedtest_every_min": (10, 1440, "Speed tests can repeat every 10 minutes to 24 hours."),
          "site_interval_min": (1, 1440, "Website checks can run every 1 minute to 24 hours."),
          "web_session_h": (1, 720, "A sign-in can last 1 hour to 30 days."),
          "pin_session_h": (1, 720, "A sign-in can last 1 hour to 30 days.")}


def whole(v, lo, hi):
    return isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi


def settings():
    try:
        every = int(CFG["SPEEDTEST_EVERY_MIN"])
    except ValueError:
        every = 60
    s = {"live_period": 1, "speedtest_mode": "every", "speedtest_every_min": every, "speedtest_at": "03:00", "web_access": False,
         "web_session_h": 168, "pin_session_h": 720, "weekly_report": True, "weekly_day": 6, "weekly_hour": 18,
         "weekly_sections": list(WEEKLY_SECTIONS), "update_check": True, "speed_quiet_on": False, "speed_quiet_from": "23:00", "speed_quiet_to": "07:00",
         "speed_alert_mbps": 0, "data_cap_gb": 0, "billing_day": 1, "site_interval_min": 5, "site_fail_n": 2, "site_slow_ms": 0,
         "look_style": "", "look_theme": "", "look_accent": "cyan"}  # default look; "" = from the install (STYLE)
    s.update(kv_get("settings", {}) or {})
    return s


LOOKS = {"look_style": ("scifi", "hacker", "clean", "glass", "arcade", "cozy", "mission"), "look_theme": ("dark", "light", "auto"),
         "look_accent": ("cyan", "green", "purple", "orange", "pink")}


def default_look():
    """The look a browser starts with until its user picks their own (Tools & settings -> Appearance)."""
    s = settings()
    style = s.get("look_style") if s.get("look_style") in LOOKS["look_style"] else (CFG["STYLE"] if CFG["STYLE"] in LOOKS["look_style"] else "scifi")
    theme = s.get("look_theme") if s.get("look_theme") in LOOKS["look_theme"] else ("light" if style == "clean" else "dark")
    accent = s.get("look_accent") if s.get("look_accent") in LOOKS["look_accent"] else "cyan"
    return {"style": style, "theme": theme, "accent": accent}


def fill_look(page):
    d = default_look()
    return page.replace("__STYLE__", d["style"]).replace("__THEME__", d["theme"]).replace("__ACCENT__", d["accent"])


def save_settings(body):
    s = settings()
    for k, (lo, hi, msg) in CUSTOM.items():
        if k in body:
            if not whole(body[k], lo, hi):
                raise ValueError(msg)
            s[k] = body[k]
    if "speedtest_mode" in body:
        if body["speedtest_mode"] not in ("every", "daily", "off"):
            raise ValueError("Unknown speed test schedule.")
        s["speedtest_mode"] = body["speedtest_mode"]
    if "speedtest_at" in body:
        if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", str(body["speedtest_at"])):
            raise ValueError("Time must look like 03:00.")
        s["speedtest_at"] = body["speedtest_at"]
    if "ai_assistant" in body:
        if body["ai_assistant"] not in list(AI_TOOLS) + ["off"]:
            raise ValueError("Unknown AI assistant.")
        s["ai_assistant"] = body["ai_assistant"]
    if "web_access" in body:
        s["web_access"] = body["web_access"] is True
        if not s["web_access"]:
            kv_set("settings", s)
            kick_streams()  # web visitors watching right now are cut off
    if "update_check" in body:
        s["update_check"] = body["update_check"] is True
    if "weekly_report" in body:
        s["weekly_report"] = body["weekly_report"] is True
    if "weekly_day" in body:
        if body["weekly_day"] not in range(7):
            raise ValueError("Unknown day.")
        s["weekly_day"] = body["weekly_day"]
    if "weekly_hour" in body:
        if body["weekly_hour"] not in range(24):
            raise ValueError("Unknown hour.")
        s["weekly_hour"] = body["weekly_hour"]
    hhmm = r"([01]\d|2[0-3]):[0-5]\d"
    if "speed_quiet_on" in body:
        s["speed_quiet_on"] = body["speed_quiet_on"] is True
    for k in ("speed_quiet_from", "speed_quiet_to"):
        if k in body:
            if not re.fullmatch(hhmm, str(body[k])):
                raise ValueError("Time must look like 23:00.")
            s[k] = body[k]
    checks = {"speed_alert_mbps": (0, 5000, "Slow-speed alert must be 0 (off) to 5000 Mbps."),
              "data_cap_gb": (0, 100000, "Data cap must be 0 (none) to 100000 GB."),
              "billing_day": (1, 28, "Billing day must be 1 to 28."),
              "site_slow_ms": (0, 60000, "Slow limit must be 0 (off) to 60000 ms.")}
    for k, (lo, hi, msg) in checks.items():
        if k in body:
            if not isinstance(body[k], int) or isinstance(body[k], bool) or not lo <= body[k] <= hi:
                raise ValueError(msg)
            s[k] = body[k]
    if "site_fail_n" in body:
        if body["site_fail_n"] not in (1, 2, 3, 5):
            raise ValueError("Unknown number of failures.")
        s["site_fail_n"] = body["site_fail_n"]
    for k, ok in LOOKS.items():
        if k in body:
            if body[k] not in ok:
                raise ValueError("Unknown style, theme or accent color.")
            s[k] = body[k]
    if "weekly_sections" in body:
        if not isinstance(body["weekly_sections"], list) or not set(body["weekly_sections"]) <= set(WEEKLY_SECTIONS):
            raise ValueError("Unknown report section.")
        s["weekly_sections"] = [x for x in WEEKLY_SECTIONS if x in body["weekly_sections"]]
    kv_set("settings", s)
    return s


def kv_set(k, v):
    with db() as c:
        c.execute("INSERT OR REPLACE INTO kv VALUES(?,?)", (k, json.dumps(v)))


# ---------------------------------------------------------------- events / notify
_last_notify = {}
NTFY_FILE = DATA / ".ntfy"  # own file, so rewriting secrets.env (e.g. a new Pi-hole password) can't erase it


def ntfy_url():
    try:
        u = NTFY_FILE.read_text().strip()
    except OSError:
        u = ""
    return u or CFG.get("NTFY_URL") or SECRETS.get("NTFY_URL") or ""


def new_ntfy_topic():
    url = f"https://ntfy.sh/ncc-{secrets.token_hex(10)}"
    fd = os.open(NTFY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(url + "\n")
    _last_notify.clear()
    return url


# Optional: ntfy.sh also emails each alert (free, ~16 emails a day). For a Family Setup Apple Watch, which can't run
# the ntfy app but does get Mail. The address lives in its own 600 file and is never logged or shown in full.
EMAIL_FILE = DATA / ".alert_email"
EMAIL_RE = re.compile(r"^[^@\s<>\"',;]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")


ALERT_EMAILS_MAX = 5


def alert_emails():
    """Every address that gets email copies of alerts (one per line in data/.alert_email)."""
    try:
        return [x.strip() for x in EMAIL_FILE.read_text().splitlines() if x.strip()]
    except OSError:
        return []


def set_alert_emails(addrs):
    clean = []
    for addr in addrs:
        addr = (addr or "").strip()
        if not addr:
            continue
        if len(addr) > 254 or not EMAIL_RE.match(addr):
            raise ValueError(f"\"{addr[:60]}\" doesn't look like an email address.")
        if addr.lower() not in (c.lower() for c in clean):
            clean.append(addr)
    if len(clean) > ALERT_EMAILS_MAX:
        raise ValueError(f"Up to {ALERT_EMAILS_MAX} alert emails.")
    if not clean:
        EMAIL_FILE.unlink(missing_ok=True)
        return []
    fd = os.open(EMAIL_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write("\n".join(clean) + "\n")
    return clean


def mask_email(addr):
    if "@" not in addr:
        return ""
    user, dom = addr.split("@", 1)
    return f"{user[:1]}{'•' * min(6, max(1, len(user) - 1))}@{dom}"


# ---- email goes out through the user's own Gmail (ntfy.sh stopped sending email for accounts-free users in 2026).
# data/.smtp holds {user, pass} (a Google app password), mode 600; it is never sent to the browser or logged.
SMTP_FILE = DATA / ".smtp"


def smtp_conf():
    try:
        c = json.loads(SMTP_FILE.read_text())
        return c if c.get("user") and c.get("pass") else None
    except (OSError, ValueError):
        return None


def _smtp_login(user, pw):
    s = smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=15, context=ssl.create_default_context())
    try:
        s.login(user, pw)
    except smtplib.SMTPAuthenticationError:
        s.close()
        raise
    except smtplib.SMTPServerDisconnected:  # Gmail hangs up instead of answering for some unknown addresses
        s.close()
        raise smtplib.SMTPAuthenticationError(535, b"disconnected during login")
    except Exception:
        s.close()
        raise
    return s


def set_smtp(user, pw):
    """Check the Gmail address + app password with a real login before saving them."""
    user, pw = (user or "").strip(), re.sub(r"\s+", "", pw or "")
    if len(user) > 254 or not EMAIL_RE.match(user):
        raise ValueError("That doesn't look like a Gmail address.")
    if not re.fullmatch(r"[A-Za-z]{16}", pw):
        raise ValueError("An app password is 16 letters (Google shows it in 4 groups of 4).")
    try:
        _smtp_login(user, pw).quit()
    except smtplib.SMTPAuthenticationError:
        raise ValueError("Gmail didn't accept that address and app password. Check both and try again.")
    except (OSError, smtplib.SMTPException) as e:
        raise RuntimeError(f"Couldn't reach Gmail ({type(e).__name__}). Is the internet up?")
    fd = os.open(SMTP_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump({"user": user, "pass": pw}, fh)
    return user


def send_email(to, subject, body):
    """Send one email to each address in `to` over a single Gmail connection. Returns how many went out."""
    c = smtp_conf()
    if not c:
        return 0
    sent = 0
    s = _smtp_login(c["user"], c["pass"])
    try:
        for addr in to:
            m = EmailMessage()
            m["From"], m["To"], m["Subject"] = f"Network Command Center <{c['user']}>", addr, subject
            m["Date"], m["Message-ID"] = formatdate(localtime=True), make_msgid(domain="ncc.local")
            m.set_content(body)
            try:
                s.send_message(m)
                sent += 1
            except smtplib.SMTPException as e:  # never log the address
                log("email failed:", type(e).__name__)
    finally:
        try:
            s.quit()
        except Exception:
            pass
    return sent


def send_ntfy(title, msg, level, email_copy=True):
    """Push to the ntfy topic and email a copy, if set. Returns (push_ok, email_ok or None when no email is set)."""
    url, emails = ntfy_url(), (alert_emails() if email_copy else [])
    mail = None
    if emails:
        try:
            mail = send_email(emails, title, msg) == len(emails)
        except Exception as e:  # never let a mail problem stop the push
            log("alert email failed:", type(e).__name__)
            mail = False
    if not url:
        return False, mail
    tags = {"crit": "rotating_light", "warn": "warning"}.get(level, "white_check_mark")
    # HTTP headers are Latin-1 only: an emoji or other non-Latin-1 title is sent RFC 2047-encoded (ntfy decodes it)
    try:
        title.encode("latin-1")
    except UnicodeEncodeError:
        title = "=?UTF-8?B?" + base64.b64encode(title.encode()).decode() + "?="
    headers = {"Title": title, "Tags": tags, "Priority": "high" if level == "crit" else "default"}
    try:
        urllib.request.urlopen(urllib.request.Request(url, data=msg.encode(), headers=headers), timeout=8).close()
        return True, mail
    except Exception as e:  # never let notification failures break collection
        log("ntfy failed:", type(e).__name__)
        return False, mail


_log_seen = {}


def log_once(key, *msg, period=3600):
    """Log a line at most once per period per key (internet bots hit the public address all day)."""
    now = time.time()
    if now - _log_seen.get(key, 0) < period:
        return
    if len(_log_seen) > 2000:
        _log_seen.clear()
    _log_seen[key] = now
    log(*msg)


def event(level, kind, msg, notify=True):
    with db() as c:
        c.execute("INSERT INTO events(ts,level,kind,msg) VALUES(?,?,?,?)", (int(time.time()), level, kind, msg))
    log(f"[{level}] {kind}: {msg}")
    if notify and level in ("warn", "crit") or notify == "phone":
        now = time.time()
        key = msg if kind in ("new-device", "web-signin", "web-reset", "site-down", "site-up", "ha-up", "device-offline", "device-back") else kind  # every new device / web sign-in gets its own alert
        if now - _last_notify.get(key, 0) < 900:  # 15-minute rate limit per kind
            return
        _last_notify[key] = now
        if CFG["DESKTOP_NOTIFY"] == "1" and WIN:
            W.notify(f"NCC: {kind}", msg)
        elif CFG["DESKTOP_NOTIFY"] == "1" and shutil.which("notify-send"):
            run(["notify-send", "-a", "Network Command Center",
                 "-u", "critical" if level == "crit" else "normal", f"NCC: {kind}", msg], 5)
        maybe_announce(kind, msg)
        return send_ntfy(f"NCC: {kind}", msg, level)


# ---- Alexa announcements (asked for 2026-12-23): chosen alerts are also spoken on the Echo speakers through Home
# Assistant script (HA_ANNOUNCE_SCRIPT, default script.alexa_announcement; it gets "message" and "chime" fields). Only when a phone alert goes out (same 15-minute limit), never in quiet hours.
# Alexa needs the internet, so "internet down" can't be spoken, but "internet back" can.
ANNOUNCE_KINDS = {"internet-recovered": "Internet back", "device-offline": "Important device offline",
                  "device-back": "Important device back", "new-device": "New device joined", "pihole-off": "Ad blocker off",
                  "pihole-on": "Ad blocker back on", "slow-speed": "Slow internet", "site-down": "Website down",
                  "laptop-off": "Laptop shutting down", "web-signin": "Someone signed in to the dashboard"}


def announce_cfg():
    c = {"on": False, "kinds": ["internet-recovered", "device-offline", "device-back", "pihole-off", "new-device"],
         "quiet_on": True, "quiet_from": "22:00", "quiet_to": "08:00", "chime": True}
    c.update(kv_get("announce", {}) or {})
    return c


def save_announce(b):
    c = announce_cfg()
    if "on" in b:
        c["on"] = b["on"] is True
    if "kinds" in b:
        if not isinstance(b["kinds"], list) or not set(b["kinds"]) <= set(ANNOUNCE_KINDS):
            raise ValueError("Unknown alert type.")
        c["kinds"] = [k for k in ANNOUNCE_KINDS if k in b["kinds"]]
    for k in ("quiet_on", "chime"):
        if k in b:
            c[k] = b[k] is True
    for k in ("quiet_from", "quiet_to"):
        if k in b:
            if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", str(b[k])):
                raise ValueError("Time must look like 22:00.")
            c[k] = b[k]
    kv_set("announce", c)
    return c


def _quiet(c):
    if not c["quiet_on"]:
        return False
    now = time.strftime("%H:%M")
    a, b = c["quiet_from"], c["quiet_to"]
    return (a <= now < b) if a < b else (now >= a or now < b)


def ha_announce(text):
    url = _ha_url()
    if not url or not HA_TOKEN_FILE.exists():
        raise RuntimeError("Home Assistant isn't set up for the dashboard (HA_URL and its token).")
    tok = HA_TOKEN_FILE.read_text().strip()
    hdr = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}
    chime = announce_cfg()["chime"]
    # 2026-12-27: the script sends to the "Everywhere" group, which goes silent when that group is offline. So send
    # straight to the Echos that are online (their notify.*_announce / *_speak entities), skipping offline ones.
    try:
        with urllib.request.urlopen(urllib.request.Request(url.rstrip("/") + "/api/states", headers=hdr), timeout=15) as r:
            states = json.loads(r.read())
        end = "_announce" if chime else "_speak"
        live = [x["entity_id"] for x in states if x["entity_id"].startswith("notify.") and x["entity_id"].endswith(end)
                and x.get("state") != "unavailable"]
        allg = [e for e in live if e.startswith("notify.everywhere")]
        targets = allg or live
    except (OSError, ValueError, KeyError, TypeError):
        targets = None
    if targets:
        body = json.dumps({"entity_id": targets, "message": text[:300]}).encode()
        path = "/api/services/notify/send_message"
    else:  # couldn't tell (or none online): fall back to the Home Assistant script
        body = json.dumps({"message": text[:300], "chime": chime}).encode()
        script = re.sub(r"[^a-z0-9_]", "", CFG.get("HA_ANNOUNCE_SCRIPT", "alexa_announcement").lower().split("script.")[-1])
        path = "/api/services/script/" + (script or "alexa_announcement")
    req = urllib.request.Request(url.rstrip("/") + path, data=body, method="POST", headers=hdr)
    with urllib.request.urlopen(req, timeout=15) as r:
        r.read(256)
    return targets


def _spoken(msg):
    first = re.split(r"(?<=[.!?])\s", msg.strip(), 1)[0]
    first = re.sub(r"\([^)]*\)", "", first)                     # drop (MAC, vendor) style details
    first = re.sub(r"\b[0-9a-f]{2}(:[0-9a-f]{2}){5}\b", "", first, flags=re.I)
    first = re.sub(r"\b\d{1,3}(\.\d{1,3}){3}\b", "", first)     # IP addresses don't read well aloud
    first = re.sub(r"\b(\d+\+?) min\b", r"\1 minutes", first)
    return "Network alert. " + re.sub(r"\s+([.,!?:])", r"\1", re.sub(r"\s+", " ", first)).strip().rstrip(":")


def maybe_announce(kind, msg):
    try:
        c = announce_cfg()
        if not c["on"] or kind not in c["kinds"] or _quiet(c):
            return
        threading.Thread(target=lambda: _announce_safe(_spoken(msg)), daemon=True).start()
    except Exception as e:
        log("announce error:", repr(e))


def _announce_safe(text):
    try:
        ha_announce(text)
    except Exception as e:
        log("Alexa announcement failed:", type(e).__name__)


# ---------------------------------------------------------------- network checks
def default_gateway():
    if CFG["GATEWAY"]:
        return CFG["GATEWAY"]
    if WIN:
        return W.iface().get("gateway")
    _, out = run(["ip", "route", "show", "default"])
    m = re.search(r"default via (\S+)", out)
    return m.group(1) if m else None


def local_iface():
    if WIN:
        return {k: v for k, v in W.iface().items() if k in ("dev", "ip", "subnet")}
    _, out = run(["ip", "-j", "route", "show", "default"])
    try:
        r = json.loads(out)[0]
        dev = r["dev"]
        _, a = run(["ip", "-j", "addr", "show", dev])
        info = next(x for x in json.loads(a)[0]["addr_info"] if x["family"] == "inet")
        net = ipaddress.ip_network(f"{info['local']}/{info['prefixlen']}", strict=False)
        return {"dev": dev, "ip": info["local"], "subnet": str(net)}
    except Exception:
        return {}


def ping(host, count=3, timeout=1):
    if WIN:
        return W.ping(host, count, timeout)
    code, out = run(["ping", "-n", "-q", "-c", str(count), "-W", str(timeout), "-i", "0.3", host],
                    count * timeout + 5)
    loss = re.search(r"([\d.]+)% packet loss", out)
    rtt = re.search(r"= [\d.]+/([\d.]+)/", out)
    return {"ok": code == 0, "loss": float(loss.group(1)) if loss else 100.0,
            "ms": float(rtt.group(1)) if rtt else None}


def https_check(url):
    t = time.monotonic()
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "ncc/1.0"})
        with urllib.request.urlopen(req, timeout=8, context=ssl_ctx()) as r:
            r.read(256)
            return {"ok": r.status < 500, "ms": round((time.monotonic() - t) * 1000, 1)}
    except urllib.error.HTTPError as e:
        return {"ok": e.code < 500, "ms": round((time.monotonic() - t) * 1000, 1)}
    except Exception as e:
        return {"ok": False, "ms": None, "err": type(e).__name__}


def dig_a(server, name, timeout=2):
    """A-record answers from one DNS server (list of addresses; empty if none or no reply)."""
    if WIN or not shutil.which("dig"):
        return W.dns_a(name, server, timeout)["ips"] if WIN else []
    _, out = run(["dig", "+short", f"+time={timeout}", "+tries=2", "@" + server, name, "A"], 4 * timeout)
    return [x for x in out.split() if re.fullmatch(r"[\d.]+", x)]


def dns_check(name, server=None):
    if WIN:
        server = server or W.system_dns()
        if not server:
            return {"ok": False, "ms": None}
        r = W.dns_a(name, server)
        return {"ok": r["ok"], "ms": r["ms"]}
    cmd = ["dig", "+time=2", "+tries=1", "+noall", "+answer", "+stats", name]
    if server:
        cmd.insert(1, "@" + server)
    code, out = run(cmd, 6)
    ms = re.search(r"Query time: (\d+) msec", out)
    answered = bool(re.search(r"\sIN\s+(A|CNAME)\s", out))
    return {"ok": code == 0 and answered, "ms": float(ms.group(1)) if ms else None}


# ---------------------------------------------------------------- system metrics
_cpu_prev = {}


def cpu_pct(key):
    if WIN:
        idle, total = W.cpu_times()
    else:
        with open("/proc/stat") as f:
            v = list(map(int, f.readline().split()[1:]))
        idle, total = v[3] + v[4], sum(v)
    cpu, prev = None, _cpu_prev.get(key)
    if prev:
        dt = total - prev[1]
        cpu = round(100 * (1 - (idle - prev[0]) / dt), 1) if dt else 0.0
    _cpu_prev[key] = (idle, total)
    return cpu


def meminfo():
    if WIN:
        return W.meminfo()
    mi = {}
    with open("/proc/meminfo") as f:
        for line in f:
            k, val = line.split(":")
            mi[k] = int(val.split()[0]) * 1024
    return mi


def battery():
    """Battery % and charging state, cheap enough to read every live frame (sysfs only).
    Plugged in comes from the charger (Mains supply), because the battery itself can keep
    saying "Full" for minutes after the cable is pulled."""
    bp = Path("/sys/class/power_supply/BAT0")
    if not bp.exists():
        return None

    def rd(f):
        try:
            return int(f.read_text())
        except (OSError, ValueError):
            return None
    try:
        status = (bp / "status").read_text().strip()
    except OSError:
        return None
    plugged = None
    for ps in Path("/sys/class/power_supply").iterdir():
        try:
            if (ps / "type").read_text().strip() == "Mains":
                plugged = bool(plugged) or rd(ps / "online") == 1
        except OSError:
            pass
    # Some batteries report "capacity" against the design size, so a worn battery
    # shows e.g. 82% when full. Use charge (or energy) now ÷ full, like GNOME does.
    now, full = rd(bp / "charge_now"), rd(bp / "charge_full")
    if not (now is not None and full):
        now, full = rd(bp / "energy_now"), rd(bp / "energy_full")
    design = rd(bp / "charge_full_design") or rd(bp / "energy_full_design")
    pct = round(min(100, 100 * now / full)) if now is not None and full else rd(bp / "capacity")
    if plugged is False and status in ("Full", "Not charging", "Unknown"):
        status = "Discharging"
    elif plugged and status == "Full":
        pct = 100
    bat = {"pct": pct, "status": status, "plugged": plugged}
    if full and design:
        bat["health"] = round(min(100, 100 * full / design))
    return bat


def cpu_temp():
    if WIN:
        return None  # Windows only shares CPU temperature with admin tools
    for z in Path("/sys/class/thermal").glob("thermal_zone*"):
        try:
            if (z / "type").read_text().strip() == "x86_pkg_temp":
                return int((z / "temp").read_text()) / 1000
        except Exception:
            pass
    return None


def net_dev(dev):
    """(rx_bytes, tx_bytes) for one interface from /proc/net/dev."""
    if WIN:
        return W.net_dev(dev)
    with open("/proc/net/dev") as f:
        for line in f:
            if line.strip().startswith(dev + ":"):
                v = line.split(":", 1)[1].split()
                return int(v[0]), int(v[8])
    return None


def uptime_s():
    return W.uptime() if WIN else float(open("/proc/uptime").read().split()[0])


def sysmetrics():
    if WIN:
        cpu, mi, du = cpu_pct("main"), meminfo(), shutil.disk_usage(os.environ.get("SystemDrive", "C:") + "\\")
        return {"cpu": cpu, "cores": os.cpu_count(), "load": None, "mem_total": mi["MemTotal"], "mem_avail": mi["MemAvailable"],
                "mem_pct": round(100 * (1 - mi["MemAvailable"] / mi["MemTotal"]), 1),
                "swap_total": mi["SwapTotal"], "swap_used": mi["SwapTotal"] - mi["SwapFree"],
                "disk_total": du.total, "disk_free": du.free, "disk_pct": round(100 * du.used / du.total, 1),
                "disk_name": os.environ.get("SystemDrive", "C:"), "temp": None, "temps": {}, "battery": W.battery(),
                "uptime": W.uptime(), "ncc_rss": W.own_rss(), "os": "windows"}
    cpu = cpu_pct("main")
    mi = meminfo()
    st = os.statvfs("/")
    temps = {}
    for z in Path("/sys/class/thermal").glob("thermal_zone*"):
        try:
            temps[(z / "type").read_text().strip()] = int((z / "temp").read_text()) / 1000
        except Exception:
            pass
    for h in Path("/sys/class/hwmon").glob("hwmon*"):
        try:
            if (h / "name").read_text().strip() != "coretemp":
                continue
            for t in h.glob("temp*_input"):
                lbl = t.with_name(t.name.replace("_input", "_label"))
                key = lbl.read_text().strip() if lbl.exists() else t.name
                temps["coretemp " + key] = int(t.read_text()) / 1000
        except Exception:
            pass
    cpu_temp = temps.get("x86_pkg_temp") or temps.get("coretemp Package id 0")
    bat = battery()
    load = open("/proc/loadavg").read().split()[:3]
    return {
        "cpu": cpu, "cores": os.cpu_count(), "load": [float(x) for x in load],
        "mem_total": mi["MemTotal"], "mem_avail": mi["MemAvailable"],
        "mem_pct": round(100 * (1 - mi["MemAvailable"] / mi["MemTotal"]), 1),
        "swap_total": mi.get("SwapTotal", 0), "swap_used": mi.get("SwapTotal", 0) - mi.get("SwapFree", 0),
        "disk_total": st.f_blocks * st.f_frsize, "disk_free": st.f_bavail * st.f_frsize,
        "disk_pct": round(100 * (1 - st.f_bavail / st.f_blocks), 1),
        "temp": cpu_temp, "temps": temps, "battery": bat,
        "uptime": float(open("/proc/uptime").read().split()[0]),
        "ncc_rss": int(re.search(r"VmRSS:\s+(\d+)", open("/proc/self/status").read()).group(1)) * 1024,
    }


# ---------------------------------------------------------------- AT&T gateway (BGW210 status pages)
def gw_fetch(path, timeout=10):
    if CFG["ROUTER"] != "att":  # these status pages exist only on AT&T gateways (BGW210/BGW320 family)
        raise RuntimeError("router stats are only for AT&T gateways (ROUTER=att)")
    gw = default_gateway()
    with urllib.request.urlopen(f"http://{gw}{path}", timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def _cell(s):
    s = re.sub(r"<br\s*/?>", "\n", s)
    s = re.sub(r"<img[^>]*alt=\"([^\"]*)\"[^>]*>", r" (\1)", s)
    return html.unescape(re.sub(r"<[^>]+>", "", s)).replace("\xa0", " ").strip()


def gw_rows(page):
    return [(_cell(k), _cell(v)) for k, v in re.findall(r"<th[^>]*>(.*?)</th>\s*<td[^>]*>(.*?)</td>", page, re.S)]


_wan_prev = None


def gateway_broadband():
    """Parse broadbandstatistics.ha (read-only status page, no login)."""
    global _wan_prev
    rows = gw_rows(gw_fetch("/cgi-bin/broadbandstatistics.ha"))
    d = {}
    for k, v in rows:
        d.setdefault(k, v)  # first occurrence = IPv4 / WAN interface section
    out = {"connection": d.get("Broadband Connection"), "source": d.get("Broadband Connection Source"),
           "type": d.get("Broadband Network Type"), "line": d.get("Line State"),
           "speed": d.get("Current Speed (Mbps)"), "rx_drops": d.get("Receive Drops"),
           "tx_drops": d.get("Transmit Drops"), "rx_errors": d.get("Receive Errors"),
           "tx_errors": d.get("Transmit Errors"), "ipv6": d.get("Status")}
    try:
        rx, tx, now = int(d["Receive Bytes"]), int(d["Transmit Bytes"]), time.time()
        out["rx_total"], out["tx_total"] = rx, tx
        if _wan_prev and rx == _wan_prev[0] and tx == _wan_prev[1] and now - _wan_prev[2] < 3:
            return out  # the gateway refreshes its counters every second or two: wait for new numbers, don't report 0
        if _wan_prev and rx >= _wan_prev[0] and tx >= _wan_prev[1]:
            dt = now - _wan_prev[2]
            out["rx_bps"] = round((rx - _wan_prev[0]) * 8 / dt)
            out["tx_bps"] = round((tx - _wan_prev[1]) * 8 / dt)
        _wan_prev = (rx, tx, now)
        out["rx_total"], out["tx_total"] = rx, tx
    except (KeyError, ValueError):
        pass
    return out


def gateway_sysinfo():
    info = {}
    for k, v in gw_rows(gw_fetch("/cgi-bin/sysinfo.ha")):
        if k in ("Manufacturer", "Model Number", "Software Version", "Time Since Last Reboot"):
            info[k] = v
    return info


def gateway_devices():
    page = gw_fetch("/cgi-bin/devices.ha", 20)
    devs = []
    for blk in re.split(r"<tr><th scope=\"row\">MAC Address</th>", page)[1:]:
        d = {}
        for k, v in gw_rows("<tr><th>MAC Address</th>" + blk):
            d.setdefault(k, v)
        mac = d.get("MAC Address", "").lower()
        if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            continue
        ip, name = "", d.get("Name", "")
        if "IPv4 Address / Name" in d:
            parts = [p.strip() for p in d["IPv4 Address / Name"].split("/", 1)]
            ip, name = parts[0], parts[1] if len(parts) > 1 else ""
        conn = d.get("Connection Type", "")
        band = re.search(r"(2\.4|5) GHz", conn)
        sig = re.search(r"Wi-Fi (\d) bars", conn)
        typ = re.search(r"Type:\s*(Guest|Home)", conn)
        net = ("guest" if typ.group(1) == "Guest" else "private") if typ else ("private" if conn.startswith("Ethernet") else "")
        if conn.startswith("Wi-Fi"):
            conn_s = "Wi-Fi " + (band.group(0) if band else "")
        else:
            conn_s = conn.split("\n")[0].strip()
        devs.append({"mac": mac, "ip": ip, "name": name, "status": d.get("Status", ""),
                     "last": d.get("Last Activity", ""), "conn": conn_s.strip(), "net": net,
                     "signal": int(sig.group(1)) if sig else None})
    return devs


# ---------------------------------------------------------------- vendor lookup (local IEEE OUI db)
_oui = {}


def vendors(macs):
    need = {m[:8].replace(":", "").upper() for m in macs} - set(_oui)
    if need:
        f = Path("/usr/share/ieee-data/oui.csv")
        if f.exists():
            import csv
            with f.open(newline="", encoding="utf-8", errors="replace") as fh:
                for row in csv.reader(fh):
                    if len(row) > 2 and row[1] in need:
                        _oui[row[1]] = row[2].strip()
        for n in need:
            _oui.setdefault(n, "")
    res = {}
    for m in macs:
        if int(m[1], 16) & 2:
            res[m] = "Private / randomized MAC"
        else:
            res[m] = _oui.get(m[:8].replace(":", "").upper()) or "Unknown vendor"
    return res


def classify(name, vendor):
    s = f"{name} {vendor}".lower()
    rules = [("phone", r"iphone|android|pixel|galaxy|phone"), ("tv / media", r"tv|webos|roku|chromecast|firetv|apple tv|sonos"),
             ("laptop / pc", r"macbook|laptop|desktop|thinkpad|-pc\b|windows"),
             ("tablet", r"ipad|tablet"), ("dns / pi-hole", r"pihole|pi-hole"),
             ("raspberry pi", r"raspberry"), ("printer", r"printer|epson|brother|canon|hp inc"),
             ("smart home", r"echo|alexa|nest|ring|wyze|tuya|espressif|kasa|hue|simplelink|resideo|honeywell|amazon"),
             ("wi-fi extender", r"airties|att_4920|extender|mesh"), ("camera hub", r"vmb\d|arlo")]
    for label, rx in rules:
        if re.search(rx, s):
            return label
    return ""


def refresh_devices():
    iface = local_iface()
    try:
        gdevs = gateway_devices()
        src = "gateway"
    except Exception as e:
        log("gateway device list failed:", type(e).__name__)
        gdevs, src = [], "neighbor-table-only"
    # merge kernel neighbor table (devices this PC has talked to)
    neigh = {}
    try:
        for n in (W.neighbors() if WIN else json.loads(run(["ip", "-j", "neigh", "show"])[1])):
            if n.get("lladdr") and ":" not in n.get("dst", ""):
                mac = n["lladdr"].lower()
                # a MAC can appear under its old and new address; keep the one that answered most recently
                if mac not in neigh or "REACHABLE" in n.get("state", []):
                    neigh[mac] = (n["dst"], n.get("state", []))
    except Exception:
        pass
    bymac = {d["mac"]: d for d in gdevs}
    # the gateway's list keeps addresses from before Pi-hole took over DHCP; prefer the current lease
    leases = {}
    if PIHOLE and PIHOLE.ver == 6:
        try:
            leases = PIHOLE.leases()
        except Exception as e:
            log("pihole leases failed:", type(e).__name__)
    for mac, d in bymac.items():
        if mac in leases:
            d["ip"] = leases[mac]
        elif mac in neigh and "REACHABLE" in neigh[mac][1]:
            d["ip"] = neigh[mac][0]
    for mac, (ip, _st) in neigh.items():
        bymac.setdefault(mac, {"mac": mac, "ip": ip, "name": "", "status": "", "last": "", "conn": "", "signal": None})
        if not bymac[mac]["ip"]:
            bymac[mac]["ip"] = ip
    me = iface.get("ip")
    active = [d for d in bymac.values() if d["status"] == "on" or d["mac"] in neigh]
    # reachability: one ping to each active device with an IP in our own subnet only
    net = ipaddress.ip_network(iface["subnet"]) if iface.get("subnet") else None
    targets = [d for d in active if d["ip"] and net and ipaddress.ip_address(d["ip"]) in net]
    with ThreadPoolExecutor(8) as ex:
        res = dict(zip([d["mac"] for d in targets], ex.map(lambda d: ping(d["ip"], 3, 1)["ok"], targets)))
        # second, slower try for the ones that missed: sleeping phones/watches can take a few seconds to wake
        again = [d for d in targets if not res[d["mac"]]]
        res.update(zip([d["mac"] for d in again], ex.map(lambda d: ping(d["ip"], 4, 2)["ok"], again)))
    vend = vendors(list(bymac))
    now = int(time.time())
    baseline_done = kv_get("device_baseline_done", False)
    new_devs = []
    with db() as c:
        for mac, d in bymac.items():
            row = c.execute("SELECT * FROM devices WHERE mac=?", (mac,)).fetchone()
            seen_now = d["status"] == "on" or mac in neigh
            pok = res.get(mac)
            if row is None and not seen_now:
                continue  # the gateway also lists devices that left long ago; only add ones that are here now
            if row is None:
                c.execute("""INSERT INTO devices(mac, ip, name, vendor, conn, net, gw_status, gw_last, first_seen,
                             last_seen, ping_ok, ping_ts, baseline) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                          (mac, d["ip"], d["name"], vend[mac], d["conn"], d.get("net", ""), d["status"], d["last"],
                           now, now if seen_now else None, None if pok is None else int(pok),
                           now if pok is not None else None, 0 if baseline_done else 1))
                if baseline_done and seen_now:
                    new_devs.append(d)
            else:
                c.execute("""UPDATE devices SET ip=COALESCE(NULLIF(?,''),ip), name=COALESCE(NULLIF(?,''),name),
                             vendor=?, conn=COALESCE(NULLIF(?,''),conn), net=COALESCE(NULLIF(?,''),net), gw_status=?, gw_last=?,
                             last_seen=CASE WHEN ? THEN ? ELSE last_seen END,
                             ping_ok=COALESCE(?,ping_ok), ping_ts=CASE WHEN ? IS NULL THEN ping_ts ELSE ? END
                             WHERE mac=?""",
                          (d["ip"], d["name"], vend[mac], d["conn"], d.get("net", ""), d["status"], d["last"],
                           int(seen_now), now, None if pok is None else int(pok), pok, now, mac))
    if not baseline_done:
        kv_set("device_baseline_done", True)
        event("info", "inventory", f"Baseline inventory recorded: {len(bymac)} devices known to the gateway.", False)
    for d in new_devs:
        event("warn", "new-device", f"New device joined: {d['name'] or 'unnamed'} {d['ip']} ({d['mac']}, "
              f"{vend[d['mac']]}). Unknown is not the same as malicious - verify it is yours.")
    with db() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM devices ORDER BY gw_status='on' DESC, last_seen DESC")]
    hint_rows(rows)
    for r in rows:
        r["kind"] = "this computer" if r["ip"] == me else ("gateway" if r["ip"] == default_gateway() else classify(r["name"] or "", r["vendor"] or ""))
        r["active"] = r["gw_status"] == "on" or r["mac"] in neigh
    user_types(rows)
    with LOCK:
        STATE["devices"] = rows
        STATE["device_meta"] = {"source": src, "ts": now, "iface": iface, "pinged": len(targets),
                                "ping_replied": sum(1 for v in res.values() if v)}
    try:
        watch_tick(rows)
    except Exception as e:
        log("device watch error:", repr(e))


# ---- "Important device offline" alerts (asked for 2026-12-23): devices you mark get a phone alert when they've been
# off the network for longer than their limit, and another when they're back. Checked after every device scan.
WATCH_STATE = {}  # mac -> {"off_since": ts or None, "alerted": bool}


def watched():
    return kv_get("watch_devices", {}) or {}   # mac -> minutes


def set_watch(mac, on, minutes=5):
    mac = str(mac).lower()
    if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
        raise ValueError("bad MAC address")
    if not isinstance(minutes, int) or isinstance(minutes, bool) or not 2 <= minutes <= 1440:
        raise ValueError("Pick 2 minutes to 24 hours.")
    w = watched()
    if on is True:
        w[mac] = minutes
    else:
        w.pop(mac, None)
        WATCH_STATE.pop(mac, None)
    kv_set("watch_devices", w)
    with LOCK:
        for r in STATE["devices"]:
            r["watch"] = w.get(r["mac"])
    return {"ok": True, "mac": mac, "watch": w.get(mac)}


def watch_tick(rows):
    w, now = watched(), time.time()
    for r in rows:
        r["watch"] = w.get(r["mac"])
    if (STATE.get("last") or {}).get("gw_ok") is False:
        return  # the whole network is down; that has its own alert
    for r in rows:
        mins = w.get(r["mac"])
        if not mins:
            continue
        st = WATCH_STATE.setdefault(r["mac"], {"off_since": None, "alerted": False})
        name = r.get("label") or r.get("name") or r["mac"]
        if r.get("active"):
            if st["alerted"]:
                gone = max(1, round((now - (st["off_since"] or now)) / 60))
                event("info", "device-back", f"{name} is back on the network (it was off for about {gone} min).", "phone")
            st.update({"off_since": None, "alerted": False})
            continue
        st["off_since"] = st["off_since"] or now
        if not st["alerted"] and now - st["off_since"] >= mins * 60:
            st["alerted"] = True
            event("warn", "device-offline", f"{name} has been off the network for {mins}+ minutes. "
                  "Check its power and Wi-Fi.", "phone")


def is_private_mac(mac):
    return bool(int(mac[1], 16) & 2)


def hint_rows(rows):
    """Suggest a label for an unnamed private-MAC device whose hostname matches exactly one
    labelled device that isn't online right now (a phone that rotated its address). Only a hint."""
    labelled = {}
    for r in rows:
        if r.get("label") and r.get("name"):
            labelled.setdefault(r["name"], []).append(r)
    for r in rows:
        r["label_hint"] = None
        cands = labelled.get(r.get("name") or "", [])
        if not r.get("label") and is_private_mac(r["mac"]) and len(cands) == 1 and cands[0]["gw_status"] != "on":
            r["label_hint"] = {"label": cands[0]["label"], "mac": cands[0]["mac"]}


LABEL_RX = re.compile(r"[\x00-\x1f\x7f<>]")


def user_types(rows):
    for r in rows:
        # a company the user picked replaces the looked-up vendor (e.g. "Private / randomized MAC")
        r.setdefault("vendor_auto", r.get("vendor"))
        r["maker_user"] = bool(r.get("maker"))
        r["vendor"] = r.get("maker") or r["vendor_auto"]
        if r["maker_user"] and r.get("kind") not in ("this computer", "gateway"):
            r["kind"] = classify(r.get("name") or "", r["maker"]) or r.get("kind")
        r["kind_user"] = bool(r.get("dtype"))
        if r["kind_user"]:
            r["kind"] = r["dtype"]


def set_device(mac, label, dtype=False, maker=False):
    """Save a user name (and optionally a device type / company; False leaves that field alone)."""
    mac = str(mac).lower()
    if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
        raise ValueError("bad MAC address")
    label = LABEL_RX.sub("", str(label or "")).strip()[:40] or None
    sets, args = ["label=?"], [label]
    if dtype is not False:
        dtype = LABEL_RX.sub("", str(dtype or "")).strip().lower()[:24] or None
        sets.append("dtype=?")
        args.append(dtype)
    if maker is not False:
        maker = LABEL_RX.sub("", str(maker or "")).strip()[:40] or None
        sets.append("maker=?")
        args.append(maker)
    with db() as c:
        if not c.execute(f"UPDATE devices SET {', '.join(sets)} WHERE mac=?", (*args, mac)).rowcount:
            raise ValueError("unknown device")
        row = dict(c.execute("SELECT label, dtype, maker, name, vendor, ip FROM devices WHERE mac=?", (mac,)).fetchone())
    with LOCK:
        for r in STATE["devices"]:
            if r["mac"] == mac:
                r["label"], r["dtype"], r["maker"] = row["label"], row["dtype"], row["maker"]
                if not row["dtype"] and r.get("kind") not in ("this computer", "gateway"):  # back to the automatic guess
                    r["kind"] = classify(row["name"] or "", row["vendor"] or "")
        hint_rows(STATE["devices"])
        user_types(STATE["devices"])
    return {"ok": True, "mac": mac, "label": row["label"], "type": row["dtype"], "maker": row["maker"]}


def delete_device(mac):
    """Forget a device from the inventory (it comes back as new if it's still on the network)."""
    mac = str(mac).lower()
    if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
        raise ValueError("bad MAC address")
    with db() as c:
        row = c.execute("SELECT label, name FROM devices WHERE mac=?", (mac,)).fetchone()
        if not row:
            raise ValueError("unknown device")
        c.execute("DELETE FROM devices WHERE mac=?", (mac,))
    with LOCK:
        STATE["devices"] = [r for r in STATE["devices"] if r["mac"] != mac]
        hint_rows(STATE["devices"])
    event("info", "inventory", f"Removed from inventory: {row['label'] or row['name'] or 'unnamed'} ({mac}).", False)
    return {"ok": True, "mac": mac}


def maker_search(q):
    """Company names from the local IEEE list containing q (for the Company picker)."""
    q = str(q).strip().lower()[:40]
    if len(q) < 2:
        return {"makers": []}
    f = Path("/usr/share/ieee-data/oui.csv")
    found = {}
    if f.exists():
        import csv
        with f.open(newline="", encoding="utf-8", errors="replace") as fh:
            for row in csv.reader(fh):
                if len(row) > 2 and q in row[2].lower():
                    n = row[2].strip()
                    found[n] = found.get(n, 0) + 1
    # names that start with the query first, then the biggest makers (most address blocks)
    best = sorted(found, key=lambda n: (not n.lower().startswith(q), -found[n], n))
    return {"makers": best[:25]}


def oui_lookup(prefix):
    """Manufacturer blocks (IEEE MA-L) that start with a hex prefix. Scans the file; no cache kept."""
    p = re.sub(r"[^0-9a-f]", "", str(prefix).lower())[:6].upper()
    if len(p) < 2:
        return {"prefix": p, "count": 0, "vendors": []}
    f = Path("/usr/share/ieee-data/oui.csv")
    hits = []
    if f.exists():
        import csv
        with f.open(newline="", encoding="utf-8", errors="replace") as fh:
            for row in csv.reader(fh):
                if len(row) > 2 and row[1].startswith(p):
                    hits.append((row[1], row[2].strip()))
    hits.sort()
    return {"prefix": p, "count": len(hits), "vendors": [{"oui": o, "vendor": v} for o, v in hits[:12]]}


# ---------------------------------------------------------------- Pi-hole (v6 REST API or v5 api.php)
class PiHole:
    name = "Pi-hole"

    def __init__(self, url, password):
        self.url, self.pw, self.sid, self.ver = url.rstrip("/"), password, None, None

    def _req(self, path, method="GET", body=None, auth=True):
        hdr = {"Accept": "application/json", "Content-Type": "application/json"}
        if auth and self.sid:
            hdr["X-FTL-SID"] = self.sid
        req = urllib.request.Request(self.url + path, method=method, headers=hdr,
                                     data=json.dumps(body).encode() if body is not None else None)
        ctx = ssl_ctx(CFG.get("PIHOLE_INSECURE_TLS") == "1") if self.url.startswith("https") else None  # v6 ships a self-signed cert
        with urllib.request.urlopen(req, timeout=8, context=ctx) as r:
            return json.loads(r.read() or b"{}")

    def detect(self):
        try:
            self._req("/api/info/version", auth=False)
            self.ver = 6
        except urllib.error.HTTPError as e:
            self.ver = 6 if e.code == 401 else 5
        except (urllib.error.URLError, OSError, ValueError):
            self.ver = 5
        return self.ver

    def login(self):
        r = self._req("/api/auth", "POST", {"password": self.pw}, auth=False)
        self.sid = r.get("session", {}).get("sid")

    def v6(self, path, method="GET", body=None):
        try:
            return self._req(path, method, body)
        except urllib.error.HTTPError as e:
            if e.code != 401:
                raise
            self.login()
            return self._req(path, method, body)

    def v5(self, query):
        q = query + (f"&auth={urllib.request.quote(self.pw)}" if self.pw else "")
        with urllib.request.urlopen(f"{self.url}/admin/api.php?{q}", timeout=8) as r:
            return json.loads(r.read() or b"{}")

    def stats(self):
        if self.ver is None:
            self.detect()
        if self.ver == 6:
            s = self.v6("/api/stats/summary")
            b = self.v6("/api/dns/blocking")
            td = self.v6("/api/stats/top_domains?count=8")
            ta = self.v6("/api/stats/top_domains?blocked=true&count=8")
            tc = self.v6("/api/stats/top_clients?count=8")
            v = self.v6("/api/info/version")
            q = s.get("queries", {})
            return {"ok": True, "api": "v6", "version": v.get("version", {}).get("core", {}).get("local", {}).get("version"),
                    "total": q.get("total"), "blocked": q.get("blocked"), "pct": q.get("percent_blocked"),
                    "cached": q.get("cached"), "forwarded": q.get("forwarded"),
                    "clients": s.get("clients", {}).get("active"), "gravity": s.get("gravity", {}).get("domains_being_blocked"),
                    "blocking": b.get("blocking"), "timer": b.get("timer"),
                    "top_domains": [[x["domain"], x["count"]] for x in td.get("domains", [])],
                    "top_blocked": [[x["domain"], x["count"]] for x in ta.get("domains", [])],
                    "top_clients": [[x.get("name") or x.get("ip"), x["count"]] for x in tc.get("clients", [])]}
        s = self.v5("summaryRaw")
        top = self.v5("topItems=8") if self.pw else {}
        src = self.v5("getQuerySources=8") if self.pw else {}
        return {"ok": True, "api": "v5", "version": None, "total": s.get("dns_queries_today"),
                "blocked": s.get("ads_blocked_today"), "pct": s.get("ads_percentage_today"),
                "cached": s.get("queries_cached"), "forwarded": s.get("queries_forwarded"),
                "clients": s.get("unique_clients"), "gravity": s.get("domains_being_blocked"),
                "blocking": s.get("status"), "timer": None,
                "top_domains": list(top.get("top_queries", {}).items()) if isinstance(top.get("top_queries"), dict) else [],
                "top_blocked": list(top.get("top_ads", {}).items()) if isinstance(top.get("top_ads"), dict) else [],
                "top_clients": [[k.split("|")[0], v] for k, v in src.get("top_sources", {}).items()] if isinstance(src.get("top_sources"), dict) else []}

    def light(self):
        """Cheap summary for the live stream (2 requests on v6)."""
        if self.ver is None:
            self.detect()
        if self.ver == 6:
            q = self.v6("/api/stats/summary").get("queries", {})
            b = self.v6("/api/dns/blocking")
            return {"total": q.get("total"), "blocked": q.get("blocked"), "pct": q.get("percent_blocked"),
                    "blocking": b.get("blocking"), "timer": b.get("timer")}
        s = self.v5("summaryRaw")
        return {"total": s.get("dns_queries_today"), "blocked": s.get("ads_blocked_today"),
                "pct": s.get("ads_percentage_today"), "blocking": s.get("status"), "timer": None}

    BLOCKED_RX = re.compile(r"GRAVITY|REGEX|DENYLIST|BLACKLIST|BLOCKED|SPECIAL")

    def recent_queries(self, n=20):
        if self.ver != 6:
            return None
        return self._shape(self.v6(f"/api/queries?length={int(n)}").get("queries", []))

    def client_queries(self, ip, n=100):
        """Recent lookups from one device (its address), newest first."""
        if self.ver != 6:
            return None
        return self._shape(self.v6(f"/api/queries?length={int(n)}&client_ip={urllib.request.quote(ip, safe='')}").get("queries", []))

    def _shape(self, q):
        return [{"t": x.get("time"), "domain": x.get("domain"), "type": x.get("type"),
                 "client": (x.get("client") or {}).get("name") or (x.get("client") or {}).get("ip"),
                 "ip": (x.get("client") or {}).get("ip"),
                 "status": x.get("status"), "blocked": bool(self.BLOCKED_RX.search(x.get("status") or "")),
                 "ms": round((x.get("reply") or {}).get("time", 0) * 1000, 1) if (x.get("reply") or {}).get("time") is not None else None}
                for x in q]

    # allow/deny lists (v6 only). Pi-hole v6 reloads its lists by itself after each change.
    def leases(self):
        """{mac: ip} from Pi-hole's DHCP server (authoritative now that Pi-hole hands out addresses)."""
        return {x["hwaddr"].lower(): x["ip"] for x in self.v6("/api/dhcp/leases").get("leases", [])
                if x.get("hwaddr") and x.get("ip")}

    def domains(self):
        return [{k: x.get(k) for k in ("domain", "type", "kind", "comment", "enabled", "date_added", "id")}
                for x in self.v6("/api/domains").get("domains", [])]

    def add_domain(self, typ, kind, domain, comment=""):
        return self.v6(f"/api/domains/{typ}/{kind}", "POST", {"domain": domain, "comment": comment, "enabled": True})

    def del_domain(self, typ, kind, domain):
        q = urllib.request.quote(domain, safe="")
        return self._req_ok(f"/api/domains/{typ}/{kind}/{q}", "DELETE")

    def _req_ok(self, path, method):
        try:
            return self.v6(path, method)
        except json.JSONDecodeError:  # DELETE answers 204 with no body
            return {}

    def search(self, domain):
        r = self.v6(f"/api/search/{urllib.request.quote(domain, safe='')}?partial=false&N=20").get("search", {})
        return {"lists": [{"type": x.get("type"), "kind": x.get("kind"), "domain": x.get("domain")} for x in r.get("domains", [])],
                "gravity": [{"type": x.get("type"), "address": x.get("address")} for x in r.get("gravity", [])]}

    def restart_dns(self):
        return self.v6("/api/action/restartdns", "POST", {})

    def _call(self, path, method, body=None):
        try:
            return self.v6(path, method, body)
        except json.JSONDecodeError:  # 204 with no body
            return {}

    # --- per-device block: a group whose only rule is the regex ".*", and Pi-hole DHCP set to ignore the MAC
    def block_group(self, create=False):
        """Id of the NCC block group (and make sure its catch-all rule exists and covers ONLY that group)."""
        g = next((x for x in self.v6("/api/groups").get("groups", []) if x["name"] == BLOCK_GROUP), None)
        if g is None:
            if not create:
                return None
            self._call("/api/groups", "POST", {"name": BLOCK_GROUP, "enabled": True,
                                               "comment": "Devices blocked from the Network Command Center"})
            g = next(x for x in self.v6("/api/groups").get("groups", []) if x["name"] == BLOCK_GROUP)
        gid = g["id"]
        if create:
            rule = next((d for d in self.v6("/api/domains/deny/regex").get("domains", []) if d["domain"] == ".*"), None)
            if rule is None:
                self._call("/api/domains/deny/regex", "POST", {"domain": ".*", "groups": [gid], "enabled": True,
                                                               "comment": BLOCK_RULE_NOTE})
                rule = next(d for d in self.v6("/api/domains/deny/regex").get("domains", []) if d["domain"] == ".*")
            if rule.get("groups") != [gid]:  # never let the catch-all apply to the Default group (= every device)
                self._call("/api/domains/deny/regex/" + urllib.request.quote(".*", safe=""), "PUT",
                           {"groups": [gid], "enabled": True, "comment": BLOCK_RULE_NOTE})
        return gid

    def blocked_clients(self):
        gid = self.block_group()
        if gid is None:
            return {}
        return {c["client"].lower(): {"since": c.get("date_added"), "comment": c.get("comment") or ""}
                for c in self.v6("/api/clients").get("clients", []) if gid in (c.get("groups") or [])}

    def dhcp_hosts(self):
        return list(self.v6("/api/config/dhcp").get("config", {}).get("dhcp", {}).get("hosts") or [])

    def set_dhcp_hosts(self, hosts):
        return self._call("/api/config", "PATCH", {"config": {"dhcp": {"hosts": hosts}}})

    def set_blocking(self, enable, seconds=None):
        if self.ver == 6:
            return self.v6("/api/dns/blocking", "POST", {"blocking": enable, "timer": seconds})
        return self.v5("enable" if enable else f"disable={int(seconds or 0)}")


class AdGuardHome:
    """AdGuard Home behind the same methods the dashboard uses for Pi-hole (stats, live feed, lists, pause).
    Per-device blocking and DHCP reservations are Pi-hole only."""
    name, ver = "AdGuard Home", 6

    def __init__(self, url, user, password):
        self.url, self.user, self.pw = url.rstrip("/"), user, password

    def _req(self, path, method="GET", body=None):
        hdr = {"Accept": "application/json", "Content-Type": "application/json",
               "Authorization": "Basic " + base64.b64encode(f"{self.user}:{self.pw}".encode()).decode()}
        req = urllib.request.Request(self.url + path, method=method, headers=hdr,
                                     data=json.dumps(body).encode() if body is not None else None)
        with urllib.request.urlopen(req, timeout=8) as r:
            raw = r.read()
        try:
            return json.loads(raw or b"{}")
        except json.JSONDecodeError:  # several POSTs answer plain "OK"
            return {}

    @staticmethod
    def _pairs(items):
        return [list(x.items())[0] for x in items or [] if x]

    def stats(self):
        st, s = self._req("/control/status"), self._req("/control/stats")
        total = s.get("num_dns_queries") or 0
        blocked = sum(s.get(k) or 0 for k in ("num_blocked_filtering", "num_replaced_safebrowsing", "num_replaced_parental"))
        fl = self._req("/control/filtering/status")
        return {"ok": True, "api": "adguard", "version": st.get("version"), "total": total, "blocked": blocked,
                "pct": round(100 * blocked / total, 1) if total else 0, "cached": None, "forwarded": None,
                "clients": len(s.get("top_clients") or []),
                "gravity": sum(f.get("rules_count") or 0 for f in fl.get("filters") or [] if f.get("enabled")),
                "blocking": "enabled" if st.get("protection_enabled") else "disabled",
                "timer": (st.get("protection_disabled_duration") or 0) / 1000 or None,
                "top_domains": self._pairs(s.get("top_queried_domains"))[:8],
                "top_blocked": self._pairs(s.get("top_blocked_domains"))[:8],
                "top_clients": self._pairs(s.get("top_clients"))[:8]}

    def light(self):
        x = self.stats()
        return {k: x[k] for k in ("total", "blocked", "pct", "blocking", "timer")}

    def recent_queries(self, n=20, ip=None):
        out = []
        for x in self._req(f"/control/querylog?limit={int(n)}" + (f"&search={urllib.request.quote(ip, safe='')}" if ip else "")).get("data", []):
            if ip and x.get("client") != ip:
                continue
            t = re.sub(r"(\.\d{6})\d+", r"\1", x.get("time") or "").replace("Z", "+00:00")
            try:
                ts = datetime.fromisoformat(t).timestamp()
            except ValueError:
                ts = None
            reason = x.get("reason") or ""
            out.append({"t": ts, "domain": (x.get("question") or {}).get("name"), "type": (x.get("question") or {}).get("type"),
                        "client": (x.get("client_info") or {}).get("name") or x.get("client"), "ip": x.get("client"), "status": reason,
                        "blocked": reason.startswith("Filtered") and reason != "FilteredSafeSearch",
                        "ms": float(x["elapsedMs"]) if x.get("elapsedMs") else None})
        return out

    def client_queries(self, ip, n=100):
        return self.recent_queries(n, ip)

    def leases(self):
        d = self._req("/control/dhcp/status")
        return {x["mac"].lower(): x["ip"] for x in (d.get("leases") or []) + (d.get("static_leases") or [])
                if x.get("mac") and x.get("ip")}

    # your own allow/deny lists = AdGuard "custom filtering rules"
    @staticmethod
    def _rule(typ, kind, domain):
        body = f"/{domain}/" if kind == "regex" else f"||{domain}^"
        return ("@@" if typ == "allow" else "") + body

    def _rules(self):
        return list(self._req("/control/filtering/status").get("user_rules") or [])

    def domains(self):
        out = []
        for i, r in enumerate(self._rules()):
            m = re.fullmatch(r"(@@)?(?:\|\|([^\^/]+)\^|/(.+)/)", r.strip())
            if m:
                out.append({"domain": m.group(2) or m.group(3), "type": "allow" if m.group(1) else "deny",
                            "kind": "regex" if m.group(3) else "exact", "comment": "", "enabled": True, "date_added": None, "id": i})
        return out

    def add_domain(self, typ, kind, domain, comment=""):
        rules, new = self._rules(), self._rule(typ, kind, domain)
        if new not in rules:
            self._req("/control/filtering/set_rules", "POST", {"rules": rules + [new]})
        return {}

    def del_domain(self, typ, kind, domain):
        old = self._rule(typ, kind, domain)
        self._req("/control/filtering/set_rules", "POST", {"rules": [r for r in self._rules() if r.strip() != old]})
        return {}

    def search(self, domain):
        r = self._req("/control/filtering/check_host?name=" + urllib.request.quote(domain, safe=""))
        reason, mine = r.get("reason") or "", any((x.get("filter_list_id") or 0) == 0 for x in r.get("rules") or [])
        typ = "allow" if reason == "NotFilteredWhiteList" else "deny" if reason.startswith("Filtered") else None
        if not typ:
            return {"lists": [], "gravity": []}
        return {"lists": [{"type": typ, "kind": "exact", "domain": domain}] if mine else [],
                "gravity": [] if mine else [{"type": "allow" if typ == "allow" else "block", "address": "AdGuard filter"}]}

    def restart_dns(self):
        return {}  # AdGuard applies rule changes at once

    def blocked_clients(self):
        return {}

    def set_blocking(self, enable, seconds=None):
        body = {"enabled": bool(enable)}
        if not enable and seconds:
            body["duration"] = int(seconds) * 1000
        return self._req("/control/protection", "POST", body)


PH_LOCK = threading.Lock()
# PIHOLE is "the ad blocker": Pi-hole, or AdGuard Home when ADGUARD_URL is set (the installer sets one or the other)
if CFG["ADGUARD_URL"]:
    PIHOLE = AdGuardHome(CFG["ADGUARD_URL"], SECRETS.get("ADGUARD_USER", "admin"), SECRETS.get("ADGUARD_PASSWORD", ""))
elif CFG["PIHOLE_URL"]:
    PIHOLE = PiHole(CFG["PIHOLE_URL"], SECRETS.get("PIHOLE_PASSWORD", ""))
else:
    PIHOLE = None


DOMAIN_RX = re.compile(r"(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?")


def norm_domain(s):
    """Accept a bare domain, a pasted URL, or *.domain; return (domain, wildcard)."""
    s = str(s or "").strip().lower()
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s).split("/")[0].split("?")[0].split("#")[0]
    s = s.rsplit("@", 1)[-1]
    s = re.sub(r":\d+$", "", s).rstrip(".")
    wild = s.startswith("*.")
    if wild:
        s = s[2:]
    if not DOMAIN_RX.fullmatch(s) or "." not in s:
        raise ValueError("That doesn't look like a domain name (example: ads.example.com).")
    return s, wild


BLOCK_GROUP = "NCC blocked devices"
BLOCK_RULE_NOTE = "NCC: blocks everything, only for devices in the NCC blocked devices group"
BLOCKED = {}


def everyone_ok():
    """True if Pi-hole still answers normally for this PC (i.e. the catch-all is not hitting everybody)."""
    host = re.sub(r"^https?://", "", PIHOLE.url).split("/")[0].rsplit(":", 1)[0]
    ips = dig_a(host, CFG["DNS_TEST_NAME"])
    return bool(ips) and "0.0.0.0" not in ips


def refresh_blocked():
    global BLOCKED
    try:
        b = PIHOLE.blocked_clients() if PIHOLE and PIHOLE.ver == 6 else {}
        if b:  # "strong" = also refused an address by Pi-hole's DHCP
            ign = {h.lower().split(",")[0] for h in PIHOLE.dhcp_hosts() if h.lower().endswith(",ignore")}
            for mac, v in b.items():
                v["strong"] = mac in ign
        BLOCKED = b
    except Exception as e:
        log("blocked list failed:", type(e).__name__)
    return BLOCKED


def device_block(body):
    """Block / unblock one device's internet through Pi-hole. Never touches the gateway.

    block: DNS only (instant). strong=True also refuses it a DHCP address, which makes Pi-hole restart for a few seconds.
    """
    if not isinstance(PIHOLE, PiHole) or CFG["PIHOLE_BLOCK"] != "1":
        raise PermissionError("Device blocking is off (PIHOLE_BLOCK=0 in config/ncc.env).")
    if PIHOLE.ver != 6:
        raise ValueError("Device blocking needs Pi-hole v6.")
    mac = str(body.get("mac", "")).lower()
    if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
        raise ValueError("bad MAC address")
    action = body.get("action")
    d = next((r for r in STATE["devices"] if r["mac"] == mac), {})
    name = d.get("label") or d.get("name") or mac
    if action == "block":
        if d.get("kind") in ("this computer", "gateway") or d.get("ip") in (local_iface().get("ip"), default_gateway()):
            raise ValueError("This PC (the Pi-hole) and the gateway can't be blocked; the whole network depends on them.")
        gid = PIHOLE.block_group(create=True)
        if not everyone_ok():  # the rule must only hit the group; undo straight away if not
            PIHOLE._call("/api/domains/deny/regex/" + urllib.request.quote(".*", safe=""), "DELETE")
            raise RuntimeError("Safety check failed: Pi-hole stopped answering for everyone, so the block rule was removed again.")
        note = f"NCC block: {name}"[:60]
        if mac in PIHOLE.blocked_clients() or any(c["client"].lower() == mac for c in PIHOLE.v6("/api/clients").get("clients", [])):
            PIHOLE._call("/api/clients/" + urllib.request.quote(mac, safe=""), "PUT", {"groups": [gid], "comment": note})
        else:
            PIHOLE._call("/api/clients", "POST", {"client": mac, "groups": [gid], "comment": note})
        strong = bool(body.get("strong"))
        if strong:
            hosts = PIHOLE.dhcp_hosts()
            if not any(h.lower().startswith(mac) for h in hosts):
                PIHOLE.set_dhcp_hosts(hosts + [f"{mac},ignore"])
        event("warn", "device-block", f"Blocked internet for {name} ({mac}) via Pi-hole "
              f"({'lookups + no address' if strong else 'lookups only'}).", False)
    elif action == "unblock":
        PIHOLE._call("/api/clients/" + urllib.request.quote(mac, safe=""), "DELETE")
        hosts = PIHOLE.dhcp_hosts()
        keep = [h for h in hosts if not h.lower().startswith(mac + ",ignore")]
        if keep != hosts:
            PIHOLE.set_dhcp_hosts(keep)
        event("info", "device-block", f"Unblocked {name} ({mac}).", False)
    else:
        raise ValueError("action must be block or unblock")
    return {"ok": True, "mac": mac, "blocked": mac in refresh_blocked()}


# ---- Internet bedtime (asked for 2026-12-23): chosen devices are blocked through Pi-hole (same block as the
# Devices "Block" button) during a nightly window, and unblocked when it ends. Only blocks it placed itself are lifted;
# a device you blocked by hand stays blocked. Checked every minute.
def bedtimes():
    return kv_get("bedtimes", {}) or {}   # mac -> {"on", "from", "to", "days": [0..6 = Mon..Sun, the evening's day]}


def save_bedtime(b):
    mac = str(b.get("mac", "")).lower()
    if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
        raise ValueError("bad MAC address")
    bt = bedtimes()
    if b.get("delete") is True:
        bt.pop(mac, None)
        kv_set("bedtimes", bt)
        bedtime_tick()  # lift it straight away if it was in force
        return {"ok": True}
    hhmm = r"([01]\d|2[0-3]):[0-5]\d"
    fr, to = str(b.get("from", "")), str(b.get("to", ""))
    if not re.fullmatch(hhmm, fr) or not re.fullmatch(hhmm, to) or fr == to:
        raise ValueError("Pick a start and an end time, like 22:00 to 07:00.")
    days = b.get("days", list(range(7)))
    if not isinstance(days, list) or not days or not set(days) <= set(range(7)):
        raise ValueError("Pick at least one day.")
    d = next((r for r in STATE["devices"] if r["mac"] == mac), {})
    if d.get("kind") in ("this computer", "gateway"):
        raise ValueError("This laptop and the gateway can't have a bedtime; the whole network depends on them.")
    bt[mac] = {"on": b.get("on", True) is True, "from": fr, "to": to, "days": sorted(set(days))}
    kv_set("bedtimes", bt)
    bedtime_tick()
    return {"ok": True, "bedtime": bt[mac]}


# Downtime groups: several devices share one schedule (e.g. "Kids' devices" 21:30-07:00 school nights), plus
# "pause now" for a set time. Same Pi-hole block as single-device bedtime.
def bed_groups():
    return kv_get("bed_groups", []) or []


def save_group(b):
    gs, gid = bed_groups(), str(b.get("id") or "")
    if b.get("delete") is True:
        kv_set("bed_groups", [g for g in gs if g["id"] != gid])
        bedtime_tick()
        return {"ok": True, "msg": "Group deleted. Its devices are back online unless something else blocks them."}
    g = next((x for x in gs if x["id"] == gid), None)
    if "pause_min" in b:                      # pause now / resume
        if not g:
            raise ValueError("No such group.")
        m = b["pause_min"]
        if not isinstance(m, int) or isinstance(m, bool) or not 0 <= m <= 24 * 60:
            raise ValueError("Pause for 0 minutes to 24 hours.")
        g["pause_until"] = int(time.time() + m * 60) if m else 0
        kv_set("bed_groups", gs)
        bedtime_tick()
        return {"ok": True, "msg": f"{g['name']}: internet paused for {m} min." if m else f"{g['name']}: internet back on."}
    name = str(b.get("name", "")).strip()[:30]
    if not name:
        raise ValueError("Give the group a name.")
    macs = b.get("macs", [])
    if not isinstance(macs, list) or not macs or not all(re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", str(m)) for m in macs):
        raise ValueError("Pick at least one device.")
    for m in macs:
        d = next((r for r in STATE["devices"] if r["mac"] == m), {})
        if d.get("kind") in ("this computer", "gateway") or d.get("ip") in (local_iface().get("ip"), default_gateway()):
            raise ValueError("This laptop and the gateway can't be in a downtime group; the whole network depends on them.")
    hhmm = r"([01]\d|2[0-3]):[0-5]\d"
    fr, to = str(b.get("from", "")), str(b.get("to", ""))
    if not re.fullmatch(hhmm, fr) or not re.fullmatch(hhmm, to) or fr == to:
        raise ValueError("Pick a start and an end time, like 21:30 to 07:00.")
    days = b.get("days", [])
    if not isinstance(days, list) or not days or not set(days) <= set(range(7)):
        raise ValueError("Pick at least one night.")
    new = {"id": gid or secrets.token_hex(4), "name": name, "macs": sorted(set(macs)), "on": b.get("on", True) is True,
           "from": fr, "to": to, "days": sorted(set(days)), "pause_until": (g or {}).get("pause_until", 0)}
    gs = [new if x["id"] == new["id"] else x for x in gs] if g else gs + [new]
    kv_set("bed_groups", gs)
    bedtime_tick()
    return {"ok": True, "group": new, "msg": f"Saved {name}."}


def in_bedtime(c, t=None):
    if not c.get("on"):
        return False
    lt = time.localtime(t or time.time())
    now, wd = f"{lt.tm_hour:02d}:{lt.tm_min:02d}", lt.tm_wday
    if c["from"] < c["to"]:                    # same-day window, e.g. 13:00-15:00
        return c["from"] <= now < c["to"] and wd in c["days"]
    if now >= c["from"]:                        # evening part: tonight's day must be picked
        return wd in c["days"]
    if now < c["to"]:                           # after midnight: belongs to yesterday evening
        return (wd - 1) % 7 in c["days"]
    return False


def bedtime_tick():
    if not isinstance(PIHOLE, PiHole) or CFG["PIHOLE_BLOCK"] != "1" or PIHOLE.ver != 6:
        return
    bt, mine = bedtimes(), set(kv_get("bedtime_applied", []) or [])
    want = {m for m, c in bt.items() if in_bedtime(c)}
    now = time.time()
    for g in bed_groups():
        if in_bedtime(g) or (g.get("pause_until") or 0) > now:
            want |= set(g["macs"])
    names = {}
    for g in bed_groups():
        for m in g["macs"]:
            names[m] = g
    with PH_LOCK:
        cur = set(refresh_blocked())
        for mac in sorted(want - cur):
            try:
                device_block({"mac": mac, "action": "block"})
                mine.add(mac)
                d = next((r for r in STATE["devices"] if r["mac"] == mac), {})
                until = bt[mac]["to"] if mac in bt else names[mac]["to"] if mac in names else "later"
                event("info", "bedtime", f"Downtime: {d.get('label') or d.get('name') or mac} is offline until {until}.", False)
            except Exception as e:
                log("bedtime block failed:", type(e).__name__)
        for mac in sorted(mine - want):
            try:
                if mac in cur:
                    device_block({"mac": mac, "action": "unblock"})
                mine.discard(mac)
            except Exception as e:
                log("bedtime unblock failed:", type(e).__name__)
        mine &= want | (mine & cur)        # forget schedules that were deleted and already lifted
    kv_set("bedtime_applied", sorted(mine))


def bedtime_loop():
    while True:
        try:
            bedtime_tick()
        except Exception as e:
            log("bedtime error:", repr(e))
        time.sleep(60 - time.time() % 60 + 2)   # just after each minute starts


# ---------------------------------------------------------------- remote access (Tailscale serve -> 127.0.0.1)
PIN_FILE, SESS_FILE = DATA / ".remote_pin", DATA / ".sessions"
SESS_LOCK = threading.Lock()
PIN_FAILS = []  # timestamps of wrong PINs (rate limit)


def _write_private(path, obj):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(obj, fh)


def _read_json(path, default):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return default


def pin_set():
    return PIN_FILE.exists()


def set_pin(pin):
    pin = str(pin or "")
    if not re.fullmatch(r"\d{6,12}", pin):
        raise ValueError("The PIN must be 6 to 12 digits.")
    salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pin.encode(), bytes.fromhex(salt), 200_000).hex()
    _write_private(PIN_FILE, {"salt": salt, "hash": h, "iter": 200_000})
    with SESS_LOCK:  # a new PIN signs every phone out
        _write_private(SESS_FILE, {})
    event("info", "remote", "Remote-access PIN set (all remote sessions signed out).", False)


def check_pin(pin, meta=None):
    now = time.time()
    PIN_FAILS[:] = [t for t in PIN_FAILS if now - t < 900]
    if len(PIN_FAILS) >= 5:
        raise PermissionError("Too many wrong PINs. Try again in 15 minutes.")
    rec = _read_json(PIN_FILE, None)
    if not rec:
        raise PermissionError("Remote access PIN isn't set yet. Set it on the laptop (Security tab → Remote access).")
    h = hashlib.pbkdf2_hmac("sha256", str(pin or "").encode(), bytes.fromhex(rec["salt"]), rec["iter"]).hex()
    if not hmac.compare_digest(h, rec["hash"]):
        PIN_FAILS.append(now)
        event("warn", "remote", f"Wrong remote-access PIN ({len(PIN_FAILS)} in 15 min).", len(PIN_FAILS) >= 3)
        raise PermissionError("Wrong PIN.")
    PIN_FAILS.clear()
    return new_session("pin", meta=meta)


LAST_SEEN = {}  # session hash -> last request time (memory only, so browsing doesn't rewrite the file)


def session_length(kind):
    return settings()["web_session_h" if kind == "web" else "pin_session_h"] * 3600


def new_session(kind, user=None, meta=None):
    now, tok = time.time(), secrets.token_urlsafe(32)
    with SESS_LOCK:
        ss = {k: v for k, v in _read_json(SESS_FILE, {}).items() if (v["exp"] if isinstance(v, dict) else v) > now}
        ss[hashlib.sha256(tok.encode()).hexdigest()] = {"exp": now + session_length(kind), "kind": kind, "user": user,
                                                        "created": int(now), **(meta or {})}
        _write_private(SESS_FILE, ss)
    return tok


def _sess_expiry(v):
    """A shorter 'sign-in lasts' setting also cuts sessions that are already signed in."""
    if isinstance(v, (int, float)):
        v = {"exp": v, "kind": "pin"}
    if v.get("created"):
        return v, min(v["exp"], v["created"] + session_length(v["kind"]))
    return v, v["exp"]


def session_ok(tok, public=False):
    """PIN sessions work only over Tailscale; a web (username/password) session works from both."""
    if not tok:
        return False
    h = hashlib.sha256(tok.encode()).hexdigest()
    v = _read_json(SESS_FILE, {}).get(h)
    if not v:
        return False
    v, exp = _sess_expiry(v)
    if exp <= time.time() or (public and v["kind"] != "web"):
        return False
    if v["kind"] == "web" and v.get("user") not in web_users():
        return False
    LAST_SEEN[h] = time.time()
    return True


def session_role(tok):
    """'view' for a web account set to view-only; 'edit' for everyone else (PIN, full web accounts, the laptop)."""
    if not tok:
        return "edit"
    v = _read_json(SESS_FILE, {}).get(hashlib.sha256(tok.encode()).hexdigest())
    if isinstance(v, dict) and v.get("kind") == "web":
        return web_users().get(v.get("user"), {}).get("role", "edit")
    return "edit"


def set_web_role(user, role):
    us = web_users()
    if user not in us or role not in ("edit", "view"):
        raise ValueError("Unknown account or role.")
    us[user]["role"] = role
    _write_private(WEB_FILE, {"users": us})
    event("info", "web-access", f"Web account {user} set to {'can edit' if role == 'edit' else 'view only'}.", False)


def list_sessions():
    now, out = time.time(), []
    for h, v in _read_json(SESS_FILE, {}).items():
        v, exp = _sess_expiry(v)
        if exp > now:
            out.append({"id": h[:16], "kind": v["kind"], "user": v.get("user") or v.get("tsuser"), "ip": v.get("ip"),
                        "blockable": bool(v.get("dev") or v.get("ip")),
                        "role": web_users().get(v.get("user"), {}).get("role", "edit") if v["kind"] == "web" else "edit",
                        "browser": v.get("ua"), "created": v.get("created"), "expires": int(exp),
                        "last_seen": int(LAST_SEEN[h]) if h in LAST_SEEN else None})
    return sorted(out, key=lambda x: -(x["last_seen"] or x["created"] or 0))


# ---- blocked devices: never allowed to sign in again (web or Tailscale), until unblocked (laptop or Tailscale).
# A device is matched by its device ID (a random, long-lived cookie set on its first visit) or by its IP address.
BLOCK_FILE = DATA / ".blocked_devices"


def blocked_list():
    return (_read_json(BLOCK_FILE, {}) or {}).get("items", [])


def is_blocked(dev, ip):
    return any((b.get("dev") and b["dev"] == dev) or (b.get("ip") and b["ip"] == ip) for b in blocked_list())


def block_session(sid, by_ip=True):
    ss = _read_json(SESS_FILE, {})
    h = next((h for h in ss if len(sid) == 16 and h.startswith(sid)), None)
    if not h or not isinstance(ss[h], dict):
        raise ValueError("That session is gone. It may have signed out already.")
    v = ss[h]
    if not v.get("dev") and not v.get("ip"):
        raise ValueError("This older sign-in has no device details to block. Sign it out instead.")
    items = blocked_list()
    items.append({"dev": v.get("dev"), "ip": v.get("ip") if by_ip else None, "at": int(time.time()),
                  "label": f"{v.get('user') or v.get('tsuser') or 'Tailscale device'} · {v.get('ua') or 'unknown browser'}"[:90]})
    _write_private(BLOCK_FILE, {"items": items[-100:]})
    with SESS_LOCK:  # also sign out every session from that device
        ss = _read_json(SESS_FILE, {})
        _write_private(SESS_FILE, {k: x for k, x in ss.items()
                                   if not (isinstance(x, dict) and ((v.get("dev") and x.get("dev") == v["dev"])
                                                                    or (by_ip and v.get("ip") and x.get("ip") == v["ip"])))})
    kick_streams()
    event("warn", "web-access", f"Blocked a device from signing in: {items[-1]['label']}"
          + (f" (IP {v.get('ip')})" if by_ip and v.get("ip") else "") + ".", False)


def unblock(n):
    items = blocked_list()
    if not 0 <= n < len(items):
        raise ValueError("Not in the list.")
    b = items.pop(n)
    _write_private(BLOCK_FILE, {"items": items})
    event("info", "web-access", f"Unblocked device: {b.get('label')}.", False)


def drop_session_id(sid):
    """Sign out one session by its short id, or everyone with sid == '*'."""
    with SESS_LOCK:
        ss = _read_json(SESS_FILE, {})
        gone = [h for h in ss if sid == "*" or (len(sid) == 16 and h.startswith(sid))]
        for h in gone:
            ss.pop(h)
            LAST_SEEN.pop(h, None)
        _write_private(SESS_FILE, ss)
    kick_streams()
    if gone:
        event("info", "web-access", f"Signed out {'everyone' if sid == '*' else 'a session'} from the dashboard ({len(gone)}).", False)
    return len(gone)


def drop_user_sessions(user):
    with SESS_LOCK:
        ss = _read_json(SESS_FILE, {})
        _write_private(SESS_FILE, {k: v for k, v in ss.items() if not (isinstance(v, dict) and v.get("user") == user)})
    kick_streams()


def kick_streams():
    """Wake every open live stream so a signed-out browser is cut off now, not on its next page load."""
    with LIVE_COND:
        LIVE["kick"] += 1
        LIVE_COND.notify_all()


# ---- "Pause": while you're using the computer yourself, switch off public web access and automatic speed tests, then
# put them back by themselves. Monitoring, Pi-hole and phone alerts keep running. Only from the computer itself.
PAUSE_MIN = (30, 60, 120, 240, 0)  # menu choices, 0 = until you press Resume; "Custom…" allows 5 minutes to 7 days


def dur_txt(minutes):
    d, h, m = minutes // 1440, minutes % 1440 // 60, minutes % 60
    return " ".join(f"{n} {u}" for n, u in ((d, "d"), (h, "h"), (m, "min")) if n)


def paused():
    v = kv_get("pause", {}) or {}
    return v if v.get("on") and (not v.get("until") or v["until"] > time.time()) else {}


def set_pause(on, minutes, who):
    if on:
        if minutes != 0 and not whole(minutes, 5, 10080):
            raise ValueError("Pause for 5 minutes to 7 days, or until you resume.")
        if paused():
            raise ValueError("Already paused.")
        s = settings()
        kv_set("pause", {"on": True, "until": int(time.time() + minutes * 60) if minutes else 0, "by": who,
                         "web_was": bool(s.get("web_access"))})
        if s.get("web_access"):
            s["web_access"] = False
            kv_set("settings", s)
            kick_streams()
        how = f"for {dur_txt(minutes)}" if minutes else "until resumed"
        event("info", "pause", f"Paused {how} by {who}: public web access off, no automatic speed tests.", False)
    else:
        resume(f"by {who}")


def resume(why):
    v = kv_get("pause", {}) or {}
    if not v.get("on"):
        return
    kv_set("pause", {})
    if v.get("web_was") and web_users():
        s = settings()
        s["web_access"] = True
        kv_set("settings", s)
    event("info", "pause", f"Resumed {why}" + (": public web access is back on." if v.get("web_was") else "."), False)


def pause_tick():
    v = kv_get("pause", {}) or {}
    if v.get("on") and v.get("until") and v["until"] <= time.time():
        resume("automatically (time was up)")


# ---- web access (Tailscale Funnel: a public https address, no Tailscale needed on the computer). Approved by the user
# 2026-10-21 with full control. One username + password per family member (scrypt hashes in data/.web_logins, added
# and removed only on the laptop), a lockout after 5 wrong tries in an hour, a phone alert on every web sign-in, and
# an off switch (setting web_access).
WEB_FILE = DATA / ".web_logins"
WEB_FAILS = []
WEB_LOCK_S = 3600


def _scrypt(pw, salt):
    return hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1, maxmem=64 * 1024 * 1024).hex()


def web_users():
    return (_read_json(WEB_FILE, {}) or {}).get("users", {})


def clean_emails(emails):
    if isinstance(emails, str):
        emails = re.split(r"[\s,;]+", emails)
    out = []
    for e in emails or []:
        e = str(e).strip()
        if not e:
            continue
        if len(e) > 254 or not EMAIL_RE.match(e):
            raise ValueError(f"\"{e[:40]}\" doesn't look like an email address.")
        if e.lower() not in (x.lower() for x in out):
            out.append(e)
    if not out:
        raise ValueError("Add at least one email: sign-in codes are sent there.")
    if len(out) > 5:
        raise ValueError("At most 5 emails per person.")
    return out


def set_web_emails(user, emails):
    us = web_users()
    if user not in us:
        raise ValueError("No such account.")
    us[user]["emails"] = clean_emails(emails)
    _write_private(WEB_FILE, {"users": us})
    event("info", "web-access", f"Sign-in code emails changed for {user} ({len(us[user]['emails'])}).", False)


def set_web_user(user, pw, role=None, emails=None):
    """Add a person, or change their password (which signs their browsers out)."""
    user, pw = str(user or "").strip().lower(), str(pw or "")
    if not re.fullmatch(r"[a-z0-9._-]{3,32}", user):
        raise ValueError("Username: 3-32 letters, numbers, dots, dashes or underscores.")
    if len(pw) < 10 or len(pw) > 128:
        raise ValueError("Password must be at least 10 characters.")
    if user in pw.lower() or pw.isdigit() or len(set(pw)) < 5:
        raise ValueError("That password is too easy to guess. Mix words, numbers and symbols, and don't include the username.")
    us = web_users()
    if user not in us and len(us) >= 10:
        raise ValueError("That's the most accounts (10).")
    salt, existed = secrets.token_hex(16), user in us
    emails = clean_emails(emails) if (emails or not existed) else us[user].get("emails")
    if not emails:
        emails = clean_emails(emails)  # raises: everyone needs a code email
    us[user] = {**us.get(user, {}), "salt": salt, "hash": _scrypt(pw, salt), "created": us.get(user, {}).get("created") or int(time.time()),
                "role": role if role in ("edit", "view") else us.get(user, {}).get("role", "edit"), "emails": emails}
    _write_private(WEB_FILE, {"users": us})
    drop_user_sessions(user)
    event("info", "web-access", f"Web sign-in {'password changed' if existed else 'account added'}: {user}.", False)


def remove_web_user(user):
    us = web_users()
    if us.pop(str(user), None) is None:
        raise ValueError("No such account.")
    _write_private(WEB_FILE, {"users": us})
    drop_user_sessions(user)
    event("info", "web-access", f"Web sign-in account removed: {user}.", False)


_DUMMY_SALT = secrets.token_hex(16)


# ---- two-step web sign-in: after the password, a 6-digit code goes to every email on the account (sent from Gmail).
OTP = {}          # pending id -> {user, hash, exp, tries, resends, sent_at, who, meta}
OTP_TTL = 600


def _otp_hash(pending, code):
    return hashlib.sha256(f"{pending}:{code}".encode()).hexdigest()


def send_code(emails, code):
    msg = (f"Your Network Command Center sign-in code is {code}\n\nIt expires in 10 minutes. If you didn't just try to "
           "sign in, someone knows your password: tell whoever runs the dashboard so they can change it.")
    try:
        return send_email(emails, f"NCC sign-in code: {code}", msg)
    except Exception as ex:  # never log the address or the code
        log("sign-in code email failed:", type(ex).__name__)
        return 0


def _issue_code(pending, p):
    code = f"{secrets.randbelow(10 ** 6):06d}"
    emails = web_users().get(p["user"], {}).get("emails") or []
    if not smtp_conf():
        raise PermissionError("Sign-in code emails aren't set up on the laptop yet.")
    if not send_code(emails, code):
        raise PermissionError("Couldn't send the code email. Try again in a minute.")
    p.update({"hash": _otp_hash(pending, code), "exp": time.time() + OTP_TTL, "tries": 0, "sent_at": time.time()})
    return [mask_email(e) for e in emails]


def _web_fail(who, what):
    WEB_FAILS.append(time.time())
    n = len(WEB_FAILS)
    event("crit" if n >= 5 else "warn", "web-signin-fail",
          f"{what} from {who} ({n} in the last hour)." + (" Web sign-in locked for an hour." if n >= 5 else ""),
          "phone" if n in (3, 5) else False)


def _tries_left():
    n = 5 - len([t for t in WEB_FAILS if time.time() - t < WEB_LOCK_S])
    return "" if n > 3 else " Web sign-in locks for an hour after 1 more wrong try." if n == 1 else f" {n} more wrong tries and web sign-in locks for an hour." if n > 0 else " Web sign-in is now locked for an hour."


def _web_gate():
    if not settings().get("web_access"):
        raise PermissionError("Web access is turned off.")
    now = time.time()
    WEB_FAILS[:] = [t for t in WEB_FAILS if now - t < WEB_LOCK_S]
    if len(WEB_FAILS) >= 5:
        raise PermissionError("Too many wrong tries. Web sign-in is locked for an hour.")
    for k in [k for k, v in OTP.items() if v["exp"] < now]:
        OTP.pop(k, None)


def check_web_login(user, pw, who, meta=None):
    """Step 1: username + password. Returns a pending id; the code is emailed."""
    _web_gate()
    user = str(user or "").strip().lower()[:32]
    rec = web_users().get(user)
    h = _scrypt(str(pw or "")[:128], rec["salt"] if rec else _DUMMY_SALT)  # same work either way: no hint which names exist
    if not rec or not hmac.compare_digest(h, rec["hash"]):
        _web_fail(who, "Wrong web sign-in")
        raise PermissionError("Wrong username or password." + _tries_left())
    if not rec.get("emails"):
        raise PermissionError("This account has no email for sign-in codes yet. Ask the owner to add one in the Security tab.")
    if len(OTP) > 50:
        raise PermissionError("Too many sign-ins in progress. Try again in a few minutes.")
    pending = secrets.token_urlsafe(24)
    p = {"user": user, "who": who, "meta": meta, "resends": 0}
    to = _issue_code(pending, p)
    OTP[pending] = p
    log(f"web sign-in: password OK for {user}, code emailed to {len(to)} address(es)")
    return pending, to


def resend_web_code(pending):
    _web_gate()
    p = OTP.get(str(pending or ""))
    if not p:
        raise PermissionError("That sign-in expired. Start again.")
    if time.time() - p["sent_at"] < 60:
        raise PermissionError("Wait a minute before asking for another code.")
    if p["resends"] >= 3:
        raise PermissionError("Too many new codes. Start the sign-in again.")
    p["resends"] += 1
    return _issue_code(pending, p)


def check_web_code(pending, code):
    """Step 2: the emailed code. Returns a session token."""
    _web_gate()
    pending = str(pending or "")
    p = OTP.get(pending)
    if not p or p["exp"] < time.time():
        OTP.pop(pending, None)
        raise PermissionError("That code expired. Sign in again.")
    code = re.sub(r"\D", "", str(code or ""))[:6]
    if not hmac.compare_digest(_otp_hash(pending, code), p["hash"]):
        p["tries"] += 1
        _web_fail(p["who"], f"Wrong sign-in code for {p['user']}")
        if p["tries"] >= 5:
            OTP.pop(pending, None)
            raise PermissionError("Too many wrong codes. Sign in again.")
        raise PermissionError("Wrong code. Check the newest email." + _tries_left())
    OTP.pop(pending, None)
    user, who = p["user"], p["who"]
    if user not in web_users():
        raise PermissionError("That account was removed.")
    WEB_FAILS.clear()
    event("warn", "web-signin", f"Web sign-in: {user} from {who} at {time.strftime('%H:%M')} (password + email code). "
          "If this wasn't them, remove the account or turn off web access (Security tab, on the laptop or a Tailscale device).", "phone")
    return new_session("web", user, p["meta"])


# ---- "Forgot password?" on the web sign-in page (asked for by the user 2026-10-30). A 6-digit code goes to the account's
# own sign-in emails; with it the person picks a new password and is signed in. The answer never says whether a username
# exists, wrong codes count toward the same 5-an-hour lockout, at most 3 reset emails per account an hour, and the
# owner's phone gets an alert.
RESET = {}        # pending id -> {user (None if no such account), hash, exp, tries, who}
RESET_SENT = {}   # user -> times a reset email went out


def start_reset(user, who):
    _web_gate()
    for k in [k for k, v in RESET.items() if v["exp"] < time.time()]:
        RESET.pop(k, None)
    if len(RESET) > 50:
        raise PermissionError("Too many password resets in progress. Try again later.")
    user, now = str(user or "").strip().lower()[:32], time.time()
    if not user:
        raise ValueError("Type your username first.")
    pending, code, rec = secrets.token_urlsafe(24), f"{secrets.randbelow(10 ** 6):06d}", web_users().get(user)
    sent = [t for t in RESET_SENT.get(user, []) if now - t < 3600]
    real = bool(rec and rec.get("emails") and smtp_conf() and len(sent) < 3)
    RESET[pending] = {"user": user if real else None, "hash": _otp_hash(pending, code if real else secrets.token_hex(8)),
                      "exp": now + OTP_TTL, "tries": 0, "who": who}
    if real:
        RESET_SENT[user] = sent + [now]
        msg = (f"Your Network Command Center password reset code is {code}\n\nIt expires in 10 minutes. If you didn't ask to "
               "reset your password, ignore this email and tell whoever runs the dashboard.")
        threading.Thread(target=send_email, args=(rec["emails"], f"NCC password reset code: {code}", msg), daemon=True).start()
        event("info", "web-reset", f"Password reset code emailed for {user} (asked from {who}).", False)
    elif rec and len(sent) >= 3:
        log(f"password reset for {user}: not sent, 3 already this hour")
    return pending


def finish_reset(pending, code, pw, meta):
    _web_gate()
    p = RESET.get(str(pending or ""))
    if not p or p["exp"] < time.time():
        RESET.pop(str(pending or ""), None)
        raise PermissionError("That code expired. Ask for a new one.")
    code = re.sub(r"\D", "", str(code or ""))[:6]
    if not hmac.compare_digest(_otp_hash(pending, code), p["hash"]) or not p["user"]:
        p["tries"] += 1
        _web_fail(p["who"], "Wrong password reset code")
        if p["tries"] >= 5:
            RESET.pop(pending, None)
            raise PermissionError("Too many wrong codes. Ask for a new one.")
        raise PermissionError("Wrong code. Check the newest email." + _tries_left())
    user = p["user"]
    if user not in web_users():
        raise PermissionError("That account was removed.")
    set_web_user(user, pw)  # ValueError (password too short / easy) keeps the code usable for another try
    RESET.pop(pending, None)
    event("warn", "web-reset", f"Password reset by email for {user} from {p['who']}, and signed in."
          " If it wasn't them, remove the account or turn off web access.", "phone")
    return new_session("web", user, meta)


def drop_session(tok):
    with SESS_LOCK:
        ss = _read_json(SESS_FILE, {})
        ss.pop(hashlib.sha256(str(tok).encode()).hexdigest(), None)
        _write_private(SESS_FILE, ss)


# ---------------------------------------------------------------- whole-home setup guide (Pi-hole tab)
def blocker_setup():
    """Facts for the 'make every device use the ad blocker' guide. Read-only: it never changes the router."""
    iface = local_iface()
    out = {"router": CFG["ROUTER"], "blocker": PIHOLE.name if PIHOLE else None, "lan_ip": iface.get("ip"),
           "gateway": default_gateway(), "fixed_ip": None, "admin_url": None, "clients": None,
           "os": "windows" if WIN else "linux",
           # AdGuard Home's DHCP server doesn't exist on Windows, so the "ad blocker hands out addresses" route is out
           "dhcp_ok": not (WIN and isinstance(PIHOLE, AdGuardHome))}
    if WIN:
        w = W.iface(0)
        out["fixed_ip"] = (not w["dhcp"]) if w else None
        out["network_private"] = (w.get("category") or "").lower() in ("private", "domainauthenticated") if w else None
    if PIHOLE:
        out["admin_url"] = PIHOLE.url + ("/admin/" if isinstance(PIHOLE, PiHole) else "/")
        try:
            out["clients"] = PIHOLE.stats().get("clients")
        except Exception:
            pass
    if isinstance(PIHOLE, PiHole):
        try:  # read-only: does Pi-hole hand out addresses, and does it give devices a backup DNS (the gateway)?
            out["blocker_dhcp"] = bool(PIHOLE.v6("/api/config/dhcp")["config"]["dhcp"].get("active"))
            lines = PIHOLE.v6("/api/config/misc/dnsmasq_lines")["config"]["misc"]["dnsmasq_lines"]
            ips = [re.findall(r"\d+\.\d+\.\d+\.\d+", x) for x in lines if "dns-server" in x]
            out["backup_dns"] = bool(ips and len(ips[0]) >= 2)
        except Exception:
            pass
    if shutil.which("nmcli") and iface.get("dev"):
        _, con = run(["nmcli", "-g", "GENERAL.CONNECTION", "device", "show", iface["dev"]], 5)
        if con.strip():
            _, m = run(["nmcli", "-g", "ipv4.method", "connection", "show", con.strip()], 5)
            out["fixed_ip"] = m.strip() == "manual" if m.strip() else None
    return out


def remote_status():
    out = {"installed": bool(shutil.which("tailscale")), "pin_set": pin_set(), "state": None, "url": None, "serving": False,
           "login_url": None}
    if not out["installed"]:
        return out
    code, js = run(["tailscale", "status", "--json"], 8)
    try:
        st = json.loads(js)
        out["state"] = st.get("BackendState")
        out["login_url"] = st.get("AuthURL") or None
        dns = (st.get("Self") or {}).get("DNSName", "").rstrip(".")
        out["url"] = f"https://{dns}" if dns else None
        peers = list((st.get("Peer") or {}).values())
        # Funnel's relay servers (tag:ingress, shared in by Tailscale) show up as peers while the public address is on.
        relays = [p for p in peers if "tag:ingress" in (p.get("Tags") or []) or p.get("HostName") == "funnel-ingress-node"]
        out["funnel_relays"] = {"count": len(relays), "online": sum(1 for p in relays if p.get("Online"))}

        def nice(p):  # iPhones/iPads often report "localhost": use the machine name from Tailscale instead
            h = p.get("HostName") or ""
            if not h or h.lower() in ("localhost", "iphone", "ipad"):
                h = (p.get("DNSName") or h).split(".")[0] or h
            return h
        out["phones"] = sorted(({"name": nice(p), "os": p.get("OS"), "online": p.get("Online"),
                                 "last_seen": p.get("LastSeen") if not p.get("Online") else None}
                                for p in peers if p not in relays), key=lambda x: (not x["online"], x["name"].lower()))
    except ValueError:
        pass
    code, js = run(["tailscale", "serve", "status", "--json"], 8)
    try:
        sv = json.loads(js or "{}")
        out["serving"] = "8088" in js and bool(sv)
        allow = sv.get("AllowFunnel") or {}
        out["funnel"] = any(v for k, v in allow.items() if k.endswith(":443"))
    except ValueError:
        pass
    return out


def set_funnel(on):
    """Fixed commands only. Off = back to Tailscale-only (serve), so your Tailscale devices keep working."""
    target = f"http://127.0.0.1:{int(CFG['PORT'])}"
    if on:
        code, _ = run(["tailscale", "funnel", "--bg", target], 30)
    else:
        code, _ = run(["tailscale", "funnel", "--https=443", "off"], 30)
        code, _ = run(["tailscale", "serve", "--bg", target], 30)
    st = remote_status()
    if code != 0 or bool(st.get("funnel")) != on:
        raise RuntimeError("Tailscale didn't accept the change. Try again, or run the commands in the README.")
    event("warn" if on else "info", "web-access", f"Public web address (Funnel) turned {'on' if on else 'off'} from the dashboard.", False)
    return st


# While someone is signed in, GNOME holds a "shutdown" block, so "systemctl reboot" from this service is refused
# ("Operation denied due to active block inhibitor", found 2026-10-30). Asking GNOME's session manager to restart works:
# it lifts its own block, closes the session (apps get to save) and restarts.
GNOME_REBOOT = ["gdbus", "call", "--session", "--dest", "org.gnome.SessionManager", "--object-path", "/org/gnome/SessionManager",
                "--method", "org.gnome.SessionManager.RequestReboot"]


def _linux_reboot_how():
    code, _ = run(["gdbus", "call", "--session", "--dest", "org.gnome.SessionManager", "--object-path",
                   "/org/gnome/SessionManager", "--method", "org.gnome.SessionManager.CanReboot"], 10)
    if code == 0:
        return "gnome"
    try:  # no GNOME session: check first (--dry-run never restarts anything) so a refusal shows on the page
        p = subprocess.run(["systemctl", "reboot", "--dry-run", "--check-inhibitors=yes"], capture_output=True, text=True, timeout=15)
    except (subprocess.TimeoutExpired, OSError):
        raise ValueError("Couldn't ask the system to restart. Restart it from its own menu.")
    if p.returncode != 0:
        why = re.search(r'reason is "([^"]{1,80})"', p.stderr or "")
        raise ValueError("The computer refused to restart" + (f" (another program is blocking it: {why.group(1)})" if why else "")
                         + ". Restart it from its own menu.")
    return "systemd"


# ---- AT&T gateway sign-in (asked for 2026-12-23). Uses the Device Access Code in secrets.env (GATEWAY_ACCESS_CODE),
# the same way the gateway's own page does: md5(code + one-time nonce), so the code itself is never sent. Signs in only
# when an action needs it. If the gateway refuses the code once, it stops trying for 30 minutes (it locks after
# several wrong tries). Only fixed actions: nothing typed in the dashboard is ever sent to the gateway.
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


ATT = {"opener": None, "refused_until": 0, "iface": None}


class _IfaceConn(http.client.HTTPConnection):
    """HTTP to the gateway through one network interface (SO_BINDTODEVICE, no admin rights needed on Linux 5.7+)."""
    def __init__(self, host, iface=None, **kw):
        super().__init__(host, **kw)
        self.iface = iface

    def connect(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, 25, self.iface.encode())  # 25 = SO_BINDTODEVICE
        s.settimeout(self.timeout)
        s.connect((self.host, self.port))
        self.sock = s


class _IfaceHTTP(urllib.request.HTTPHandler):
    def __init__(self, iface):
        super().__init__()
        self.iface = iface

    def http_open(self, req):
        return self.do_open(lambda host, **kw: _IfaceConn(host, iface=self.iface, **kw), req)


def _other_lan_ifaces():
    """Other interfaces of this computer on the gateway's network (e.g. Wi-Fi when the cable is the usual path)."""
    if WIN:
        return []
    gw = default_gateway()
    rc, out = run(["ip", "-o", "-4", "route", "get", gw], 5)
    used = (re.search(r"\bdev (\S+)", out or "") or [None, None])[1]
    rc, out = run(["ip", "-o", "-4", "addr", "show", "up"], 5)
    found = []
    for name, cidr in re.findall(r"^\d+: (\S+)\s+inet (\S+)", out or "", re.M):
        try:
            if name != used and name != "lo" and ipaddress.ip_address(gw) in ipaddress.ip_interface(cidr).network:
                found.append(name)
        except ValueError:
            continue
    return found


def att_ready():
    return CFG["ROUTER"] == "att" and bool(SECRETS.get("GATEWAY_ACCESS_CODE"))


def _att_get(path, data=None, timeout=30):
    req = urllib.request.Request(f"http://{default_gateway()}{path}", data=data)
    try:
        r = ATT["opener"].open(req, timeout=timeout)
        return r.status, r.headers.get("Location"), r.read().decode("latin-1")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Location"), e.read().decode("latin-1")


def att_page(path):
    """A gateway settings page, signing in first if the gateway asks for the access code."""
    if not att_ready():
        raise PermissionError("Gateway sign-in isn't set up (needs ROUTER=att and the access code in secrets.env).")
    if ATT["opener"] is None:
        ATT["opener"] = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), _NoRedirect,
                                                    *([_IfaceHTTP(ATT["iface"])] if ATT.get("iface") else []))
    st, _, page = _att_get(path)
    if "hashpassword" not in page:
        return page
    if time.time() < ATT["refused_until"]:
        raise PermissionError("The gateway refused the saved access code a little while ago. Waiting 30 minutes before "
                              "trying again so it doesn't lock. Check the code on the gateway's sticker.")
    _att_get("/cgi-bin/login.ha")  # first visit sets the gateway's cookie
    m = re.search(r'name="nonce" value="([0-9a-fA-F]+)"', _att_get("/cgi-bin/login.ha")[2])
    if not m:
        raise RuntimeError("The gateway's sign-in page looks different than expected.")
    code = SECRETS["GATEWAY_ACCESS_CODE"]
    form = urllib.parse.urlencode({"nonce": m.group(1), "password": "*" * len(code),
                                   "hashpassword": hashlib.md5((code + m.group(1)).encode()).hexdigest(),
                                   "Continue": "Continue"}).encode()
    _att_get("/cgi-bin/login.ha", form)
    st, _, page = _att_get(path)
    if "hashpassword" in page:
        ATT["refused_until"] = time.time() + 1800
        event("warn", "gateway-login", "The gateway refused the saved access code. The dashboard won't try again for "
              "30 minutes so the gateway doesn't lock.", False)
        raise PermissionError("The gateway refused the saved access code.")
    return page


def gateway_restart():
    page = att_page("/cgi-bin/restart.ha")
    m = re.search(r'name="nonce" value="([0-9a-fA-F]+)"', page)
    if not m or 'name="Restart"' not in page:
        raise RuntimeError("The gateway's restart page looks different than expected, so nothing was sent.")
    event("warn", "restart", "Router restart requested from the dashboard.", False)
    # 2026-12-27: the button used to say "restarting" even when the gateway ignored it. Now it answers the gateway's
    # confirmation page if one comes back, and only says it's restarting once the gateway really goes offline.
    nonce, sent = m.group(1), 0
    for _ in range(3):
        try:
            st, loc, reply = _att_get("/cgi-bin/restart.ha", urllib.parse.urlencode({"nonce": nonce, "Restart": "Restart"}).encode(), 20)
        except OSError:
            break  # the gateway often drops the connection as it starts restarting
        sent += 1
        if loc and loc.startswith("/cgi-bin/"):
            # it answers with a redirect to restarting.ha, and only restarts once that page is opened, like a browser does
            try:
                _att_get(loc, None, 20)
            except OSError:
                pass  # expected: it stops answering as it goes down
            break
        m2 = re.search(r'name="nonce" value="([0-9a-fA-F]+)"', reply or "")
        if m2 and re.search(r'name="(Restart|Confirm|Yes)"', reply or ""):
            nonce = m2.group(1)   # an "are you sure?" page: answer it
            continue
        break
    gw = default_gateway()
    for _ in range(20):           # up to about a minute for it to go offline
        time.sleep(3)
        rc, _o = run(["ping", "-c", "1", "-W", "1", gw], 3) if not WIN else (0, "")
        if rc != 0:
            ATT["opener"] = None  # the session ends with the restart
            event("warn", "restart", "The router is restarting (requested from the dashboard).", False)
            return {"ok": True, "msg": "The router is restarting now. Wi-Fi and internet are back in about 3-5 minutes."}
    log(f"router restart: gateway still answering after {sent} request(s)")
    raise RuntimeError("The router didn't restart. It ignored the request. Restart it by hand: unplug it for 10 "
                       "seconds, or press Restart in its settings page (Device → Restart).")


# ---- More from the gateway sign-in (2026-12-23): its own speed test, live connections per device, line health for
# the AT&T report, and setting the Wi-Fi channel. Wi-Fi passwords pass through memory only when saving the Wi-Fi form.
ATT_LOCK = threading.RLock()   # one gateway conversation at a time; it is slow and shares one session
GWSPEED = {"running": False, "last_run": 0, "error": None}
_gwconn = {"ts": 0, "data": None}


def _cells(page):
    out = []
    for tr in re.findall(r"(?is)<tr[^>]*>(.*?)</tr>", page):
        out.append([re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", c))).strip()
                    for c in re.findall(r"(?is)<t[dh][^>]*>(.*?)</t[dh]>", tr)])
    return out


def gw_speed_history(page=None):
    with ATT_LOCK:
        page = page or att_page("/cgi-bin/speed.ha")
    rows = []
    for c in _cells(page):
        if len(c) >= 6 and re.fullmatch(r"\d\d/\d\d/\d{4} \d\d:\d\d:\d\d", c[0]) and c[1] in ("upstream", "downstream"):
            try:
                ts = int(time.mktime(time.strptime(c[0], "%m/%d/%Y %H:%M:%S")))
                rows.append({"ts": ts, "dir": "up" if c[1] == "upstream" else "down", "mbps": float(c[2]),
                             "ms": float(c[4]), "ok": c[5].lower() == "success"})
            except ValueError:
                continue
    return rows


def gw_speedtest():
    """Runs the gateway's built-in speed test (about 20 s). Measures the AT&T line with no Wi-Fi or laptop involved."""
    if GWSPEED["running"]:
        raise ValueError("A gateway speed test is already running.")
    wait = 600 - (time.time() - GWSPEED["last_run"])
    if wait > 0:
        raise ValueError(f"The gateway test was run a few minutes ago. Try again in {int(wait // 60) + 1} min.")
    GWSPEED.update(running=True, error=None, last_run=time.time())
    try:
        with ATT_LOCK:
            page = att_page("/cgi-bin/speed.ha")
            m = re.search(r'name="nonce" value="([0-9a-fA-F]+)"', page)
            if not m or 'name="run"' not in page:
                raise RuntimeError("The gateway's speed test page looks different than expected, so nothing was sent.")
            before = max((r["ts"] for r in gw_speed_history(page)), default=0)
            btn = re.search(r'name="run"[^>]*value="([^"]*)"|value="([^"]*)"[^>]*name="run"', page)
            val = (btn.group(1) or btn.group(2)) if btn else "Run Test"
            _att_get("/cgi-bin/speed.ha", urllib.parse.urlencode({"nonce": m.group(1), "run": val}).encode(), 90)
            end = time.time() + 90
            while time.time() < end:
                rows = gw_speed_history()
                new = [r for r in rows if r["ts"] > before]
                if len({r["dir"] for r in new}) == 2:
                    break
                time.sleep(5)
        new = [r for r in gw_speed_history() if r["ts"] > before]
        if not new:
            raise RuntimeError("The gateway didn't report a result. Try again in a few minutes.")
        d = next((r for r in new if r["dir"] == "down"), None)
        u = next((r for r in new if r["dir"] == "up"), None)
        txt = f"Gateway speed test: {d['mbps']:.0f} Mbps down" if d and d["ok"] else "Gateway speed test: download failed"
        txt += f" / {u['mbps']:.0f} Mbps up." if u and u["ok"] else " / upload failed."
        event("info", "gw-speed", txt, False)
        return {"ok": True, "new": new, "msg": txt}
    except Exception as e:
        GWSPEED["error"] = str(e)
        raise
    finally:
        GWSPEED["running"] = False


PORT_NAMES = {443: "web (secure)", 80: "web", 53: "DNS", 123: "time", 853: "DNS (private)", 5223: "Apple push",
              5228: "Google push", 8883: "smart-home cloud", 1883: "smart-home cloud", 3478: "Tailscale / calls setup", 19302: "video calls", 4500: "VPN / Wi-Fi calling", 41641: "Tailscale",
              4070: "Spotify", 1900: "device discovery", 993: "email", 587: "email", 25: "email"}


def gw_connections():
    if time.time() - _gwconn["ts"] < 20 and _gwconn["data"]:
        return _gwconn["data"]
    with ATT_LOCK:
        page = att_page("/cgi-bin/nattable.ha")
    names = {d["ip"]: (d.get("label") or d.get("name") or d["ip"]) for d in STATE["devices"] if d.get("ip")}
    per, total = {}, 0
    for c in _cells(page):
        if len(c) < 9 or c[0] not in ("ipv4", "ipv6"):
            continue
        src, dst = c[5], c[7]
        try:
            port = int(c[8])
        except ValueError:
            port = 0
        try:
            sa, da = ipaddress.ip_address(src), ipaddress.ip_address(dst)
            if sa.is_link_local or da.is_multicast or da.is_link_local:
                continue   # the gateway's own housekeeping and local discovery, not a device using the internet
        except ValueError:
            continue
        if not is_private_ip(src) or is_private_ip(dst):
            continue   # only devices talking to the internet
        total += 1
        e = per.setdefault(src, {"ip": src, "name": names.get(src, src), "conns": 0, "ports": {}})
        e["conns"] += 1
        lab = PORT_NAMES.get(port, f"port {port}")
        e["ports"][lab] = e["ports"].get(lab, 0) + 1
    devs = sorted(per.values(), key=lambda x: -x["conns"])
    for e in devs:
        e["ports"] = sorted(e["ports"].items(), key=lambda kv: -kv[1])[:4]
    m = re.search(r"Total sessions in use\D+(\d+)", re.sub(r"<[^>]+>", " ", page))
    data = {"devices": devs, "total": total, "in_use": int(m.group(1)) if m else None, "ts": int(time.time())}
    _gwconn.update(ts=time.time(), data=data)
    return data


def is_private_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_link_local or a.is_loopback
    except ValueError:
        return False


def gw_line():
    """Line health from the gateway's Broadband Status page (no public addresses)."""
    with ATT_LOCK:
        page = att_page("/cgi-bin/broadbandstatistics.ha")
    want = ("Broadband Connection", "Line State", "Current Speed (Mbps)", "Current Duplex", "Receive Drops", "Transmit Drops",
            "Receive Errors", "Transmit Errors", "Collisions")
    out = {}
    for c in _cells(page):
        if len(c) >= 2 and c[0] in want and c[0] not in out:
            out[c[0]] = c[1]
    return out


# Wi-Fi channel (gateway's own radios only; a Wi-Fi extender picks its own)
WIFI_SEL = {"2.4": "channelplusauto", "5": "channelplusauto_5"}


def _wifi_form(page):
    """Every field the browser would send for the Wi-Fi form, with current values. Contains Wi-Fi passwords: never log it."""
    m = re.search(r'(?is)<form[^>]*action="/cgi-bin/wconfig\.ha"[^>]*>(.*?)</form>', page)
    if not m:
        raise RuntimeError("The gateway's Wi-Fi page looks different than expected, so nothing was changed.")
    body, fields, opts = m.group(1), [], {}
    for t in re.finditer(r"(?is)<input([^>]*)>", body):
        a = t.group(1)
        n = re.search(r'name="([^"]*)"', a)
        if not n or re.search(r"\bdisabled\b", a):
            continue
        typ = (re.search(r'type="([^"]*)"', a) or [None, "text"])[1].lower()
        v = re.search(r'value="([^"]*)"', a)
        v = html.unescape(v.group(1)) if v else ""
        if typ in ("submit", "button", "image", "reset"):
            continue
        if typ in ("checkbox", "radio") and not re.search(r"\bchecked\b", a):
            continue
        fields.append([n.group(1), v])
    for t in re.finditer(r'(?is)<select([^>]*)>(.*?)</select>', body):
        a, inner = t.group(1), t.group(2)
        n = re.search(r'name="([^"]*)"', a)
        if not n or re.search(r"\bdisabled\b", a):
            continue
        o = re.findall(r'(?is)<option([^>]*)value="([^"]*)"([^>]*)>', inner)
        opts[n.group(1)] = [x[1] for x in o]
        sel = next((x[1] for x in o if "selected" in (x[0] + x[2]).lower()), o[0][1] if o else "")
        fields.append([n.group(1), sel])
    return fields, opts


def gw_wifi_channels():
    with ATT_LOCK:
        page = att_page("/cgi-bin/wconfig.ha")
    fields, opts = _wifi_form(page)
    f = dict(fields)
    out = {b: {"setting": int(f.get(n, 0) or 0), "options": [int(x) for x in opts.get(n, []) if x.isdigit()]}
           for b, n in WIFI_SEL.items()}
    # what the radios actually use now (the setting may be 0 = auto)
    txt = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", page)))
    cur = re.findall(r"Current Channel\D{0,20}(\d{1,3})", txt)
    if len(cur) >= 2:
        out["2.4"]["current"], out["5"]["current"] = int(cur[0]), int(cur[1])
    out["undo"] = kv_get("gw_wifi_undo", None)
    # which radios in the Wi-Fi scan belong to the gateway: their IDs share the middle of the gateway's own MAC
    rc, neigh = run(["ip", "neigh", "show", default_gateway()], 5)
    m = re.search(r"lladdr ((?:[0-9a-f]{2}:){5}[0-9a-f]{2})", neigh or "")
    out["gw_key"] = ":".join(m.group(1).split(":")[1:5]) if m else None
    out["ext_keys"] = [":".join(d["mac"].split(":")[:5]) for d in STATE["devices"]
                       if re.search(r"airties|extender", f"{d.get('vendor')} {d.get('kind')} {d.get('label')}", re.I)]
    return out


def _att_follow(loc):
    """The gateway answers a saved form with a redirect and may only apply it once that page is opened (a browser
    follows it). Found 2026-12-27: the router restart did nothing until restarting.ha was opened."""
    if loc and loc.startswith("/cgi-bin/"):
        try:
            _att_get(loc, None, 30)
        except OSError:
            pass


def _wifi_post(sent):
    """Post the Wi-Fi form. Some changes (turning a band off) first get a warning page whose Continue button must be
    pressed, like a browser user would; without it the gateway keeps the old setting (found 2026-12-27)."""
    _st, loc, _r = _att_get("/cgi-bin/wconfig.ha", urllib.parse.urlencode(sent).encode(), 60)
    if loc and "wifiwarn" in loc:
        warn = att_page(loc)
        m = re.search(r'(?is)<form[^>]*action="/cgi-bin/wconfig\.ha"[^>]*>.*?name="nonce" value="([0-9a-fA-F]+)".*?name="?Continue', warn)
        if not m:
            raise RuntimeError("The gateway showed a warning page the dashboard doesn't recognize, so nothing was changed.")
        _st, loc, _r = _att_get("/cgi-bin/wconfig.ha", urllib.parse.urlencode({"nonce": m.group(1), "Continue": "Continue"}).encode(), 60)
    _att_follow(loc)


def _wifi_save(field, value):
    """Change one field on the gateway's Wi-Fi form (everything else re-sent as the page shows it) and read it back."""
    page = att_page("/cgi-bin/wconfig.ha")
    fields, opts = _wifi_form(page)
    f = dict(fields)
    if "nonce" not in f or field not in f or value not in opts.get(field, []):
        raise RuntimeError("The gateway's Wi-Fi page looks different than expected, so nothing was changed.")
    for k in ("key11", "key12", "key21"):
        v = f.get(k)
        if v and set(v) <= set("*•●"):
            raise RuntimeError("The gateway hid the Wi-Fi passwords on its page, so saving could overwrite them. Nothing was changed.")
    sent = [(k, (value if k == field else v)) for k, v in fields] + [("Save", "Save...")]  # urlencode needs tuples
    _wifi_post(sent)
    time.sleep(3)
    return dict(_wifi_form(att_page("/cgi-bin/wconfig.ha"))[0]).get(field)


def gw_radio_restart(band):
    """Turns one Wi-Fi band off and back on (about 30 s). Only that band's devices drop; wired devices and the other band
    keep working. Turning it back on is retried, because leaving a band off would be the one bad outcome."""
    field = "wl80211on" if band == "2.4" else "wl80211on_5"
    with ATT_LOCK:
        if dict(_wifi_form(att_page("/cgi-bin/wconfig.ha"))[0]).get(field) != "on":
            raise ValueError(f"The {band} GHz Wi-Fi is already off on the gateway, so there's nothing to restart.")
        event("warn", "restart", f"{band} GHz Wi-Fi restart requested from the dashboard.", False)
        went_off = None
        try:
            try:
                went_off = _wifi_save(field, "off") == "off"   # 2026-12-27: check it really went off (like the router restart)
            except OSError:
                went_off = True   # the connection dropped while saving: the band went off and took this computer's path with it
            if went_off:
                time.sleep(5)
        finally:
            # 2026-12-27: if this computer reaches the gateway through an extender that rides on this band, turning
            # the band off cuts the dashboard off too. Then try again through its other connection (e.g. its Wi-Fi).
            alts = None
            try:
                for i in range(8):
                    try:   # read first: if it never went off (or is already back), don't save the form again
                        if dict(_wifi_form(att_page("/cgi-bin/wconfig.ha"))[0]).get(field) == "on" or _wifi_save(field, "on") == "on":
                            break
                    except Exception as e:
                        log("radio back on failed, retrying:", type(e).__name__)
                        if alts is None:
                            alts = _other_lan_ifaces()
                        ATT["iface"] = alts[i % len(alts)] if alts and isinstance(e, OSError) else ATT["iface"]
                        ATT["opener"] = None
                    time.sleep(5 if i < 2 else 10)
                else:
                    raise RuntimeError("back on failed")
            except RuntimeError:
                event("crit", "restart", f"The {band} GHz Wi-Fi didn't come back on after a restart. Turn it on at "
                      f"http://{default_gateway()} → Home Network → Wi-Fi → Advanced Options.", "phone")
                raise RuntimeError(f"The {band} GHz Wi-Fi didn't come back on. You got a phone alert with how to turn it on.")
            finally:
                if ATT.get("iface"):
                    log(f"{band} GHz Wi-Fi restart: reached the gateway through {ATT['iface']} while the band was off")
                    ATT["iface"], ATT["opener"] = None, None
    if not went_off:
        log(f"{band} GHz Wi-Fi restart: the gateway kept the band on")
        raise RuntimeError(f"The {band} GHz Wi-Fi didn't restart. The gateway ignored the request. Nothing else changed.")
    return {"ok": True, "msg": f"{band} GHz Wi-Fi restarted. Devices on it reconnect by themselves within about a minute."}


def gw_set_channel(band, ch):
    if band not in WIFI_SEL:
        raise ValueError("Pick 2.4 or 5 GHz.")
    if not isinstance(ch, int) or isinstance(ch, bool):
        raise ValueError("bad channel")
    name = WIFI_SEL[band]
    with ATT_LOCK:
        page = att_page("/cgi-bin/wconfig.ha")
        fields, opts = _wifi_form(page)
        if str(ch) not in opts.get(name, []):
            raise ValueError(f"The gateway doesn't offer channel {ch} on {band} GHz.")
        f = dict(fields)
        for k in ("key11", "key12", "key21"):
            v = f.get(k)
            if v is not None and v and set(v) <= set("*•●"):
                raise RuntimeError("The gateway hid the Wi-Fi passwords on its page, so saving could overwrite them. Nothing was changed.")
        if "nonce" not in f or name not in f:
            raise RuntimeError("The gateway's Wi-Fi page looks different than expected, so nothing was changed.")
        old = int(f[name] or 0)
        if old == ch:
            return {"ok": True, "msg": "It's already set to that."}
        sent = [(k, (str(ch) if k == name else v)) for k, v in fields] + [("Save", "Save...")]  # urlencode needs tuples
        _wifi_post(sent)
        time.sleep(3)
        now = int(dict(_wifi_form(att_page("/cgi-bin/wconfig.ha"))[0]).get(name) or 0)
    if now != ch:
        raise RuntimeError("The gateway didn't take the change (it still shows the old channel).")
    kv_set("gw_wifi_undo", {"band": band, "channel": old, "ts": int(time.time())})
    lab = lambda c: "Auto" if c == 0 else f"channel {c}"
    event("info", "gw-wifi", f"Gateway Wi-Fi {band} GHz changed from {lab(old)} to {lab(ch)} from the dashboard.", False)
    return {"ok": True, "msg": f"{band} GHz is now on {lab(ch)}. Devices reconnect by themselves within about a minute.", "old": old}


def system_restart(what):
    """Fixed restart actions only (no user input reaches a command line)."""
    if CFG["SYSTEM_CONTROLS"] != "1":
        raise PermissionError("Restart buttons are off (SYSTEM_CONTROLS=0 in config/ncc.env).")
    if what == "pihole":
        if not PIHOLE:
            raise ValueError("Pi-hole not configured")
        PIHOLE.restart_dns()
        event("info", "restart", "Pi-hole DNS restarted from the dashboard.", False)
        return {"ok": True, "msg": "Pi-hole restarted. Lookups pause for a few seconds."}
    if what == "dashboard":
        event("info", "restart", "Dashboard restart requested.", False)
        threading.Timer(1, W.restart_self if WIN else
                        lambda: subprocess.Popen(["systemctl", "--user", "--no-block", "restart", "ncc.service"])).start()
        return {"ok": True, "msg": "Restarting the dashboard. It reloads by itself in about 10 seconds."}
    if what == "laptop":
        how = "windows" if WIN else _linux_reboot_how()
        event("warn", "restart", "Laptop reboot requested from the dashboard.", False)
        threading.Timer(2, W.reboot if WIN else (lambda: subprocess.Popen(GNOME_REBOOT)) if how == "gnome"
                        else lambda: subprocess.Popen(["systemctl", "reboot"])).start()
        return {"ok": True, "msg": "Rebooting this laptop. Pi-hole and the dashboard are back in about 1-2 minutes."
                + (" If an app on the laptop has unsaved work, GNOME may wait for someone there to close it." if how == "gnome" else "")}
    if what == "gateway":
        return gateway_restart()
    if what in ("wifi24", "wifi5"):
        return gw_radio_restart("2.4" if what == "wifi24" else "5")
    raise ValueError("unknown restart target")


def answers_blocked(domain):
    """Ask Pi-hole directly; its blocking mode answers 0.0.0.0 / :: for blocked names."""
    host = re.sub(r"^https?://", "", PIHOLE.url).split("/")[0].rsplit(":", 1)[0]
    return "0.0.0.0" in dig_a(host, domain)


def expected_blocked(domain):
    s = PIHOLE.search(domain)
    if any(x["type"] == "allow" for x in s["lists"]) or any(x["type"] == "allow" for x in s["gravity"]):
        return False
    return any(x["type"] == "deny" for x in s["lists"]) or any(x["type"] == "block" for x in s["gravity"])


def pihole_list_change(body):
    """Add/remove an allow or deny entry, then confirm with a real lookup. If Pi-hole is still
    answering the old way, restart its DNS service once and check again."""
    op, typ = body.get("op"), body.get("list")
    if op not in ("add", "remove") or typ not in ("allow", "deny"):
        raise ValueError("op must be add/remove and list must be allow/deny")
    if op == "remove":
        kind, entry = body.get("kind"), str(body.get("domain", ""))[:500]
        if kind not in ("exact", "regex") or not entry:
            raise ValueError("bad entry")
        PIHOLE.del_domain(typ, kind, entry)
        test = entry if kind == "exact" else body.get("test")
    else:
        dom, wild = norm_domain(body.get("domain"))
        wild = wild or bool(body.get("subdomains"))
        kind, entry = ("regex", r"(\.|^)" + re.escape(dom).replace(r"\-", "-") + "$") if wild else ("exact", dom)
        comment = LABEL_RX.sub("", str(body.get("comment") or ""))[:100] or "added from NCC dashboard"
        for x in PIHOLE.domains():
            if x["domain"] == entry and x["kind"] == kind:
                where = "block" if x["type"] == "deny" else "allow"
                if x["type"] == typ:
                    raise ValueError(f"{dom} is already on the {where} list.")
                raise ValueError(f"{dom} is on the {where} list. Remove it there first.")
        try:
            PIHOLE.add_domain(typ, kind, entry, comment)
        except urllib.error.HTTPError as e:
            detail = ""
            try:
                detail = json.loads(e.read() or b"{}").get("error", {}).get("message", "")
            except ValueError:
                pass
            raise ValueError(detail or f"Pi-hole refused the change (HTTP {e.code})")
        test = dom
    word = {"allow": "allow list", "deny": "block list"}[typ]
    event("info", "pihole-list", f"Pi-hole: {'added' if op == 'add' else 'removed'} {entry} {'to' if op == 'add' else 'from'} the {word} (from dashboard).", False)
    out = {"ok": True, "entry": entry, "kind": kind, "list": typ, "restarted": False, "verified": None, "test": test}
    if not test or not DOMAIN_RX.fullmatch(test):
        out["note"] = "Saved. Pi-hole applies list changes immediately; pattern entries can't be test-looked-up."
        return out
    if op == "add":
        want = typ == "deny"
    else:
        want = expected_blocked(test)
    for attempt in range(2):
        time.sleep(0.6)
        got = answers_blocked(test)
        if got == want:
            out["verified"] = True
            break
        if attempt == 0:
            PIHOLE.restart_dns()
            out["restarted"] = True
            event("info", "pihole-list", "Pi-hole DNS restarted automatically so a list change takes effect.", False)
            for _ in range(20):
                time.sleep(0.5)
                if dns_check(CFG["DNS_TEST_NAME"], re.sub(r"^https?://", "", PIHOLE.url).split("/")[0].rsplit(":", 1)[0])["ok"]:
                    break
    else:
        out["verified"] = False
    out["now_blocked"] = got
    return out


def pihole_poll():
    if not PIHOLE:
        return {"configured": False}
    host = re.sub(r"^https?://", "", PIHOLE.url).split("/")[0].split(":")[0]
    out = {"configured": True, "name": PIHOLE.name, "host": host, "controls": CFG["PIHOLE_CONTROLS"] == "1", "lists": CFG["PIHOLE_LISTS"] == "1"}
    refresh_blocked()
    out["dns"] = dns_check(CFG["DNS_TEST_NAME"], host)
    try:
        out.update(PIHOLE.stats())
    except Exception as e:
        out.update({"ok": False, "error": f"{type(e).__name__}: {str(e)[:120]}".replace(PIHOLE.pw or "\0", "***")})
    out["ok"] = bool(out.get("ok")) or out["dns"]["ok"]
    return out


# ---------------------------------------------------------------- security
def scan_auth_log():
    """Incrementally count failed authentication lines in /var/log/auth.log (readable via adm group)."""
    p = Path("/var/log/auth.log")
    sec = STATE["security"]
    if WIN:  # the Windows sign-in log (Security) can only be read by an administrator
        sec["auth"] = {"available": False, "reason": "Windows keeps sign-in failures in a log only administrators can read"}
        return
    if not os.access(p, os.R_OK):
        sec["auth"] = {"available": False, "reason": "auth.log not readable"}
        return
    st = p.stat()
    pos = kv_get("auth_pos", {"ino": None, "off": 0})
    if pos["ino"] != st.st_ino or pos["off"] > st.st_size:
        pos = {"ino": st.st_ino, "off": max(0, st.st_size - 200_000) if pos["ino"] is None else 0}
    pat = re.compile(r"Failed password|authentication failure|Invalid user|FAILED SU|incorrect password attempts", re.I)
    hits = []
    with p.open("rb") as f:
        f.seek(pos["off"])
        for raw in f:
            line = raw.decode("utf-8", "replace")
            if pat.search(line):
                hits.append(line[:200].strip())
        pos["off"] = f.tell()
    kv_set("auth_pos", pos)
    recent = (sec.get("auth", {}).get("recent") or []) + hits
    sec["auth"] = {"available": True, "recent": recent[-10:], "new": len(hits),
                   "sshd": bool(shutil.which("sshd")) and run(["systemctl", "is-active", "ssh"])[1].strip() == "active"}
    if len(hits) >= 5:
        event("warn", "auth-failures", f"{len(hits)} failed authentication attempts logged since last check (see auth.log).")


def scan_listeners():
    if WIN:
        cur = W.listeners()
    else:
        _, out = run(["ss", "-H", "-tln"])
        cur = sorted({l.split()[3] for l in out.splitlines() if len(l.split()) > 3})
    public = sorted(a for a in cur if not re.match(r"(127\.|\[::1\]|\[::ffff:127\.)", a))
    prev = kv_get("listeners_public")
    if prev is not None:
        for a in set(public) - set(prev):
            event("warn", "new-listener", f"A new network-reachable listening port appeared on this PC: {a}")
    kv_set("listeners_public", public)
    with LOCK:
        STATE["listeners"] = cur
        STATE["security"]["listeners_public"] = public


# ---------------------------------------------------------------- main collector loop
_down_since = None
_fails = 0
_flags = {}


_dns_bad = 0  # DNS checks failed in a row


def flag(kind, cond, level, msg_on, msg_off):
    """Emit an event only on state transitions."""
    was = _flags.get(kind, False)
    if cond and not was:
        event(level, kind, msg_on)
    elif not cond and was:
        event("info", kind, msg_off, False)
    _flags[kind] = cond


def collect():
    global _down_since, _fails, _dns_bad
    gw = default_gateway()
    with ThreadPoolExecutor(6) as ex:
        f_gw = ex.submit(ping, gw) if gw else None
        f_wan = ex.submit(ping, CFG["WAN_TARGET"])
        f_https = ex.submit(https_check, CFG["HTTPS_URL"])
        f_dns = ex.submit(dns_check, CFG["DNS_TEST_NAME"])
        f_ph = ex.submit(pihole_poll)
        f_bb = ex.submit(gateway_broadband)
        sysm = sysmetrics()
        g = f_gw.result() if f_gw else {"ok": False, "loss": 100, "ms": None}
        w, h, d, ph = f_wan.result(), f_https.result(), f_dns.result(), f_ph.result()
        if not d["ok"]:  # one slow answer (a router refreshing its cache) isn't an outage: ask once more
            d = dns_check(CFG["DNS_TEST_NAME"])
        try:
            bb = f_bb.result()
        except Exception as e:
            bb = {"error": type(e).__name__}
    internet = h["ok"] or w["ok"]
    now = int(time.time())
    with db() as c:
        c.execute("INSERT OR REPLACE INTO checks VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (now, int(internet), int(g["ok"]), g["ms"], g["loss"], w["ms"], w["loss"], int(h["ok"]),
                   h["ms"], int(d["ok"]), d["ms"], None if not ph.get("configured") else int(ph.get("ok", False)),
                   sysm["cpu"], sysm["mem_pct"], sysm["temp"], bb.get("rx_bps"), bb.get("tx_bps")))
    # outage state machine: 2 consecutive failures = outage
    _fails = 0 if internet else _fails + 1
    if _fails == 2 and _down_since is None:
        _down_since = now - int(CFG["INTERVAL"])
        cause = "gateway unreachable (local Wi-Fi/LAN problem)" if not g["ok"] else \
            f"gateway reachable but internet is not (gateway reports broadband: {bb.get('connection', 'unknown')})"
        event("crit", "internet-outage", f"Internet outage detected - {cause}.")
    elif internet and _down_since is not None:
        # the outage alert itself can't reach the phone while the internet is down, so tell it now
        event("info", "internet-recovered", f"Internet restored after {(now - _down_since) // 60} min.", "phone")
        _down_since = None
    flag("gateway", not g["ok"], "crit", f"Router {gw} not responding to ping.", "Gateway reachable again.")
    _dns_bad = _dns_bad + 1 if internet and not d["ok"] else 0
    flag("dns", _dns_bad >= 2, "warn", "DNS lookups are failing while the internet is up.", "DNS resolution recovered.")
    if ph.get("configured"):
        # separate kinds so the "back on" alert isn't swallowed by the 15-minute rate limit of the "off" one
        ph_down = not ph.get("ok")
        if ph_down and not _flags.get("pihole"):
            event("crit", "pihole-off", "Pi-hole turned off. Devices with a backup DNS keep working without ad blocking; others can't "
                  "load websites until it's back.", "phone")
        elif not ph_down and _flags.get("pihole"):
            event("info", "pihole-on", "Pi-hole is back on. Ad blocking is working again.", "phone")
        _flags["pihole"] = ph_down
    if not _flags.get("booted") and internet:
        _flags["booted"] = True
        try:
            up = uptime_s()
        except (OSError, ValueError):
            up = 1e9
        if up < 900:  # announce only real boots, not dashboard restarts
            event("info", "laptop-on", f"The computer is on again (started {int(up // 60)} min ago). The dashboard is running.", "phone")
    flag("memory", sysm["mem_avail"] < 0.08 * sysm["mem_total"], "warn",
         f"Memory pressure: only {sysm['mem_avail'] // 2**20} MiB available.", "Memory pressure cleared.")
    flag("disk", sysm["disk_pct"] > 90, "warn", f"Disk {sysm['disk_pct']}% full.", "Disk usage back under 90%.")
    temp = sysm["temp"] or 0  # None where there's no sensor (Windows, some Linux machines)
    flag("temperature", temp >= 90, "warn", f"CPU temperature high: {temp * 9 / 5 + 32:.0f} °F.", "CPU temperature normal.")
    try:
        record_usage(bb)
        check_data_cap()
    except Exception as e:
        log("usage error:", repr(e))
    with LOCK:
        STATE["last"] = {"ts": now, "gateway_ip": gw, "gw": g, "wan": w, "https": h, "dns": d,
                         "internet": internet, "down_since": _down_since, "sys": sysm}
        STATE["gateway"].update({"broadband": bb})
        STATE["pihole"] = ph


def loop():
    init_db()
    try:
        STATE["gateway"]["info"] = gateway_sysinfo()
    except Exception as e:
        STATE["gateway"]["info"] = {"error": type(e).__name__}
    cpu_pct("main")  # prime CPU delta
    try:
        gateway_broadband()  # prime WAN byte counters so the first loop has a throughput delta
    except Exception:
        pass
    with db() as c:  # show last-known inventory until the first scan completes
        rows = [dict(r) for r in c.execute("SELECT * FROM devices ORDER BY gw_status='on' DESC, last_seen DESC")]
    gw = default_gateway()
    for r in rows:
        r["active"] = r["gw_status"] == "on"
        r["kind"] = "gateway" if r["ip"] == gw else classify(r["name"] or "", r["vendor"] or "")
    hint_rows(rows)
    user_types(rows)
    with LOCK:
        STATE["devices"] = rows
    time.sleep(5)
    next_dev = 0
    next_daily = 0
    interval = max(30, int(CFG["INTERVAL"]))
    while not STOP.is_set():
        t0 = time.time()
        try:
            collect()
        except Exception as e:
            log("collect error:", repr(e))
        try:
            pause_tick()
        except Exception as e:
            log("pause tick error:", repr(e))
        try:
            update_tick()
        except Exception as e:
            log("update tick error:", repr(e))
        if t0 >= next_dev:
            for fn in (refresh_devices, scan_auth_log, scan_listeners):
                try:
                    fn()
                except Exception as e:
                    log(fn.__name__, "error:", repr(e))
            next_dev = t0 + max(60, int(CFG["DEVICE_INTERVAL"]))
        try:
            maybe_nightly_speedtest()
        except Exception as e:
            log("nightly speed test error:", repr(e))
        for fn in (maybe_check_sites, maybe_weekly_report):
            try:
                fn()
            except Exception as e:
                log(fn.__name__, "error:", repr(e))
        if t0 >= next_daily:
            cutoff = int(t0) - int(CFG["RETENTION_DAYS"]) * 86400
            with db() as c:
                c.execute("DELETE FROM checks WHERE ts<?", (cutoff,))
                c.execute("DELETE FROM events WHERE ts<?", (cutoff,))
            try:
                STATE["gateway"]["info"] = gateway_sysinfo()
            except Exception:
                pass
            next_daily = t0 + 86400
        STOP.wait(max(5, interval - (time.time() - t0)))


# ---------------------------------------------------------------- live stream (runs only while a viewer is connected)
LIVE = {"clients": 0, "seq": 0, "frame": None, "kick": 0}  # kick: bumped on sign-out so open streams re-check at once
LIVE_COND = threading.Condition()
LIVE_PERIOD = 1.0
# The gateway page takes ~0.6 s and Pi-hole a few ms. Both are fetched in a helper thread so a slow reply never holds
# up the 1-second frame; each frame carries the newest values they have.
LIVE_SRC = {"wan": {}, "pihole": None, "busy_wan": False, "busy_ph": False}
SELF_CLIENTS = {"localhost", "127.0.0.1", "::1", "ip6-localhost"}


def self_check_names():
    """Domains the dashboard itself looks up for its health checks (hidden from the live lookup feed)."""
    host = urllib.parse.urlsplit(CFG.get("HTTPS_URL") or "").hostname
    return {n.lower().rstrip(".") for n in (CFG.get("DNS_TEST_NAME"), host) if n}


def fold_repeats(qs, keep=50):
    """One line per device + address, newest first, with how many times it repeated. Some devices (Fire TVs, smart
    plugs) retry a blocked address every second or two, which otherwise pushes every other device off the live list."""
    out, idx = [], {}
    for q in qs:
        k = (q.get("domain"), q.get("ip") or q.get("client"), q.get("blocked"))
        if k in idx:
            out[idx[k]]["n"] += 1
            continue
        idx[k] = len(out)
        out.append({**q, "n": 1})
    return out[:keep]


def hide_self_checks(qs):
    names = self_check_names()
    return [q for q in qs or [] if not (str(q.get("client") or "").lower() in SELF_CLIENTS
                                        and str(q.get("domain") or "").lower().rstrip(".") in names)]


def live_fetch(want_wan, want_ph, ph_hist):
    """Runs in its own thread: one call fetches the gateway OR Pi-hole, so the slow gateway page
    (about a second) never holds up the DNS lookup feed."""
    try:
        if want_wan:
            try:
                bb = gateway_broadband()
                if bb.get("rx_bps") is not None or not LIVE_SRC["wan"]:
                    LIVE_SRC["wan"] = {k: bb.get(k) for k in ("rx_bps", "tx_bps", "connection")}
                with LOCK:
                    STATE["gateway"]["broadband"] = bb
            except Exception:
                LIVE_SRC["wan"] = {}
        if want_ph:
            try:
                st = PIHOLE.light()
                t = time.time()
                ph = {k: st.get(k) for k in ("total", "blocked", "pct", "blocking", "timer")}
                # queries per minute over the last ~60 s, so one query in one second doesn't read as "60 a minute"
                if st.get("total") is not None:
                    if ph_hist and st["total"] < ph_hist[-1][0]:
                        ph_hist.clear()  # counter reset (FTL restart)
                    ph_hist.append((st["total"], t))
                    while len(ph_hist) > 1 and t - ph_hist[0][1] > 60:
                        ph_hist.popleft()
                old = ph_hist[0] if ph_hist else None
                ph["qpm"] = round((st["total"] - old[0]) * 60 / (t - old[1]), 1) if old and t - old[1] >= 10 else None
                ph.update({"ok": True, "queries": fold_repeats(hide_self_checks(PIHOLE.recent_queries(300)), 50)})
                LIVE_SRC["pihole"] = ph
            except Exception as e:
                LIVE_SRC["pihole"] = {"ok": False, "error": type(e).__name__}
    finally:
        LIVE_SRC["busy_wan" if want_wan else "busy_ph"] = False


def live_loop():
    nic_prev = wan_t = ph_t = 0
    ph_hist = collections.deque()
    while not STOP.is_set():
        with LIVE_COND:
            while LIVE["clients"] == 0 and not STOP.is_set():
                LIVE_COND.wait(5)
                nic_prev = None
        t0 = time.time()
        period = LIVE_PERIOD
        try:
            dev = (STATE.get("device_meta") or {}).get("iface", {}).get("dev") or local_iface().get("dev")
            mi = meminfo()
            frame = {"ts": t0, "cpu": cpu_pct("live"), "mem_pct": round(100 * (1 - mi["MemAvailable"] / mi["MemTotal"]), 1),
                     "mem_avail": mi["MemAvailable"], "swap_used": mi["SwapTotal"] - mi["SwapFree"], "temp": cpu_temp(),
                     "battery": W.battery() if os.name == "nt" else battery()}
            gw = default_gateway()
            p = ping(gw, 1, 1) if gw else {"ok": False, "ms": None}
            frame["gw_ok"], frame["gw_ms"] = p["ok"], p["ms"]
            nd = net_dev(dev) if dev else None
            if nd and nic_prev:
                dt = t0 - nic_prev[2]
                frame["nic_rx_bps"] = round(max(0, nd[0] - nic_prev[0]) * 8 / dt)
                frame["nic_tx_bps"] = round(max(0, nd[1] - nic_prev[1]) * 8 / dt)
            nic_prev = (nd[0], nd[1], t0) if nd else None
            period = settings()["live_period"]
            frame["period"] = period
            # gateway and Pi-hole are fetched in separate threads so one slow source can't delay the other.
            if not LIVE_SRC["busy_wan"] and t0 - wan_t >= period - .2:
                wan_t, LIVE_SRC["busy_wan"] = t0, True
                threading.Thread(target=live_fetch, args=(True, False, ph_hist), daemon=True).start()
            if PIHOLE and not LIVE_SRC["busy_ph"] and t0 - ph_t >= period - .2:
                ph_t, LIVE_SRC["busy_ph"] = t0, True
                threading.Thread(target=live_fetch, args=(False, True, ph_hist), daemon=True).start()
            frame["wan"] = LIVE_SRC["wan"]
            frame["pihole"] = LIVE_SRC["pihole"]
            with LIVE_COND:
                LIVE["seq"] += 1
                LIVE["frame"] = frame
                LIVE_COND.notify_all()
        except Exception as e:
            log("live error:", repr(e))
        STOP.wait(max(0.5, period - (time.time() - t0)))


# ---------------------------------------------------------------- diagnostics / assistant
def history(hours=24):
    since = int(time.time()) - hours * 3600
    with db() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM checks WHERE ts>=? ORDER BY ts", (since,))]
    return rows


def outage_report(days=30):
    """Outages = runs of failed internet checks in the stored history. Gaps (laptop off/asleep) end a run."""
    iv = max(30, int(CFG["INTERVAL"]))
    since = int(time.time()) - days * 86400
    with db() as c:
        rows = c.execute("SELECT ts, internet, gw_ok FROM checks WHERE ts>=? ORDER BY ts", (since,)).fetchall()
    outs, cur, prev = [], None, None
    for r in rows:
        gap = prev is not None and r["ts"] - prev > 3 * iv
        if cur and (r["internet"] or gap):
            cur["end"] = r["ts"] if r["internet"] and not gap else prev
            outs.append(cur)
            cur = None
        if not r["internet"]:
            if cur is None:
                cur = {"start": r["ts"], "checks": 0, "local": 0}
            cur["checks"] += 1
            cur["local"] += 0 if r["gw_ok"] else 1
        prev = r["ts"]
    if cur:
        cur["end"], cur["ongoing"] = None, True
        outs.append(cur)
    now = int(time.time())
    for o in outs:
        o["secs"] = max(iv, (o["end"] or now) - o["start"])
        o["blip"] = o["checks"] < 2  # one failed check; the live alert needs two in a row
        o["cause"] = "Wi-Fi / laptop ↔ gateway" if o["local"] * 2 > o["checks"] else "Internet (provider side)"
    lt = time.localtime()
    month0 = int(time.mktime((lt.tm_year, lt.tm_mon, 1, 0, 0, 0, 0, 0, -1)))
    real = [o for o in outs if not o["blip"]]
    tot = lambda xs: {"count": len(xs), "secs": sum(o["secs"] for o in xs),
                      "longest": max((o["secs"] for o in xs), default=0)}
    return {"outages": outs[::-1][:100], "month": tot([o for o in real if o["start"] >= month0]),
            "days": days, "all": tot(real), "blips": len(outs) - len(real),
            "covered_from": rows[0]["ts"] if rows else None, "samples": len(rows)}


def _uptxt(v):
    """The gateway's "DD:HH:MM:SS" uptime as "8 days 18 h"."""
    p = [int(x) for x in re.findall(r"\d+", str(v))]
    if len(p) != 4:
        return str(v)
    return (f"{p[0]} day{'s' if p[0] != 1 else ''} " if p[0] else "") + f"{p[1]} h"


# Internet providers for the report (2026-12-27: works for any company, not only AT&T). The dashboard guesses yours
# from the gateway model or the name your provider gives your public address; you can also pick it.
PROVIDERS = {
    "att": ("AT&T", "fiber", "https://www.att.com/support/internet/"),
    "xfinity": ("Xfinity (Comcast)", "cable", "https://www.xfinity.com/support/internet"),
    "spectrum": ("Spectrum", "cable", "https://www.spectrum.net/support/internet"),
    "verizon": ("Verizon Fios", "fiber", "https://www.verizon.com/support/residential/internet"),
    "verizon5g": ("Verizon 5G Home Internet", "5g", "https://www.verizon.com/support/residential/internet"),
    "tmobile": ("T-Mobile Home Internet", "5g", "https://www.t-mobile.com/support/home-internet"),
    "cox": ("Cox", "cable", "https://www.cox.com/residential/support/internet.html"),
    "optimum": ("Optimum", "cable", "https://www.optimum.net/support/internet/"),
    "frontier": ("Frontier", "fiber", "https://frontier.com/helpcenter"),
    "centurylink": ("CenturyLink / Quantum Fiber", "dsl", "https://www.centurylink.com/home/help/internet.html"),
    "starlink": ("Starlink", "satellite", "https://www.starlink.com/support"),
    "other": ("your internet provider", "", ""),
}
ISP_ASK = {
    "cable": "Please check the signal levels and noise on the line to my modem, and whether my area's node is overloaded or has an outage.",
    "fiber": "Please check the fiber light levels to my gateway/ONT and whether there's an outage in my area.",
    "dsl": "Please check my line's sync speed, noise margin and errors, and whether there's an outage in my area.",
    "5g": "Please check the signal and congestion on the tower serving my address; the gateway may also need a better spot.",
    "satellite": "Please check my dish's stats for obstructions and whether there's a service issue in my area.",
    "": "Please check my line and equipment, and whether there's an outage in my area.",
}
PROVIDER_APP = {"att": "AT&T Smart Home Manager or myAT&T app", "xfinity": "Xfinity app", "spectrum": "My Spectrum app",
                "verizon": "My Verizon app", "verizon5g": "My Verizon app", "tmobile": "T-Life app", "cox": "Cox app",
                "optimum": "Optimum app", "frontier": "MyFrontier app", "centurylink": "My CenturyLink app",
                "starlink": "Starlink app"}


def isp_howto(pk):
    """How to hand the report to the provider. No provider accepts reports from apps, so these are steps for a person."""
    name, _, url = PROVIDERS.get(pk, PROVIDERS["other"])
    app = PROVIDER_APP.get(pk)
    if pk == "starlink":
        return ["Open the Starlink app → Support → pick the problem → create a ticket.",
                "Paste the report into the ticket.", "Starlink answers in the app, usually within a day."]
    first = (f"Open the {app}, or their support page ({url}), and choose Chat or Contact us." if app else
             "Open your internet company's app or support website and choose Chat or Contact us.")
    return [first, "Say: \"My internet keeps having problems. I have a report from my home network monitor.\"",
            "Paste the report (Copy button). On the phone, read out the outages and the slowest speed tests.",
            "Ask them to check the line, then for a technician visit if it keeps happening. Ask for a ticket number, "
            "and if there were outages, ask for a credit on your bill."]


_ISPGUESS = {"ts": 0, "key": None}
_PTR_RULES = [(r"sbcglobal|att\.net|lightspeed|\.att\.", "att"), (r"comcast", "xfinity"),
              (r"charter|spectrum|\brr\.com", "spectrum"), (r"myvzw|wireless\.verizon", "verizon5g"),
              (r"verizon|fios", "verizon"), (r"t-?mobile", "tmobile"), (r"cox\.net", "cox"),
              (r"optonline|optimum|cablevision|alticeusa", "optimum"), (r"frontier|ftrdhcp", "frontier"),
              (r"centurylink|qwest|lumen|embarqhsd", "centurylink"), (r"starlink|spacex", "starlink")]


def guess_provider():
    """Best guess at the internet provider. Asks Cloudflare's DNS for this home's public address (the same kind of
    lookup the dashboard already makes), then the provider's name for it. Cached for a day; None if unsure."""
    if time.time() - _ISPGUESS["ts"] < 86400:
        return _ISPGUESS["key"]
    key = None
    model = ((STATE.get("gateway") or {}).get("info") or {}).get("Model Number", "")
    if re.match(r"(BGW|NVG|5268|Pace)", model or "", re.I):
        key = "att"
    elif not WIN:
        rc, out = run(["dig", "+short", "+time=3", "+tries=1", "TXT", "CH", "whoami.cloudflare", "@1.1.1.1"], 8)
        ip = (out or "").strip().strip('"')
        try:
            ipaddress.ip_address(ip)
            rc, ptr = run(["dig", "+short", "+time=3", "+tries=1", "-x", ip], 8)
            ptr = (ptr or "").lower()
            key = next((k for rx, k in _PTR_RULES if re.search(rx, ptr)), None)
        except ValueError:
            pass
    _ISPGUESS.update(ts=time.time(), key=key)
    return key


def isp_auto_cfg():
    c = {"every_days": 0, "only_problems": True, "last": 0}
    c.update(kv_get("isp_auto", {}) or {})
    return c


def isp_auto_save(b):
    c = isp_auto_cfg()
    d = b.get("every_days", c["every_days"])
    if not isinstance(d, int) or isinstance(d, bool) or not 0 <= d <= 90:
        raise ValueError("Pick every 1 to 90 days, or off.")
    if d and not alert_emails():
        raise ValueError("Set up email first (Security tab → Email sending).")
    c.update(every_days=d, only_problems=b.get("only_problems", c["only_problems"]) is True)
    if d and not c["last"]:
        c["last"] = int(time.time())  # first one goes out after the first full period
    kv_set("isp_auto", c)
    return c


def isp_email(r):
    name = PROVIDERS.get(r["provider"], PROVIDERS["other"])[0]
    steps = "\n".join(f"{i}. {x}" for i, x in enumerate(r["howto"], 1))
    send_email(alert_emails(), f"Home internet report for {name} support",
               f"How to send it to {name}:\n{steps}\n\n----- report (copy from here) -----\n\n{r['text']}\n")


def isp_auto_tick():
    c = isp_auto_cfg()
    if not c["every_days"] or time.time() - c["last"] < c["every_days"] * 86400 or not alert_emails():
        return
    r = isp_report(c["every_days"] if c["every_days"] <= 60 else 60)
    c["last"] = int(time.time())
    kv_set("isp_auto", c)
    if c["only_problems"] and not r["outages"] and not r["slow"]:
        log("internet report: no problems this period, not emailed")
        return
    isp_email(r)
    event("info", "isp-report", "Emailed the internet report for your provider.", False)


def isp_loop():
    time.sleep(120)
    while True:
        try:
            isp_auto_tick()
        except Exception as e:
            log("internet report email failed:", type(e).__name__)
        time.sleep(3600)


def isp_report(days=30, provider=None):
    """Plain-text summary for the internet provider's support (asked for 2026-12-23): provider-side outages, speed
    tests and latency from the stored history. No account details, passwords or device names."""
    days = max(1, min(int(days), 60))
    rep = outage_report(days)
    since = int(time.time()) - days * 86400
    fmt = lambda t: time.strftime("%a %b %d, %I:%M %p", time.localtime(t))
    dur = lambda sec: f"{sec // 3600} h {sec % 3600 // 60} min" if sec >= 3600 else f"{max(1, round(sec / 60))} min"
    with db() as c:
        sp = c.execute("SELECT COUNT(*) n, AVG(down_mbps) d, AVG(up_mbps) u, MIN(down_mbps) lo, AVG(ping_ms) p "
                       "FROM speedtests WHERE ts>=?", (since,)).fetchone()
        slow_lim = settings().get("speed_alert_mbps") or 0
        slow = c.execute("SELECT COUNT(*) FROM speedtests WHERE ts>=? AND down_mbps<?", (since, slow_lim)).fetchone()[0] if slow_lim else 0
        lat = c.execute("SELECT COUNT(*) n, AVG(wan_ms) ms, SUM(CASE WHEN wan_loss>0 THEN 1 ELSE 0 END) lossy, "
                        "SUM(CASE WHEN wan_ms>100 THEN 1 ELSE 0 END) spikes FROM checks WHERE ts>=? AND internet=1", (since,)).fetchone()
    gw = STATE.get("gateway") or {}
    info, bb = gw.get("info") or {}, gw.get("broadband") or {}
    prov = [o for o in rep["outages"] if not o["blip"] and o["cause"].startswith("Internet")]
    loc = [o for o in rep["outages"] if not o["blip"] and not o["cause"].startswith("Internet")]
    guessed = guess_provider()
    pk = provider if provider in PROVIDERS else (kv_get("isp_provider", None) or guessed or "other")
    pname, ptype, purl = PROVIDERS.get(pk, PROVIDERS["other"])
    L = [f"Home internet report for {pname} support", f"{time.strftime('%b %d', time.localtime(since))} to {time.strftime('%b %d, %Y')} ({days} days)", ""]
    if info or bb:
        L.append("Equipment: " + ", ".join(x for x in (info.get("Model Number"), f"software {info['Software Version']}" if info.get("Software Version") else "",
                                                          f"service {bb['type']}" if bb.get("type") else "",
                                                          f"up for {_uptxt(info['Time Since Last Reboot'])}" if info.get("Time Since Last Reboot") else "") if x))
    L.append("Measured by a computer wired to the gateway, checking the internet every minute.")
    L.append("")
    tot = sum(o["secs"] for o in prov)
    L.append(f"OUTAGES (internet down while the home network itself was working): {len(prov)}"
             + (f", {dur(tot)} in total, longest {dur(max(o['secs'] for o in prov))}" if prov else ""))
    for o in prov[:20]:
        L.append(f"  - {fmt(o['start'])}: down {dur(o['secs'])}" + (" (still down)" if o.get("ongoing") else ""))
    if len(prov) > 20:
        L.append(f"  - and {len(prov) - 20} more")
    if loc:
        L.append(f"(Not counted: {len(loc)} times the computer couldn't reach the gateway itself.)")
    L.append("")
    if sp["n"]:
        L.append(f"SPEED TESTS: {sp['n']} tests. Average {sp['d']:.0f} Mbps down / {sp['u']:.0f} Mbps up, "
                 f"slowest {sp['lo']:.0f} Mbps down, average ping {sp['p'] or 0:.0f} ms."
                 + (f" {slow} tests ({100 * slow / sp['n']:.0f}%) were below {slow_lim} Mbps." if slow_lim else ""))
    if lat["n"]:
        L.append(f"LATENCY: average {lat['ms'] or 0:.0f} ms to the internet over {lat['n']} checks; "
                 f"{lat['spikes'] or 0} checks above 100 ms; {lat['lossy'] or 0} checks with packet loss.")
    if att_ready():
        try:
            ln = gw_line()
            errs = sum(int(ln.get(k, 0) or 0) for k in ("Receive Errors", "Transmit Errors", "Receive Drops", "Transmit Drops", "Collisions"))
            L += ["", f"LINE (from the gateway): {ln.get('Line State', '?')}, {ln.get('Current Speed (Mbps)', '?')} Mbps "
                      f"{ln.get('Current Duplex', '')} link; errors/drops since the gateway's last restart: {errs}"
                      + (f" (receive errors {ln.get('Receive Errors')}, transmit errors {ln.get('Transmit Errors')}, "
                         f"receive drops {ln.get('Receive Drops')}, transmit drops {ln.get('Transmit Drops')})" if errs else "") + "."]
        except Exception as e:
            log("report line stats failed:", type(e).__name__)
        try:
            hist = [r for r in gw_speed_history() if r["ts"] >= since]
            if hist:
                L += ["", "GATEWAY SPEED TESTS (the gateway's own built-in test, no Wi-Fi involved):"]
                for r in hist[:8]:
                    L.append(f"  - {fmt(r['ts'])}: {'download' if r['dir'] == 'down' else 'upload'} "
                             + (f"{r['mbps']:.0f} Mbps, {r['ms']:.0f} ms" if r["ok"] else "FAILED"))
        except Exception as e:
            log("report gateway speed failed:", type(e).__name__)
    L += ["", "WHAT I'M ASKING FOR: " + ISP_ASK.get(ptype, ISP_ASK[""])]
    return {"text": "\n".join(L), "outages": len(prov), "slow": (slow if sp["n"] else 0), "days": days, "provider": pk,
            "guessed": guessed, "howto": isp_howto(pk), "auto": isp_auto_cfg(),
            "support_url": purl, "providers": [[k, v[0]] for k, v in PROVIDERS.items()]}


# ---- Slipped-ad catcher (off until the person answers "Join?" in the Pi-hole tab): every 6 hours, look at the last
# day of lookups devices made that Pi-hole let through, and block the ones well-known ad lists agree are ads. Added as
# exact domains in the Default group (comment "NCC: slipped ad"). If they chose to share, only those domain names and a
# random install id go to the NCC Blocklist collector (SLIP_COLLECTOR). Strict on purpose:
#   - OISD Big (built to not break sites) + at least one of AdGuard DNS / HaGeZi Ultimate, or
#   - AdGuard DNS + HaGeZi Ultimate and the name itself says ads / tracking / analytics / telemetry;
#   - never: the allowlist, anything undone in the dashboard, checkout / anti-fraud / anti-bot / cookie-consent
#     services, or core services (Apple, Google, YouTube, WhatsApp, Microsoft, Roblox...). At most 25 per run.
SLIP_REFS = {
    "OISD Big": "https://big.oisd.nl/domainswild2",
    "AdGuard DNS": "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
    "HaGeZi Ultimate": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/ultimate.txt",
}
SLIP_DIR = DATA / "slipref"
SLIP_PROTECT = re.compile(
    r"forter|signifyd|perimeterx|px-cdn|px-cloud|riskified|kount|siftscience|sift\.com|datadome|hcaptcha|recaptcha|"
    r"arkoselabs|funcaptcha|captcha|paypal|stripe|braintree|adyen|klarna|affirm|afterpay|shopify|shop\.app|"
    r"usercentrics|onetrust|cookielaw|trustarc|didomi|cookiebot|consensu|"
    r"(^|\.)(apple|icloud|apple-cloudkit|mzstatic|cdn-apple|aaplimg|google|googleapis|gstatic|googleusercontent|"
    r"youtube|googlevideo|ytimg|ggpht|whatsapp|whatsapp\.net|facebook|fbcdn|instagram|microsoft|windows|live|office|"
    r"msftconnecttest|xboxlive|roblox|rbxcdn|amazon|amazonaws|cloudfront|akamai|akamaized|fastly|cloudflare|github|"
    r"tailscale|netflix|nflxvideo|hulu|disneyplus|spotify|discord|bloxd)\.(com|net|io|org|co|tv)$")
SLIP_NAMEWORDS = re.compile(r"(^|[.-])(ads?|adserver|adservice|adsystem|advert\w*|track\w*|analytics?|telemetry|metrics?|"
                            r"pixel|beacon|stats?|events?|collect(or)?)([.-]|\d|$)")
SLIP_LOCK = threading.Lock()


def _slip_refs():
    """name -> (domains, exceptions), refreshed once a day into data/slipref/."""
    SLIP_DIR.mkdir(exist_ok=True)
    out = {}
    for name, url in SLIP_REFS.items():
        f = SLIP_DIR / (re.sub(r"\W+", "-", name.lower()) + ".txt")
        if not f.exists() or time.time() - f.stat().st_mtime > 86400:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "ncc-slipped-ads"})
                with urllib.request.urlopen(req, timeout=120, context=ssl_ctx()) as r:
                    data = r.read()
                if len(data) > 100000:
                    f.write_bytes(data)
            except Exception as e:
                log("slipped ads: couldn't refresh", name, type(e).__name__)
        if not f.exists():
            continue
        s, ex = set(), set()
        for line in f.read_text(errors="replace").splitlines():
            line = line.strip().lower()
            if not line or line[0] in "!#[":
                continue
            if line.startswith("@@||") and line.endswith("^"):
                ex.add(line[4:-1])
                continue
            if line.startswith("||") and line.endswith("^"):
                line = line[2:-1]
            if not any(c in line for c in "/*$|^ "):
                s.add(line)
        out[name] = (s, ex)
    return out


def _slip_in(d, s):
    p = d.split(".")
    return any(".".join(p[i:]) in s for i in range(len(p) - 1))


def slip_join():
    """The person's answer to "Join?": {"block": bool, "share": bool, "id": 32 hex} or {} before they answer."""
    return kv_get("slip_join", {}) or {}


def slip_set_join(block, share):
    j = slip_join()
    j.update({"block": bool(block), "share": bool(block and share), "asked": int(time.time())})
    j.setdefault("id", secrets.token_hex(16))  # random, says nothing about this computer
    kv_set("slip_join", j)
    event("info", "slipped-ads", "Slipped-ad catcher " + ("on" if j["block"] else "off")
          + (", sharing ad domain names with the NCC Blocklist" if j["share"] else "") + ".", False)
    return j


def slip_report(domains):
    """Send only domain names + the random install id to the shared collector. Failures are just logged."""
    url = (CFG.get("SLIP_COLLECTOR") or "").rstrip("/")
    if not url.startswith("https://"):
        return
    try:
        body = json.dumps({"install": slip_join()["id"], "domains": domains[:50]}).encode()
        req = urllib.request.Request(url + "/report", data=body, method="POST",
                                     headers={"content-type": "application/json", "User-Agent": "ncc-slipped-ads"})
        with urllib.request.urlopen(req, timeout=20, context=ssl_ctx()) as r:
            r.read()
    except Exception as e:
        log("slipped ads: couldn't share with the NCC Blocklist:", type(e).__name__)


def slip_candidates():
    url = (CFG.get("SLIP_COLLECTOR") or "").rstrip("/")
    try:
        req = urllib.request.Request(url + "/candidates?min=3&days=30", headers={"User-Agent": "ncc-slipped-ads"})
        with urllib.request.urlopen(req, timeout=30, context=ssl_ctx()) as r:
            return (json.loads(r.read(2_000_000)) or {}).get("domains", [])[:2000]
    except Exception as e:
        log("slipped ads: couldn't read community reports:", type(e).__name__)
        return []


def slip_scan(apply=True):
    """Find (and, with apply, block) slipped ads from the last 24 h. Returns the list of {d, why, n}."""
    if not SLIP_LOCK.acquire(blocking=False):
        return []
    try:
        if not CFG.get("PIHOLE_URL") or not SECRETS.get("PIHOLE_PASSWORD"):
            return []
        p = PiHole(CFG["PIHOLE_URL"], SECRETS["PIHOLE_PASSWORD"])
        refs = _slip_refs()
        if len(refs) < 3:
            return []
        join = slip_join()
        if not join.get("block"):
            return []
        now = int(time.time())
        seen = collections.Counter()
        for h in range(24):
            a = now - (h + 1) * 3600
            for x in p.v6(f"/api/queries?from={a}&until={a + 3600}&length=10000").get("queries", []):
                if x.get("status") in ("FORWARDED", "CACHE", "CACHE_STALE", "RETRIED", "IN_PROGRESS") \
                        and (x.get("client") or {}).get("ip") not in ("127.0.0.1", "::1"):
                    seen[str(x.get("domain") or "").lower()] += 1
        allow = {d["domain"] for d in p.v6("/api/domains/allow/exact").get("domains", [])}
        allow_rx = []
        for d in p.v6("/api/domains/allow/regex").get("domains", []):
            try:
                allow_rx.append(re.compile(d["domain"].split(";", 1)[0]))
            except re.error:
                pass
        added = kv_get("slip_added", [])
        never = set(kv_get("slip_never", [])) | {a["d"] for a in added}
        def lists_for(d):
            """Which reference lists call d an ad; None if d may never be blocked automatically."""
            if not re.fullmatch(r"[a-z0-9_.-]{3,253}", d) or "." not in d or d in never or d in allow \
                    or any(r.search(d) for r in allow_rx) or SLIP_PROTECT.search(d):
                return None
            return [k for k, (s, ex) in refs.items() if _slip_in(d, s) and not _slip_in(d, ex)]
        found = []
        for d, n in seen.most_common():
            hits = lists_for(d)
            if hits is None:
                continue
            if ("OISD Big" in hits and len(hits) >= 2) or (len(hits) >= 2 and SLIP_NAMEWORDS.search(d)):
                found.append({"d": d, "why": " + ".join(hits), "n": n})
            if len(found) >= 25:
                break
        if join.get("share") and found:
            slip_report([f["d"] for f in found])
        # List maintainer only (SLIP_PULL=1): domains several joined installs reported. Still re-checked here, and
        # one reference list must agree, so a few fake reports can't get a real site blocked.
        if CFG.get("SLIP_PULL") == "1":
            have = {f["d"] for f in found}
            for c in slip_candidates():
                d = str(c.get("d") or "").lower()
                hits = lists_for(d) if d not in have else None
                if hits:
                    found.append({"d": d, "why": f"{int(c.get('installs') or 0)} installs + " + " + ".join(hits), "n": 0})
                    have.add(d)
                if len(found) >= 75:
                    break
        if apply and found:
            for f in found:
                try:
                    p.v6("/api/domains/deny/exact", "POST", {"domain": f["d"], "groups": [0], "enabled": True,
                                                            "comment": f"NCC: slipped ad ({f['why']})"})
                    added.append({"d": f["d"], "why": f["why"], "ts": now})
                except Exception as e:
                    log("slipped ads: couldn't add a domain:", type(e).__name__)
            kv_set("slip_added", added[-500:])
            event("info", "slipped-ads", f"Caught {len(found)} ad domain(s) that slipped past the blocklist and blocked them: "
                  + ", ".join(f["d"] for f in found[:5]) + ("…" if len(found) > 5 else "") + ". Undo any in the Pi-hole tab.", False)
        kv_set("slip_last", {"ts": now, "found": len(found)})
        return found
    finally:
        SLIP_LOCK.release()


def slip_undo(domain):
    added = kv_get("slip_added", [])
    if domain not in {a["d"] for a in added}:
        raise ValueError("That domain wasn't added by the slipped-ad catcher.")
    p = PiHole(CFG["PIHOLE_URL"], SECRETS["PIHOLE_PASSWORD"])
    try:
        p.v6("/api/domains/deny/exact/" + urllib.parse.quote(domain, safe=""), "DELETE")
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
    kv_set("slip_added", [a for a in added if a["d"] != domain])
    kv_set("slip_never", sorted(set(kv_get("slip_never", [])) | {domain}))
    event("info", "slipped-ads", f"Unblocked {domain} (the slipped-ad catcher won't block it again).", False)


def slip_loop():
    time.sleep(600)
    while True:
        try:
            slip_scan(True)
        except Exception as e:
            log("slipped ads scan failed:", type(e).__name__)
        time.sleep(6 * 3600)


# ---- Friend ad blocker controls: the optional friend-dns add-on (~/friend-dns) gives friends Pi-hole
# ad blocking from anywhere. Here: see each friend's use today, turn them off/on, add or remove one. Passwords are never
# shown: a new friend's link + password go to ~/.config/friend-dns/passwords/<name>.txt on the laptop.
FRIEND_DIR = Path.home() / ".config" / "friend-dns"
FRIEND_APP = Path.home() / "friend-dns" / "friend_dns.py"


def friends_list():
    try:
        st = json.loads((FRIEND_DIR / "friends.json").read_text())
    except (OSError, ValueError):
        return {"installed": False, "friends": []}
    counts, blocked = {}, {}
    if isinstance(PIHOLE, PiHole) and PIHOLE.ver == 6:
        try:
            counts = {x.get("ip"): x.get("count", 0) for x in PIHOLE.v6("/api/stats/top_clients?count=200").get("clients", [])}
            blocked = {x.get("ip"): x.get("count", 0) for x in PIHOLE.v6("/api/stats/top_clients?blocked=true&count=200").get("clients", [])}
        except Exception as e:
            log("friend stats failed:", type(e).__name__)
    out = []
    for fid, f in st.get("friends", {}).items():
        out.append({"name": f["name"], "added": f.get("added"), "on": not (FRIEND_DIR / "paused" / fid).exists(),
                    "queries": counts.get(f["src"], 0), "blocked": blocked.get(f["src"], 0)})
    out.sort(key=lambda x: x["name"])
    return {"installed": True, "friends": out, "pw_dir": "~/.config/friend-dns/passwords"}


def friend_action(action, name):
    name = str(name or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9-]{1,24}", name):
        raise ValueError("Use a simple name: small letters, numbers and dashes (up to 24).")
    if action in ("add", "remove"):
        names = {f["name"] for f in friends_list()["friends"]}
        if action == "add" and name in names:
            raise ValueError(f"{name} already exists.")
        if action == "remove" and name not in names:
            raise ValueError("No friend with that name.")
        rc, out = run([sys.executable, "-I", str(FRIEND_APP), action, name], 20)  # fixed command, checked name
        if rc != 0:
            raise ValueError((out or "").strip().splitlines()[-1][:200] if out else "The friend ad blocker refused.")
        event("info", "friend-dns", f"Friend ad blocker: {name} {'added' if action == 'add' else 'removed'} from the dashboard.", False)
        return {"ok": True, "msg": f"Added {name}. Their link and password are in ~/.config/friend-dns/passwords/{name}.txt on the laptop."
                if action == "add" else f"{name} is removed and can't use the ad blocker any more."}
    if action in ("on", "off"):
        st = json.loads((FRIEND_DIR / "friends.json").read_text())
        fid = next((k for k, f in st["friends"].items() if f["name"] == name), None)
        if not fid:
            raise ValueError("No friend with that name.")
        (FRIEND_DIR / "paused").mkdir(mode=0o700, exist_ok=True)
        flag = FRIEND_DIR / "paused" / fid
        flag.touch(mode=0o600) if action == "off" else flag.unlink(missing_ok=True)
        return {"ok": True, "msg": f"{name}: ad blocking {'off (their internet keeps working, without blocking)' if action == 'off' else 'back on'}."}
    raise ValueError("Unknown action.")


def blocked_by_device():
    """Pi-hole's per-client blocked counts (today, 24 h window) mapped to dashboard device names."""
    if not isinstance(PIHOLE, PiHole) or PIHOLE.ver != 6:
        return {"clients": [], "error": "needs Pi-hole v6"}
    blk = PIHOLE.v6("/api/stats/top_clients?blocked=true&count=15").get("clients", [])
    allq = {x.get("ip"): x.get("count", 0) for x in PIHOLE.v6("/api/stats/top_clients?count=100").get("clients", [])}
    byip = {}
    for d in STATE["devices"]:
        if d.get("ip"):
            byip[d["ip"]] = d
    out = []
    for x in blk:
        ip = x.get("ip")
        d = byip.get(ip, {})
        tot = allq.get(ip) or 0
        out.append({"ip": ip, "name": d.get("label") or d.get("name") or x.get("name") or ip, "mac": d.get("mac"),
                    "kind": d.get("kind"), "blocked": x.get("count", 0), "total": tot,
                    "pct": round(100 * x.get("count", 0) / tot, 1) if tot else None})
    return {"clients": out}


# ---------------------------------------------------------------- speed test (Cloudflare, stdlib only)
SPEED = {"running": False, "phase": None, "last_error": None}
SPEED_LOCK = threading.Lock()


def _cf_conn():
    import http.client
    return http.client.HTTPSConnection("speed.cloudflare.com", timeout=30, context=ssl_ctx())


def speedtest(trigger="manual"):
    """~10 latency probes, 10 + 25 MB download, 2 x 5 MB upload. Measures through this laptop's Wi-Fi."""
    if not SPEED_LOCK.acquire(blocking=False):
        return {"error": "A speed test is already running."}
    try:
        SPEED.update(running=True, phase="latency", last_error=None)
        c = _cf_conn()
        lat, colo = [], None
        for _ in range(10):
            t = time.perf_counter()
            c.request("GET", "/__down?bytes=0", headers={"User-Agent": "ncc/1.0"})
            r = c.getresponse()
            r.read()
            lat.append((time.perf_counter() - t) * 1000)
            colo = colo or r.getheader("cf-meta-colo")
        lat.sort()
        ping = statistics_median(lat[:-2] or lat)
        jitter = sum(abs(a - b) for a, b in zip(lat, lat[1:])) / max(1, len(lat) - 1)
        SPEED["phase"] = "download"
        down = 0.0
        for size in (10_000_000, 25_000_000):
            c.request("GET", f"/__down?bytes={size}", headers={"User-Agent": "ncc/1.0"})
            r = c.getresponse()
            t, n = time.perf_counter(), 0
            while True:
                b = r.read(65536)
                if not b:
                    break
                n += len(b)
            down = max(down, n * 8 / (time.perf_counter() - t) / 1e6)
        SPEED["phase"] = "upload"
        up = 0.0
        chunk = b"0" * 65536
        for size in (5_000_000, 5_000_000):
            body = (chunk[: min(65536, size - i)] for i in range(0, size, 65536))
            t = time.perf_counter()
            c.request("POST", "/__up", body=body, headers={"User-Agent": "ncc/1.0", "Content-Length": str(size),
                                                           "Content-Type": "application/octet-stream"})
            c.getresponse().read()
            up = max(up, size * 8 / (time.perf_counter() - t) / 1e6)
        c.close()
        row = (int(time.time()), round(down, 1), round(up, 1), round(ping, 1), round(jitter, 1), colo, trigger)
        with db() as d:
            d.execute("INSERT OR REPLACE INTO speedtests VALUES(?,?,?,?,?,?,?)", row)
        log(f"speed test ({trigger}): {row[1]} down / {row[2]} up Mbps, {row[3]} ms")
        lim = settings().get("speed_alert_mbps") or 0
        if lim and row[1] < lim:
            event("warn", "slow-speed", f"Speed test: {row[1]:.0f} Mbps down, below your {lim} Mbps alert. "
                  "It measures through this laptop's Wi-Fi, so check the gateway if it keeps happening.", "phone")
        return {"ok": True, "ts": row[0], "down_mbps": row[1], "up_mbps": row[2], "ping_ms": row[3], "jitter_ms": row[4], "colo": colo}
    except Exception as e:
        SPEED["last_error"] = type(e).__name__
        log("speed test failed:", repr(e))
        return {"error": f"Speed test failed ({type(e).__name__})."}
    finally:
        SPEED.update(running=False, phase=None)
        SPEED_LOCK.release()


def statistics_median(xs):
    xs = sorted(xs)
    m = len(xs) // 2
    return xs[m] if len(xs) % 2 else (xs[m - 1] + xs[m]) / 2


def speed_history(days=30):
    with db() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM speedtests WHERE ts>=? ORDER BY ts",
                                           (int(time.time()) - days * 86400,))]
    return {"tests": rows, "running": SPEED["running"], "phase": SPEED["phase"], "last_error": SPEED["last_error"]}


def maybe_nightly_speedtest():
    """Scheduled speed test, as set in Tools & settings: every N minutes, once a day at a set time, or off.
    ~45 MB per test. Skipped while the internet is down or a test is already running."""
    st = settings()
    if st["speedtest_mode"] == "off" or paused() or SPEED["running"] or not (STATE.get("last") or {}).get("internet"):
        return
    if st["speedtest_mode"] == "every" and st.get("speed_quiet_on"):
        lt = time.localtime()
        now_m, f, t = lt.tm_hour * 60 + lt.tm_min, *(int(x[:2]) * 60 + int(x[3:]) for x in (st["speed_quiet_from"], st["speed_quiet_to"]))
        if (f <= now_m < t) if f < t else (now_m >= f or now_m < t):
            return  # quiet hours: no automatic tests
    if st["speedtest_mode"] == "daily":
        lt = time.localtime()
        h, m = map(int, st["speedtest_at"].split(":"))
        mins = lt.tm_hour * 60 + lt.tm_min - (h * 60 + m)
        slot = "d" + time.strftime("%Y-%m-%d", lt) + st["speedtest_at"]
        if not 0 <= mins < 60:  # within the hour after the set time (the laptop may have been asleep right at it)
            return
        trigger = "daily"
    else:
        every = st["speedtest_every_min"] * 60
        slot = f"e{every}-{int(time.time() // every)}"
        trigger = "hourly" if every == 3600 else f"every {st['speedtest_every_min']} min"
    if kv_get("speedtest_slot") == slot:
        return
    kv_set("speedtest_slot", slot)
    threading.Thread(target=speedtest, args=(trigger,), daemon=True).start()


# ---------------------------------------------------------------- data usage (from the gateway's WAN byte counters)
def record_usage(bb):
    """Add what the whole home used since the last check to today's total. A gateway restart resets its counters to 0;
    then the new count is what was used since. Time the laptop was off lands on the day it's back (can't split it)."""
    rx, tx = bb.get("rx_total"), bb.get("tx_total")
    if rx is None or tx is None:
        return
    prev = kv_get("usage_prev")
    kv_set("usage_prev", [rx, tx])
    if not prev:
        return
    drx = rx - prev[0] if rx >= prev[0] else rx
    dtx = tx - prev[1] if tx >= prev[1] else tx
    day = time.strftime("%Y-%m-%d")
    with db() as c:
        c.execute("INSERT INTO usage(day,rx,tx) VALUES(?,?,?) ON CONFLICT(day) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx",
                  (day, drx, dtx))


def billing_cycle():
    """(start, next start) of the current billing month, as local midnight timestamps."""
    bd = settings().get("billing_day", 1)
    lt = time.localtime()
    y, m = lt.tm_year, lt.tm_mon
    if lt.tm_mday < bd:
        y, m = (y - 1, 12) if m == 1 else (y, m - 1)
    start = time.mktime((y, m, bd, 0, 0, 0, 0, 0, -1))
    ny, nm = (y + 1, 1) if m == 12 else (y, m + 1)
    return start, time.mktime((ny, nm, bd, 0, 0, 0, 0, 0, -1))


def usage_report(days=31):
    lt = time.localtime()
    start, end = billing_cycle()
    sday = time.strftime("%Y-%m-%d", time.localtime(start))
    with db() as c:
        rows = [dict(r) for r in c.execute("SELECT day, rx, tx FROM usage ORDER BY day DESC LIMIT ?", (days,))][::-1]
        m = c.execute("SELECT COALESCE(SUM(rx),0) rx, COALESCE(SUM(tx),0) tx FROM usage WHERE day>=?", (sday,)).fetchone()
        first = c.execute("SELECT MIN(day) FROM usage").fetchone()[0]
    frac = (time.time() - start) / (end - start)
    tot = m["rx"] + m["tx"]
    proj = tot / frac if frac > 0.05 and first and first <= sday else None
    today = time.strftime("%Y-%m-%d", lt)
    td = next((r for r in rows if r["day"] == today), {"rx": 0, "tx": 0})
    cap = (settings().get("data_cap_gb") or 0) * 1e9
    return {"days": rows, "month": {"rx": m["rx"], "tx": m["tx"], "total": tot, "projected": proj, "from": sday,
                                    "until": time.strftime("%Y-%m-%d", time.localtime(end - 86400))},
            "today": td, "tracking_since": first, "cap": cap or None, "cap_pct": round(100 * tot / cap, 1) if cap else None}


def check_data_cap():
    u = usage_report(1)
    if not u["cap"]:
        return
    sent = kv_get("cap_alerts", {}) or {}
    cyc = u["month"]["from"]
    for pct in (100, 80):  # past both at once: one alert, the bigger one
        if u["cap_pct"] >= pct and sent.get(str(pct)) != cyc:
            for p in (80, 100):
                if p <= pct:
                    sent[str(p)] = cyc
            kv_set("cap_alerts", sent)
            event("crit" if pct == 100 else "warn", "data-cap", f"Data usage: {_fmt_bytes(u['month']['total'])} used, "
                  f"{u['cap_pct']:.0f}% of your {_fmt_bytes(u['cap'])} monthly cap (billing month started {cyc}).", "phone")
            break


# ---------------------------------------------------------------- website checker
SITE_STATE = {}   # url -> {ok, ms, code, error, ts, fails, alerted}
_sites_next = 0


def sites():
    return kv_get("sites", []) or []


def _public_host(host):
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return True  # can't resolve: let the check report it as down
    for i in infos:
        ip = ipaddress.ip_address(i[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False
    return True


def site_add(url, name=""):
    url = str(url or "").strip()
    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url
    p = urllib.parse.urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname or len(url) > 300 or "@" in p.netloc:
        raise ValueError("That doesn't look like a website address.")
    if not _public_host(p.hostname):
        raise ValueError("Only public websites can be checked (not addresses inside your home network).")
    ss = sites()
    if any(s["url"] == url for s in ss):
        raise ValueError("Already on the list.")
    if len(ss) >= 20:
        raise ValueError("That's the most sites (20).")
    name = re.sub(r"[<>]", "", str(name or "").strip())[:40] or p.hostname
    ss.append({"url": url, "name": name})
    kv_set("sites", ss)
    threading.Thread(target=check_site, args=(url,), daemon=True).start()
    return ss


def site_remove(url):
    ss = [s for s in sites() if s["url"] != url]
    kv_set("sites", ss)
    SITE_STATE.pop(url, None)
    return ss


def check_site(url):
    st = SITE_STATE.setdefault(url, {"fails": 0, "alerted": False})
    t0 = time.time()
    try:
        host = urllib.parse.urlparse(url).hostname
        if not _public_host(host):
            raise ValueError("private address")
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (NCC website checker)"})
        try:
            with urllib.request.urlopen(req, timeout=12) as r:
                r.read(2048)
                code = r.status
        except urllib.error.HTTPError as e:
            code = e.code
        ok = code < 500  # 4xx still means the site answered (many block robots); 5xx means it's broken
        st.update({"ok": ok, "code": code, "error": None if ok else f"HTTP {code}"})
    except Exception as e:
        st.update({"ok": False, "code": None, "error": {"URLError": "no answer", "TimeoutError": "timed out",
                                                         "timeout": "timed out"}.get(type(e).__name__, type(e).__name__)})
    st.update({"ms": round((time.time() - t0) * 1000), "ts": int(time.time())})
    name = next((s["name"] for s in sites() if s["url"] == url), url)
    internet = (STATE.get("last") or {}).get("internet")
    if st["ok"]:
        if st["alerted"]:
            event("info", "site-up", f"{name} is working again.", "phone")
        st.update({"fails": 0, "alerted": False})
    else:
        st["fails"] += 1
        if st["fails"] >= settings().get("site_fail_n", 2) and not st["alerted"] and internet:  # your internet is fine, so it's the site
            st["alerted"] = True
            event("warn", "site-down", f"{name} isn't working ({st['error']}), but your internet is fine. "
                  "It's probably a problem on their side.", "phone")


def maybe_check_sites(force=False):
    global _sites_next
    if not force and time.time() < _sites_next:
        return
    _sites_next = time.time() + 60 * settings().get("site_interval_min", 5)
    with ThreadPoolExecutor(4) as ex:
        list(ex.map(check_site, [s["url"] for s in sites()]))


# ---------------------------------------------------------------- Home Assistant watcher (asked for 2026-12-21)
# Every HA_EVERY seconds (default 15) it asks Home Assistant whether it's running. After HA_FAIL_N misses in a row it
# sends a phone alert, and another when it's back. If HA_SSH + HA_RESTART_CMD are set, ha_autofix() restarts the app (see below).
HA_STATE = {"fails": 0, "alerted": False, "since": None, "ok": None, "error": None, "ts": 0, "url": None}
HA_TOKEN_FILE = Path.home() / ".config" / "ncc" / "ha-token"


def _ha_url():
    url = CFG["HA_URL"].strip()
    mac = CFG["HA_MAC"].strip().lower()
    if url and mac:  # follow the box if it gets a new address
        with LOCK:
            ip = next((d.get("ip") for d in STATE.get("devices") or [] if d.get("mac") == mac and d.get("ip")), None)
        if ip:
            p = urllib.parse.urlparse(url)
            url = p._replace(netloc=f"{ip}:{p.port}" if p.port else ip).geturl()
    return url


def check_ha():
    url = _ha_url()
    if not url:
        return
    if (STATE.get("last") or {}).get("gw_ok") is False:
        return  # the whole home network is having trouble; that has its own alert
    host = urllib.parse.urlparse(url).hostname
    try:
        tok = HA_TOKEN_FILE.read_text().strip() if HA_TOKEN_FILE.exists() else ""
    except OSError:
        tok = ""
    req = urllib.request.Request(url.rstrip("/") + ("/api/" if tok else "/manifest.json"),
                                 headers={"Authorization": f"Bearer {tok}"} if tok else {})
    err = None
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            r.read(512)
    except urllib.error.HTTPError as e:
        if e.code == 401:
            err = None  # it answered; only the saved token is out of date
            if not HA_STATE.get("tok_warned"):
                HA_STATE["tok_warned"] = True
                event("info", "ha-token", "Home Assistant is up, but it refused the saved access token. "
                      "The up/down check still works.", False)
        else:
            err = f"Home Assistant answered with an error (HTTP {e.code})"
    except Exception:
        err = ("Home Assistant isn't answering, but its box is on the network (the app may have crashed or be restarting)"
               if ping(host, 2, 1)["ok"] else "Home Assistant's box isn't reachable (off, unplugged, or off the Wi-Fi)")
    now = int(time.time())
    HA_STATE.update({"ok": err is None, "error": err, "ts": now, "url": url})
    if err is None:
        if HA_STATE["fails"]:
            mins = max(1, round((now - (HA_STATE["since"] or now)) / 60))
            if HA_STATE["alerted"]:
                event("info", "ha-up", f"Home Assistant is back on (it was down for about {mins} min).", "phone")
            elif now - HA_STATE.get("short_up", 0) >= 900:  # a quick restart: say it's back on, at most every 15 min
                HA_STATE["short_up"] = now
                event("info", "ha-up", f"Home Assistant is back on after a short restart or drop (about {mins} min).", "phone")
        if HA_STATE.get("fixing"):
            HA_STATE["fixing"] = None
            event("info", "ha-fix", "The automatic restart worked: Home Assistant is running again.", "phone")
        HA_STATE.update({"fails": 0, "alerted": False, "since": None})
        return
    HA_STATE["fails"] += 1
    HA_STATE["since"] = HA_STATE["since"] or now
    if HA_STATE["fails"] >= max(1, int(CFG["HA_FAIL_N"] or 3)) and not HA_STATE["alerted"]:
        HA_STATE["alerted"] = True
        event("warn", "ha-down", f"{err}. Its automations won't run until it's back.", "phone")
    ha_autofix(err, now)


# Asked for 2026-12-27: if the box is on but Home Assistant isn't answering, restart just the Home Assistant app over
# Tailscale SSH. Only the one fixed command from the config (checked against a short allowlist), once per 30 min.
HA_FIX_OK = re.compile(r"(docker restart [\w.-]+|systemctl restart [\w@.-]+(\.service)?|ha core restart)")
HA_FIX_COOLDOWN = 1800


def ha_autofix(err, now):
    target, cmd = CFG.get("HA_SSH", "").strip(), CFG.get("HA_RESTART_CMD", "").strip()
    if not target or not cmd or not err.startswith("Home Assistant isn't answering, but its box is on"):
        return
    fix = HA_STATE.get("fixing")
    if fix:
        if not fix.get("warned") and now - fix["at"] > 300:  # tried, still down after 5 min
            fix["warned"] = True
            event("crit", "ha-fix", "The automatic Home Assistant restart didn't fix it. Unplug the Home Assistant box "
                  "for 10 seconds and plug it back in.", "phone")
        return
    if now - (HA_STATE["since"] or now) < int(CFG.get("HA_FIX_AFTER") or 240):
        return  # give it time to come back by itself (updates and restarts take a minute or two)
    if now - int(kv_get("ha_fix_last", 0) or 0) < HA_FIX_COOLDOWN:
        return
    if not HA_FIX_OK.fullmatch(cmd) or not re.fullmatch(r"[\w.-]+@[\w.-]+", target):
        log_once(("ha-fix-cfg",), "HA_RESTART_CMD / HA_SSH not in the allowed form; automatic restart skipped")
        return
    kv_set("ha_fix_last", now)
    HA_STATE["fixing"] = {"at": now}
    threading.Thread(target=_ha_fix_run, args=(target, cmd), daemon=True).start()


def _ha_fix_run(target, cmd):
    event("warn", "ha-fix", "Home Assistant isn't answering but its box is on. Restarting the Home Assistant app "
          "automatically (over Tailscale).", "phone")
    try:
        r = subprocess.run(["tailscale", "ssh", target, "--"] + cmd.split(), stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=120)
        rc = r.returncode
    except subprocess.TimeoutExpired:
        rc = "timeout"
    except OSError as e:
        rc = type(e).__name__
    log(f"Home Assistant automatic restart: exit {rc}")  # the command's own output is not logged
    if rc != 0:
        if HA_STATE.get("fixing"):
            HA_STATE["fixing"]["warned"] = True
        event("crit", "ha-fix", "The dashboard couldn't restart Home Assistant over Tailscale"
              f"{' (it timed out)' if rc == 'timeout' else ''}. Unplug the Home Assistant box for 10 seconds and plug "
              "it back in.", "phone")



def ha_loop():
    """Its own quick loop, so a "down" alert comes in under a minute and "back on" within seconds."""
    while True:
        try:
            check_ha()
        except Exception as e:
            log("check_ha error:", repr(e))
        time.sleep(max(5, int(CFG["HA_EVERY"] or 15)))


# ---------------------------------------------------------------- Wi-Fi neighbors (this laptop's own scan, read-only)
_wifi = {"ts": 0, "data": None}


def wifi_neighbors(rescan=False):
    if _wifi["data"] and not rescan and time.time() - _wifi["ts"] < 60:
        return _wifi["data"]
    if rescan and time.time() - _wifi["ts"] < 20:
        rescan = False  # scanning is slow and briefly busies the Wi-Fi card
    if not _wifi["data"]:
        rescan = True  # the system's cached list can be nearly empty (e.g. only the current band) until a real scan
    if WIN:
        nets, note = W.wifi()
        my_ssid = next((n["ssid"] for n in nets if n["mine"]), None)
        for n in nets:
            n["home"] = n["ssid"] == my_ssid or bool(my_ssid and n["ssid"].startswith(my_ssid))
        nets.sort(key=lambda n: (not n["home"], -n["signal"]))
        data = {"networks": nets, "ts": int(time.time()), "my_ssid": my_ssid, "note": note}
        _wifi.update({"ts": time.time(), "data": data})
        return data
    code, out = run(["nmcli", "-t", "-e", "yes", "-f", "IN-USE,SSID,CHAN,FREQ,SIGNAL,SECURITY,BSSID", "dev", "wifi", "list",
                     "--rescan", "yes" if rescan else "auto"], 30)
    nets = []
    for line in out.splitlines():
        f = [x.replace("\\:", ":") for x in re.split(r"(?<!\\):", line)]
        if len(f) < 6:
            continue
        try:
            ch, freq, sig = int(f[2]), int(f[3].split()[0]), int(f[4])
        except ValueError:
            continue
        nets.append({"mine": f[0] == "*", "ssid": f[1] or "(hidden network)", "channel": ch,
                     "band": "2.4 GHz" if freq < 3000 else "5 GHz" if freq < 5925 else "6 GHz", "signal": sig,
                     "security": f[5] or "open", "bssid": (f[6].lower() if len(f) > 6 else "")})
    my_ssid = next((n["ssid"] for n in nets if n["mine"]), None)
    for n in nets:
        n["home"] = n["ssid"] == my_ssid or (my_ssid and n["ssid"].startswith(my_ssid))
    nets.sort(key=lambda n: (not n["home"], -n["signal"]))
    data = {"networks": nets, "ts": int(time.time()), "my_ssid": my_ssid}
    _wifi.update({"ts": time.time(), "data": data})
    return data


# ---------------------------------------------------------------- weekly report (phone alert only, never email)
def _fmt_bytes(b):
    for u in ("B", "KB", "MB", "GB", "TB"):
        if b < 1000 or u == "TB":
            return f"{b:.0f} {u}" if u in ("B", "KB") else f"{b:.1f} {u}"
        b /= 1000


def _fmt_secs(s):
    return f"{s // 60} min" if s < 3600 else f"{s / 3600:.1f} h"


def weekly_report_text():
    now = int(time.time())
    since = now - 7 * 86400
    lines = []
    with db() as c:
        r = c.execute("SELECT COUNT(*) n, SUM(internet) up FROM checks WHERE ts>=?", (since,)).fetchone()
        sp = c.execute("SELECT AVG(down_mbps) d, AVG(up_mbps) u, MIN(down_mbps) lo, COUNT(*) n FROM speedtests WHERE ts>=?",
                       (since,)).fetchone()
        ev = {k: n for k, n in c.execute("SELECT kind, COUNT(*) FROM events WHERE ts>=? GROUP BY kind", (since,))}
        u = c.execute("SELECT COALESCE(SUM(rx),0), COALESCE(SUM(tx),0) FROM usage WHERE day>=?",
                      (time.strftime("%Y-%m-%d", time.localtime(since + 86400)),)).fetchone()
    o = outage_report(7)["all"]
    want = set(settings().get("weekly_sections") or WEEKLY_SECTIONS)
    if r["n"] and "internet" in want:
        line = f"🌐 Internet: {100 * (r['up'] or 0) / r['n']:.2f}% online"
        line += f", {o['count']} outage{'s' if o['count'] != 1 else ''} ({_fmt_secs(o['secs'])} total, longest {_fmt_secs(o['longest'])})" if o["count"] else ", no outages"
        lines.append(line)
    if sp["n"] and "speed" in want:
        lines.append(f"⚡ Speed: {sp['d']:.0f} down / {sp['u']:.0f} up Mbps on average, slowest {sp['lo']:.0f} down ({sp['n']} tests)")
    if (u[0] or u[1]) and "data" in want:
        lines.append(f"📶 Data used: {_fmt_bytes(u[0] + u[1])} ({_fmt_bytes(u[0])} down, {_fmt_bytes(u[1])} up)")
    if PIHOLE and "pihole" in want:
        try:
            ps = PIHOLE.v6(f"/api/stats/database/summary?from={since}&until={now}")
            lines.append(f"🛡 Pi-hole: {ps.get('sum_blocked', 0):,} of {ps.get('sum_queries', 0):,} lookups blocked "
                         f"({ps.get('percent_blocked') or 0:.0f}%)")
        except Exception:
            pass
    nd = ev.get("new-device", 0)
    if "devices" in want:
        lines.append(f"📱 New devices: {nd}" + (" (see the Devices tab)" if nd else ""))
    ws, wf = ev.get("web-signin", 0), ev.get("web-signin-fail", 0)
    if (ws or wf) and "signins" in want:
        lines.append(f"🔐 Web sign-ins: {ws}" + (f", {wf} wrong tries" if wf else ""))
    sd = ev.get("site-down", 0)
    if sites() and "sites" in want:
        lines.append(f"🌍 Websites: {'all up all week' if not sd else f'{sd} went down at some point'}")
    pd = ev.get("pihole-off", 0)
    if (pd or ev.get("laptop-on", 0)) and "laptop" in want:
        lines.append(f"💻 Laptop: {ev.get('laptop-on', 0)} restart(s), Pi-hole off {pd} time(s)")
    return "\n".join(lines) or "No data yet."


def send_weekly_report():
    if not ntfy_url():
        raise RuntimeError("Phone alerts aren't set up.")
    push, _ = send_ntfy("NCC weekly report", weekly_report_text(), "info", email_copy=False)
    if not push:
        raise RuntimeError("Couldn't reach ntfy.")
    with db() as c:
        c.execute("INSERT INTO events(ts,level,kind,msg) VALUES(?,?,?,?)", (int(time.time()), "info", "weekly-report",
                                                                           "Weekly report sent to the phone."))


def maybe_weekly_report():
    st = settings()
    if not st.get("weekly_report"):
        return
    lt = time.localtime()
    if lt.tm_wday != st["weekly_day"] or lt.tm_hour != st["weekly_hour"]:
        return
    day = time.strftime("%Y-%m-%d", lt)
    if kv_get("weekly_sent") == day:
        return
    kv_set("weekly_sent", day)
    send_weekly_report()


def uptime_stats():
    out = {}
    with db() as c:
        for label, hrs in (("24h", 24), ("7d", 168), ("30d", 720)):
            r = c.execute("SELECT COUNT(*) n, SUM(internet) up, SUM(gw_ok) gw FROM checks WHERE ts>=?",
                          (int(time.time()) - hrs * 3600,)).fetchone()
            out[label] = {"samples": r["n"], "internet": round(100 * r["up"] / r["n"], 2) if r["n"] else None,
                          "gateway": round(100 * r["gw"] / r["n"], 2) if r["n"] else None}
    return out


def diagnose():
    """Rule-based findings computed only from measured data."""
    s = STATE["last"]
    if not s:
        return [{"level": "info", "title": "Collecting", "detail": "First measurements are still being taken."}]
    f = []
    sysm, g, w, h, d = s["sys"], s["gw"], s["wan"], s["https"], s["dns"]
    bb = STATE["gateway"].get("broadband", {})
    if not g["ok"]:
        f.append({"level": "crit", "title": "Gateway unreachable",
                  "detail": f"This PC cannot ping the router ({s['gateway_ip']}). The problem is between this computer and the router: check that Wi-Fi is connected, move closer, or toggle Wi-Fi off/on."})
    elif not s["internet"]:
        f.append({"level": "crit", "title": "Internet down, router OK",
                  "detail": f"The gateway answers but the internet does not. The gateway reports broadband '{bb.get('connection', 'unknown')}', line '{bb.get('line', 'unknown')}'. If it says Down, the outage is on your internet provider's side - check the router's internet light and the provider's outage page."})
    else:
        f.append({"level": "good", "title": "Internet up",
                  "detail": f"HTTPS check {'passed' if h['ok'] else 'failed'} ({h['ms']} ms). Ping to {CFG['WAN_TARGET']}: {w['ms']} ms, {w['loss']}% loss. Gateway ping {g['ms']} ms."})
        if w["loss"] and w["loss"] > 0:
            f.append({"level": "warn", "title": "Packet loss", "detail": f"{w['loss']}% packet loss to the internet in the last test."})
        if g["ms"] and g["ms"] > 30:
            f.append({"level": "warn", "title": "Slow Wi-Fi to router", "detail": f"Ping to the gateway is {g['ms']} ms (usually under 10 ms). Likely weak Wi-Fi signal or interference."})
    if s["internet"] and not d["ok"]:
        f.append({"level": "warn", "title": "DNS failing", "detail": "Internet is reachable but name lookups fail. Check the DNS server (gateway or Pi-hole)."})
    ph = STATE["pihole"]
    if not ph.get("configured"):
        f.append({"level": "info", "title": "Pi-hole not connected",
                  "detail": "No ad blocker (Pi-hole or AdGuard Home) is set up. Run the installer again to add one."})
    elif not ph.get("ok"):
        f.append({"level": "warn", "title": "Pi-hole down", "detail": f"Pi-hole at {ph.get('host')} is not answering ({ph.get('error', 'no DNS reply')})."})
    else:
        f.append({"level": "good" if ph.get("blocking") in ("enabled", True) else "warn", "title": f"Pi-hole {ph.get('blocking')}",
                  "detail": f"{ph.get('total')} queries today, {ph.get('pct') and round(float(ph['pct']), 1)}% blocked."})
    if sysm["mem_avail"] < 0.15 * sysm["mem_total"]:
        hogs = top_processes()
        f.append({"level": "warn", "title": "Low memory",
                  "detail": f"Only {sysm['mem_avail'] // 2**20} MiB available, swap used {sysm['swap_used'] // 2**20} MiB. Biggest users: " + ", ".join(f"{n} (~{m} MiB)" for n, m in hogs[:3]) + ". Closing browser tabs is the quickest fix."})
    if sysm["cpu"] and sysm["cpu"] > 85:
        f.append({"level": "warn", "title": "CPU busy", "detail": f"CPU at {sysm['cpu']}%" + (f", load {sysm['load']}." if sysm["load"] is not None else ".")})
    if sysm["temp"] and sysm["temp"] >= 85:
        f.append({"level": "warn", "title": "Running hot", "detail": f"CPU package at {sysm['temp'] * 9 / 5 + 32:.0f} °F. Check vents/fan."})
    devs = STATE["devices"]
    act = [x for x in devs if x.get("active")]
    nopong = [x for x in act if x.get("ping_ok") == 0]
    if nopong:
        f.append({"level": "info", "title": f"{len(nopong)} active devices ignore ping",
                  "detail": "The gateway says they are connected, but they did not answer ping. Phones and TVs often do this to save battery; it is not necessarily a fault."})
    return f


def top_processes(n=5):
    if WIN:
        agg = {}
        for name, kb in W.processes():
            agg[name] = agg.get(name, 0) + kb
        return sorted(((k, v // 1024) for k, v in agg.items()), key=lambda x: -x[1])[:n]
    _, out = run(["ps", "-eo", "rss=,comm=", "--sort=-rss"])
    agg = {}
    for line in out.splitlines():
        p = line.split(None, 1)
        if len(p) == 2:
            agg[p[1].strip()] = agg.get(p[1].strip(), 0) + int(p[0])
    return sorted(((k, v // 1024) for k, v in agg.items()), key=lambda x: -x[1])[:n]


def snapshot_for_ai():
    s = STATE["last"]
    sysm = dict(s.get("sys", {}))
    sysm.pop("temps", None)
    devs = [{k: x.get(k) for k in ("ip", "label", "name", "vendor", "conn", "active", "ping_ok", "kind")}
            for x in STATE["devices"] if x.get("active")]
    ph = {k: v for k, v in STATE["pihole"].items() if k not in ("top_clients",)}
    try:  # per-device lookups and blocks, with the names the user gave each device
        ph["lookups_by_device_24h"] = [{k: x.get(k) for k in ("name", "ip", "blocked", "total", "pct")}
                                      for x in blocked_by_device().get("clients", [])]
    except Exception as e:
        ph["lookups_by_device_24h"] = f"unavailable ({type(e).__name__})"
    with db() as c:
        ev = [dict(r) for r in c.execute("SELECT ts,level,kind,msg FROM events ORDER BY id DESC LIMIT 15")]
    bb = {k: v for k, v in STATE["gateway"].get("broadband", {}).items()}
    return {"now": time.strftime("%Y-%m-%d %H:%M"), "latest_checks": {k: s.get(k) for k in ("gw", "wan", "https", "dns", "internet", "down_since")},
            "system": sysm, "top_memory_processes_mib": top_processes(), "gateway_model": STATE["gateway"].get("info"),
            "gateway_broadband": bb, "pihole": ph, "active_devices": devs, "uptime_pct": uptime_stats(),
            "recent_events": ev, "rule_findings": diagnose()}


# The person's own AI assistant, through its own command-line program and their own sign-in (never a shared account).
# Each one runs without tools where the program allows it, in an empty folder, and only for the owner: this computer,
# your own Tailscale devices or a full web login (capped per hour from other devices).
AI_TOOLS = {"claude": "Claude Code", "codex": "Codex", "gemini": "Gemini CLI"}
AI_REMOTE, AI_REMOTE_PER_HOUR = [], 30  # questions from other devices in the last hour, and the cap


def ai_exe(name):
    exe = shutil.which(name)
    if not exe and name == "claude":
        p = Path.home() / ".local" / "bin" / ("claude.exe" if WIN else "claude")
        exe = str(p) if p.exists() else None
    return exe


def ai_assistant():
    a = settings().get("ai_assistant")
    if a is None:
        a = CFG["AI_ASSISTANT"] or ("claude" if CFG["AI_ENABLED"] == "1" else "off")
    return a if a in AI_TOOLS else "off"


def ai_command(name, exe, sandbox):
    model = CFG["AI_MODEL"].strip()
    if name == "claude":
        return [exe, "-p", "--model", model or "claude-haiku-5-5", "--tools", "", "--strict-mcp-config",
                "--no-session-persistence", "--setting-sources", ""], None
    if name == "codex":
        out = sandbox / "answer.txt"
        out.unlink(missing_ok=True)
        cmd = [exe, "exec", "--sandbox", "read-only", "--skip-git-repo-check", "--color", "never", "-o", str(out)]
        return cmd + (["-m", model] if model else []) + ["-"], out
    if name == "gemini":
        return [exe, "-p", "Answer the request given on standard input.", "--approval-mode", "default"] + (["-m", model] if model else []), None
    raise ValueError("unknown assistant")


def ask_ai(question):
    name = ai_assistant()
    exe = ai_exe(name) if name != "off" else None
    if not exe:
        return f"AI unavailable: {AI_TOOLS.get(name, 'no assistant')} isn't installed on this computer (or isn't on its PATH)."
    prompt = ("You are the read-only troubleshooting assistant for a home network dashboard. Answer the user's question "
              "in plain, friendly language using ONLY the monitoring data below. If the data does not show something, say so "
              "instead of guessing. Keep it under 180 words. Suggest safe next checks; never claim you changed anything. "
              "Do not run commands or read files.\n\n"
              f"MONITORING DATA (JSON):\n{doctor.redact(json.dumps(snapshot_for_ai(), default=str))}\n\nQUESTION: {question}")
    sandbox = DATA / "ai-sandbox"
    sandbox.mkdir(exist_ok=True)
    try:
        cmd, out_file = ai_command(name, exe, sandbox)
        # the programs need more memory than this service's cap allows, so give them their own short-lived, capped unit
        if shutil.which("systemd-run"):
            cmd = ["systemd-run", "--user", "--quiet", "--wait", "--pipe", "--collect", "-p", "MemoryMax=700M",
                   "-p", "CPUQuota=60%", f"--working-directory={sandbox}"] + cmd
        p = subprocess.run(cmd, input=prompt, capture_output=True, text=True, timeout=180, cwd=sandbox, errors="replace",
                           **({"creationflags": W.NO_WINDOW} if WIN else {}))
        ans = out_file.read_text(errors="replace").strip() if out_file and out_file.exists() else p.stdout.strip()
        return ans or (f"AI error ({AI_TOOLS[name]}): " + doctor.redact(p.stderr.strip()[-300:]))
    except Exception as e:
        return f"AI unavailable: {type(e).__name__}"


def ai_handoff(status):
    """Everything someone's own AI needs to help, passwords and private names removed ("Copy for my AI")."""
    extra = {"Service": doctor.service_state(), "Tailscale": doctor.tailscale_state()}
    report = doctor.build(status, CFG, list(SECRETS), extra, doctor.log_tail(25))
    folder = doctor.redact(str(BASE))
    run_cmd = r"ncc doctor" if WIN else "./ncc doctor"
    return (f"I use Network Command Center ({doctor.REPO}), a home network dashboard. It runs on my "
            f"{'Windows' if WIN else 'Linux'} computer in the folder {folder}.\n\n"
            f"My problem: [describe it here]\n\n"
            f"If you can work on that computer (Claude Code, Codex, Gemini CLI, Cursor and others), open that folder first: "
            f"AGENTS.md there explains how the dashboard works, the commands to use (start with `{run_cmd}`), and the safety "
            f"rules. Ask me before changing anything. If you can't, just help me with the report below.\n\n" + report)


QUICK = {
    "internet": ("Why is my internet down?", lambda f: [x for x in f if x["title"].startswith(("Internet", "Gateway", "Packet", "Slow", "DNS"))]),
    "pihole": ("Is Pi-hole working?", lambda f: [x for x in f if "Pi-hole" in x["title"]]),
    "unreachable": ("Which devices are unreachable?", None),
    "slow": ("Why is my computer slow?", lambda f: [x for x in f if x["title"] in ("Low memory", "CPU busy", "Running hot")]),
    "next": ("What should I investigate next?", lambda f: [x for x in f if x["level"] in ("crit", "warn")]),
}


def rule_answer(topic):
    f = diagnose()
    if topic == "unreachable":
        act = [x for x in STATE["devices"] if x.get("active") and x.get("ping_ok") == 0]
        if not act:
            return "Every active device that was pinged replied."
        lines = [f"- {x['name'] or x['mac']} ({x['ip'] or 'no IP'}, {x['conn'] or 'unknown link'})" for x in act]
        return ("The gateway lists these as connected, but they did not answer ping (often normal for phones/TVs):\n" + "\n".join(lines))
    sel = QUICK.get(topic, QUICK["next"])[1](f)
    if topic == "slow" and not sel:
        s = STATE["last"]["sys"]
        return (f"Nothing alarming: CPU {s['cpu']}%, {s['mem_avail'] // 2**20} MiB RAM available, "
                f"swap used {s['swap_used'] // 2**20} MiB" + (f", temp {s['temp']} C" if s["temp"] is not None else "") + ". Top memory users: "
                + ", ".join(f"{n} ~{m} MiB" for n, m in top_processes(3)) + ".")
    if topic == "next" and not sel:
        return "No warnings right now. Everything measured is within normal ranges."
    return "\n".join(f"[{x['level'].upper()}] {x['title']}: {x['detail']}" for x in sel) or "No related findings."


# ---------------------------------------------------------------- approved diagnostic actions
HOST_RX = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9-]{1,63}\.)*[A-Za-z0-9-]{1,63}$")


def action(name, arg):
    iface = local_iface()
    if name == "ping":
        ip = ipaddress.ip_address(arg)  # raises on invalid input
        if iface.get("subnet") and ip not in ipaddress.ip_network(iface["subnet"]) and str(ip) != CFG["WAN_TARGET"]:
            raise ValueError("Only addresses on your own subnet (or the WAN test target) may be pinged.")
        return ping(str(ip), 4, 1)
    if name == "dns":
        if not HOST_RX.match(arg):
            raise ValueError("Invalid hostname")
        res = {"system": dns_check(arg), "gateway": dns_check(arg, default_gateway())}
        if PIHOLE:
            res["pihole"] = dns_check(arg, re.sub(r"^https?://", "", PIHOLE.url).split("/")[0].split(":")[0])
        return res
    if name == "recheck":
        collect()
        return {"ok": True}
    if name == "rescan":
        refresh_devices()
        return STATE.get("device_meta")
    if name == "trace":
        if not HOST_RX.match(arg):
            raise ValueError("Invalid hostname")
        if WIN:
            return {"output": W.trace(arg)[-3000:]}
        exe = shutil.which("tracepath")
        if not exe:
            return {"error": "tracepath not installed"}
        _, out = run([exe, "-n", "-m", "15", arg], 40)
        return {"output": out[-3000:]}
    raise ValueError("Unknown action")


# ---- new versions (asked for by the user 2026-10-30): once a day, ask GitHub which release is newest. Only GitHub's
# public release list is read; nothing about this computer is sent. When there's a newer one, the dashboard shows a
# banner on every device and your phone gets one alert per new version. Off with the setting "update_check".
REPO = "ollietech02/network-command-center"
UPDATE = {"latest": None, "newer": False, "url": None, "checked": 0, "error": None}


def _vt(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v))[:3]) + (0,) * 3


def update_check():
    UPDATE["checked"] = time.time()
    try:
        req = urllib.request.Request(f"https://api.github.com/repos/{REPO}/releases/latest",
                                     headers={"Accept": "application/vnd.github+json", "User-Agent": f"network-command-center/{VERSION}"})
        with urllib.request.urlopen(req, timeout=15, context=ssl_ctx()) as r:
            j = json.loads(r.read(500_000))
    except Exception as e:
        UPDATE["error"] = "Couldn't reach GitHub."
        log("update check failed:", type(e).__name__)
        return
    tag, url = str(j.get("tag_name") or ""), str(j.get("html_url") or "")
    if not re.fullmatch(r"v?\d+(\.\d+){0,2}", tag) or not url.startswith(f"https://github.com/{REPO}/releases/"):
        UPDATE["error"] = "GitHub sent something unexpected."
        return
    newer = _vt(tag)[:3] > _vt(VERSION)[:3]
    UPDATE.update(latest=tag.lstrip("v"), newer=newer, url=url, error=None)
    if newer and kv_get("update_told") != tag:
        kv_set("update_told", tag)
        event("info", "update", f"Network Command Center {tag} is out (you have v{VERSION}). Open the dashboard to see "
              "what's new and how to update.", "phone")


def update_tick():
    if settings().get("update_check", True) and time.time() - UPDATE["checked"] > 86400:
        UPDATE["checked"] = time.time()  # one try a day, even if this one fails
        threading.Thread(target=update_check, daemon=True).start()


# "Update now" (asked for by the user 2026-10-30): installs the newest release and restarts, from the computer itself or
# your own Tailscale devices only. A git copy updates with git (only if nobody changed the program files); a downloaded
# copy gets the release zip from GitHub over HTTPS. data/, config/ncc.env and backups/ are never touched, the old
# program files are copied to backups/ first, and they're put back if the new version fails its syntax check.
# UPDATE_BUTTON=0 in config/ncc.env hides the button (for a copy with your own changes).
APPLY = {"running": False, "step": "", "error": None, "done": None}
KEEP = {"data", "backups", ".git"}  # top-level folders an update never replaces


def _git(*args, timeout=60):
    try:
        p = subprocess.run(["git", "-C", str(BASE), *args], capture_output=True, text=True, timeout=timeout,
                           env={**os.environ, "GIT_TERMINAL_PROMPT": "0"}, **({"creationflags": 0x08000000} if WIN else {}))
        return p.returncode, (p.stdout + p.stderr).strip()
    except (subprocess.TimeoutExpired, OSError):
        return -1, ""


def update_kind():
    if (BASE / ".git").exists() and shutil.which("git"):
        code, out = _git("remote", "get-url", "origin", timeout=10)
        if code == 0 and REPO.lower() in out.lower():
            return "git"
    return "zip"


def _backup_program(dest):
    for x in BASE.iterdir():
        if x.name in KEEP or x.name == "__pycache__":
            continue
        if x.is_dir():
            shutil.copytree(x, dest / x.name, ignore=shutil.ignore_patterns("__pycache__", "*.pre-*", "ncc.env"))
        else:
            shutil.copy2(x, dest / x.name)
    if (DATA / "ncc.db").exists():
        with sqlite3.connect(DATA / "ncc.db") as src, sqlite3.connect(dest / "ncc.db") as dst:
            src.backup(dst)


def _unzip_release(tag):
    req = urllib.request.Request(f"https://codeload.github.com/{REPO}/zip/refs/tags/{tag}",
                                 headers={"User-Agent": f"network-command-center/{VERSION}"})
    with urllib.request.urlopen(req, timeout=120, context=ssl_ctx()) as r:
        blob = r.read(40_000_001)
    if len(blob) > 40_000_000:
        raise ValueError("The download was bigger than expected.")
    z = zipfile.ZipFile(io.BytesIO(blob))
    root = z.namelist()[0].split("/")[0] + "/"
    for info in z.infolist():
        rel = info.filename[len(root):] if info.filename.startswith(root) else None
        if rel is None:
            raise ValueError("The download doesn't look like this project.")
        parts = [x for x in rel.split("/") if x]
        if not parts or info.is_dir() or ".." in parts or ":" in rel or "\\" in rel or parts[0] in KEEP or rel == "config/ncc.env":
            continue
        dest = BASE.joinpath(*parts)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(dest.name + ".ncc-new")
        tmp.write_bytes(z.read(info))
        if not WIN and (info.external_attr >> 16) & 0o111:
            tmp.chmod(0o755)
        os.replace(tmp, dest)


def restart_self():
    if WIN:
        W.restart_self()
    else:
        subprocess.Popen(["systemctl", "--user", "--no-block", "restart", "ncc.service"])


def apply_update(who):
    """Runs in its own thread; the page follows APPLY and reloads when the new version answers."""
    try:
        update_check()
        if not UPDATE["newer"]:
            raise ValueError(UPDATE["error"] or "You already have the newest version.")
        tag, kind = "v" + UPDATE["latest"], update_kind()
        if kind == "git":
            code, out = _git("status", "--porcelain", "--untracked-files=no")
            if code != 0 or out:
                raise ValueError("Program files in this folder were changed by hand, so it won't overwrite them. "
                                 "Update by hand (see the steps below), or ask your AI assistant to help.")
        APPLY["step"] = "Backing up"
        bk = BASE / "backups" / f"before-update-{VERSION}-{time.strftime('%Y%m%d-%H%M%S')}"
        bk.mkdir(parents=True)
        _backup_program(bk)
        APPLY["step"] = "Downloading " + tag
        if kind == "git":
            _, old = _git("rev-parse", "HEAD")
            code, out = _git("fetch", "--force", "--tags", "origin", timeout=180)
            if code != 0:
                raise ValueError("Couldn't download the update from GitHub. Try again later.")
            code, out = _git("merge", "--ff-only", f"refs/tags/{tag}")
            if code != 0:
                raise ValueError("This copy has its own commits, so git can't update it by itself. Update by hand.")
        else:
            _unzip_release(tag)
        APPLY["step"] = "Checking the new version"
        files = [str(BASE / "app" / f) for f in ("ncc.py", "doctor.py", "ncc_win.py") if (BASE / "app" / f).exists()]
        p = subprocess.run([sys.executable, "-I", "-m", "py_compile", *files], capture_output=True, timeout=120,
                           **({"creationflags": 0x08000000} if WIN else {}))
        if p.returncode != 0:
            if kind == "git":
                _git("reset", "--keep", old)
            else:
                for x in bk.iterdir():
                    if x.name != "ncc.db":
                        (shutil.copytree(x, BASE / x.name, dirs_exist_ok=True) if x.is_dir() else shutil.copy2(x, BASE / x.name))
            raise ValueError("The new version didn't pass its check, so the old one was put back. Please report this on GitHub.")
        APPLY.update(step="Restarting", done=tag)
        event("info", "update", f"Updating to {tag} (was v{VERSION}), started by {who}. Backup: backups/{bk.name}", False)
        threading.Timer(2, restart_self).start()
    except Exception as e:
        APPLY.update(error=str(e) if isinstance(e, ValueError) else "The update failed: " + type(e).__name__, step="")
        log("update failed:", repr(e))
    finally:
        APPLY["running"] = False


def status_body():
    with LOCK:
        body = {"last": STATE["last"], "pihole": STATE["pihole"], "gateway": STATE["gateway"],
                "device_meta": STATE.get("device_meta"), "security": STATE["security"],
                "uptime": uptime_stats(), "findings": diagnose(), "started": STATE["started"], "version": VERSION,
                "update": {k: UPDATE[k] for k in ("latest", "newer", "url")} if UPDATE["newer"] else None,
                "config": {"interval": CFG["INTERVAL"], "wan_target": CFG["WAN_TARGET"],
                           "ai": ai_assistant() != "off", "ai_name": AI_TOOLS.get(ai_assistant()), "pihole_controls": CFG["PIHOLE_CONTROLS"] == "1",
                           "pihole_lists": CFG["PIHOLE_LISTS"] == "1",
                           "system_controls": CFG["SYSTEM_CONTROLS"] == "1", "gw_restart": CFG["SYSTEM_CONTROLS"] == "1" and att_ready(),
                           "ntfy": bool(ntfy_url())}}
    body["gateway"] = {k: v for k, v in body["gateway"].items()}
    return body


# ---------------------------------------------------------------- HTTP
LAN_UP = threading.Event()
HOME_IP = {"v4": None, "at": 0}


def _home_v4():
    """The house's public IPv4 address, read from the gateway (cached 10 min; never logged or shown)."""
    if time.time() - HOME_IP["at"] > 600:
        HOME_IP["at"] = time.time()
        try:
            with ATT_LOCK:
                page = att_page("/cgi-bin/broadbandstatistics.ha")
            txt = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", page)))
            m = re.search(r"Broadband IPv4 Address\D{0,15}(\d+\.\d+\.\d+\.\d+)", txt)
            HOME_IP["v4"] = m.group(1) if m else HOME_IP["v4"]
        except Exception as e:
            log("home address check:", type(e).__name__)
    return HOME_IP["v4"]


def at_home(ip):
    """Is a Funnel visitor really on the home network? Same public IPv4 as the house, or inside the home IPv6 /64."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 4:
        return bool(_home_v4()) and ip == _home_v4()
    rc, out = run(["ip", "-6", "-o", "addr", "show", "scope", "global"], 5)
    nets = {ipaddress.ip_interface(x).network for x in re.findall(r"inet6 (\S+)", out or "")}
    return any(a in ipaddress.ip_network(f"{n.network_address}/64", strict=False) for n in nets)


class H(BaseHTTPRequestHandler):
    lan = False  # True on the home-network listener (LanH): always treated as another device, PIN required

    def _sec(self):
        """Cookie flag: browsers drop Secure cookies on plain-http home-network addresses."""
        return "" if self.lan else "Secure; "
    server_version = "ncc"

    def log_message(self, fmt, *a):
        pass

    def _host_ok(self):
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        if self.lan:
            return host == CFG["LAN_BIND"]
        allowed = {"127.0.0.1", "localhost", "::1", CFG["BIND"]} | set(filter(None, CFG.get("ALLOWED_HOSTS", "").split(",")))
        return host in allowed

    def _remote(self):
        """Came in through Tailscale serve (a proxy on this machine) or the home-network listener, not from a browser on the laptop."""
        if self.lan:
            return True
        return bool(self.headers.get("X-Forwarded-For") or self.headers.get("Tailscale-User-Login")
                    or (self.headers.get("Host") or "").rsplit(":", 1)[0].endswith(".ts.net"))

    def _client_ip(self):
        if self.lan:
            return self.client_address[0]  # no proxy here, so headers a device sends are ignored
        return (self.headers.get("X-Forwarded-For") or "").split(",")[-1].strip()  # the proxy appends the real one last

    def _manager(self):
        """May manage web access: the laptop itself, or one of your own Tailscale devices signed in with the PIN."""
        if not self._remote():
            return True
        if self._public():
            return False
        v = _read_json(SESS_FILE, {}).get(hashlib.sha256((self._cookie() or "").encode()).hexdigest())
        return isinstance(v, dict) and v.get("kind") == "pin"

    def _ai_ok(self):
        """May ask the AI: the laptop, one of your own Tailscale devices, or a full (not view-only) web login.
        Never a signed-out visitor, so nobody else uses your AI account."""
        if not self._remote():
            return True
        v = _read_json(SESS_FILE, {}).get(hashlib.sha256((self._cookie() or "").encode()).hexdigest())
        if not isinstance(v, dict):
            return not self._public()
        return v.get("kind") == "pin" or (v.get("kind") == "web" and session_role(self._cookie()) == "edit")

    def _public(self):
        """Came from the open web through Tailscale Funnel rather than from one of your Tailscale devices."""
        if not self._remote():
            return False
        if self.lan:
            return False  # your own network: the PIN sign-in, like a Tailscale device
        if self.headers.get("Tailscale-Funnel-Request") or not self.headers.get("Tailscale-User-Login"):
            return True  # Tailscale only adds the user headers for your own devices (and strips any a visitor sends)
        try:
            ip = ipaddress.ip_address(self._client_ip())
        except ValueError:
            return True
        return not (ip in ipaddress.ip_network("100.64.0.0/10") or ip in ipaddress.ip_network("fd7a:115c:a1e0::/48"))

    def _device(self):
        """This browser's device ID (set on its first visit), used to block a device for good."""
        m = re.search(r"(?:^|;\s*)ncc_d=([\w-]{20,64})", self.headers.get("Cookie") or "")
        if m:
            return m.group(1)
        if not getattr(self, "_new_dev", None):
            self._new_dev = secrets.token_urlsafe(24)
            self._extra = getattr(self, "_extra", []) + [("Set-Cookie", f"ncc_d={self._new_dev}; Path=/; Max-Age={5 * 365 * 86400}; "
                                                                       "HttpOnly; " + self._sec() + "SameSite=Strict")]
        return self._new_dev

    def _blocked(self):
        return self._remote() and is_blocked(self._device(), self._client_ip())

    def _cookie(self):
        m = re.search(r"(?:^|;\s*)ncc_s=([\w-]+)", self.headers.get("Cookie") or "")
        return m.group(1) if m else None

    def _authed(self):
        if not self._remote():
            return True
        if self._blocked():
            return False
        if self._public() and not settings().get("web_access"):
            return False
        return session_ok(self._cookie(), self._public())

    def _send(self, code, body, ctype="application/json"):
        if not isinstance(body, (bytes, str)):
            body = json.dumps(body, default=str)
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        for k, v in getattr(self, "_extra", []):
            self.send_header(k, v)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")  # Display mode shows /wall in a frame on the dashboard; other sites can't
        self.send_header("Content-Security-Policy", ("default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:") + "; frame-ancestors 'self'")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._extra, self._new_dev = [], None
        if not self._host_ok():
            return self._send(403, {"error": "bad host"})
        path = self.path.split("?")[0]
        q = dict(x.split("=", 1) for x in self.path.split("?", 1)[1].split("&") if "=" in x) if "?" in self.path else {}
        if path in ("/icon-192.png", "/icon-512.png", "/apple-touch-icon.png"):
            return self._send(200, (STATIC / path.lstrip("/")).read_bytes(), "image/png")
        if path in ("/", "/index.html") and q.get("stay") != "1" and LAN_UP.is_set() and self._public() \
                and at_home(self._client_ip()):
            # on the home Wi-Fi with the VPN off: go straight to the laptop (PIN sign-in) instead of the public route
            self.send_response(302)
            self.send_header("Location", f"http://{CFG['LAN_BIND']}:{CFG['PORT']}/")
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        if not self._authed() and path not in ("/manifest.webmanifest", "/icon.svg"):
            if path.startswith("/api/"):
                return self._send(401, {"error": "sign in"})
            mode = ("web" if settings().get("web_access") and web_users() else "off") if self._public() else "pin"
            if self._blocked():
                mode = "blocked"
            if mode != "pin" and self._remote():  # why a visitor got the web sign-in instead of the PIN (no names or cookies)
                why = ("came through Funnel (public internet)" if self.headers.get("Tailscale-Funnel-Request")
                       else "no Tailscale user header" if not self.headers.get("Tailscale-User-Login") else "address not on Tailscale")
                ua = re.sub(r"[^\w ./();,-]", "", (self.headers.get("User-Agent") or "")[:70])
                log_once(("login", self._client_ip()), f"login page: {mode} for {self._client_ip()} ({ua or 'unknown browser'}) - {why}")
            page = (STATIC / "login.html").read_text().replace("__CSRF__", CSRF).replace("__MODE__", mode).replace("__LEAD__", {
                "pin": "Enter your PIN", "web": "Sign in with your username and password",
                "off": "Web access is turned off. It can be turned on from the laptop or a Tailscale device (Security tab).",
                "blocked": "This device is blocked from signing in."}[mode])
            return self._send(200, page, "text/html; charset=utf-8")
        if path in ("/", "/index.html"):
            page = (STATIC / "index.html").read_text().replace("__CSRF__", CSRF)
            page = fill_look(page)
            return self._send(200, page, "text/html; charset=utf-8")
        if path in ("/wall", "/tv"):
            return self._send(200, fill_look((STATIC / "wall.html").read_text()), "text/html; charset=utf-8")
        if path == "/api/live":
            return self._sse()
        if path in ("/manifest.webmanifest", "/icon.svg"):
            f = STATIC / path.lstrip("/")
            return self._send(200, f.read_bytes(), "application/manifest+json" if path.endswith("manifest") else "image/svg+xml")
        if path == "/api/pause":
            v = paused()
            return self._send(200, {"on": bool(v), "until": v.get("until"), "by": v.get("by"), "minutes": PAUSE_MIN,
                                    "may": not self._remote()})
        if path == "/api/health":
            age = time.time() - (STATE["last"].get("ts") or STATE["started"])
            return self._send(200 if age < 3 * int(CFG["INTERVAL"]) else 503, {"ok": age < 3 * int(CFG["INTERVAL"]), "age": round(age), "version": VERSION})
        if path == "/api/status":
            return self._send(200, status_body())
        if path == "/api/ai":
            return self._send(200, {"assistant": ai_assistant(), "names": AI_TOOLS, "local": not self._remote(), "can_ask": self._ai_ok(),
                                    "installed": {k: bool(ai_exe(k)) for k in AI_TOOLS}})
        if path == "/api/ai/handoff":
            if not self._manager():
                return self._send(403, {"error": "Only on this computer or one of your own Tailscale devices."})
            return self._send(200, {"text": ai_handoff(status_body())})
        if path == "/api/history":
            hrs = min(720, max(1, int(q.get("hours", "24"))))
            return self._send(200, history(hrs))
        if path == "/api/bedtimes":
            return self._send(200, {"groups": bed_groups(), "now": int(time.time()), "bedtimes": bedtimes(), "active": kv_get("bedtime_applied", []) or [],
                                    "can": isinstance(PIHOLE, PiHole) and CFG["PIHOLE_BLOCK"] == "1"})
        if path == "/api/slipped":
            if not self._manager():
                return self._send(403, {"error": "Only on the laptop or one of your Tailscale devices."})
            j = slip_join()
            return self._send(200, {"added": kv_get("slip_added", [])[::-1][:100], "last": kv_get("slip_last", {}),
                                    "join": {"asked": bool(j.get("asked")), "block": bool(j.get("block")), "share": bool(j.get("share"))}})
        if path == "/api/friends":
            if not self._manager():
                return self._send(403, {"error": "Only on the laptop or one of your Tailscale devices."})
            return self._send(200, friends_list())
        if path == "/api/announce":
            return self._send(200, {**announce_cfg(), "labels": ANNOUNCE_KINDS, "ready": bool(_ha_url())})
        if path in ("/api/gateway/speed", "/api/gateway/connections", "/api/gateway/wifi"):
            if not att_ready():
                return self._send(400, {"error": "Gateway sign-in isn't set up."})
            try:
                if path == "/api/gateway/speed":
                    return self._send(200, {"history": gw_speed_history(), "running": GWSPEED["running"], "error": GWSPEED["error"]})
                if path == "/api/gateway/connections":
                    return self._send(200, gw_connections())
                if not self._manager():
                    return self._send(403, {"error": "Only on the laptop or one of your Tailscale devices."})
                return self._send(200, gw_wifi_channels())
            except (PermissionError, RuntimeError) as e:
                return self._send(502, {"error": str(e)})
            except OSError:
                return self._send(502, {"error": "The gateway didn't answer. Try again in a minute."})
        if path == "/api/report/isp":
            try:
                pv = q.get("provider")
                if pv in PROVIDERS:
                    kv_set("isp_provider", None if pv == guess_provider() else pv)  # remembered unless it's the guess
                return self._send(200, isp_report(int(q.get("days", 30)), pv))
            except ValueError:
                return self._send(400, {"error": "bad days"})
        if path == "/api/devices":
            return self._send(200, {"devices": STATE["devices"], "meta": STATE.get("device_meta"), "blocked": BLOCKED,
                                    "can_block": isinstance(PIHOLE, PiHole) and CFG["PIHOLE_BLOCK"] == "1"})
        if path == "/api/pihole/domains":
            if not PIHOLE:
                return self._send(404, {"error": "Pi-hole not configured"})
            try:
                return self._send(200, {"domains": PIHOLE.domains(), "editable": CFG["PIHOLE_LISTS"] == "1"})
            except Exception as e:
                return self._send(502, {"error": type(e).__name__})
        if path == "/api/readme":
            return self._send(200, (BASE / "README.md").read_text(), "text/plain; charset=utf-8")
        if path == "/api/blocker/setup":
            return self._send(200, blocker_setup())
        if path == "/api/remote":
            st = remote_status()
            st["you_are_remote"] = self._remote()
            st["you_are_web"] = self._public()
            st["you_role"] = session_role(self._cookie()) if self._remote() else "edit"
            st["you_manage"] = self._manager()
            st["rdp"] = {"on": CFG["REMOTE_DESKTOP"] == "1", "kind": "windows" if WIN else CFG["RDP_KIND"], "user": CFG["RDP_USER"], "lan_ip": local_iface().get("ip")}
            if self._manager():  # account names and lock state: the laptop, or your own Tailscale devices with the PIN
                st.update({"web_users": [{"user": k, "created": v.get("created"), "role": v.get("role", "edit"),
                                          "emails": v.get("emails") or []}
                                         for k, v in sorted(web_users().items())],
                           "web_access": settings().get("web_access"), "sessions": list_sessions(),
                           "blocked": [{"label": b.get("label"), "ip": b.get("ip"), "dev": bool(b.get("dev")), "at": b.get("at")}
                                       for b in blocked_list()],
                           "web_session_h": settings()["web_session_h"], "pin_session_h": settings()["pin_session_h"],
                           "session_hours": SESSION_HOURS,
                           "web_locked": len([t for t in WEB_FAILS if time.time() - t < WEB_LOCK_S]) >= 5})
            return self._send(200, st)
        if path == "/api/usage":
            return self._send(200, usage_report())
        if path == "/api/sites":
            return self._send(200, {"sites": [{**s, **{k: v for k, v in SITE_STATE.get(s["url"], {}).items()
                                                      if k in ("ok", "ms", "code", "error", "ts")}} for s in sites()],
                                     "slow_ms": settings().get("site_slow_ms") or 0,
                                     "interval_min": settings().get("site_interval_min", 5)})
        if path == "/api/wifi":
            return self._send(200, wifi_neighbors(q.get("rescan") == "1"))
        if path == "/api/report/weekly":
            return self._send(200, {"text": weekly_report_text()})
        if path == "/api/update":
            return self._send(200, {**UPDATE, "version": VERSION, "os": "windows" if os.name == "nt" else "linux",
                                    "on": settings().get("update_check", True), "apply": APPLY, "kind": update_kind(),
                                    "button": CFG["UPDATE_BUTTON"] == "1", "may": self._manager()})
        if path == "/api/settings":
            return self._send(200, {**settings(), "live_periods": LIVE_PERIODS, "speed_every": SPEED_EVERY,
                                    "look": default_look(), "you_manage": self._manager()})
        if path == "/api/alerts":
            u = ntfy_url()
            m = re.match(r"(https?://[^/]+)/([\w-]+)$", u)
            return self._send(200, {"configured": bool(m), "server": m.group(1) if m else None,
                                    "topic": m.group(2) if m else None, "emails": [mask_email(e) for e in alert_emails()],
                                    "gmail": mask_email((smtp_conf() or {}).get("user", "")) or None, "remote": self._remote()})
        if path == "/api/outages":
            return self._send(200, outage_report(30))
        if path == "/api/speedtest":
            return self._send(200, speed_history(30))
        if path == "/api/pihole/blocked_by_device":
            try:
                return self._send(200, blocked_by_device())
            except Exception as e:
                return self._send(502, {"clients": [], "error": type(e).__name__})
        if path == "/api/pihole/queries":  # live lookups for one device (read-only, same data as the live feed)
            try:
                ip = str(ipaddress.ip_address(urllib.request.unquote(q.get("ip", "")).strip()))
            except ValueError:
                return self._send(400, {"ok": False, "error": "bad address"})
            if not PIHOLE:
                return self._send(200, {"ok": False, "error": "not linked"})
            try:
                return self._send(200, {"ok": True, "queries": hide_self_checks(PIHOLE.client_queries(ip, 100))})
            except Exception as e:
                return self._send(200, {"ok": False, "error": type(e).__name__})
        if path == "/api/makers":
            return self._send(200, maker_search(urllib.request.unquote(q.get("q", ""))))
        if path == "/api/oui":
            return self._send(200, oui_lookup(urllib.request.unquote(q.get("p", ""))))
        if path == "/api/pihole/search":
            try:
                dom, _ = norm_domain(urllib.request.unquote(q.get("d", "")))
                return self._send(200, {"domain": dom, "blocked_now": answers_blocked(dom), **PIHOLE.search(dom)})
            except ValueError as e:
                return self._send(400, {"error": str(e)})
        if path == "/api/events":
            with db() as c:
                return self._send(200, [dict(r) for r in c.execute("SELECT * FROM events ORDER BY id DESC LIMIT 100")])
        self._send(404, {"error": "not found"})

    def _sse(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        with LIVE_COND:
            LIVE["clients"] += 1
            LIVE_COND.notify_all()
            seq, kick = LIVE["seq"], LIVE["kick"]
        try:
            if LIVE["frame"]:
                self.wfile.write(f"data: {json.dumps(LIVE['frame'], default=str)}\n\n".encode())
                self.wfile.flush()
            while not STOP.is_set():
                with LIVE_COND:
                    LIVE_COND.wait_for(lambda: LIVE["seq"] != seq or LIVE["kick"] != kick or STOP.is_set(), timeout=15)
                    changed, seq, frame, kick = LIVE["seq"] != seq, LIVE["seq"], LIVE["frame"], LIVE["kick"]
                if self._remote() and not self._authed():  # signed out (or web access turned off) while watching
                    self.wfile.write(b"event: signout\ndata: {}\n\n")
                    self.wfile.flush()
                    break
                msg = f"data: {json.dumps(frame, default=str)}\n\n" if changed else ": keepalive\n\n"
                self.wfile.write(msg.encode())
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            with LIVE_COND:
                LIVE["clients"] -= 1

    def do_POST(self):
        self._extra, self._new_dev = [], None
        if not self._host_ok() or self.headers.get("X-NCC-Token") != CSRF:
            if self._remote():
                log_once(("refused", self._client_ip()), f"POST {self.path.split('?')[0]} refused from {self._client_ip()}: "
                         + ("wrong host" if not self._host_ok() else "missing/old page token") + " (once an hour per address)")
            return self._send(403, {"error": "forbidden"})
        if self.path.startswith("/api/web/login"):
            log(f"POST {self.path} from {self._client_ip()}")
        if self.path in ("/api/web/login", "/api/web/login/code", "/api/web/login/resend", "/api/remote/login",
                         "/api/web/reset", "/api/web/reset/finish") and self._blocked():
            return self._send(403, {"error": "This device is blocked from signing in."})
        if self.path == "/api/web/login":
            if not self._public():
                return self._send(403, {"error": "Use your PIN on Tailscale devices."})
            try:
                n = int(self.headers.get("Content-Length", "0"))
                b = json.loads(self.rfile.read(min(n, 4096)) or b"{}")
                ua = re.sub(r"[^\w ./();,-]", "", (self.headers.get("User-Agent") or "")[:60])
                pending, to = check_web_login(b.get("user"), b.get("password"),
                                              f"{self._client_ip() or 'unknown'} ({ua or 'unknown browser'})",
                                              {"ip": self._client_ip(), "ua": ua, "dev": self._device()})
            except PermissionError as e:
                return self._send(403, {"error": str(e)})
            except (ValueError, AttributeError):
                return self._send(400, {"error": "bad request"})
            return self._send(200, {"step": "code", "pending": pending, "to": to})
        if self.path in ("/api/web/reset", "/api/web/reset/finish"):
            if not self._public():
                return self._send(403, {"error": "Use your PIN on Tailscale devices."})
            try:
                n = int(self.headers.get("Content-Length", "0"))
                b = json.loads(self.rfile.read(min(n, 4096)) or b"{}")
                ua = re.sub(r"[^\w ./();,-]", "", (self.headers.get("User-Agent") or "")[:60])
                if self.path == "/api/web/reset":
                    return self._send(200, {"ok": True, "pending": start_reset(b.get("user"), f"{self._client_ip() or 'unknown'} ({ua or 'unknown browser'})")})
                tok = finish_reset(b.get("pending"), b.get("code"), b.get("password"),
                                   {"ip": self._client_ip(), "ua": ua, "dev": self._device()})
            except PermissionError as e:
                return self._send(403, {"error": str(e)})
            except ValueError as e:
                return self._send(400, {"error": str(e) or "bad request"})
            except AttributeError:
                return self._send(400, {"error": "bad request"})
            body = json.dumps({"ok": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Set-Cookie", f"ncc_s={tok}; Path=/; Max-Age={session_length('web')}; HttpOnly; {self._sec()}SameSite=Strict")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path in ("/api/web/login/code", "/api/web/login/resend"):
            if not self._public():
                return self._send(403, {"error": "Use your PIN on Tailscale devices."})
            try:
                n = int(self.headers.get("Content-Length", "0"))
                b = json.loads(self.rfile.read(min(n, 4096)) or b"{}")
                if self.path.endswith("resend"):
                    return self._send(200, {"ok": True, "to": resend_web_code(b.get("pending"))})
                tok = check_web_code(b.get("pending"), b.get("code"))
            except PermissionError as e:
                return self._send(403, {"error": str(e)})
            except (ValueError, AttributeError):
                return self._send(400, {"error": "bad request"})
            body = json.dumps({"ok": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Set-Cookie", f"ncc_s={tok}; Path=/; Max-Age={session_length('web')}; HttpOnly; {self._sec()}SameSite=Strict")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/api/remote/login":
            if self._public():
                return self._send(403, {"error": "Sign in with your username and password."})
            try:
                n = int(self.headers.get("Content-Length", "0"))
                ua = re.sub(r"[^\w ./();,-]", "", (self.headers.get("User-Agent") or "")[:60])
                tok = check_pin(json.loads(self.rfile.read(min(n, 4096)) or b"{}").get("pin"),
                                {"ip": self._client_ip(), "ua": ua, "tsuser": self.headers.get("Tailscale-User-Login"),
                                 "dev": self._device()})
            except PermissionError as e:
                return self._send(403, {"error": str(e)})
            except ValueError:
                return self._send(400, {"error": "bad request"})
            event("info", "remote", "Remote sign-in from " + (f"a device on the home network ({self._client_ip()})" if self.lan else
                  (self.headers.get('Tailscale-User-Login') or 'Tailscale device')) + ".", False)
            body = json.dumps({"ok": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Set-Cookie", f"ncc_s={tok}; Path=/; Max-Age={session_length('pin')}; HttpOnly; {self._sec()}SameSite=Strict")
            self.end_headers()
            self.wfile.write(body)
            return
        if not self._authed():
            return self._send(401, {"error": "sign in"})
        # view-only web accounts: looking things up is fine, changing anything is not
        if self._remote() and self.path.split("?")[0] not in ("/api/remote/logout", "/api/action", "/api/ask") \
                and session_role(self._cookie()) == "view":
            return self._send(403, {"error": "Your account is view only. Ask the laptop's owner if you need to change something."})
        try:
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(min(n, 10000)) or b"{}")
        except ValueError:
            return self._send(400, {"error": "bad json"})
        path = self.path.split("?")[0]
        try:
            if path == "/api/ask":
                question = str(body.get("question", ""))[:500]
                topic = body.get("topic")
                if topic in QUICK and not body.get("ai"):
                    return self._send(200, {"answer": rule_answer(topic), "source": "rules"})
                if body.get("ai") and ai_assistant() != "off" and self._ai_ok():
                    if self._remote():
                        now = time.time()
                        AI_REMOTE[:] = [t for t in AI_REMOTE if now - t < 3600]
                        if len(AI_REMOTE) >= AI_REMOTE_PER_HOUR:
                            return self._send(200, {"answer": f"That's {AI_REMOTE_PER_HOUR} AI questions from other devices "
                                                    "this hour, the most allowed. Try again later, or ask on the computer itself.",
                                                    "source": "rules"})
                        AI_REMOTE.append(now)
                    return self._send(200, {"answer": ask_ai(question), "source": ai_assistant()})
                why = ("AI answers are off. Pick your assistant in Tools & settings → AI assistant." if ai_assistant() == "off"
                       else "AI answers work on the computer itself and on your own signed-in devices, so nobody else can use your AI account.")
                return self._send(200, {"answer": rule_answer("next") + (f"\n\n({why})" if body.get("ai") else ""), "source": "rules"})
            if path == "/api/action":
                return self._send(200, action(str(body.get("name")), str(body.get("arg", ""))[:255]))
            if path == "/api/pause":
                if self._remote():
                    return self._send(403, {"error": "Pause and Resume work on the computer itself."})
                try:
                    set_pause(body.get("on") is True, body.get("minutes"), "the computer")
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
                return self._send(200, {"ok": True})
            if path == "/api/remote/pin":
                if self._remote():
                    return self._send(403, {"error": "The PIN can only be changed on the laptop itself."})
                set_pin(body.get("pin"))
                return self._send(200, {"ok": True})
            if path == "/api/alerts/setup":
                if self._remote():
                    return self._send(403, {"error": "Phone alerts can only be set up on the laptop itself."})
                new_ntfy_topic()
                log("ntfy: new topic created")
                return self._send(200, {"ok": True})
            if path == "/api/web/funnel":
                if not self._manager():
                    return self._send(403, {"error": "Only on the laptop or one of your Tailscale devices (not from the open web)."})
                try:
                    st = set_funnel(body.get("on") is True)
                except RuntimeError as e:
                    return self._send(500, {"error": str(e)})
                return self._send(200, {"ok": True, "funnel": st.get("funnel")})
            if path in ("/api/sessions/block", "/api/blocked/remove"):
                if not self._manager():
                    return self._send(403, {"error": "Only on the laptop or one of your Tailscale devices (not from the open web)."})
                try:
                    if path.endswith("remove"):
                        unblock(int(body.get("n", -1)))
                    else:
                        block_session(str(body.get("id") or ""), body.get("by_ip") is not False)
                except (ValueError, TypeError) as e:
                    return self._send(400, {"error": str(e)})
                return self._send(200, {"ok": True})
            if path == "/api/sites":
                try:
                    a = body.get("action")
                    if a == "add":
                        site_add(body.get("url"), body.get("name"))
                    elif a == "remove":
                        site_remove(str(body.get("url") or ""))
                    elif a == "check":
                        maybe_check_sites(force=True)
                    else:
                        raise ValueError("Unknown action.")
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
                return self._send(200, {"ok": True})
            if path == "/api/report/weekly":
                try:
                    send_weekly_report()
                except RuntimeError as e:
                    return self._send(400, {"error": str(e)})
                return self._send(200, {"ok": True})
            if path == "/api/sessions/drop":
                if not self._manager():
                    return self._send(403, {"error": "Only on the laptop or one of your Tailscale devices (not from the open web)."})
                return self._send(200, {"ok": True, "dropped": drop_session_id(str(body.get("id") or ""))})
            if path == "/api/web/unlock":
                if not self._manager():
                    return self._send(403, {"error": "Only on the laptop or one of your Tailscale devices (not from the open web)."})
                WEB_FAILS.clear()
                event("info", "web-access", "Web sign-in lock cleared from the dashboard.", False)
                return self._send(200, {"ok": True})
            if path in ("/api/web/user", "/api/web/user/remove"):
                if not self._manager():
                    return self._send(403, {"error": "Only on the laptop or one of your Tailscale devices (not from the open web)."})
                try:
                    if path.endswith("remove"):
                        remove_web_user(body.get("user"))
                    elif "password" in body:
                        set_web_user(body.get("user"), body.get("password"), body.get("role"), body.get("emails"))
                    else:
                        if "role" in body:
                            set_web_role(body.get("user"), body.get("role"))
                        if "emails" in body:
                            set_web_emails(body.get("user"), body.get("emails"))
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
                return self._send(200, {"ok": True, "users": sorted(web_users())})
            if path == "/api/update/apply":
                if not self._manager():
                    return self._send(403, {"error": "Updates can only be started on this computer or one of your Tailscale devices."})
                if CFG["UPDATE_BUTTON"] != "1":
                    return self._send(403, {"error": "The update button is off (UPDATE_BUTTON=0 in config/ncc.env)."})
                if APPLY["running"]:
                    return self._send(409, {"error": "An update is already running."})
                APPLY.update(running=True, step="Starting", error=None, done=None)
                who = "a Tailscale device" if self._remote() else "this computer"
                threading.Thread(target=apply_update, args=(who,), daemon=True).start()
                return self._send(200, {"ok": True})
            if path == "/api/update/check":
                update_check()
                return self._send(200, {**UPDATE, "version": VERSION, "os": "windows" if os.name == "nt" else "linux"})
            if path == "/api/settings":
                if "ai_assistant" in body and self._remote():
                    return self._send(403, {"error": "The AI assistant can only be chosen on the computer itself."})
                if not self._manager() and {"web_access", "web_session_h", "pin_session_h", *LOOKS} & set(body):
                    return self._send(403, {"error": "Only on the laptop or one of your Tailscale devices (not from the open web)."})
                if body.get("web_access") is True and paused():
                    return self._send(400, {"error": "The dashboard is paused. Press Resume first."})
                if body.get("web_access") is True and not web_users():
                    return self._send(400, {"error": "Add at least one username and password first."})
                try:
                    s = save_settings(body)
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
                log("settings changed:", ", ".join(f"{k}={s[k]}" for k in sorted(body) if k in s))
                return self._send(200, {"ok": True, **s})
            if path in ("/api/gmail", "/api/gmail/remove", "/api/gmail/test"):
                if self._remote():
                    return self._send(403, {"error": "Email sending can only be set up on the laptop itself."})
                if path == "/api/gmail/remove":
                    SMTP_FILE.unlink(missing_ok=True)
                    log("gmail: sending account removed")
                    return self._send(200, {"ok": True})
                if path == "/api/gmail/test":
                    c = smtp_conf()
                    if not c:
                        return self._send(400, {"error": "Gmail isn't set up yet."})
                    try:
                        to = alert_emails() or [c["user"]]
                        n = send_email(to, "NCC test email",
                                       "This is a test email from your Network Command Center. Email sending works!")
                    except Exception as e:
                        return self._send(502, {"error": f"Gmail refused it ({type(e).__name__})."})
                    return self._send(200, {"ok": n == len(to), "to": [mask_email(e) for e in to]})
                try:
                    user = set_smtp(str(body.get("user") or "")[:300], str(body.get("password") or "")[:200])
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
                except RuntimeError as e:
                    return self._send(502, {"error": str(e)})
                log("gmail: sending account set")
                return self._send(200, {"ok": True, "gmail": mask_email(user)})
            if path == "/api/alerts/email":
                if not self._manager():
                    return self._send(403, {"error": "Alert emails can only be changed on the laptop or one of your Tailscale devices."})
                cur = alert_emails()
                try:  # {add: address} | {remove: index into the list} | {email: ""} to stop all
                    if "add" in body:
                        new = set_alert_emails(cur + [str(body.get("add") or "")[:300]])
                        if len(new) == len(cur):
                            raise ValueError("Type an email address to add (or it's already on the list).")
                    elif "remove" in body:
                        i = body.get("remove")
                        if not isinstance(i, int) or not 0 <= i < len(cur):
                            raise ValueError("That email isn't on the list any more. Reload the page.")
                        new = set_alert_emails(cur[:i] + cur[i + 1:])
                    else:
                        new = set_alert_emails([] if not body.get("email") else [str(body["email"])[:300]])
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
                log(f"ntfy: alert emails changed ({len(new)})")
                return self._send(200, {"ok": True, "emails": [mask_email(e) for e in new]})
            if path == "/api/remote/logout":
                drop_session(self._cookie() or "")
                return self._send(200, {"ok": True})
            if path == "/api/alerts/test":
                if not ntfy_url():
                    return self._send(400, {"error": "Phone alerts aren't set up yet."})
                _last_notify.pop("test", None)
                sent = event("info", "test", "Test alert from your Network Command Center. Phone alerts work!", "phone")
                push, mail = sent if sent else (False, None)
                return self._send(200, {"ok": push, "email": mail})
            if path == "/api/speedtest":
                if SPEED["running"]:
                    return self._send(409, {"error": "A speed test is already running."})
                threading.Thread(target=speedtest, args=("manual",), daemon=True).start()
                return self._send(200, {"ok": True, "started": True})
            if path == "/api/system/restart":
                try:
                    return self._send(200, system_restart(body.get("what")))
                except PermissionError as e:
                    return self._send(403, {"error": str(e)})
                except (RuntimeError, OSError) as e:
                    return self._send(502, {"error": str(e) if isinstance(e, RuntimeError) else "Couldn't reach the gateway. Try again in a minute."})
            if path == "/api/devices/block":
                with PH_LOCK:
                    try:
                        return self._send(200, device_block(body))
                    except PermissionError as e:
                        return self._send(403, {"error": str(e)})
                    except urllib.error.HTTPError as e:
                        return self._send(502, {"error": f"Pi-hole refused the change (HTTP {e.code})."})
                    except RuntimeError as e:
                        return self._send(500, {"error": str(e)})
            if path == "/api/announce":
                try:
                    return self._send(200, save_announce(body))
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
            if path in ("/api/gateway/speed", "/api/gateway/wifi"):
                if not att_ready():
                    return self._send(400, {"error": "Gateway sign-in isn't set up."})
                if path == "/api/gateway/wifi" and not self._manager():
                    return self._send(403, {"error": "Only on the laptop or one of your Tailscale devices."})
                try:
                    if path == "/api/gateway/speed":
                        return self._send(200, gw_speedtest())
                    return self._send(200, gw_set_channel(str(body.get("band")), body.get("channel")))
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
                except (PermissionError, RuntimeError) as e:
                    return self._send(502, {"error": str(e)})
                except OSError:
                    return self._send(502, {"error": "The gateway didn't answer. Try again in a minute."})
            if path == "/api/bedgroups":
                try:
                    return self._send(200, save_group(body))
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
            if path == "/api/bedtimes":
                try:
                    return self._send(200, save_bedtime(body))
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
            if path == "/api/slipped":
                if not self._manager():
                    return self._send(403, {"error": "Only on the laptop or one of your Tailscale devices."})
                try:
                    if body.get("action") == "undo":
                        slip_undo(str(body.get("domain") or ""))
                        return self._send(200, {"ok": True, "msg": "Unblocked. It won't be blocked automatically again."})
                    if body.get("action") == "join":
                        j = slip_set_join(body.get("block"), body.get("share"))
                        return self._send(200, {"ok": True, "msg": "Saved." + (" Checking every 6 hours." if j["block"] else " It's off.")})
                    if body.get("action") == "scan":
                        f = slip_scan(True)
                        return self._send(200, {"ok": True, "msg": f"Checked the last day: blocked {len(f)} new slipped ad domain(s)."})
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
                return self._send(400, {"error": "Unknown action."})
            if path == "/api/friends":
                if not self._manager():
                    return self._send(403, {"error": "Only on the laptop or one of your Tailscale devices."})
                try:
                    return self._send(200, friend_action(body.get("action"), body.get("name")))
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
            if path == "/api/announce/test":
                try:
                    ha_announce("This is a test from your Network Command Center. Alexa announcements are working.")
                    return self._send(200, {"ok": True})
                except Exception as e:
                    return self._send(502, {"error": str(e) if isinstance(e, RuntimeError) else f"Home Assistant didn't take it ({type(e).__name__})."})
            if path == "/api/report/isp/auto":
                try:
                    return self._send(200, isp_auto_save(body))
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
            if path == "/api/report/isp/email":
                to = alert_emails()
                if not to:
                    return self._send(400, {"error": "No alert email is set up (Security tab → Email sending)."})
                isp_email(isp_report(int(body.get("days", 30)), body.get("provider")))
                return self._send(200, {"ok": True, "to": [mask_email(e) for e in to]})
            if path == "/api/devices/watch":
                try:
                    return self._send(200, set_watch(body.get("mac"), body.get("on"), body.get("minutes", 5)))
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
            if path == "/api/devices/delete":
                try:
                    return self._send(200, delete_device(body.get("mac")))
                except ValueError as e:
                    return self._send(400, {"error": str(e)})
            if path == "/api/devices/label":
                return self._send(200, set_device(body.get("mac"), body.get("label"), body["type"] if "type" in body else False,
                                                    body["maker"] if "maker" in body else False))
            if path in ("/api/pihole/domains", "/api/pihole/restartdns"):
                if not PIHOLE or CFG["PIHOLE_LISTS"] != "1":
                    return self._send(403, {"error": "List editing is off (PIHOLE_LISTS=0 in config/ncc.env)."})
                if path == "/api/pihole/restartdns":
                    PIHOLE.restart_dns()
                    event("info", "pihole-control", "Pi-hole DNS restarted from dashboard.", False)
                    return self._send(200, {"ok": True})
                with PH_LOCK:
                    return self._send(200, pihole_list_change(body))
            if path == "/api/pihole/blocking":
                if not PIHOLE or CFG["PIHOLE_CONTROLS"] != "1":
                    return self._send(403, {"error": "Pi-hole controls are disabled (PIHOLE_CONTROLS=0)."})
                enable = bool(body.get("enable"))
                secs = body.get("seconds")
                secs = None if enable else min(3600, max(30, int(secs or 300)))
                r = PIHOLE.set_blocking(enable, secs)
                event("info", "pihole-control", f"Pi-hole blocking {'enabled' if enable else f'disabled for {secs}s'} from dashboard.", False)
                return self._send(200, {"ok": True, "result": r})
        except ValueError as e:
            return self._send(400, {"error": str(e)})
        except Exception as e:
            return self._send(500, {"error": type(e).__name__})
        self._send(404, {"error": "not found"})


def main():
    init_db()
    threading.Thread(target=loop, daemon=True).start()
    threading.Thread(target=live_loop, daemon=True).start()
    threading.Thread(target=ha_loop, daemon=True).start()
    threading.Thread(target=bedtime_loop, daemon=True).start()
    threading.Thread(target=isp_loop, daemon=True).start()
    if CFG.get("PIHOLE_URL"):
        threading.Thread(target=slip_loop, daemon=True).start()
    srv = ThreadingHTTPServer((CFG["BIND"], int(CFG["PORT"])), H)
    srv.daemon_threads = True
    if CFG.get("LAN_BIND"):
        threading.Thread(target=lan_server, daemon=True).start()

    def on_term(*_):
        # systemd reports "stopping" only when the whole computer is shutting down or rebooting
        state = "" if WIN else run(["systemctl", "is-system-running"], 3)[1]
        if "stopping" in state:
            event("warn", "laptop-off", "The laptop is shutting down or restarting. The Wi-Fi keeps working; devices with a backup "
                  "DNS keep loading websites without ad blocking until it's back.", "phone")
        STOP.set()
        threading.Thread(target=srv.shutdown).start()
    signal.signal(signal.SIGTERM, on_term)
    log(f"NCC listening on http://{CFG['BIND']}:{CFG['PORT']}")
    srv.serve_forever()


GUEST = {"macs": set(), "at": 0}


def guest_macs():
    """MACs the gateway lists on its guest Wi-Fi (Type: Guest), cached 2 min. Last good list kept if the gateway is slow."""
    if time.time() - GUEST["at"] > 120:
        GUEST["at"] = time.time()
        try:
            with ATT_LOCK:
                page = att_page("/cgi-bin/devices.ha")
            txt = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", page)))
            GUEST["macs"] = {m.lower() for m in re.findall(
                r"Type: Guest Name: .{0,80}? MAC Address ((?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})", txt)}
        except Exception as e:
            log("guest list check:", type(e).__name__)
    return GUEST["macs"]


class LanH(H):
    lan = True

    def _lan_ok(self):
        """Only devices on the home network itself, never the guest Wi-Fi (the router isolates guests too)."""
        ip = self.client_address[0]
        try:
            a = ipaddress.ip_address(ip)
            rc, out = run(["ip", "-o", "-4", "addr", "show"], 5)
            if not any(a in ipaddress.ip_interface(x).network for x in re.findall(r"inet (\S+)", out or "")
                       if ipaddress.ip_interface(x).ip == ipaddress.ip_address(CFG["LAN_BIND"])):
                return False
        except ValueError:
            return False
        rc, own = run(["ip", "-o", "-4", "addr", "show"], 5)
        if ip in re.findall(r"inet ([\d.]+)/", own or ""):
            return True  # the laptop itself (still needs the PIN here)
        rc, out = run(["ip", "neigh", "show", ip], 5)
        m = re.search(r"lladdr ((?:[0-9a-f]{2}:){5}[0-9a-f]{2})", out or "")
        if not m:
            return False  # can't tell which device it is: refuse
        if m.group(1) in guest_macs():
            log_once(("lan-guest", ip), f"home-network dashboard refused a guest Wi-Fi device ({ip})")
            return False
        return True

    def do_GET(self):
        if not self._lan_ok():
            self._extra = []
            return self._send(403, "This dashboard isn't available on the guest Wi-Fi.", "text/plain; charset=utf-8")
        return super().do_GET()

    def do_POST(self):
        if not self._lan_ok():
            self._extra = []
            return self._send(403, {"error": "This dashboard isn't available on the guest Wi-Fi."})
        return super().do_POST()


def lan_server():
    """The dashboard on the home network (http://LAN_BIND:PORT), PIN sign-in. Waits for the address if it isn't up yet."""
    while not STOP.is_set():
        try:
            s = ThreadingHTTPServer((CFG["LAN_BIND"], int(CFG["PORT"])), LanH)
        except OSError as e:
            log_once(("lan-bind",), f"home-network address {CFG['LAN_BIND']} not available yet ({type(e).__name__}); retrying")
            time.sleep(30)
            continue
        s.daemon_threads = True
        LAN_UP.set()
        log(f"NCC also listening on the home network at http://{CFG['LAN_BIND']}:{CFG['PORT']} (PIN sign-in)")
        s.serve_forever()


if __name__ == "__main__":
    main()
