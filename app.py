# -*- coding: utf-8 -*-
"""
🔐 পাসওয়ার্ড বুক v3 (Password Book) — Streamlit অ্যাপ
- AES-256-GCM এনক্রিপ্টেড ভল্ট (scrypt কী)
- নতুন গ্লাস-মর্ফিজম লুক, ৫টি থিম, প্রচুর অ্যানিমেশন, ক্লিক-প্রেস ইফেক্ট
- আধুনিক ড্যাশবোর্ড (ডোনাট, স্পার্কলাইন, টাইমলাইন, সিকিউরিটি স্কোর)
- পাসওয়ার্ড (সীমাহীন ইতিহাস), 2FA অথেনটিকেটর, কার্ড/আইডি/ওয়াইফাই আইটেম, সিকিউর নোট, ফাইল ভল্ট
- সিকিউরিটি সেন্টার + ডেটা ব্রিচ স্ক্যান (HIBP), রিমাইন্ডার, ট্রাভেল মোড
- নিরাপদ শেয়ার / ইমার্জেন্সি কিট, টুলস, লগইন মনিটরিং, ব্যাকআপ/রিস্টোর, CSV ইমপোর্ট/এক্সপোর্ট
"""

import base64
import calendar
import csv
import hashlib
import hmac
import html
import io
import json
import math
import os
import re
import secrets
import string
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import streamlit as st
import streamlit.components.v1 as components
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ================================================================ কনফিগ
st.set_page_config(page_title="পাসওয়ার্ড বুক", page_icon="🔐", layout="wide")

VAULT_FILE = Path(__file__).parent / "vault.dat"
ATTEMPTS_FILE = Path(__file__).parent / "attempts.json"
TZ = timezone(timedelta(hours=6))  # বাংলাদেশ সময়
AAD = b"passbook-v1"

DEFAULT_CATEGORIES = {
    "Social Media": "📱",
    "Banking": "🏦",
    "Email": "✉️",
    "Shopping": "🛒",
    "Gaming": "🎮",
    "Personal": "👤",
}
DEFAULT_SETTINGS = {
    "autolock_min": 10,
    "clipboard_sec": 20,
    "screen_protect": True,
    "theme": "🌌 অরোরা",
    "animations": True,
    "sound": False,
    "old_days": 90,
    "last_backup": None,
    "travel_mode": False,
    "travel_cats": ["Banking"],
    "gs_url": "",
    "gs_token": "",
    "gs_auto": True,
    "gs_overview": False,
    "gs_plain": False,
}

THEMES = {
    "🌌 অরোরা": dict(bg="#F4F6FF", c1="#7C5CFF", c2="#22D3EE", c3="#F472B6", card="rgba(255,255,255,.74)",
                     border="rgba(124,92,255,.20)", a1="#6D5DFB", a2="#8B5CF6", a3="#22B8F0", text="#1B1F3B",
                     muted="#6B7099", side1="#141235", side2="#2A1B5E", sidetext="#E8E9FF", btntext="#FFFFFF",
                     inputbg="rgba(255,255,255,.92)", shadow="rgba(90,70,200,.16)", glow="rgba(124,92,255,.38)"),
    "🌙 মিডনাইট": dict(bg="#0B0D1A", c1="#5B6CFF", c2="#00D1B2", c3="#B455FF", card="rgba(28,32,56,.74)",
                       border="rgba(140,150,255,.22)", a1="#5B6CFF", a2="#9B5CFF", a3="#00C2D1", text="#EEF0FF",
                       muted="#9AA3CF", side1="#07080F", side2="#14173A", sidetext="#E8E9FF", btntext="#FFFFFF",
                       inputbg="rgba(20,23,45,.92)", shadow="rgba(0,0,0,.5)", glow="rgba(110,120,255,.38)"),
    "🌅 সানরাইজ": dict(bg="#FFF6F0", c1="#FF8A5B", c2="#FFC857", c3="#FF5E8A", card="rgba(255,255,255,.76)",
                       border="rgba(255,120,80,.24)", a1="#FF7A45", a2="#FF5E8A", a3="#FFB347", text="#3B1F1A",
                       muted="#8F6A60", side1="#3A1220", side2="#7A2A3A", sidetext="#FFEDE6", btntext="#FFFFFF",
                       inputbg="rgba(255,255,255,.93)", shadow="rgba(220,90,60,.18)", glow="rgba(255,110,80,.38)"),
    "🌿 এমারেল্ড": dict(bg="#F0FBF8", c1="#14B8A6", c2="#34D399", c3="#38BDF8", card="rgba(255,255,255,.76)",
                        border="rgba(20,184,166,.24)", a1="#10B981", a2="#14B8A6", a3="#06B6D4", text="#0B3B35",
                        muted="#4F8A80", side1="#052E2B", side2="#0B5D52", sidetext="#E6FFF9", btntext="#FFFFFF",
                        inputbg="rgba(255,255,255,.93)", shadow="rgba(10,150,130,.18)", glow="rgba(20,184,166,.38)"),
    "✨ গোল্ড লাক্স": dict(bg="#FFFAEB", c1="#F5B700", c2="#FF9F1C", c3="#FFD66B", card="rgba(255,255,255,.78)",
                          border="rgba(230,170,0,.32)", a1="#F5B700", a2="#FF9F1C", a3="#FFD23F", text="#3F2E00",
                          muted="#8A6F25", side1="#2A1F05", side2="#5A4308", sidetext="#FFF3CC", btntext="#3F2E00",
                          inputbg="rgba(255,253,245,.96)", shadow="rgba(200,150,0,.20)", glow="rgba(245,183,0,.40)"),
}
DEFAULT_THEME = "🌌 অরোরা"

PAGES = ["🏠 ড্যাশবোর্ড", "🔑 পাসওয়ার্ড", "➕ নতুন যোগ", "🔢 2FA অথেনটিকেটর", "💳 কার্ড ও আইডি",
         "📝 সিকিউর নোট", "📎 ফাইল ভল্ট", "🛡 সিকিউরিটি সেন্টার", "🕘 পাসওয়ার্ড ইতিহাস", "📅 রিমাইন্ডার",
         "🎲 জেনারেটর", "🧰 টুলস", "🔗 নিরাপদ শেয়ার", "📜 অ্যাক্টিভিটি", "🗑 ট্র্যাশ", "⚙️ সেটিংস", "❓ সাহায্য"]

WORDS = ("apple river cloud tiger maple stone ocean pencil rocket garden silver forest candle bridge lemon "
         "thunder winter summer planet butter window violin yellow purple orange cherry sunset mountain "
         "eagle falcon pepper velvet marble canyon harbor island jungle meadow pebble ribbon saddle tunnel "
         "walnut zebra anchor basket cactus dolphin ember feather glacier hammer iceberg jigsaw kettle "
         "lantern magnet nectar orchid parrot quartz radish spider turtle umbrella voyage whistle yonder").split()
ADJECTIVES = "swift brave calm clever bright silent lucky mighty gentle cosmic rapid wild noble sunny frosty shiny".split()
NOUNS = "falcon tiger comet river pixel ninja panda rocket shadow wizard dragon phoenix otter raven lynx orbit".split()

COMMON_PASSWORDS = {"123456", "password", "12345678", "qwerty", "abc123", "111111", "123456789", "iloveyou",
                    "admin", "welcome", "password1", "123123", "letmein", "monkey", "dragon", "000000",
                    "qwerty123", "1q2w3e4r", "passw0rd", "sunshine", "12345", "1234567890", "football"}

CUSTOM_TYPE = "📋 কাস্টম"
ITEM_TYPES = {
    "💳 কার্ড": [("কার্ডধারীর নাম", "text"), ("কার্ড নম্বর", "secret"), ("মেয়াদ (MM/YY)", "text"),
                 ("CVV", "secret"), ("কার্ড PIN", "secret"), ("ব্যাংক", "text")],
    "🪪 আইডি/ডকুমেন্ট": [("নাম", "text"), ("ডকুমেন্টের ধরন", "text"), ("নম্বর", "secret"),
                         ("ইস্যুর তারিখ", "text"), ("মেয়াদ", "text"), ("ইস্যুকারী", "text")],
    "📶 ওয়াইফাই": [("নেটওয়ার্ক নাম (SSID)", "text"), ("পাসওয়ার্ড", "secret"), ("নিরাপত্তা ধরন", "text")],
    "🏦 ব্যাংক অ্যাকাউন্ট": [("ব্যাংক", "text"), ("অ্যাকাউন্ট নাম", "text"), ("অ্যাকাউন্ট নম্বর", "secret"),
                             ("শাখা/রাউটিং", "text"), ("অনলাইন ব্যাংকিং পিন", "secret")],
    "🔑 সফটওয়্যার লাইসেন্স": [("সফটওয়্যার", "text"), ("লাইসেন্স কী", "secret"), ("ইমেইল", "text"), ("মেয়াদ", "text")],
    "🧾 রিকভারি কোড": [("সার্ভিস", "text"), ("কোডসমূহ (প্রতি লাইনে একটি)", "secretarea")],
    "🔢 শুধু 2FA": [("সার্ভিস/ইস্যুকারী", "text"), ("অ্যাকাউন্ট", "text"), ("সিক্রেট কী", "secret")],
    CUSTOM_TYPE: [],
}

S = st.session_state
for _k, _v in {
    "unlocked": False, "key": None, "salt": None, "db": None, "revealed": set(),
    "edit_id": None, "fails": 0, "last_active": time.time(), "nav": PAGES[0],
}.items():
    S.setdefault(_k, _v)


# ================================================================ ক্রিপ্টো
def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode())


def derive_key(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**15, r=8, p=1, dklen=32, maxmem=2**27)


def encrypt_db(db: dict, key: bytes, salt: bytes) -> str:
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, json.dumps(db, ensure_ascii=False).encode("utf-8"), AAD)
    return json.dumps({"v": 1, "kdf": "scrypt", "salt": b64e(salt), "nonce": b64e(nonce), "data": b64e(ct),
                       "ts": datetime.now(timezone.utc).isoformat(timespec="microseconds")})


def decrypt_db(text: str, password: str):
    """সফল হলে (db, key, salt), ভুল হলে None"""
    try:
        obj = json.loads(text)
        salt = b64d(obj["salt"])
        key = derive_key(password, salt)
        pt = AESGCM(key).decrypt(b64d(obj["nonce"]), b64d(obj["data"]), AAD)
        return json.loads(pt.decode("utf-8")), key, salt
    except (InvalidTag, ValueError, KeyError, TypeError):
        return None


def persist():
    text = encrypt_db(S.db, S.key, S.salt)
    tmp = VAULT_FILE.with_suffix(".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(VAULT_FILE)
    S.db_ts = blob_ts(text)
    try:
        queue_sync()
    except Exception:  # noqa: BLE001
        pass


def new_db() -> dict:
    return {"entries": [], "categories": dict(DEFAULT_CATEGORIES), "log": [], "notes": [], "items": [], "files": [], "reminders": [], "logins": [],
            "settings": dict(DEFAULT_SETTINGS)}


def migrate(db: dict) -> dict:
    for k, v in new_db().items():
        db.setdefault(k, v)
    for k, v in DEFAULT_SETTINGS.items():
        db["settings"].setdefault(k, v)
    if db["settings"]["theme"] not in THEMES:
        db["settings"]["theme"] = DEFAULT_THEME
    return db



# ================================================================ হেল্পার
def now() -> str:
    return datetime.now(TZ).isoformat(timespec="seconds")


def fmt(iso):
    if not iso:
        return "—"
    try:
        return datetime.fromisoformat(iso).astimezone(TZ).strftime("%d %b %Y, %I:%M %p")
    except ValueError:
        return "—"


def days_since(iso) -> int:
    try:
        return (datetime.now(TZ) - datetime.fromisoformat(iso).astimezone(TZ)).days
    except (ValueError, TypeError):
        return 0


def esc(x) -> str:
    return html.escape(str(x or ""))


def add_log(action: str, title: str):
    S.db["log"].append({"time": now(), "action": action, "title": title})
    S.db["log"] = S.db["log"][-500:]


def get_entry(eid):
    return next((e for e in S.db["entries"] if e["id"] == eid), None)


def cat_icon(name: str) -> str:
    return S.db["categories"].get(name, "🔑")


def strength(pw: str):
    if not pw:
        return 0, "—"
    score = min(len(pw), 16) * 4
    classes = sum([any(c.islower() for c in pw), any(c.isupper() for c in pw),
                   any(c.isdigit() for c in pw), any(c in string.punctuation for c in pw)])
    score = min(score + classes * 9, 100)
    if score < 40:
        return score, "দুর্বল 🔴"
    if score < 65:
        return score, "মোটামুটি 🟠"
    if score < 85:
        return score, "ভালো 🟡"
    return score, "খুব শক্তিশালী 🟢"


def entropy_bits(pw: str) -> int:
    pool = 0
    pool += 26 if any(c.islower() for c in pw) else 0
    pool += 26 if any(c.isupper() for c in pw) else 0
    pool += 10 if any(c.isdigit() for c in pw) else 0
    pool += 32 if any(not c.isalnum() for c in pw) else 0
    return int(len(pw) * math.log2(pool)) if pool else 0


def generate_password(length, lower, upper, digits, symbols, no_ambiguous):
    sets = []
    if lower:
        sets.append(string.ascii_lowercase)
    if upper:
        sets.append(string.ascii_uppercase)
    if digits:
        sets.append(string.digits)
    if symbols:
        sets.append("!@#$%^&*()-_=+[]{};:,.?")
    if not sets:
        sets = [string.ascii_letters + string.digits]
    if no_ambiguous:
        sets = ["".join(c for c in s if c not in "O0oIl1|") for s in sets]
    pool = "".join(sets)
    chars = [secrets.choice(s) for s in sets]
    chars += [secrets.choice(pool) for _ in range(max(length - len(chars), 0))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars[:length])


def generate_passphrase(n, sep, cap, add_num):
    words = [secrets.choice(WORDS) for _ in range(n)]
    if cap:
        words = [w.capitalize() for w in words]
    out = sep.join(words)
    return out + (sep + str(secrets.randbelow(900) + 100) if add_num else "")


def lock():
    for k in ("key", "salt", "db"):
        S[k] = None
    S.unlocked = False
    S.revealed = set()
    S.edit_id = None


def go(page):
    S.nav = page


def theme() -> dict:
    name = S.db["settings"]["theme"] if S.db else DEFAULT_THEME
    return THEMES.get(name, THEMES[DEFAULT_THEME])


def tokens(text: str) -> str:
    for k, v in theme().items():
        text = text.replace(f"__{k.upper()}__", v)
    return text


def pw_flags(e, reuse):
    flags = []
    if strength(e["password"])[0] < 40:
        flags.append("weak")
    if reuse.get(e["password"], 0) > 1:
        flags.append("reused")
    if days_since(e.get("pw_changed") or e["created"]) > S.db["settings"]["old_days"]:
        flags.append("old")
    return flags


def health(entries, reuse):
    n = len(entries)
    if not n:
        return 100, [], [], []
    weak = [e for e in entries if "weak" in pw_flags(e, reuse)]
    reused = [e for e in entries if "reused" in pw_flags(e, reuse)]
    old = [e for e in entries if "old" in pw_flags(e, reuse)]
    score = 100 - 50 * len(weak) / n - 30 * len(reused) / n - 20 * len(old) / n
    return max(0, min(100, int(score))), weak, reused, old



# ================================================================ স্টাইল
CSS_TEMPLATE = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Hind+Siliguri:wght@400;500;600;700&family=Inter:wght@400;500;600;700;800&display=swap');
:root{--bg:__BG__;--c1:__C1__;--c2:__C2__;--c3:__C3__;--card:__CARD__;--border:__BORDER__;
 --a1:__A1__;--a2:__A2__;--a3:__A3__;--text:__TEXT__;--muted:__MUTED__;--glow:__GLOW__;--shadow:__SHADOW__;
 --grad:linear-gradient(120deg,__A1__,__A2__,__A3__);}
@property --num{syntax:"<integer>";initial-value:0;inherits:false}

/* ---------- পটভূমি: চলমান আভা + ভাসমান কণা ---------- */
.stApp{background:var(--bg);color:var(--text);font-family:'Inter','Hind Siliguri',system-ui,sans-serif}
.stApp::before,.stApp::after{content:"";position:fixed;z-index:0;pointer-events:none;border-radius:50%;filter:blur(95px);opacity:.42}
.stApp::before{width:640px;height:640px;left:-150px;top:-130px;background:radial-gradient(circle,var(--c1),transparent 70%);
 animation:blob1 20s ease-in-out infinite alternate}
.stApp::after{width:720px;height:720px;right:-200px;bottom:-220px;background:radial-gradient(circle,var(--c2),transparent 70%);
 animation:blob2 25s ease-in-out infinite alternate}
.pb-bgfx{position:fixed;inset:0;z-index:0;pointer-events:none;overflow:hidden}
.pb-bgfx::before{content:"";position:absolute;width:520px;height:520px;left:42%;top:30%;border-radius:50%;filter:blur(100px);
 opacity:.22;background:radial-gradient(circle,var(--c3),transparent 70%);animation:blob3 28s ease-in-out infinite alternate}
.pb-bgfx span{position:absolute;bottom:-20px;border-radius:50%;background:var(--a2);opacity:0;animation:rise 14s linear infinite}
__PARTICLES__
.block-container{position:relative;z-index:1;padding-top:2rem;max-width:1400px}
header[data-testid="stHeader"]{background:transparent}
@keyframes blob1{0%{transform:translate(0,0) scale(1)}100%{transform:translate(160px,120px) scale(1.25)}}
@keyframes blob2{0%{transform:translate(0,0) scale(1)}100%{transform:translate(-180px,-100px) scale(1.2)}}
@keyframes blob3{0%{transform:translate(0,0) scale(1)}100%{transform:translate(-220px,140px) scale(1.4)}}
@keyframes rise{0%{transform:translateY(0) scale(.6);opacity:0}12%{opacity:.5}100%{transform:translateY(-112vh) scale(1.5);opacity:0}}

/* ---------- সাধারণ কিফ্রেম ---------- */
@keyframes fadeUp{from{opacity:0;transform:translateY(22px) scale(.97)}to{opacity:1;transform:none}}
@keyframes floaty{0%,100%{transform:translateY(0)}50%{transform:translateY(-10px)}}
@keyframes pulseRing{0%{box-shadow:0 0 0 0 var(--glow)}100%{box-shadow:0 0 0 30px rgba(0,0,0,0)}}
@keyframes pulseDot{0%{box-shadow:0 0 0 0 rgba(74,222,128,.7)}100%{box-shadow:0 0 0 12px rgba(74,222,128,0)}}
@keyframes shine{to{background-position:200% center}}
@keyframes gradmove{0%{background-position:0% 50%}50%{background-position:100% 50%}100%{background-position:0% 50%}}
@keyframes pop{0%{transform:scale(1)}30%{transform:translateY(5px) scale(.9)}65%{transform:scale(1.08)}100%{transform:scale(1)}}
@keyframes ripple{to{transform:scale(1);opacity:0}}
@keyframes ringin{from{stroke-dashoffset:var(--c)}}
@keyframes wiggle{0%,100%{transform:rotate(0)}25%{transform:rotate(-9deg)}75%{transform:rotate(9deg)}}
@keyframes grow{from{width:0}}
@keyframes draw{from{stroke-dashoffset:1}}
@keyframes segin{from{stroke-dasharray:0 999}}
@keyframes popIn{from{transform:scale(0);opacity:0}}
@keyframes slideIn{from{opacity:0;transform:translateX(-18px)}to{opacity:1;transform:none}}
@keyframes spinSlow{to{transform:rotate(360deg)}}

/* ---------- সাইডবার ---------- */
section[data-testid="stSidebar"]{background:linear-gradient(190deg,__SIDE1__,__SIDE2__);border-right:1px solid rgba(255,255,255,.08);z-index:3}
section[data-testid="stSidebar"] p,section[data-testid="stSidebar"] label,section[data-testid="stSidebar"] small,
section[data-testid="stSidebar"] [data-testid="stCaptionContainer"]{color:__SIDETEXT__ !important}
section[data-testid="stSidebar"] hr{border-color:rgba(255,255,255,.14)}
section[data-testid="stSidebar"] div[role="radiogroup"]{gap:3px}
section[data-testid="stSidebar"] div[role="radiogroup"]>label{padding:10px 14px;border-radius:14px;border:1px solid transparent;
 transition:all .25s cubic-bezier(.2,.8,.2,1);cursor:pointer;width:100%;animation:slideIn .5s both;position:relative;overflow:hidden}
section[data-testid="stSidebar"] div[role="radiogroup"]>label>div:first-child{display:none}
section[data-testid="stSidebar"] div[role="radiogroup"]>label:hover{background:rgba(255,255,255,.10);transform:translateX(7px)}
section[data-testid="stSidebar"] div[role="radiogroup"]>label:active{transform:scale(.95)}
section[data-testid="stSidebar"] div[role="radiogroup"]>label:has(input:checked){background:var(--grad);background-size:220% 220%;
 animation:gradmove 6s ease infinite;box-shadow:0 8px 24px var(--glow);transform:translateX(8px);font-weight:700}
section[data-testid="stSidebar"] div[role="radiogroup"]>label:has(input:checked) p{color:#fff !important}
__NAVDELAY__

/* ---------- গ্লাস কার্ড ---------- */
div[data-testid="stVerticalBlockBorderWrapper"],.pb-card{background:var(--card);backdrop-filter:blur(16px) saturate(170%);
 -webkit-backdrop-filter:blur(16px) saturate(170%);border:1px solid var(--border) !important;border-radius:22px !important;
 box-shadow:0 10px 30px var(--shadow);animation:fadeUp .6s cubic-bezier(.2,.8,.2,1) both;
 transition:transform .3s cubic-bezier(.2,.8,.2,1),box-shadow .3s,border-color .3s;position:relative;overflow:hidden}
.pb-card{padding:18px 20px}
div[data-testid="stVerticalBlockBorderWrapper"]:hover,.pb-card:hover{transform:translateY(-5px);
 box-shadow:0 22px 46px var(--glow);border-color:var(--a2) !important}
[data-testid="stColumn"]:nth-child(2) div[data-testid="stVerticalBlockBorderWrapper"],
[data-testid="column"]:nth-child(2) div[data-testid="stVerticalBlockBorderWrapper"]{animation-delay:.08s}
[data-testid="stColumn"]:nth-child(3) div[data-testid="stVerticalBlockBorderWrapper"],
[data-testid="column"]:nth-child(3) div[data-testid="stVerticalBlockBorderWrapper"]{animation-delay:.16s}
[data-testid="stColumn"]:nth-child(4) div[data-testid="stVerticalBlockBorderWrapper"],
[data-testid="column"]:nth-child(4) div[data-testid="stVerticalBlockBorderWrapper"]{animation-delay:.24s}
.stApp h1,.stApp h2,.stApp h3,.stApp h4,.stApp p,.stApp label,.stApp li,
.stApp [data-testid="stCaptionContainer"],.stApp [data-testid="stWidgetLabel"] p{color:var(--text)}

/* ---------- বাটন: ভেতরে ঠুকে যাওয়া ইফেক্ট ---------- */
.stButton>button,.stDownloadButton>button,div[data-testid="stFormSubmitButton"]>button,.stLinkButton>a{
 width:100%;border:0 !important;border-radius:14px;background:var(--grad);background-size:220% 220%;
 color:__BTNTEXT__ !important;font-weight:700;position:relative;overflow:hidden;letter-spacing:.2px;
 transition:transform .2s cubic-bezier(.34,1.56,.64,1),box-shadow .25s,background-position .6s;
 box-shadow:0 5px 0 rgba(0,0,0,.18),0 12px 22px var(--glow)}
.stButton>button p,.stDownloadButton>button p,div[data-testid="stFormSubmitButton"]>button p,.stLinkButton>a p{
 color:__BTNTEXT__ !important;margin:0}
.stButton>button:hover,.stDownloadButton>button:hover,div[data-testid="stFormSubmitButton"]>button:hover,.stLinkButton>a:hover{
 background-position:100% 50%;transform:translateY(-3px);box-shadow:0 8px 0 rgba(0,0,0,.14),0 20px 32px var(--glow)}
.stButton>button:active,.stDownloadButton>button:active,div[data-testid="stFormSubmitButton"]>button:active,.stLinkButton>a:active{
 transform:translateY(5px) scale(.93);box-shadow:inset 0 6px 14px rgba(0,0,0,.35),0 0 0 rgba(0,0,0,0);transition:transform .04s}
.pb-pop{animation:pop .45s ease}
.pb-ripple{position:absolute;border-radius:50%;background:rgba(255,255,255,.7);transform:scale(0);
 animation:ripple .65s ease-out;pointer-events:none}

/* ---------- ইনপুট, ট্যাব, এক্সপান্ডার, পিল ---------- */
.stTextInput input,.stTextArea textarea,.stNumberInput input,.stDateInput input,[data-baseweb="select"]>div,[data-baseweb="input"]{
 background:__INPUTBG__ !important;color:var(--text) !important;border-radius:13px !important;transition:box-shadow .25s}
.stTextInput input:focus,.stTextArea textarea:focus{box-shadow:0 0 0 4px var(--glow) !important;border-color:var(--a2) !important}
div[data-baseweb="popover"] ul{background:var(--card) !important}
div[data-baseweb="popover"] li{color:var(--text) !important}
button[data-baseweb="tab"]{border-radius:12px 12px 0 0;transition:background .2s,transform .15s}
button[data-baseweb="tab"]:hover{background:var(--glow)}
button[data-baseweb="tab"]:active{transform:scale(.94)}
[data-baseweb="tab-highlight"]{background:var(--grad) !important;height:3px !important;border-radius:3px}
[data-testid="stExpander"]{border:1px solid var(--border) !important;border-radius:18px !important;background:var(--card);
 backdrop-filter:blur(14px);transition:box-shadow .25s,transform .25s}
[data-testid="stExpander"]:hover{box-shadow:0 10px 26px var(--shadow)}
button[kind="pills"],button[kind="pillsActive"],button[kind="segmented_control"],button[kind="segmented_controlActive"]{
 border-radius:999px !important;transition:transform .15s cubic-bezier(.34,1.56,.64,1)}
button[kind="pills"]:hover,button[kind="segmented_control"]:hover{transform:translateY(-2px)}
button[kind="pills"]:active,button[kind="segmented_control"]:active{transform:scale(.9)}

/* ---------- কাস্টম এলিমেন্ট ---------- */
.pb-lockwrap{text-align:center;padding:10px 0 4px}
.pb-lock{display:inline-block;font-size:3.6rem;width:112px;height:112px;line-height:112px;border-radius:50%;
 background:var(--grad);background-size:220% 220%;animation:floaty 3.2s ease-in-out infinite,pulseRing 2.2s infinite,gradmove 6s ease infinite;
 box-shadow:0 14px 36px var(--glow)}
.pb-hero{font-size:2.5rem;font-weight:800;margin-top:10px;display:inline-block;
 background:linear-gradient(90deg,var(--a1),var(--a3),var(--a2),var(--a1));background-size:250% auto;
 -webkit-background-clip:text;background-clip:text;color:transparent !important;animation:shine 5s linear infinite}
.pb-sub{color:var(--muted);margin-bottom:8px}
.pb-greet,.pb-ptitle{font-size:2rem;font-weight:800;animation:fadeUp .6s both;
 background:linear-gradient(90deg,var(--text),var(--a2));-webkit-background-clip:text;background-clip:text;color:transparent !important}
.pb-logo{font-size:1.45rem;font-weight:800;display:flex;align-items:center;gap:10px;color:#fff}
.pb-logo span{display:inline-block;animation:wiggle 3s ease-in-out infinite}
.pb-logo b{background:linear-gradient(90deg,#fff,var(--c2));-webkit-background-clip:text;background-clip:text;color:transparent}
.pb-title{font-size:1.12rem;font-weight:800;margin-top:4px}
.pb-bar{height:6px;margin:-16px -16px 10px -16px;background-size:200% 100%;animation:gradmove 6s ease infinite}
.pb-chip{display:inline-block;padding:3px 12px;border-radius:999px;background:var(--glow);color:var(--text);
 font-size:.76rem;border:1px solid var(--border);margin:2px 4px 2px 0;transition:transform .2s cubic-bezier(.34,1.56,.64,1)}
.pb-chip:hover{transform:scale(1.1) rotate(-1deg)}
.pb-chip.bad{background:rgba(255,80,80,.18);border-color:rgba(255,80,80,.5)}
.pb-chip.warn{background:rgba(255,160,0,.2);border-color:rgba(255,160,0,.55)}
.pb-chip.ok{background:rgba(60,190,110,.2);border-color:rgba(60,190,110,.5)}
.pb-muted{color:var(--muted);font-size:.8rem}
.pb-count{animation-duration:1.5s;animation-fill-mode:both;animation-timing-function:ease-out;counter-reset:num var(--num)}
.pb-count::after{content:counter(num)}
.pb-ring{animation:ringin 1.7s ease-out}
.pb-sec{font-weight:800;font-size:1.05rem;margin:0 0 12px;display:flex;align-items:center;gap:8px}
.pb-sec::after{content:"";flex:1;height:2px;background:linear-gradient(90deg,var(--border),transparent)}

/* ---------- ড্যাশবোর্ড ---------- */
.pb-banner{position:relative;overflow:hidden;border-radius:28px;padding:30px 36px;margin-bottom:18px;
 background:linear-gradient(120deg,__A1__,__A2__,__A3__,__A1__);background-size:300% 300%;
 animation:gradmove 10s ease infinite,fadeUp .7s both;box-shadow:0 22px 54px var(--glow)}
.pb-banner div{color:#fff !important}
.pb-orb{position:absolute;border-radius:50%;background:rgba(255,255,255,.16);animation:floaty 7s ease-in-out infinite}
.pb-orb.o1{width:230px;height:230px;right:-50px;top:-80px}
.pb-orb.o2{width:120px;height:120px;right:190px;bottom:-50px;animation-delay:-2s}
.pb-orb.o3{width:70px;height:70px;left:46%;top:16px;animation-delay:-4s}
.pb-orb.o4{width:46px;height:46px;left:30%;bottom:10px;animation-delay:-5s}
.pb-banner-in{position:relative;display:flex;justify-content:space-between;align-items:center;gap:18px}
.pb-kicker{opacity:.85;font-size:.9rem;letter-spacing:.6px}
.pb-bigtitle{font-size:2.2rem;font-weight:800;line-height:1.2;margin:4px 0}
.pb-bsub{opacity:.94;margin-bottom:14px}
.pb-pill{display:inline-flex;align-items:center;gap:8px;background:rgba(255,255,255,.2);border:1px solid rgba(255,255,255,.4);
 padding:6px 15px;border-radius:999px;font-size:.85rem;backdrop-filter:blur(6px);margin-right:8px}
.pb-dot{width:9px;height:9px;border-radius:50%;background:#4ADE80;animation:pulseDot 1.8s infinite}
.pb-shield{font-size:4.8rem;animation:floaty 4s ease-in-out infinite;filter:drop-shadow(0 14px 20px rgba(0,0,0,.35))}
.pb-kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:16px;margin-bottom:18px}
.pb-kpi{display:flex;gap:14px;align-items:center;padding:18px;border-radius:22px;background:var(--card);
 backdrop-filter:blur(16px);border:1px solid var(--border);box-shadow:0 10px 26px var(--shadow);animation:fadeUp .6s both;
 transition:transform .3s cubic-bezier(.34,1.56,.64,1),box-shadow .3s}
.pb-kpi:hover{transform:translateY(-6px) scale(1.03);box-shadow:0 22px 40px var(--glow)}
.pb-kic{width:52px;height:52px;border-radius:17px;display:grid;place-items:center;font-size:1.5rem;background:var(--k);
 box-shadow:0 10px 20px var(--kg);animation:floaty 4s ease-in-out infinite}
.pb-kpi b{font-size:1.85rem;display:block;line-height:1.05;color:var(--text)}
.pb-kpi small{color:var(--muted)}
.pb-hbar{height:11px;border-radius:9px;background:var(--border);overflow:hidden}
.pb-hbar i{display:block;height:100%;border-radius:9px;background:var(--c);width:var(--w);animation:grow 1.3s cubic-bezier(.2,.8,.2,1) both}
.pb-brow{margin-bottom:12px}
.pb-brow>div:first-child{display:flex;justify-content:space-between;font-size:.85rem;margin-bottom:4px;color:var(--text)}
.pb-seg{animation:segin 1.5s ease-out both}
.pb-line{stroke-dasharray:1;animation:draw 2.2s ease-out both}
.pb-area{animation:fadeUp 1.6s both}
.pb-dotp{animation:popIn .5s both;transform-box:fill-box;transform-origin:center}
.pb-tl{position:relative;padding-left:24px}
.pb-tl::before{content:"";position:absolute;left:6px;top:4px;bottom:4px;width:2px;background:var(--border)}
.pb-ti{position:relative;margin-bottom:13px;animation:slideIn .55s both;color:var(--text);font-size:.9rem}
.pb-ti::before{content:"";position:absolute;left:-24px;top:4px;width:12px;height:12px;border-radius:50%;background:var(--c);
 box-shadow:0 0 0 4px var(--glow)}
.pb-legend{display:flex;align-items:center;gap:8px;font-size:.85rem;margin:5px 0;color:var(--text)}
.pb-legend i{width:11px;height:11px;border-radius:4px;background:var(--c);display:inline-block}
.pb-tip{border-radius:18px;padding:16px 18px;background:linear-gradient(135deg,var(--glow),transparent);
 border:1px dashed var(--a2);animation:fadeUp .8s both;color:var(--text)}

/* ---------- মোবাইল ও টাচ ডিভাইস ---------- */
.st-key-mnav,.st-key-mmenu{display:none !important}
[class*="st-key-btnrow"] [data-testid="stHorizontalBlock"]{gap:.4rem}
.stCode pre,.stCode code{white-space:pre-wrap !important;word-break:break-all}
@media (hover:none){
 div[data-testid="stVerticalBlockBorderWrapper"]:hover,.pb-card:hover,.pb-kpi:hover,.pb-chip:hover,.pb-stat:hover{transform:none;box-shadow:0 10px 30px var(--shadow)}
 .stButton>button:hover,.stDownloadButton>button:hover,div[data-testid="stFormSubmitButton"]>button:hover,.stLinkButton>a:hover{transform:none}
}
@media (max-width:768px){
 .block-container{padding:3.4rem .7rem 7.5rem !important}
 .stApp::before,.stApp::after{filter:blur(60px);opacity:.30}
 .pb-bgfx span:nth-child(n+7){display:none}
 div[data-testid="stVerticalBlockBorderWrapper"],.pb-card,.pb-kpi{backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px);border-radius:18px !important}
 .pb-greet,.pb-ptitle{font-size:1.5rem}
 .pb-banner{padding:20px 18px;border-radius:22px}
 .pb-bigtitle{font-size:1.5rem}
 .pb-shield{display:none}
 .pb-pill{font-size:.78rem;padding:5px 11px;margin-bottom:6px}
 .pb-kpis{grid-template-columns:repeat(2,1fr);gap:10px}
 .pb-kpi{padding:12px;gap:10px}
 .pb-kic{width:40px;height:40px;font-size:1.2rem;border-radius:13px}
 .pb-kpi b{font-size:1.45rem}
 .pb-hero{font-size:1.9rem}
 .pb-lock{width:88px;height:88px;line-height:88px;font-size:2.8rem}
 .stButton>button,.stDownloadButton>button,div[data-testid="stFormSubmitButton"]>button,.stLinkButton>a{min-height:46px;font-size:15px}
 .stTextInput input,.stTextArea textarea,.stNumberInput input,.stDateInput input,[data-baseweb="select"] div{font-size:16px !important}
 .stTextInput input,.stNumberInput input{min-height:46px}
 div[data-testid="stExpander"] summary{min-height:46px}
 button[data-baseweb="tab"]{padding:8px 10px;font-size:.85rem}
 [class*="st-key-btnrow"] [data-testid="stHorizontalBlock"]{flex-direction:row !important;flex-wrap:nowrap !important}
 [class*="st-key-btnrow"] [data-testid="stColumn"],[class*="st-key-btnrow"] [data-testid="column"]{min-width:0 !important;flex:1 1 0 !important;width:auto !important}
 [class*="st-key-btnrow"] .stButton>button{padding:.25rem .2rem;min-height:44px}
 [class*="st-key-qarow"] [data-testid="stHorizontalBlock"]{flex-direction:row !important;flex-wrap:wrap !important}
 [class*="st-key-qarow"] [data-testid="stColumn"],[class*="st-key-qarow"] [data-testid="column"]{min-width:46% !important;flex:1 1 46% !important;width:auto !important}
 .st-key-mnav{display:block !important;position:fixed;left:0;right:0;bottom:0;z-index:1000;
  padding:8px 10px calc(8px + env(safe-area-inset-bottom));background:var(--card);backdrop-filter:blur(18px);
  -webkit-backdrop-filter:blur(18px);border-top:1px solid var(--border);box-shadow:0 -10px 30px var(--shadow)}
 .st-key-mnav [data-testid="stHorizontalBlock"]{flex-direction:row !important;flex-wrap:nowrap !important;gap:6px}
 .st-key-mnav [data-testid="stColumn"],.st-key-mnav [data-testid="column"]{min-width:0 !important;flex:1 1 0 !important;width:auto !important}
 .st-key-mnav .stButton>button{min-height:50px;background:transparent !important;box-shadow:none !important;border-radius:16px}
 .st-key-mnav .stButton>button p{color:var(--text) !important;font-size:1.4rem}
 .st-key-mnav .stButton>button[kind="primary"],.st-key-mnav [data-testid="stBaseButton-primary"]{
  background:var(--grad) !important;box-shadow:0 8px 18px var(--glow) !important}
 .st-key-mnav .stButton>button[kind="primary"] p,.st-key-mnav [data-testid="stBaseButton-primary"] p{color:#fff !important}
 .st-key-mmenu{display:block !important}
 .st-key-mmenu [data-testid="stHorizontalBlock"]{flex-direction:row !important;flex-wrap:wrap !important;gap:.5rem}
 .st-key-mmenu [data-testid="stColumn"],.st-key-mmenu [data-testid="column"]{min-width:46% !important;flex:1 1 46% !important;width:auto !important}
 .st-key-mmenu .stButton>button[kind="primary"],.st-key-mmenu [data-testid="stBaseButton-primary"]{outline:3px solid var(--a3)}
}
@media print{body{display:none !important}}
</style>
"""


def inject_css():
    nav = "".join(
        f'section[data-testid="stSidebar"] div[role="radiogroup"]>label:nth-child({i}){{animation-delay:{0.04 * i:.2f}s}}'
        for i in range(1, 22)
    )
    parts = "".join(
        f".pb-bgfx span:nth-child({i}){{left:{(i * 37) % 95 + 2}%;width:{4 + (i * 3) % 9}px;height:{4 + (i * 3) % 9}px;"
        f"animation-duration:{12 + (i * 3) % 10}s;animation-delay:-{(i * 2.3) % 13:.1f}s}}"
        for i in range(1, 15)
    )
    css = tokens(CSS_TEMPLATE.replace("__NAVDELAY__", nav).replace("__PARTICLES__", parts))
    if S.db and not S.db["settings"].get("animations", True):
        css += "<style>*{animation:none !important;transition:none !important}</style>"
    st.markdown(css, unsafe_allow_html=True)
    st.markdown('<div class="pb-bgfx">' + "<span></span>" * 14 + "</div>", unsafe_allow_html=True)


FX_TEMPLATE = """
<script>
(function(){
  const p = window.parent, d = p.document;
  p.__pbProtect = __SP__; p.__pbSound = __SND__;
  if (!p.__pbFx) {
    p.__pbFx = true;
    const blur = () => { if (p.__pbProtect) d.body.style.filter = 'blur(16px)'; };
    const clear = () => { d.body.style.filter = ''; };
    d.addEventListener('visibilitychange', () => { d.hidden ? blur() : clear(); });
    d.addEventListener('keyup', e => {
      if (p.__pbProtect && e.key === 'PrintScreen') {
        try { p.navigator.clipboard.writeText(''); } catch (_) {}
        blur(); setTimeout(clear, 1500);
      }
    });
    d.addEventListener('contextmenu', e => { if (p.__pbProtect) e.preventDefault(); });
    let ctx = null;
    function tick() {
      if (!p.__pbSound) return;
      try {
        ctx = ctx || new (p.AudioContext || p.webkitAudioContext)();
        const o = ctx.createOscillator(), g = ctx.createGain();
        o.type = 'triangle'; o.frequency.value = 520;
        g.gain.setValueAtTime(0.08, ctx.currentTime);
        g.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 0.09);
        o.connect(g); g.connect(ctx.destination); o.start(); o.stop(ctx.currentTime + 0.1);
      } catch (_) {}
    }
    d.addEventListener('pointerdown', e => {
      const b = e.target.closest('button');
      if (!b) return;
      tick();
      const r = b.getBoundingClientRect();
      const s = d.createElement('span'); s.className = 'pb-ripple';
      const sz = Math.max(r.width, r.height) * 2;
      s.style.cssText = 'width:' + sz + 'px;height:' + sz + 'px;left:' + (e.clientX - r.left - sz/2) +
                        'px;top:' + (e.clientY - r.top - sz/2) + 'px';
      if (p.getComputedStyle(b).position === 'static') b.style.position = 'relative';
      b.style.overflow = 'hidden';
      b.appendChild(s); setTimeout(() => s.remove(), 650);
      b.classList.remove('pb-pop'); void b.offsetWidth; b.classList.add('pb-pop');
    }, true);
  }
  if (!__SP__) d.body.style.filter = '';
})();
</script>
"""


def fx_script():
    stg = S.db["settings"] if S.db else DEFAULT_SETTINGS
    sp = "true" if stg.get("screen_protect") else "false"
    snd = "true" if stg.get("sound") else "false"
    components.html(FX_TEMPLATE.replace("__SP__", sp).replace("__SND__", snd), height=0)


WIDGET_TEMPLATE = """
<style>
 body{margin:0;font-family:system-ui,sans-serif;color:__TEXT__}
 .row{display:flex;align-items:center;gap:8px;margin-bottom:6px;animation:in .4s both}
 @keyframes in{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
 .lab{font-size:11px;color:__MUTED__;min-width:62px}
 code{background:__INPUTBG__;border:1px solid __BORDER__;border-radius:10px;padding:7px 10px;font-size:14px;
      word-break:break-all;white-space:pre-wrap;flex:1;user-select:text;color:__TEXT__;font-family:ui-monospace,monospace}
 button{border:1px solid __BORDER__;background:linear-gradient(135deg,__A1__,__A2__);color:__BTNTEXT__;
        border-radius:11px;padding:7px 12px;font-weight:700;cursor:pointer;
        box-shadow:0 3px 0 rgba(0,0,0,.15);transition:transform .15s cubic-bezier(.34,1.56,.64,1),box-shadow .15s}
 button:hover{transform:translateY(-2px)}
 button:active{transform:translateY(3px) scale(.92);box-shadow:inset 0 3px 8px rgba(0,0,0,.3)}
 small{color:__MUTED__;display:block;height:15px;font-size:12px}
 .otp code{font-size:20px;letter-spacing:4px;text-align:center}
 .bar{height:5px;border-radius:5px;background:__BORDER__;overflow:hidden;margin:-2px 0 8px}
 .bar i{display:block;height:100%;background:linear-gradient(90deg,__A1__,__A2__);transition:width 1s linear}
</style>
<div id="root"></div><small id="st"></small>
<script>
const D = __DATA__;
const root = document.getElementById('root'), st = document.getElementById('st');
let timer = null;
async function writeClip(t){
  try { await navigator.clipboard.writeText(t); return true; }
  catch(e){
    const ta = document.createElement('textarea'); ta.value = t; document.body.appendChild(ta);
    ta.select(); let ok = false; try { ok = document.execCommand('copy'); } catch(_){}
    document.body.removeChild(ta); return ok;
  }
}
async function doCopy(text){
  const ok = await writeClip(text);
  if (!ok){ st.textContent = 'কপি হয়নি — হাতে সিলেক্ট করে কপি করুন'; return; }
  let left = D.secs; st.textContent = '✅ কপি হয়েছে — ' + left + ' সেকেন্ড পর ক্লিপবোর্ড মুছবে';
  clearInterval(timer);
  timer = setInterval(async () => {
    left -= 1;
    if (left > 0) st.textContent = '✅ কপি হয়েছে — ' + left + ' সেকেন্ড পর ক্লিপবোর্ড মুছবে';
    else { clearInterval(timer); await writeClip(' '); st.textContent = '🧹 ক্লিপবোর্ড মুছে ফেলা হয়েছে'; }
  }, 1000);
}
D.rows.forEach(r => {
  const row = document.createElement('div'); row.className = 'row';
  const lab = document.createElement('span'); lab.className = 'lab'; lab.textContent = r.l;
  const code = document.createElement('code'); code.textContent = r.v;
  const b = document.createElement('button'); b.textContent = '📋'; b.title = 'কপি';
  b.onclick = () => doCopy(r.v);
  row.append(lab, code, b); root.appendChild(row);
});
if (D.totp){
  const row = document.createElement('div'); row.className = 'row otp';
  const lab = document.createElement('span'); lab.className = 'lab'; lab.textContent = '2FA কোড';
  const code = document.createElement('code'); code.textContent = '······';
  const b = document.createElement('button'); b.textContent = '📋';
  row.append(lab, code, b); root.appendChild(row);
  const bar = document.createElement('div'); bar.className = 'bar'; bar.innerHTML = '<i></i>'; root.appendChild(bar);
  function b32dec(s){
    const a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; s = s.replace(/[\\s=-]/g, '').toUpperCase(); let bits = '';
    for (const c of s){ const v = a.indexOf(c); if (v < 0) continue; bits += v.toString(2).padStart(5, '0'); }
    const out = []; for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.substr(i, 8), 2));
    return new Uint8Array(out);
  }
  let cur = '';
  async function totp(){
    const key = await crypto.subtle.importKey('raw', b32dec(D.totp), {name:'HMAC', hash:'SHA-1'}, false, ['sign']);
    const ctr = Math.floor(Date.now() / 30000); const buf = new ArrayBuffer(8); const dv = new DataView(buf);
    dv.setUint32(0, Math.floor(ctr / 4294967296)); dv.setUint32(4, ctr >>> 0);
    const h = new Uint8Array(await crypto.subtle.sign('HMAC', key, buf)); const o = h[19] & 15;
    const n = ((h[o] & 0x7f) << 24) | (h[o+1] << 16) | (h[o+2] << 8) | h[o+3];
    return String(n % 1000000).padStart(6, '0');
  }
  async function refresh(){
    try { cur = await totp(); code.textContent = cur.slice(0,3) + ' ' + cur.slice(3); }
    catch(e){ code.textContent = 'ত্রুটি'; }
    const left = 30 - (Math.floor(Date.now()/1000) % 30);
    bar.firstChild.style.width = (left / 30 * 100) + '%';
  }
  b.onclick = () => doCopy(cur);
  refresh(); setInterval(refresh, 1000);
}
  function fit(){ try { window.frameElement.style.height = (document.documentElement.scrollHeight + 6) + 'px'; } catch(e){} }
  fit(); window.addEventListener('resize', fit); setTimeout(fit, 300);
</script>
"""


def secret_widget(rows, seconds, totp=None):
    data = json.dumps({"rows": [{"l": l, "v": v} for l, v in rows], "secs": int(seconds), "totp": totp or ""},
                      ensure_ascii=False).replace("</", "<\\/")
    height = len(rows) * 46 + sum(v.count("\n") for _, v in rows) * 20 + (62 if totp else 0) + 26
    components.html(tokens(WIDGET_TEMPLATE).replace("__DATA__", data), height=height)


def score_ring(score):
    c = 2 * math.pi * 52
    off = c * (1 - score / 100)
    label = "চমৎকার" if score >= 80 else ("মোটামুটি" if score >= 55 else "ঝুঁকিপূর্ণ")
    st.markdown(
        f"""<div style="text-align:center"><svg width="170" height="170" viewBox="0 0 140 140">
        <defs><linearGradient id="rg" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0%" stop-color="var(--a1)"/><stop offset="100%" stop-color="var(--a2)"/></linearGradient></defs>
        <circle cx="70" cy="70" r="52" fill="none" stroke="var(--border)" stroke-width="12"/>
        <circle class="pb-ring" cx="70" cy="70" r="52" fill="none" stroke="url(#rg)" stroke-width="12"
         stroke-linecap="round" stroke-dasharray="{c:.1f}" stroke-dashoffset="{off:.1f}"
         transform="rotate(-90 70 70)" style="--c:{c:.1f}"/>
        <text x="70" y="68" text-anchor="middle" font-size="30" font-weight="800" fill="var(--text)">{score}</text>
        <text x="70" y="90" text-anchor="middle" font-size="11" fill="var(--muted)">{label}</text></svg>
        <div class="pb-muted">সিকিউরিটি স্কোর</div></div>""",
        unsafe_allow_html=True,
    )




# ================================================================ লগইন / সেটআপ
def open_vault(db, key, salt):
    S.db, S.key, S.salt = migrate(db), key, salt
    S.fails = 0
    try:
        S.db_ts = blob_ts(VAULT_FILE.read_text(encoding="utf-8")) if VAULT_FILE.exists() else None
    except OSError:
        S.db_ts = None
    S.unlocked = True
    S.last_active = time.time()


def auth_screen():
    st.markdown(
        '<div class="pb-lockwrap"><div class="pb-lock">🔐</div><br><div class="pb-hero">পাসওয়ার্ড বুক</div>'
        '<div class="pb-sub">আপনার সব পাসওয়ার্ড, এক নিরাপদ জায়গায়</div></div>',
        unsafe_allow_html=True,
    )
    _, mid, _ = st.columns([1, 2, 1])
    with mid:
        with st.container(border=True):
            block_create = False
            if not VAULT_FILE.exists():
                if sheet_cfg():
                    try:
                        _pulled, _perr = pull_remote()
                    except Exception as _ex:  # noqa: BLE001
                        _pulled, _perr = False, str(_ex)
                    if _pulled:
                        S.just_restored = True
                        st.rerun()
                    if _perr:
                        st.error(f"☁️ শীট থেকে ডেটা আনা যায়নি: {_perr}")
                    _ri = remote_info_cached()
                    if _ri and _ri.get("ok") and _ri.get("count", 0) > 0:
                        st.warning("☁️ আপনার Google Sheet-এ আগের ভল্ট ব্যাকআপ পাওয়া গেছে! নতুন ভল্ট বানালে সেটি মুছে যাবে। আগে নিচের ‘Google Sheet থেকে রিস্টোর’ করুন।")
                        block_create = not st.checkbox("আমি জানি — শীটের পুরোনো ব্যাকআপ মুছে নতুন ভল্ট বানাতে চাই", key="confirm_new_vault")
                if not sheet_cfg():
                    st.error("⚠️ Google Sheet সিঙ্ক চালু নেই! এই অবস্থায় ভল্ট শুধু এই সার্ভারের ফাইলে থাকবে — অ্যাপ রিস্টার্ট হলে মুছে যেতে পারে, "
                             "আর অন্য ডিভাইসে দেখা যাবে না। আগে ‘Google Sheet থেকে রিস্টোর’ প্যানেলে URL ও টোকেন দিয়ে সংযুক্ত হোন, অথবা Secrets-এ বসান।")
                st.subheader("✨ নতুন ভল্ট তৈরি করুন")
                st.info("একটি শক্তিশালী মাস্টার পাসওয়ার্ড দিন। এটি ভুলে গেলে ডেটা ফিরে পাওয়ার কোনো উপায় নেই।")
                with st.form("create_vault"):
                    p1 = st.text_input("মাস্টার পাসওয়ার্ড (কমপক্ষে 8 অক্ষর)", type="password")
                    p2 = st.text_input("আবার লিখুন", type="password")
                    ok = st.form_submit_button("🔒 ভল্ট তৈরি করুন")
                if ok:
                    if block_create:
                        st.error("আগে শীট থেকে রিস্টোর করুন, অথবা উপরের টিকচিহ্ন দিয়ে নিশ্চিত করুন।")
                    elif len(p1) < 8:
                        st.error("পাসওয়ার্ড কমপক্ষে 8 অক্ষরের হতে হবে।")
                    elif p1 != p2:
                        st.error("দুইটি পাসওয়ার্ড মেলেনি।")
                    else:
                        salt = os.urandom(16)
                        S.salt, S.key, S.db = salt, derive_key(p1, salt), new_db()
                        persist()
                        open_vault(S.db, S.key, S.salt)
                        st.rerun()
            else:
                st.subheader("🔓 ভল্ট আনলক করুন")
                if S.pop("just_restored", False):
                    st.success("☁️ Google Sheet থেকে আপনার ভল্ট ফিরিয়ে আনা হয়েছে — মাস্টার পাসওয়ার্ড দিয়ে আনলক করুন।")
                with st.form("unlock"):
                    pw = st.text_input("মাস্টার পাসওয়ার্ড", type="password")
                    ok = st.form_submit_button("🔓 আনলক")
                if ok:
                    if S.fails:
                        time.sleep(min(S.fails, 5))
                    if sheet_cfg():
                        try:
                            pull_remote(force=True)
                        except Exception:  # noqa: BLE001
                            st.caption("☁️ শীটে সংযোগ হয়নি, লোকাল ভল্ট ব্যবহার করা হচ্ছে।")
                    res = decrypt_db(VAULT_FILE.read_text(encoding="utf-8"), pw)
                    if res:
                        open_vault(*res)
                        record_login()
                        st.rerun()
                    else:
                        S.fails += 1
                        record_fail()
                        st.error(f"ভুল মাস্টার পাসওয়ার্ড। (ভুল চেষ্টা: {S.fails})")

            with st.expander("🆘 শেয়ার / ইমার্জেন্সি ফাইল খুলুন"):
                shared_open_ui("auth")

            with st.expander("☁️ Google Sheet থেকে রিস্টোর", expanded=(not VAULT_FILE.exists()) and bool(sheet_cfg())):
                sheet_restore_panel("auth")

            with st.expander("📂 ব্যাকআপ ফাইল থেকে রিস্টোর"):
                up = st.file_uploader("vault.dat ফাইল", type=["dat", "json"], key="restore_login")
                rp = st.text_input("ওই ব্যাকআপের মাস্টার পাসওয়ার্ড", type="password", key="restore_login_pw")
                if st.button("রিস্টোর করুন", key="restore_login_btn"):
                    if up is None:
                        st.warning("আগে ফাইল দিন।")
                    elif decrypt_db(up.getvalue().decode("utf-8", "ignore"), rp):
                        VAULT_FILE.write_bytes(up.getvalue())
                        st.success("রিস্টোর হয়েছে! এখন উপরে আনলক করুন।")
                        st.rerun()
                    else:
                        st.error("ফাইল বা পাসওয়ার্ড সঠিক নয়।")



# ================================================================ এন্ট্রি অ্যাকশন
def toggle_reveal(eid):
    if eid in S.revealed:
        S.revealed.discard(eid)
    else:
        S.revealed.add(eid)
        get_entry(eid)["last_accessed"] = now()
        persist()


def toggle_fav(eid):
    e = get_entry(eid)
    e["favorite"] = not e.get("favorite")
    persist()


def start_edit(eid):
    S.edit_id = eid


def duplicate_entry(eid):
    e = json.loads(json.dumps(get_entry(eid)))
    ts = now()
    e.update(id=uuid.uuid4().hex[:10], title=e["title"] + " (কপি)", created=ts, updated=ts,
             pw_changed=ts, last_accessed=None, history=[], deleted_at=None)
    S.db["entries"].append(e)
    add_log("Created", e["title"])
    persist()
    st.toast("📄 ডুপ্লিকেট তৈরি হয়েছে")


def soft_delete(eid):
    e = get_entry(eid)
    e["deleted_at"] = now()
    S.revealed.discard(eid)
    add_log("Deleted", e["title"])
    persist()
    st.toast("🗑 ট্র্যাশে সরানো হয়েছে")


def mark_backup():
    S.db["settings"]["last_backup"] = now()
    persist()


def norm_url(u: str) -> str:
    u = (u or "").strip()
    if not u:
        return ""
    return u if u.startswith(("http://", "https://")) else "https://" + u


def parse_tags(text: str):
    return [t.strip() for t in (text or "").replace("،", ",").split(",") if t.strip()]


def entry_card(e, reuse):
    eid = e["id"]
    cats = list(S.db["categories"].keys())
    hue = sum(map(ord, e["category"])) * 37 % 360
    flags = pw_flags(e, reuse)
    with st.container(border=True):
        st.markdown(
            f'<div class="pb-bar" style="background:linear-gradient(90deg,hsl({hue},80%,60%),hsl({(hue + 50) % 360},85%,66%))"></div>'
            f'<div class="pb-title">{cat_icon(e["category"])} {esc(e["title"])}{" ⭐" if e.get("favorite") else ""}</div>',
            unsafe_allow_html=True,
        )
        chips = f'<span class="pb-chip">{esc(e["category"])}</span>'
        for t in e.get("tags", []):
            chips += f'<span class="pb-chip">#{esc(t)}</span>'
        if "weak" in flags:
            chips += '<span class="pb-chip bad">⚠️ দুর্বল</span>'
        if "reused" in flags:
            chips += '<span class="pb-chip warn">♻️ পুনরায় ব্যবহৃত</span>'
        if "old" in flags:
            chips += f'<span class="pb-chip warn">🕰 {days_since(e.get("pw_changed") or e["created"])} দিন পুরোনো</span>'
        if e.get("totp"):
            chips += '<span class="pb-chip ok">🔢 2FA</span>'
        st.markdown(chips, unsafe_allow_html=True)
        if e.get("url"):
            st.markdown(f'<div class="pb-muted">🌐 {esc(e["url"])}</div>', unsafe_allow_html=True)
        meta = []
        if e.get("email"):
            meta.append(f"✉️ {esc(e['email'])}")
        if e.get("mobile"):
            meta.append(f"📞 {esc(e['mobile'])}")
        if e.get("opened"):
            meta.append(f"📅 খোলা: {esc(e['opened'])}")
        if meta:
            st.markdown('<div class="pb-muted">' + " • ".join(meta) + '</div>', unsafe_allow_html=True)
        for c in e.get("custom", []):
            if not c.get("secret") and c.get("value"):
                st.markdown(f"**{esc(c.get('label'))}:** {esc(c.get('value'))}")

        if eid in S.revealed:
            rows = []
            if e.get("username"):
                rows.append(("ইউজারনেম", e["username"]))
            if e.get("email"):
                rows.append(("ইমেইল", e["email"]))
            if e.get("mobile"):
                rows.append(("মোবাইল", e["mobile"]))
            rows.append(("পাসওয়ার্ড", e["password"]))
            for c in e.get("custom", []):
                if c.get("secret") and c.get("value"):
                    rows.append((c["label"], c["value"]))
            secret_widget(rows, S.db["settings"]["clipboard_sec"], e.get("totp"))
            hist = e.get("history", [])
            if hist:
                with st.expander(f"🕘 পুরোনো পাসওয়ার্ড ({len(hist)})"):
                    for h in list(reversed(hist))[:5]:
                        st.code(h["pw"], language=None)
                        st.caption(f"বদলানো হয়েছে: {fmt(h['at'])}")
                    if len(hist) > 5:
                        st.caption("সব ইতিহাস দেখতে বাম মেনুর “🕘 পাসওয়ার্ড ইতিহাস” এ যান।")
        else:
            st.markdown(f"👤 **{esc(e.get('username')) or '—'}**  \n🔑 `••••••••••`")
        if e.get("notes"):
            st.caption(f"📝 {e['notes']}")
        st.markdown(f'<div class="pb-muted">সর্বশেষ দেখা: {fmt(e.get("last_accessed"))}</div>', unsafe_allow_html=True)

        b1, b2, b3, b4, b5 = st.container(key=f"btnrow_{eid}").columns(5)
        b1.button("🙈" if eid in S.revealed else "👁", key=f"rv_{eid}", on_click=toggle_reveal, args=(eid,), help="দেখান / লুকান")
        b2.button("★" if e.get("favorite") else "☆", key=f"fv_{eid}", on_click=toggle_fav, args=(eid,), help="ফেভারিট")
        b3.button("✏️", key=f"ed_{eid}", on_click=start_edit, args=(eid,), help="এডিট")
        b4.button("📄", key=f"dp_{eid}", on_click=duplicate_entry, args=(eid,), help="ডুপ্লিকেট")
        b5.button("🗑", key=f"dl_{eid}", on_click=soft_delete, args=(eid,), help="মুছুন")
        if e.get("url"):
            st.link_button("🔗 সাইট খুলুন", norm_url(e["url"]))

        if S.edit_id == eid:
            with st.form(f"form_edit_{eid}"):
                t = st.text_input("ওয়েবসাইট / অ্যাপের নাম", e["title"])
                u = st.text_input("ওয়েবসাইট লিংক", e.get("url", ""))
                un = st.text_input("ইউজারনেম / লগইন আইডি", e.get("username", ""))
                em = st.text_input("ইমেইল / Gmail", e.get("email", ""))
                mb = st.text_input("মোবাইল নম্বর", e.get("mobile", ""))
                od = st.date_input("অ্যাকাউন্ট খোলার তারিখ", value=parse_date(e.get("opened")), min_value=date(1990, 1, 1),
                                   max_value=datetime.now(TZ).date())
                pw = st.text_input("পাসওয়ার্ড", e["password"], type="password")
                cat = st.selectbox("ক্যাটাগরি", cats, index=cats.index(e["category"]) if e["category"] in cats else 0,
                                   format_func=lambda c: f"{cat_icon(c)} {c}")
                tg = st.text_input("ট্যাগ (কমা দিয়ে আলাদা করুন)", ", ".join(e.get("tags", [])))
                tp = st.text_input("2FA সিক্রেট কী (ঐচ্ছিক)", e.get("totp", ""), type="password")
                cf = st.text_area("কাস্টম তথ্য (প্রতি লাইনে  নাম: মান — গোপন করতে লাইনের শুরুতে 🔒 দিন)",
                                  custom_to_text(e.get("custom", [])), height=100)
                nt = st.text_area("নোট", e.get("notes", ""))
                c1, c2 = st.columns(2)
                save = c1.form_submit_button("💾 সংরক্ষণ")
                cancel = c2.form_submit_button("বাতিল")
            if save:
                if not t.strip() or not pw:
                    st.error("নাম ও পাসওয়ার্ড দিতে হবে।")
                else:
                    if pw != e["password"]:
                        e.setdefault("history", []).append({"pw": e["password"], "at": now()})
                        e["pw_changed"] = now()
                    e.update(title=t.strip(), url=u.strip(), username=un.strip(), password=pw, category=cat,
                             tags=parse_tags(tg), totp=tp.strip().replace(" ", ""), notes=nt.strip(), updated=now(),
                             email=em.strip(), mobile=mb.strip(), opened=od.isoformat() if od else "",
                             custom=parse_custom(cf))
                    add_log("Updated", e["title"])
                    persist()
                    S.edit_id = None
                    st.toast("✅ আপডেট হয়েছে")
                    st.rerun()
            if cancel:
                S.edit_id = None
                st.rerun()



# ================================================================ কমন হেল্পার (v3)
def active_entries():
    stg = S.db["settings"]
    hidden = set(stg.get("travel_cats", [])) if stg.get("travel_mode") else set()
    return [e for e in S.db["entries"] if not e.get("deleted_at") and e["category"] not in hidden]


def ptitle(text, sub=""):
    st.markdown(f'<div class="pb-ptitle">{text}</div>' + (f'<div class="pb-sub">{sub}</div>' if sub else ""),
                unsafe_allow_html=True)


def sec(text):
    st.markdown(f'<div class="pb-sec">{text}</div>', unsafe_allow_html=True)


def cat_color(name: str, light=58) -> str:
    return f"hsl({sum(map(ord, name)) * 37 % 360},75%,{light}%)"


TIPS = [
    "প্রতিটি অ্যাকাউন্টে আলাদা পাসওয়ার্ড ব্যবহার করুন — একটি ফাঁস হলে বাকিগুলো নিরাপদ থাকবে।",
    "ইমেইল ও ব্যাংকের অ্যাকাউন্টে অবশ্যই 2FA চালু রাখুন।",
    "১৬ অক্ষরের বেশি লম্বা পাসওয়ার্ড বা পাসফ্রেজ জটিল ছোট পাসওয়ার্ডের চেয়ে শক্তিশালী।",
    "সন্দেহজনক লিংকে ক্লিক করে কখনো মাস্টার পাসওয়ার্ড দেবেন না।",
    "নিয়মিত ব্যাকআপ ডাউনলোড করে রাখুন, আর দুই জায়গায় রাখলে আরও ভালো।",
    "পাবলিক ওয়াইফাইয়ে ব্যাংকিং বা গুরুত্বপূর্ণ লগইন এড়িয়ে চলুন।",
    "রিকভারি কোডগুলো ভল্টের ‘কার্ড ও আইডি’ অংশে সংরক্ষণ করুন।",
    "জন্মতারিখ, নাম বা ফোন নম্বর দিয়ে পাসওয়ার্ড বানাবেন না।",
    "মাঝে মাঝে সিকিউরিটি সেন্টারে ডেটা ব্রিচ স্ক্যান চালিয়ে দেখুন।",
    "ভ্রমণে গেলে ট্রাভেল মোড চালু করে স্পর্শকাতর ক্যাটাগরি লুকিয়ে রাখুন।",
    "পাসওয়ার্ড কপির পর ক্লিপবোর্ড অটো-ক্লিয়ার হয় — তবু সংবেদনশীল কাজ শেষে ভল্ট লক করুন।",
    "পুরোনো পাসওয়ার্ডের ইতিহাস দেখে প্রয়োজনে আগের পাসওয়ার্ডে ফিরে যেতে পারেন।",
]


def kpi_tiles(items):
    css, body = "", ""
    for i, (ic, n, lab, c1, c2) in enumerate(items):
        css += f"@keyframes kc{i}{{from{{--num:0}}to{{--num:{int(n)}}}}}"
        body += (f'<div class="pb-kpi" style="animation-delay:{i * 0.08:.2f}s">'
                 f'<div class="pb-kic" style="--k:linear-gradient(135deg,{c1},{c2});--kg:{c1}66;animation-delay:-{i}s">{ic}</div>'
                 f'<div><b class="pb-count" style="animation-name:kc{i}"></b><small>{lab}</small></div></div>')
    st.markdown(f"<style>{css}</style><div class='pb-kpis'>{body}</div>", unsafe_allow_html=True)


def donut_svg(counts: dict):
    total = sum(counts.values())
    if not total:
        return "<div class='pb-muted'>ডেটা নেই</div>"
    r, circ, cum, segs = 60, 2 * math.pi * 60, 0.0, ""
    for i, (name, n) in enumerate(counts.items()):
        ln = max(n / total * circ - (3 if len(counts) > 1 else 0), 0.5)
        segs += (f'<circle class="pb-seg" cx="80" cy="80" r="{r}" fill="none" stroke="{cat_color(name)}" stroke-width="20" '
                 f'stroke-dasharray="{ln:.2f} {circ - ln:.2f}" stroke-dashoffset="{-cum:.2f}" transform="rotate(-90 80 80)" '
                 f'style="animation-delay:{i * 0.15:.2f}s"/>')
        cum += n / total * circ
    legend = "".join(
        f'<div class="pb-legend"><i style="--c:{cat_color(nm)}"></i>{esc(nm)} <b>{n}</b></div>'
        for nm, n in sorted(counts.items(), key=lambda x: -x[1])[:6]
    )
    return (f'<div style="display:flex;align-items:center;gap:18px;flex-wrap:wrap"><svg width="170" height="170" viewBox="0 0 160 160">'
            f'<circle cx="80" cy="80" r="{r}" fill="none" stroke="var(--border)" stroke-width="20"/>{segs}'
            f'<text x="80" y="78" text-anchor="middle" font-size="28" font-weight="800" fill="var(--text)">{total}</text>'
            f'<text x="80" y="98" text-anchor="middle" font-size="11" fill="var(--muted)">মোট</text></svg><div>{legend}</div></div>')


def sparkline_svg(counts):
    w, h, n = 420, 110, len(counts)
    mx = max(max(counts), 1)
    pts = [(i * (w / (n - 1)), h - 12 - (c / mx) * (h - 34)) for i, c in enumerate(counts)]
    line = "M" + " L".join(f"{x:.1f},{y:.1f}" for x, y in pts)
    area = f"{line} L{w},{h} L0,{h} Z"
    dots = "".join(f'<circle class="pb-dotp" cx="{x:.1f}" cy="{y:.1f}" r="4" fill="var(--a2)" style="animation-delay:{1 + i * 0.06:.2f}s"/>'
                   for i, (x, y) in enumerate(pts))
    return (f'<svg viewBox="0 0 {w} {h}" style="width:100%;height:auto"><defs><linearGradient id="spg" x1="0" y1="0" x2="0" y2="1">'
            f'<stop offset="0%" stop-color="var(--a2)" stop-opacity=".45"/><stop offset="100%" stop-color="var(--a2)" stop-opacity="0"/>'
            f'</linearGradient></defs><path class="pb-area" d="{area}" fill="url(#spg)"/>'
            f'<path class="pb-line" d="{line}" fill="none" stroke="var(--a2)" stroke-width="3.5" stroke-linecap="round" '
            f'stroke-linejoin="round" pathLength="1"/>{dots}</svg>')


def upcoming_reminders(limit=4):
    today = datetime.now(TZ).date()
    out = []
    for r in S.db["reminders"]:
        if r.get("done"):
            continue
        try:
            d = date.fromisoformat(r["due"])
        except ValueError:
            continue
        out.append(((d - today).days, r))
    out.sort(key=lambda x: x[0])
    return out[:limit]


# ================================================================ পেজ: ড্যাশবোর্ড
def page_dashboard():
    entries = active_entries()
    items, notes, files = S.db["items"], S.db["notes"], S.db["files"]
    reuse = Counter(e["password"] for e in entries)
    score, weak, reused, old = health(entries, reuse)
    now_dt = datetime.now(TZ)
    hour = now_dt.hour
    greet = "শুভ সকাল ☀️" if hour < 12 else ("শুভ দুপুর 🌤" if hour < 16 else ("শুভ সন্ধ্যা 🌇" if hour < 20 else "শুভ রাত্রি 🌙"))
    stg = S.db["settings"]

    pills = '<span class="pb-pill"><i class="pb-dot"></i> ভল্ট সুরক্ষিত • AES-256-GCM</span>'
    if stg.get("travel_mode"):
        pills += '<span class="pb-pill">✈️ ট্রাভেল মোড চালু</span>'
    pills += f'<span class="pb-pill">🛡 স্কোর {score}/100</span>'
    st.markdown(
        '<div class="pb-banner"><div class="pb-orb o1"></div><div class="pb-orb o2"></div><div class="pb-orb o3"></div>'
        '<div class="pb-orb o4"></div><div class="pb-banner-in"><div>'
        f'<div class="pb-kicker">{now_dt.strftime("%d %B %Y • %I:%M %p")}</div>'
        f'<div class="pb-bigtitle">{greet}</div>'
        f'<div class="pb-bsub">আপনার {len(entries)} টি পাসওয়ার্ড, {len(items)} টি আইটেম ও {len(notes)} টি নোট নিরাপদে এনক্রিপ্টেড আছে।</div>'
        f'<div>{pills}</div></div><div class="pb-shield">🛡️</div></div></div>',
        unsafe_allow_html=True,
    )

    # ---- সতর্কবার্তা
    lb = stg.get("last_backup")
    if not lb or days_since(lb) >= 7:
        st.warning("💾 অনেক দিন ব্যাকআপ নেওয়া হয়নি। সাইডবারের “দ্রুত ব্যাকআপ” দিয়ে ফাইল ডাউনলোড করে রাখুন।")
    if S.db["logins"] and S.db["logins"][-1].get("failed_before", 0) > 0:
        lg = S.db["logins"][-1]
        st.error(f"🚨 এই লগইনের আগে {lg['failed_before']} টি ভুল মাস্টার পাসওয়ার্ড চেষ্টা হয়েছিল "
                 f"(সর্বশেষ: {fmt(lg['fail_times'][-1]) if lg.get('fail_times') else '—'})। আপনি না হলে মাস্টার পাসওয়ার্ড বদলান।")
    if not sheet_cfg():
        st.error("☁️ ক্লাউড সিঙ্ক চালু নেই — তাই অন্য ডিভাইসে (পিসি/মোবাইল) আপনার ডেটা দেখা যাবে না, আর সার্ভার রিস্টার্টে ডেটা মুছে যেতে পারে। "
                 "সেটিংস → ☁️ Google Sheet এ গিয়ে একবার সেটআপ করুন।")
        st.button("☁️ এখনই সেটআপ করুন", on_click=go, args=(PAGES[15],), key="qa_cloud")
    overdue = [r for d, r in upcoming_reminders(50) if d < 0]
    if overdue:
        st.warning(f"📅 {len(overdue)} টি রিমাইন্ডারের সময় পার হয়ে গেছে — রিমাইন্ডার মেনু দেখুন।")

    # ---- KPI
    twofa = len([e for e in entries if e.get("totp")]) + len([i for i in items if i["type"] == "🔢 শুধু 2FA"])
    kpi_tiles([
        ("🔑", len(entries), "পাসওয়ার্ড", "#6D5DFB", "#8B5CF6"),
        ("⭐", sum(1 for e in entries if e.get("favorite")), "ফেভারিট", "#F59E0B", "#FBBF24"),
        ("🔢", twofa, "2FA কোড", "#10B981", "#34D399"),
        ("💳", len(items), "কার্ড ও আইটেম", "#0EA5E9", "#38BDF8"),
        ("📝", len(notes), "সিকিউর নোট", "#EC4899", "#F472B6"),
        ("📎", len(files), "ফাইল", "#F97316", "#FB923C"),
    ])

    # ---- কুইক অ্যাকশন
    q1, q2, q3, q4, q5 = st.container(key="qarow").columns(5)
    q1.button("➕ নতুন পাসওয়ার্ড", on_click=go, args=(PAGES[2],), key="qa1")
    q2.button("🔢 2FA কোড", on_click=go, args=(PAGES[3],), key="qa2")
    q3.button("🎲 জেনারেটর", on_click=go, args=(PAGES[10],), key="qa3")
    q4.button("🛡 সিকিউরিটি স্ক্যান", on_click=go, args=(PAGES[7],), key="qa4")
    q5.button("🔒 এখনই লক", on_click=lock, key="qa5")
    st.write("")

    # ---- সারি ১: স্কোর | ডোনাট | শক্তি
    c1, c2, c3 = st.columns([1, 1.3, 1.1])
    with c1:
        with st.container(border=True):
            sec("🛡 সিকিউরিটি স্কোর")
            score_ring(score)
            st.markdown(
                f'<span class="pb-chip bad">⚠️ দুর্বল {len(weak)}</span><span class="pb-chip warn">♻️ পুনরায় {len(reused)}</span>'
                f'<span class="pb-chip warn">🕰 পুরোনো {len(old)}</span>', unsafe_allow_html=True)
    with c2:
        with st.container(border=True):
            sec("📊 ক্যাটাগরি বিন্যাস")
            st.markdown(donut_svg(dict(Counter(e["category"] for e in entries))), unsafe_allow_html=True)
    with c3:
        with st.container(border=True):
            sec("💪 পাসওয়ার্ডের শক্তি")
            b = Counter()
            for e in entries:
                s = strength(e["password"])[0]
                b["দুর্বল" if s < 40 else "মোটামুটি" if s < 65 else "ভালো" if s < 85 else "শক্তিশালী"] += 1
            tot = max(len(entries), 1)
            html_bars = ""
            for lab, col in (("দুর্বল", "#EF4444"), ("মোটামুটি", "#F59E0B"), ("ভালো", "#3B82F6"), ("শক্তিশালী", "#10B981")):
                pct = b.get(lab, 0) / tot * 100
                html_bars += (f'<div class="pb-brow"><div><span>{lab}</span><b>{b.get(lab, 0)}</b></div>'
                              f'<div class="pb-hbar"><i style="--w:{pct:.0f}%;--c:{col}"></i></div></div>')
            st.markdown(html_bars, unsafe_allow_html=True)

    # ---- সারি ২: কার্যক্রম | রিমাইন্ডার
    d1, d2 = st.columns([1.7, 1])
    with d1:
        with st.container(border=True):
            sec("📈 গত ১৪ দিনের কার্যক্রম")
            today = now_dt.date()
            per_day = Counter()
            for l in S.db["log"]:
                try:
                    per_day[datetime.fromisoformat(l["time"]).astimezone(TZ).date()] += 1
                except ValueError:
                    pass
            counts = [per_day.get(today - timedelta(days=13 - i), 0) for i in range(14)]
            st.markdown(sparkline_svg(counts), unsafe_allow_html=True)
            st.markdown(f'<div class="pb-muted">মোট {sum(counts)} টি কার্যক্রম • {(today - timedelta(days=13)).strftime("%d %b")} – {today.strftime("%d %b")}</div>',
                        unsafe_allow_html=True)
    with d2:
        with st.container(border=True):
            sec("📅 আসন্ন রিমাইন্ডার")
            up = upcoming_reminders(4)
            if not up:
                st.markdown('<div class="pb-muted">কোনো রিমাইন্ডার নেই 🎉</div>', unsafe_allow_html=True)
            for d, r in up:
                cls = "bad" if d < 0 else ("warn" if d <= 7 else "ok")
                label = f"{-d} দিন আগে" if d < 0 else ("আজ" if d == 0 else f"{d} দিন বাকি")
                st.markdown(f'<span class="pb-chip {cls}">{label}</span> **{esc(r["title"])}**', unsafe_allow_html=True)
            if old:
                st.markdown(f'<span class="pb-chip warn">🔄 {len(old)} টি পাসওয়ার্ড বদলানোর সময় হয়েছে</span>', unsafe_allow_html=True)
            st.button("📅 সব রিমাইন্ডার", on_click=go, args=(PAGES[9],), key="qa_rem")

    # ---- সারি ৩: টাইমলাইন | সম্প্রতি/ফেভারিট | টিপ
    e1, e2, e3 = st.columns([1.2, 1.2, 1])
    with e1:
        with st.container(border=True):
            sec("🕒 সাম্প্রতিক কার্যক্রম")
            colors = {"Created": "#10B981", "Updated": "#F59E0B", "Deleted": "#EF4444", "Restored": "#3B82F6"}
            logs = list(reversed(S.db["log"]))[:6]
            if not logs:
                st.markdown('<div class="pb-muted">এখনো কিছু নেই</div>', unsafe_allow_html=True)
            else:
                body = "".join(
                    f'<div class="pb-ti" style="--c:{colors.get(l["action"], "#8B5CF6")};animation-delay:{i * 0.1:.1f}s">'
                    f'<b>{esc(l["action"])}</b> — {esc(l["title"])}<br><span class="pb-muted">{fmt(l["time"])}</span></div>'
                    for i, l in enumerate(logs))
                st.markdown(f'<div class="pb-tl">{body}</div>', unsafe_allow_html=True)
    with e2:
        with st.container(border=True):
            sec("🕘 সম্প্রতি ব্যবহৃত")
            recent = sorted([e for e in entries if e.get("last_accessed")], key=lambda x: x["last_accessed"], reverse=True)[:6]
            st.markdown(" ".join(f'<span class="pb-chip">{cat_icon(e["category"])} {esc(e["title"])}</span>' for e in recent)
                        or '<span class="pb-muted">এখনো কিছু নেই</span>', unsafe_allow_html=True)
            sec("⭐ ফেভারিট")
            favs = [e for e in entries if e.get("favorite")][:8]
            st.markdown(" ".join(f'<span class="pb-chip">{cat_icon(e["category"])} {esc(e["title"])}</span>' for e in favs)
                        or '<span class="pb-muted">এখনো কিছু নেই</span>', unsafe_allow_html=True)
    with e3:
        with st.container(border=True):
            sec("💡 আজকের নিরাপত্তা টিপ")
            st.markdown(f'<div class="pb-tip">{TIPS[now_dt.timetuple().tm_yday % len(TIPS)]}</div>', unsafe_allow_html=True)


# ================================================================ পেজ: পাসওয়ার্ড তালিকা
def page_vault():
    entries = active_entries()
    reuse = Counter(e["password"] for e in entries)
    cats = list(S.db["categories"].keys())
    all_tags = sorted({t for e in entries for t in e.get("tags", [])})

    st.markdown('<div class="pb-greet">🔑 আমার পাসওয়ার্ড</div>', unsafe_allow_html=True)
    f1, f2 = st.columns([4, 2])
    query = f1.text_input("🔍 স্মার্ট সার্চ", placeholder="ওয়েবসাইট, ইউজারনেম, ট্যাগ বা নোট লিখুন…", key="vault_q")
    mode = f2.selectbox("সার্চের ধরন", ["সব", "Website", "Username", "ট্যাগ", "নোট"])
    cat_pick = st.pills("ক্যাটাগরি", cats, format_func=lambda c: f"{cat_icon(c)} {c}", key="cat_pill")

    with st.expander("🎛 আরও ফিল্টার, সাজানো ও ভিউ", expanded=False):
        g1, g2, g3 = st.columns(3)
        only_fav = g1.toggle("⭐ শুধু ফেভারিট")
        only_weak = g2.toggle("⚠️ শুধু দুর্বল/পুনরায় ব্যবহৃত")
        only_old = g3.toggle("🕰 শুধু পুরোনো")
        h1, h2, h3 = st.columns(3)
        tag_pick = h1.selectbox("ট্যাগ", ["সব ট্যাগ"] + all_tags)
        sort = h2.selectbox("সাজান", ["সম্প্রতি ব্যবহৃত", "নতুন আগে", "পুরোনো আগে", "নাম (A-Z)", "নাম (Z-A)", "শক্তি (কম আগে)"])
        page_size = h3.selectbox("প্রতি পেজে", [12, 24, 48, "সব"])
        v1, v2 = st.columns(2)
        view = v1.segmented_control("ভিউ", ["Grid", "List", "Table"], default="Grid", key="view_mode") or "Grid"
        ncols = v2.segmented_control("Grid কলাম", [2, 3, 4], default=3, key="grid_cols") or 3

    q = query.strip().lower()
    result = []
    for e in entries:
        if cat_pick and e["category"] != cat_pick:
            continue
        if only_fav and not e.get("favorite"):
            continue
        fl = pw_flags(e, reuse)
        if only_weak and not ({"weak", "reused"} & set(fl)):
            continue
        if only_old and "old" not in fl:
            continue
        if tag_pick != "সব ট্যাগ" and tag_pick not in e.get("tags", []):
            continue
        if q:
            web = (e["title"] + " " + e.get("url", "")).lower()
            usr = (e.get("username", "") + " " + e.get("email", "") + " " + e.get("mobile", "")).lower()
            tg = " ".join(e.get("tags", [])).lower()
            nt = (e.get("notes", "") + " " + " ".join(f"{c.get('label', '')} {c.get('value', '')}" for c in e.get("custom", [])
                                                       if not c.get("secret"))).lower()
            hit = {"Website": q in web, "Username": q in usr, "ট্যাগ": q in tg, "নোট": q in nt,
                   "সব": q in web or q in usr or q in tg or q in nt}[mode]
            if not hit:
                continue
        result.append(e)

    if sort == "সম্প্রতি ব্যবহৃত":
        result.sort(key=lambda x: x.get("last_accessed") or x["created"], reverse=True)
    elif sort == "নতুন আগে":
        result.sort(key=lambda x: x["created"], reverse=True)
    elif sort == "পুরোনো আগে":
        result.sort(key=lambda x: x["created"])
    elif sort == "নাম (A-Z)":
        result.sort(key=lambda x: x["title"].lower())
    elif sort == "নাম (Z-A)":
        result.sort(key=lambda x: x["title"].lower(), reverse=True)
    else:
        result.sort(key=lambda x: strength(x["password"])[0])

    total = len(result)
    st.caption(f"{total} টি ফলাফল")
    if not total:
        st.info("কোনো পাসওয়ার্ড পাওয়া যায়নি। বাম মেনু থেকে ➕ নতুন পাসওয়ার্ড যোগ করুন।")
        return

    if view == "Table":
        st.dataframe([{"নাম": e["title"], "ক্যাটাগরি": e["category"], "ইউজারনেম": e.get("username", ""),
                       "ট্যাগ": ", ".join(e.get("tags", [])), "ফেভারিট": "⭐" if e.get("favorite") else "",
                       "শক্তি": strength(e["password"])[1], "সর্বশেষ দেখা": fmt(e.get("last_accessed"))} for e in result],
                     hide_index=True)
        st.caption("টেবিল ভিউতে পাসওয়ার্ড দেখানো হয় না। দেখতে Grid বা List ভিউ ব্যবহার করুন।")
        return

    if page_size != "সব" and total > page_size:
        pages = math.ceil(total / page_size)
        pg = st.number_input("পেজ নম্বর", 1, pages, 1)
        result = result[(pg - 1) * page_size: pg * page_size]

    if view == "Grid":
        cols = st.columns(int(ncols))
        for i, e in enumerate(result):
            with cols[i % int(ncols)]:
                entry_card(e, reuse)
    else:
        for e in result:
            entry_card(e, reuse)



# ================================================================ পেজ: নতুন যোগ
# ================================================================ পেজ: নতুন অ্যাকাউন্ট (সমৃদ্ধ ফর্ম)
PLATFORMS = {
    "Facebook": ("Social Media", "facebook.com"), "Instagram": ("Social Media", "instagram.com"),
    "WhatsApp": ("Social Media", "web.whatsapp.com"), "Telegram": ("Social Media", "web.telegram.org"),
    "TikTok": ("Social Media", "tiktok.com"), "YouTube": ("Social Media", "youtube.com"),
    "X (Twitter)": ("Social Media", "x.com"), "LinkedIn": ("Social Media", "linkedin.com"),
    "Snapchat": ("Social Media", "snapchat.com"), "Pinterest": ("Social Media", "pinterest.com"),
    "Reddit": ("Social Media", "reddit.com"), "Discord": ("Social Media", "discord.com"),
    "Messenger": ("Social Media", "messenger.com"),
    "Gmail": ("Email", "mail.google.com"), "Outlook / Hotmail": ("Email", "outlook.com"),
    "Yahoo Mail": ("Email", "mail.yahoo.com"), "Proton Mail": ("Email", "proton.me"), "iCloud Mail": ("Email", "icloud.com"),
    "bKash": ("Banking", "bkash.com"), "Nagad": ("Banking", "nagad.com.bd"), "Rocket": ("Banking", ""),
    "Upay": ("Banking", ""), "Dutch-Bangla Bank": ("Banking", "dutchbanglabank.com"),
    "BRAC Bank": ("Banking", "bracbank.com"), "City Bank": ("Banking", "thecitybank.com"),
    "Islami Bank": ("Banking", ""), "Sonali Bank": ("Banking", ""),
    "PayPal": ("Banking", "paypal.com"), "Payoneer": ("Banking", "payoneer.com"), "Wise": ("Banking", "wise.com"),
    "Binance": ("Banking", "binance.com"),
    "Amazon": ("Shopping", "amazon.com"), "Daraz": ("Shopping", "daraz.com.bd"), "eBay": ("Shopping", "ebay.com"),
    "AliExpress": ("Shopping", "aliexpress.com"), "Pathao": ("Shopping", "pathao.com"), "Foodpanda": ("Shopping", "foodpanda.com.bd"),
    "Steam": ("Gaming", "store.steampowered.com"), "Epic Games": ("Gaming", "epicgames.com"),
    "PlayStation": ("Gaming", "playstation.com"), "Xbox": ("Gaming", "xbox.com"), "Free Fire": ("Gaming", ""),
    "PUBG / BGMI": ("Gaming", ""), "Roblox": ("Gaming", "roblox.com"), "Netflix": ("Personal", "netflix.com"),
    "Spotify": ("Personal", "spotify.com"), "Google Account": ("Personal", "accounts.google.com"),
    "Microsoft Account": ("Personal", "account.microsoft.com"), "Apple ID": ("Personal", "appleid.apple.com"),
    "GitHub": ("Personal", "github.com"), "Dropbox": ("Personal", "dropbox.com"), "Zoom": ("Personal", "zoom.us"),
    "Canva": ("Personal", "canva.com"), "ChatGPT": ("Personal", "chatgpt.com"), "Grameenphone": ("Personal", "grameenphone.com"),
    "Robi": ("Personal", "robi.com.bd"), "Banglalink": ("Personal", "banglalink.net"),
}
PICK = "— প্ল্যাটফর্ম বেছে নিন —"
OTHER = "✏️ অন্য (নিজে লিখুন)"
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def parse_date(s):
    try:
        return date.fromisoformat(s) if s else None
    except ValueError:
        return None


def custom_to_text(lst):
    return "\n".join(("🔒 " if c.get("secret") else "") + f'{c.get("label", "")}: {c.get("value", "")}' for c in lst)


def parse_custom(text):
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        secret = line.startswith("🔒")
        if secret:
            line = line[1:].strip()
        k, sep, v = line.partition(":")
        if sep and k.strip():
            out.append({"label": k.strip(), "value": v.strip(), "secret": secret})
    return out


def toggle_newcat():
    S.show_newcat = not S.get("show_newcat", False)


def add_cat_cb(n):
    name = (S.get(f"nc_name_{n}") or "").strip()
    icon = (S.get(f"nc_icon_{n}") or "📁").strip() or "📁"
    if not name:
        S[f"nc_msg_{n}"] = "ক্যাটাগরির নাম দিন।"
    elif name in S.db["categories"]:
        S[f"nc_msg_{n}"] = "এই নামে ক্যাটাগরি আগেই আছে।"
    else:
        S.db["categories"][name] = icon
        persist()
        S[f"ac_{n}"] = name
        S[f"nc_name_{n}"] = ""
        S[f"nc_msg_{n}"] = ""
        S.show_newcat = False
        st.toast(f"📁 ‘{name}’ ক্যাটাগরি যোগ হয়েছে")


def cf_add(n):
    S[f"cf_cnt_{n}"] = S.get(f"cf_cnt_{n}", 0) + 1


def cf_del(n):
    S[f"cf_cnt_{n}"] = max(S.get(f"cf_cnt_{n}", 0) - 1, 0)


def gen_pw_cb(n):
    S[f"apw_{n}"] = generate_password(16, True, True, True, True, True)
    S[f"ashow_{n}"] = True


def page_add():
    ptitle("➕ নতুন অ্যাকাউন্ট", "প্ল্যাটফর্ম বেছে নিন বা নিজে লিখুন — শুধু নাম ও পাসওয়ার্ড বাধ্যতামূলক নয়, বাকি সব ঐচ্ছিক")
    n = S.get("add_n", 0)
    cats = list(S.db["categories"].keys())

    # ---- ১. প্ল্যাটফর্ম
    with st.container(border=True):
        sec("🌐 অ্যাকাউন্ট / প্ল্যাটফর্ম")
        names = sorted(PLATFORMS.keys(), key=str.lower)
        p1, p2 = st.columns(2)
        pick = p1.selectbox("অ্যাকাউন্ট / প্ল্যাটফর্মের নাম *", [PICK, *names, OTHER], key=f"ap_{n}")
        if pick in PLATFORMS and S.get(f"ap_last_{n}") != pick:
            cat0, url0 = PLATFORMS[pick]
            if cat0 in S.db["categories"]:
                S[f"ac_{n}"] = cat0
            S[f"au_{n}"] = url0
        S[f"ap_last_{n}"] = pick
        if pick == OTHER:
            title = p2.text_input("প্ল্যাটফর্মের নাম লিখুন *", key=f"at_{n}", placeholder="যেমন: অফিস পোর্টাল")
        else:
            title = "" if pick == PICK else pick
            p2.caption("তালিকায় না থাকলে ‘অন্য (নিজে লিখুন)’ বেছে নিন। বেছে নিলে ক্যাটাগরি ও ওয়েবসাইট নিজে থেকে বসে যাবে।")

    # ---- ২. ক্যাটাগরি + নতুন ক্যাটাগরি
    with st.container(border=True):
        sec("📁 ক্যাটাগরি")
        k1, k2 = st.columns([4, 2])
        cat = k1.selectbox("ক্যাটাগরি", cats, key=f"ac_{n}", format_func=lambda c: f"{cat_icon(c)} {c}")
        k2.markdown("<div style='height:1.9rem'></div>", unsafe_allow_html=True)
        k2.button("➕ নতুন ক্যাটাগরি", key=f"ncb_{n}", on_click=toggle_newcat)
        if S.get("show_newcat"):
            m1, m2, m3 = st.columns([3, 1, 2])
            m1.text_input("নতুন ক্যাটাগরির নাম", key=f"nc_name_{n}", placeholder="যেমন: অফিস, শিক্ষা")
            m2.text_input("আইকন", value="📁", key=f"nc_icon_{n}", max_chars=4)
            m3.markdown("<div style='height:1.9rem'></div>", unsafe_allow_html=True)
            m3.button("✅ ক্যাটাগরি যোগ", key=f"nc_ok_{n}", on_click=add_cat_cb, args=(n,))
            if S.get(f"nc_msg_{n}"):
                st.error(S[f"nc_msg_{n}"])

    # ---- ৩. অ্যাকাউন্টের তথ্য
    with st.container(border=True):
        sec("👤 অ্যাকাউন্টের তথ্য")
        d1, d2 = st.columns(2)
        username = d1.text_input("ইউজারনেম / লগইন আইডি", key=f"an_{n}")
        email = d2.text_input("ইমেইল / Gmail", key=f"ae_{n}", placeholder="name@gmail.com")
        mobile = d1.text_input("মোবাইল নম্বর", key=f"am_{n}", placeholder="01XXXXXXXXX")
        opened = d2.date_input("অ্যাকাউন্ট খোলার তারিখ", value=None, min_value=date(1990, 1, 1),
                               max_value=datetime.now(TZ).date(), key=f"ad_{n}")
        url = d1.text_input("ওয়েবসাইট লিংক", key=f"au_{n}")
        tags = d2.text_input("ট্যাগ (কমা দিয়ে আলাদা করুন)", key=f"atg_{n}", placeholder="কাজ, জরুরি")

    # ---- ৪. পাসওয়ার্ড
    with st.container(border=True):
        sec("🔑 পাসওয়ার্ড ও 2FA")
        w1, w2 = st.columns([5, 1])
        kw = {"value": S["prefill_pw"]} if S.get("prefill_pw") else {}
        pw = w1.text_input("পাসওয়ার্ড (ফাঁকা রাখলে অটো তৈরি হবে)", key=f"apw_{n}", type="password", **kw)
        w2.markdown("<div style='height:1.9rem'></div>", unsafe_allow_html=True)
        w2.button("🎲", key=f"gen_{n}", on_click=gen_pw_cb, args=(n,), help="শক্তিশালী পাসওয়ার্ড তৈরি করুন")
        show = st.checkbox("👁 পাসওয়ার্ড দেখান", key=f"ashow_{n}")
        if pw:
            score, label = strength(pw)
            st.progress(score / 100, text=f"শক্তি: {label}")
            if show:
                st.code(pw, language=None)
        totp = st.text_input("2FA সিক্রেট কী (ঐচ্ছিক)", type="password", key=f"atp_{n}")

    # ---- ৫. কাস্টম তথ্য
    customs = []
    with st.container(border=True):
        sec("🧩 অন্যান্য কাস্টম তথ্য")
        st.caption("যেমন: রিকভারি ইমেইল, সিকিউরিটি প্রশ্ন, পিন, কাস্টমার আইডি। 🔒 দিলে তথ্যটি গোপন থাকবে।")
        cnt = S.get(f"cf_cnt_{n}", 0)
        for i in range(cnt):
            r1, r2, r3 = st.columns([3, 4, 1])
            lab = r1.text_input("নাম", key=f"cfl_{n}_{i}", placeholder="তথ্যের নাম", label_visibility="collapsed")
            val = r2.text_input("মান", key=f"cfv_{n}_{i}", placeholder="মান", label_visibility="collapsed")
            sc = r3.checkbox("🔒", key=f"cfs_{n}_{i}", help="গোপন তথ্য")
            if lab.strip() and val.strip():
                customs.append({"label": lab.strip(), "value": val.strip(), "secret": bool(sc)})
        b1, b2 = st.columns(2)
        b1.button("➕ আরও তথ্য যোগ করুন", key=f"cf_add_{n}", on_click=cf_add, args=(n,))
        if cnt:
            b2.button("➖ শেষটি সরান", key=f"cf_del_{n}", on_click=cf_del, args=(n,))

    # ---- ৬. নোট ও সংরক্ষণ
    with st.container(border=True):
        notes = st.text_area("📝 নোট (ঐচ্ছিক)", key=f"ano_{n}", height=90)
        fav = st.checkbox("⭐ ফেভারিটে রাখুন", key=f"afv_{n}")
        if st.button("💾 অ্যাকাউন্ট সংরক্ষণ করুন", key=f"asave_{n}"):
            if not title.strip():
                st.error("অ্যাকাউন্ট / প্ল্যাটফর্মের নাম দিন।")
            elif email.strip() and not EMAIL_RE.match(email.strip()):
                st.error("ইমেইল ঠিকানাটি সঠিক নয়।")
            else:
                auto = not pw
                if auto:
                    pw = generate_password(16, True, True, True, True, True)
                ts = now()
                S.db["entries"].append({
                    "id": uuid.uuid4().hex[:10], "title": title.strip(), "url": url.strip(), "username": username.strip(),
                    "email": email.strip(), "mobile": mobile.strip(), "opened": opened.isoformat() if opened else "",
                    "password": pw, "category": cat, "notes": notes.strip(), "tags": parse_tags(tags),
                    "custom": customs, "totp": totp.strip().replace(" ", ""), "favorite": fav, "created": ts, "updated": ts,
                    "pw_changed": ts, "last_accessed": None, "deleted_at": None, "history": [],
                })
                add_log("Created", title.strip())
                persist()
                S.pop("prefill_pw", None)
                S.add_n = n + 1
                st.toast("🎉 অ্যাকাউন্ট সংরক্ষিত" + (" (পাসওয়ার্ড অটো-জেনারেটেড)" if auto else ""))
                st.balloons()
                st.rerun()



# ================================================================ পেজ: নোট
def page_notes():
    st.markdown('<div class="pb-greet">📝 সিকিউর নোট</div><div class="pb-sub">কার্ড নম্বর, ওয়াইফাই পাসওয়ার্ড, রিকভারি কোড ইত্যাদি নিরাপদে রাখুন</div>',
                unsafe_allow_html=True)
    notes = S.db["notes"]
    with st.expander("➕ নতুন নোট যোগ করুন", expanded=not notes):
        with st.form("add_note", clear_on_submit=True):
            t = st.text_input("শিরোনাম")
            b = st.text_area("বিষয়বস্তু", height=140)
            ok = st.form_submit_button("💾 নোট সংরক্ষণ")
        if ok:
            if not t.strip():
                st.error("শিরোনাম দিন।")
            else:
                ts = now()
                notes.append({"id": uuid.uuid4().hex[:10], "title": t.strip(), "body": b, "pinned": False,
                              "created": ts, "updated": ts})
                add_log("Created", "নোট: " + t.strip())
                persist()
                st.toast("📝 নোট সংরক্ষিত")
                st.rerun()
    if not notes:
        st.info("এখনো কোনো নোট নেই।")
        return

    q = st.text_input("🔍 নোট সার্চ", key="note_q").strip().lower()
    shown = [n for n in notes if not q or q in n["title"].lower() or q in n["body"].lower()]
    shown.sort(key=lambda n: (not n.get("pinned"), n["updated"]), reverse=False)
    shown.sort(key=lambda n: n.get("pinned", False), reverse=True)
    cols = st.columns(3)
    for i, n in enumerate(shown):
        nid = n["id"]
        with cols[i % 3]:
            with st.container(border=True):
                st.markdown(f'<div class="pb-title">{"📌 " if n.get("pinned") else ""}{esc(n["title"])}</div>',
                            unsafe_allow_html=True)
                key = "note_" + nid
                if key in S.revealed:
                    st.text(n["body"] or "(ফাঁকা)")
                else:
                    st.markdown("`••••••••••`")
                st.markdown(f'<div class="pb-muted">আপডেট: {fmt(n["updated"])}</div>', unsafe_allow_html=True)
                a, b, c = st.container(key="btnrow_n" + nid).columns(3)

                def _toggle(k=key):
                    S.revealed.symmetric_difference_update({k})

                def _pin(x=n):
                    x["pinned"] = not x.get("pinned")
                    persist()

                def _del(x=n):
                    S.db["notes"] = [m for m in S.db["notes"] if m["id"] != x["id"]]
                    add_log("Deleted", "নোট: " + x["title"])
                    persist()
                    st.toast("🗑 নোট মুছে ফেলা হয়েছে")

                a.button("🙈" if key in S.revealed else "👁", key="nv_" + nid, on_click=_toggle, help="দেখান / লুকান")
                b.button("📌", key="np_" + nid, on_click=_pin, help="পিন")
                c.button("🗑", key="nd_" + nid, on_click=_del, help="মুছুন")
                with st.expander("✏️ এডিট"):
                    with st.form("ne_" + nid):
                        nt = st.text_input("শিরোনাম", n["title"])
                        nb = st.text_area("বিষয়বস্তু", n["body"], height=120)
                        sv = st.form_submit_button("💾 আপডেট")
                    if sv and nt.strip():
                        n.update(title=nt.strip(), body=nb, updated=now())
                        add_log("Updated", "নোট: " + n["title"])
                        persist()
                        st.rerun()



# ================================================================ পেজ: জেনারেটর
def page_generator():
    st.markdown('<div class="pb-greet">🎲 পাসওয়ার্ড জেনারেটর</div>', unsafe_allow_html=True)
    with st.container(border=True):
        kind = st.segmented_control("ধরন", ["র‍্যান্ডম", "পাসফ্রেজ", "PIN"], default="র‍্যান্ডম", key="gen_kind") or "র‍্যান্ডম"
        if kind == "র‍্যান্ডম":
            length = st.slider("দৈর্ঘ্য", 8, 64, 18)
            c1, c2, c3, c4, c5 = st.columns(5)
            lo, up = c1.checkbox("a-z", True), c2.checkbox("A-Z", True)
            di, sy = c3.checkbox("0-9", True), c4.checkbox("#@!", True)
            na = c5.checkbox("O/0/l/1 বাদ", True)
            sig = (kind, length, lo, up, di, sy, na)
            maker = lambda: generate_password(length, lo, up, di, sy, na)
        elif kind == "পাসফ্রেজ":
            n = st.slider("শব্দ সংখ্যা", 3, 8, 4)
            c1, c2, c3 = st.columns(3)
            sep = c1.selectbox("বিভাজক", ["-", ".", "_", " "])
            cap = c2.checkbox("বড় হাতের অক্ষর", True)
            num = c3.checkbox("শেষে সংখ্যা", True)
            sig = (kind, n, sep, cap, num)
            maker = lambda: generate_passphrase(n, sep, cap, num)
        else:
            ln = st.slider("PIN এর দৈর্ঘ্য", 4, 12, 6)
            sig = (kind, ln)
            maker = lambda: "".join(secrets.choice(string.digits) for _ in range(ln))

        regen = st.button("🔄 নতুন তৈরি করুন", key="gen_btn")
        if regen or S.get("gen_sig") != sig or "gen_pw" not in S:
            S.gen_pw, S.gen_sig = maker(), sig
        secret_widget([("জেনারেটেড", S.gen_pw)], S.db["settings"]["clipboard_sec"])
        score, label = strength(S.gen_pw)
        st.progress(score / 100, text=f"শক্তি: {label} • আনুমানিক এনট্রপি: {entropy_bits(S.gen_pw)} বিট")

        def use_pw():
            S.prefill_pw = S.gen_pw
            S.nav = PAGES[2]
        st.button("➕ এই পাসওয়ার্ড দিয়ে নতুন এন্ট্রি", on_click=use_pw, key="use_gen")



# ================================================================ লগইন মনিটরিং
def record_fail():
    try:
        data = json.loads(ATTEMPTS_FILE.read_text(encoding="utf-8")) if ATTEMPTS_FILE.exists() else []
    except (ValueError, OSError):
        data = []
    data.append(now())
    try:
        ATTEMPTS_FILE.write_text(json.dumps(data[-50:]), encoding="utf-8")
    except OSError:
        pass


def record_login():
    try:
        data = json.loads(ATTEMPTS_FILE.read_text(encoding="utf-8")) if ATTEMPTS_FILE.exists() else []
    except (ValueError, OSError):
        data = []
    S.db["logins"].append({"time": now(), "failed_before": len(data), "fail_times": data[-5:]})
    S.db["logins"] = S.db["logins"][-200:]
    persist()
    try:
        ATTEMPTS_FILE.unlink(missing_ok=True)
    except OSError:
        pass


# ================================================================ পেজ: 2FA অথেনটিকেটর
TOTP_TEMPLATE = """
<style>
 body{margin:0;font-family:system-ui,sans-serif;color:__TEXT__}
 .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(215px,1fr));gap:14px}
 .t{position:relative;background:__INPUTBG__;border:1px solid __BORDER__;border-radius:18px;padding:14px 16px;cursor:pointer;
    overflow:hidden;box-shadow:0 8px 20px __SHADOW__;animation:in .5s both;
    transition:transform .2s cubic-bezier(.34,1.56,.64,1),box-shadow .2s}
 .t:hover{transform:translateY(-4px);box-shadow:0 14px 28px __GLOW__}
 .t:active{transform:translateY(3px) scale(.95);box-shadow:inset 0 4px 12px rgba(0,0,0,.25)}
 @keyframes in{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:none}}
 .n{font-weight:700;font-size:14px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:135px}
 .a{font-size:11px;color:__MUTED__;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:135px}
 .c{font-family:ui-monospace,monospace;font-size:29px;font-weight:800;letter-spacing:3px;margin-top:8px;
    background:linear-gradient(90deg,__A1__,__A2__,__A3__);-webkit-background-clip:text;background-clip:text;color:transparent}
 .r{position:absolute;right:12px;top:12px}
 .r circle{fill:none;stroke-width:4}
 .r .bg{stroke:__BORDER__}
 .r .fg{stroke:__A2__;stroke-linecap:round;transition:stroke-dashoffset 1s linear,stroke .3s}
 .low .fg{stroke:#EF4444}
 .low .c{animation:blink 1s infinite}
 @keyframes blink{50%{opacity:.45}}
 small{display:block;margin-top:10px;height:16px;color:__MUTED__;font-size:12px}
</style>
<div class="grid" id="g"></div><small id="st"></small>
<script>
const D = __DATA__;
const g = document.getElementById('g'), st = document.getElementById('st');
let timer = null;
async function writeClip(t){
  try { await navigator.clipboard.writeText(t); return true; }
  catch(e){
    const ta = document.createElement('textarea'); ta.value = t; document.body.appendChild(ta);
    ta.select(); let ok = false; try { ok = document.execCommand('copy'); } catch(_){}
    document.body.removeChild(ta); return ok;
  }
}
async function doCopy(text){
  if (!text) return;
  const ok = await writeClip(text);
  if (!ok){ st.textContent = 'কপি হয়নি — হাতে লিখে নিন'; return; }
  let left = D.secs; st.textContent = '✅ কপি হয়েছে — ' + left + ' সেকেন্ড পর ক্লিপবোর্ড মুছবে';
  clearInterval(timer);
  timer = setInterval(async () => {
    left -= 1;
    if (left > 0) st.textContent = '✅ কপি হয়েছে — ' + left + ' সেকেন্ড পর ক্লিপবোর্ড মুছবে';
    else { clearInterval(timer); await writeClip(' '); st.textContent = '🧹 ক্লিপবোর্ড মুছে ফেলা হয়েছে'; }
  }, 1000);
}
function b32dec(s){
  const a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; s = s.replace(/[\\s=-]/g, '').toUpperCase(); let bits = '';
  for (const c of s){ const v = a.indexOf(c); if (v < 0) continue; bits += v.toString(2).padStart(5, '0'); }
  const out = []; for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.substr(i, 8), 2));
  return new Uint8Array(out);
}
async function totp(secret){
  const key = await crypto.subtle.importKey('raw', b32dec(secret), {name:'HMAC', hash:'SHA-1'}, false, ['sign']);
  const ctr = Math.floor(Date.now() / 30000); const buf = new ArrayBuffer(8); const dv = new DataView(buf);
  dv.setUint32(0, Math.floor(ctr / 4294967296)); dv.setUint32(4, ctr >>> 0);
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', key, buf)); const o = h[19] & 15;
  const n = ((h[o] & 0x7f) << 24) | (h[o+1] << 16) | (h[o+2] << 8) | h[o+3];
  return String(n % 1000000).padStart(6, '0');
}
const tiles = D.items.map((it, i) => {
  const t = document.createElement('div'); t.className = 't'; t.style.animationDelay = (i * 0.06) + 's';
  t.innerHTML = '<svg class="r" width="36" height="36" viewBox="0 0 40 40"><circle class="bg" cx="20" cy="20" r="16"/>' +
    '<circle class="fg" cx="20" cy="20" r="16" transform="rotate(-90 20 20)" stroke-dasharray="100.53" stroke-dashoffset="0"/></svg>' +
    '<div class="n"></div><div class="a"></div><div class="c">······</div>';
  t.querySelector('.n').textContent = it.name; t.querySelector('.a').textContent = it.account || '—';
  g.appendChild(t); const o = {t: t, code: ''}; t.onclick = () => doCopy(o.code); return o;
});
async function refresh(){
  const left = 30 - (Math.floor(Date.now() / 1000) % 30);
  for (let i = 0; i < D.items.length; i++){
    const el = tiles[i].t.querySelector('.c');
    try { const c = await totp(D.items[i].secret); tiles[i].code = c; el.textContent = c.slice(0,3) + ' ' + c.slice(3); }
    catch(e){ el.textContent = 'ত্রুটি'; }
    tiles[i].t.querySelector('.fg').style.strokeDashoffset = (100.53 * (1 - left / 30)).toFixed(2);
    tiles[i].t.classList.toggle('low', left <= 5);
  }
}
refresh(); setInterval(refresh, 1000);
  function fit(){ try { window.frameElement.style.height = (document.documentElement.scrollHeight + 6) + 'px'; } catch(e){} }
  fit(); window.addEventListener('resize', fit); setTimeout(fit, 300);
</script>
"""


def totp_sources():
    out = []
    for e in active_entries():
        if e.get("totp"):
            out.append({"name": e["title"], "account": e.get("username", ""), "secret": e["totp"]})
    for it in S.db["items"]:
        f = it["fields"]
        if it["type"] == "🔢 শুধু 2FA" and f.get("সিক্রেট কী"):
            out.append({"name": f.get("সার্ভিস/ইস্যুকারী") or it["title"], "account": f.get("অ্যাকাউন্ট", ""),
                        "secret": f["সিক্রেট কী"].replace(" ", "")})
    return out


def page_totp():
    ptitle("🔢 2FA অথেনটিকেটর", "প্রতি ৩০ সেকেন্ডে কোড বদলায় • কার্ডে ক্লিক করলেই কপি হবে")
    src = totp_sources()
    if not src:
        st.info("এখনো কোনো 2FA সিক্রেট নেই। পাসওয়ার্ড এডিটে “2FA সিক্রেট কী” দিন, অথবা ‘কার্ড ও আইডি’ থেকে “🔢 শুধু 2FA” আইটেম যোগ করুন।")
        st.button("💳 আইটেম যোগ করতে যান", on_click=go, args=(PAGES[4],), key="to_items")
        return
    q = st.text_input("🔍 সার্চ", key="totp_q").strip().lower()
    src = [s for s in src if q in (s["name"] + s["account"]).lower()]
    data = json.dumps({"items": src, "secs": int(S.db["settings"]["clipboard_sec"])}, ensure_ascii=False).replace("</", "<\\/")
    rows = math.ceil(max(len(src), 1) / 3)
    components.html(tokens(TOTP_TEMPLATE).replace("__DATA__", data), height=rows * 128 + 36)
    st.caption("🔒 সিক্রেট কী ভল্টের ভেতরে এনক্রিপ্টেড থাকে; কোড আপনার ব্রাউজারেই তৈরি হয়।")


# ================================================================ পেজ: কার্ড ও আইডি (আইটেম)
def secret_labels(it):
    if it["type"] == CUSTOM_TYPE:
        return set(it["fields"].keys())
    return {l for l, k in ITEM_TYPES.get(it["type"], []) if k.startswith("secret")}


def item_form_fields(typ, values, kp):
    out = {}
    if typ == CUSTOM_TYPE:
        txt = st.text_area("ফিল্ড (প্রতি লাইনে  নাম: মান)",
                           "\n".join(f"{k}: {v}" for k, v in values.items()), key=f"{kp}_custom", height=140)
        for line in txt.splitlines():
            k, _, v = line.partition(":")
            if k.strip() and _:
                out[k.strip()] = v.strip()
        return out
    for i, (label, kind) in enumerate(ITEM_TYPES[typ]):
        key, val = f"{kp}_{i}", values.get(label, "")
        if kind == "secret":
            out[label] = st.text_input(label, val, type="password", key=key)
        elif kind == "secretarea":
            out[label] = st.text_area(label, val, key=key, height=120)
        else:
            out[label] = st.text_input(label, val, key=key)
    return out


def item_toggle(key):
    S.revealed.symmetric_difference_update({key})


def item_fav(it):
    it["favorite"] = not it.get("favorite")
    persist()


def item_delete(it):
    S.db["items"] = [x for x in S.db["items"] if x["id"] != it["id"]]
    add_log("Deleted", "আইটেম: " + it["title"])
    persist()
    st.toast("🗑 আইটেম মুছে ফেলা হয়েছে")


def item_card(it):
    key = "item_" + it["id"]
    secs = secret_labels(it)
    shown = key in S.revealed
    with st.container(border=True):
        col = cat_color(it["type"])
        st.markdown(
            f'<div class="pb-bar" style="background:linear-gradient(90deg,{col},{cat_color(it["type"] + "x", 66)},{col})"></div>'
            f'<div class="pb-title">{esc(it["title"])}{" ⭐" if it.get("favorite") else ""}</div>'
            f'<span class="pb-chip">{esc(it["type"])}</span>', unsafe_allow_html=True)
        for label, val in it["fields"].items():
            if label not in secs and val:
                st.markdown(f"**{esc(label)}:** {esc(val)}")
        rows = [(l, v) for l, v in it["fields"].items() if l in secs and v]
        if rows and shown:
            secret_widget(rows, S.db["settings"]["clipboard_sec"])
        elif rows:
            st.markdown(f"🔑 `••••••••••`  · {len(rows)} টি গোপন ফিল্ড")
        st.markdown(f'<div class="pb-muted">আপডেট: {fmt(it.get("updated"))}</div>', unsafe_allow_html=True)
        a, b, c = st.container(key="btnrow_i" + it["id"]).columns(3)
        a.button("🙈" if shown else "👁", key="iv_" + it["id"], on_click=item_toggle, args=(key,), help="দেখান / লুকান")
        b.button("★" if it.get("favorite") else "☆", key="if_" + it["id"], on_click=item_fav, args=(it,), help="ফেভারিট")
        c.button("🗑", key="id_" + it["id"], on_click=item_delete, args=(it,), help="মুছুন")
        with st.expander("✏️ এডিট"):
            with st.form("ie_" + it["id"]):
                nt = st.text_input("শিরোনাম", it["title"])
                vals = item_form_fields(it["type"], it["fields"], "ie_" + it["id"])
                sv = st.form_submit_button("💾 আপডেট")
            if sv:
                it.update(title=nt.strip() or it["title"], fields=vals, updated=now())
                add_log("Updated", "আইটেম: " + it["title"])
                persist()
                st.rerun()


def page_items():
    ptitle("💳 কার্ড ও আইডি", "কার্ড, ব্যাংক, আইডি, ওয়াইফাই, লাইসেন্স, রিকভারি কোড — সব এক জায়গায়")
    types = list(ITEM_TYPES.keys())
    with st.expander("➕ নতুন আইটেম যোগ করুন", expanded=not S.db["items"]):
        typ = st.selectbox("ধরন", types, key="new_item_type")
        with st.form("add_item", clear_on_submit=True):
            title = st.text_input("শিরোনাম *", key=f"ni_title_{typ}")
            vals = item_form_fields(typ, {}, f"ni_{typ}")
            ok = st.form_submit_button("💾 সংরক্ষণ")
        if ok:
            if not title.strip():
                st.error("শিরোনাম দিন।")
            else:
                ts = now()
                S.db["items"].append({"id": uuid.uuid4().hex[:10], "type": typ, "title": title.strip(), "fields": vals,
                                      "favorite": False, "created": ts, "updated": ts})
                add_log("Created", "আইটেম: " + title.strip())
                persist()
                st.toast("✅ আইটেম সংরক্ষিত")
                st.balloons()
                st.rerun()
    if not S.db["items"]:
        st.info("এখনো কোনো আইটেম নেই।")
        return
    f1, f2 = st.columns([3, 2])
    pick = f1.pills("ধরন অনুযায়ী", types, key="item_filter")
    q = f2.text_input("🔍 সার্চ", key="item_q").strip().lower()
    shown_items = [i for i in S.db["items"] if (not pick or i["type"] == pick)
                   and (not q or q in i["title"].lower() or q in " ".join(map(str, i["fields"].values())).lower())]
    shown_items.sort(key=lambda i: (not i.get("favorite"), i["title"].lower()))
    st.caption(f"{len(shown_items)} টি আইটেম")
    cols = st.columns(3)
    for n, it in enumerate(shown_items):
        with cols[n % 3]:
            item_card(it)


# ================================================================ পেজ: ফাইল ভল্ট
FILE_ICONS = {"pdf": "📕", "png": "🖼", "jpg": "🖼", "jpeg": "🖼", "gif": "🖼", "doc": "📘", "docx": "📘", "xls": "📗",
              "xlsx": "📗", "txt": "📄", "zip": "🗜", "csv": "📊", "mp4": "🎬", "mp3": "🎵"}


def human_size(n: int) -> str:
    return f"{n / 1024:.0f} KB" if n < 1024 * 1024 else f"{n / 1024 / 1024:.2f} MB"


def delete_file(fid):
    f = next((x for x in S.db["files"] if x["id"] == fid), None)
    S.db["files"] = [x for x in S.db["files"] if x["id"] != fid]
    if f:
        add_log("Deleted", "ফাইল: " + f["name"])
    persist()
    st.toast("🗑 ফাইল মুছে ফেলা হয়েছে")


def page_files():
    ptitle("📎 ফাইল ভল্ট", "ছোট ফাইল (সর্বোচ্চ ২ MB) এনক্রিপ্ট করে ভল্টের ভেতরেই রাখুন — NID কপি, রিকভারি ফাইল, চুক্তিপত্র ইত্যাদি")
    n = S.get("file_up_n", 0)
    up = st.file_uploader("ফাইল বেছে নিন", accept_multiple_files=True, key=f"file_up_{n}")
    if up and st.button("📥 ভল্টে সংরক্ষণ করুন", key="file_save"):
        added = 0
        for f in up:
            data = f.getvalue()
            if len(data) > 2 * 1024 * 1024:
                st.error(f"{f.name}: ২ MB এর বেশি, যোগ হয়নি।")
                continue
            S.db["files"].append({"id": uuid.uuid4().hex[:10], "name": f.name, "size": len(data),
                                  "mime": f.type or "application/octet-stream", "data": b64e(data), "added": now()})
            add_log("Created", "ফাইল: " + f.name)
            added += 1
        if added:
            persist()
            S.file_up_n = n + 1
            st.toast(f"📎 {added} টি ফাইল সংরক্ষিত")
            st.rerun()
    files = S.db["files"]
    if not files:
        st.info("এখনো কোনো ফাইল নেই।")
        return
    total = sum(f["size"] for f in files)
    st.markdown(f'<span class="pb-chip ok">মোট {len(files)} টি ফাইল</span><span class="pb-chip">{human_size(total)}</span>',
                unsafe_allow_html=True)
    if total > 10 * 1024 * 1024:
        st.warning("ফাইল বেশি হলে ভল্ট ধীর হয়ে যেতে পারে। অপ্রয়োজনীয় ফাইল মুছে ফেলুন।")
    cols = st.columns(3)
    for i, f in enumerate(files):
        with cols[i % 3]:
            with st.container(border=True):
                ext = f["name"].rsplit(".", 1)[-1].lower() if "." in f["name"] else ""
                st.markdown(f'<div class="pb-title">{FILE_ICONS.get(ext, "📁")} {esc(f["name"])}</div>'
                            f'<div class="pb-muted">{human_size(f["size"])} • {fmt(f["added"])}</div>', unsafe_allow_html=True)
                a, b = st.container(key="btnrow_f" + f["id"]).columns(2)
                a.download_button("⬇️ ডাউনলোড", b64d(f["data"]), file_name=f["name"], mime=f["mime"], key="fd_" + f["id"])
                b.button("🗑 মুছুন", key="fx_" + f["id"], on_click=delete_file, args=(f["id"],))


# ================================================================ পেজ: সিকিউরিটি সেন্টার
def hibp_count(pw: str) -> int:
    """k-anonymity: শুধু SHA-1 এর প্রথম ৫ অক্ষর পাঠানো হয়, পাসওয়ার্ড কখনো নয়"""
    sha = hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()
    pre, suf = sha[:5], sha[5:]
    req = urllib.request.Request(f"https://api.pwnedpasswords.com/range/{pre}",
                                 headers={"User-Agent": "PasswordBook-Streamlit", "Add-Padding": "true"})
    with urllib.request.urlopen(req, timeout=8) as r:
        body = r.read().decode("utf-8", "ignore")
    for line in body.splitlines():
        h, _, c = line.partition(":")
        if h.strip() == suf:
            return int(c.strip() or 0)
    return 0


def run_breach_scan(entries):
    by_pw = {}
    for e in entries:
        by_pw.setdefault(e["password"], []).append(e["title"])
    uniq = list(by_pw.items())[:150]
    hits, bar = [], st.progress(0.0, text="স্ক্যান চলছে…")
    try:
        for i, (pw, titles) in enumerate(uniq):
            c = hibp_count(pw)
            if c > 0:
                hits.append({"titles": titles, "count": c})
            bar.progress((i + 1) / max(len(uniq), 1), text=f"স্ক্যান চলছে… {i + 1}/{len(uniq)}")
            time.sleep(0.05)
        S.breach = {"time": now(), "checked": len(uniq), "hits": hits, "error": None}
    except (urllib.error.URLError, OSError, ValueError) as ex:
        S.breach = {"time": now(), "checked": 0, "hits": [], "error": str(ex)}
    bar.empty()


def fix_entry(eid, title):
    S.edit_id = eid
    S.vault_q = title
    S.pop("cat_pill", None)
    S.nav = PAGES[1]


def security_checks(entries):
    reuse = Counter(e["password"] for e in entries)
    od = S.db["settings"]["old_days"]

    def uname_in_pw(e):
        u = (e.get("username") or "").split("@")[0].lower()
        return len(u) >= 3 and u in e["password"].lower()

    def has_seq(pw):
        low = pw.lower()
        for base in ("0123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl"):
            for i in range(len(base) - 3):
                w = base[i:i + 4]
                if w in low or w[::-1] in low:
                    return True
        return False

    return [
        ("⚠️", "দুর্বল পাসওয়ার্ড", "শক্তি স্কোর ৪০ এর কম", [e for e in entries if strength(e["password"])[0] < 40]),
        ("📏", "খুব ছোট পাসওয়ার্ড", "১০ অক্ষরের কম", [e for e in entries if len(e["password"]) < 10]),
        ("🧩", "অনুমানযোগ্য প্যাটার্ন", "জনপ্রিয় পাসওয়ার্ড বা ধারাবাহিক অক্ষর/সংখ্যা",
         [e for e in entries if e["password"].lower() in COMMON_PASSWORDS or has_seq(e["password"])]),
        ("♻️", "একই পাসওয়ার্ড একাধিক জায়গায়", "একটি ফাঁস হলে সবগুলো ঝুঁকিতে", [e for e in entries if reuse[e["password"]] > 1]),
        ("🕰", "পুরোনো পাসওয়ার্ড", f"{od} দিনের বেশি বদলানো হয়নি",
         [e for e in entries if days_since(e.get("pw_changed") or e["created"]) > od]),
        ("👤", "ইউজারনেম পাসওয়ার্ডে আছে", "সহজে অনুমান করা যায়", [e for e in entries if uname_in_pw(e)]),
        ("🔓", "অনিরাপদ (http) সাইট", "https ব্যবহার করা ভালো", [e for e in entries if (e.get("url") or "").lower().startswith("http://")]),
        ("🔢", "গুরুত্বপূর্ণ অ্যাকাউন্টে 2FA সিক্রেট নেই", "Email / Banking / Social Media (বাইরের অ্যাপে থাকলে উপেক্ষা করুন)",
         [e for e in entries if e["category"] in ("Email", "Banking", "Social Media") and not e.get("totp")]),
    ]


def page_security():
    ptitle("🛡 সিকিউরিটি সেন্টার", "আপনার পাসওয়ার্ডগুলোর দুর্বলতা খুঁজে বের করুন ও ঠিক করুন")
    entries = active_entries()
    if not entries:
        st.info("বিশ্লেষণের জন্য আগে কিছু পাসওয়ার্ড যোগ করুন।")
        return
    reuse = Counter(e["password"] for e in entries)
    score, weak, reused, old = health(entries, reuse)
    checks = security_checks(entries)

    c1, c2 = st.columns([1, 2])
    with c1:
        with st.container(border=True):
            sec("সামগ্রিক স্কোর")
            score_ring(score)
    with c2:
        with st.container(border=True):
            sec("📋 চেকলিস্ট")
            body = ""
            for i, (ic, title, _, lst) in enumerate(checks):
                ok = not lst
                col = "#10B981" if ok else ("#EF4444" if i in (0, 3, 2) else "#F59E0B")
                body += (f'<div class="pb-ti" style="--c:{col};animation-delay:{i * 0.07:.2f}s">{ic} {title} — '
                         f'<b>{"✅ ঠিক আছে" if ok else f"{len(lst)} টি সমস্যা"}</b></div>')
            st.markdown(f'<div class="pb-tl">{body}</div>', unsafe_allow_html=True)

    with st.container(border=True):
        sec("🌐 ডেটা ব্রিচ স্ক্যান (Have I Been Pwned)")
        st.caption("আপনার পাসওয়ার্ড কখনো ইন্টারনেটে যায় না — শুধু হ্যাশের প্রথম ৫ অক্ষর পাঠিয়ে পরিচিত ফাঁস হওয়া পাসওয়ার্ডের সাথে মেলানো হয়। সার্ভার ইন্টারনেটে যুক্ত থাকতে হবে।")
        if st.button("🔍 এখনই স্ক্যান চালান", key="breach_btn"):
            run_breach_scan(entries)
        res = S.get("breach")
        if res:
            if res["error"]:
                st.error(f"স্ক্যান করা যায়নি (নেটওয়ার্ক সমস্যা হতে পারে): {res['error']}")
            elif res["hits"]:
                st.error(f"🚨 {len(res['hits'])} টি পাসওয়ার্ড পরিচিত ডেটা ফাঁসে পাওয়া গেছে! দ্রুত বদলান।")
                for h in res["hits"]:
                    st.markdown(f'<span class="pb-chip bad">{h["count"]:,} বার ফাঁস</span> '
                                f'{esc(", ".join(h["titles"]))}', unsafe_allow_html=True)
            else:
                st.success(f"🎉 {res['checked']} টি ইউনিক পাসওয়ার্ড পরীক্ষা করা হয়েছে — কোনোটিই পরিচিত ফাঁসে পাওয়া যায়নি।")
            st.caption(f"সর্বশেষ স্ক্যান: {fmt(res['time'])}")

    sec("🔧 সমস্যাগুলো ঠিক করুন")
    for ic, title, desc, lst in checks:
        if not lst:
            continue
        with st.expander(f"{ic} {title} ({len(lst)})"):
            st.caption(desc)
            for e in lst[:30]:
                a, b = st.columns([4, 1])
                a.markdown(f"{cat_icon(e['category'])} **{esc(e['title'])}** — {esc(e.get('username'))}")
                b.button("✏️ ঠিক করুন", key=f"fx_{title}_{e['id']}", on_click=fix_entry, args=(e["id"], e["title"]))


# ================================================================ পেজ: পাসওয়ার্ড ইতিহাস
def restore_version(eid, pw):
    e = get_entry(eid)
    if e["password"] == pw:
        return
    e.setdefault("history", []).append({"pw": e["password"], "at": now()})
    e["password"], e["pw_changed"], e["updated"] = pw, now(), now()
    add_log("Updated", e["title"])
    persist()
    st.toast("↩️ পুরোনো পাসওয়ার্ড ফিরিয়ে আনা হয়েছে")


def page_history():
    ptitle("🕘 পাসওয়ার্ড ইতিহাস", "প্রতিটি পরিবর্তন চিরকাল সংরক্ষিত থাকে — কোনো সীমা নেই")
    entries = active_entries()
    changes = sum(len(e.get("history", [])) for e in entries)
    with_hist = sorted([e for e in entries if e.get("history")], key=lambda e: len(e["history"]), reverse=True)
    kpi_tiles([("🔄", changes, "মোট পরিবর্তন", "#6D5DFB", "#8B5CF6"),
               ("🔑", len(with_hist), "যেগুলোর ইতিহাস আছে", "#10B981", "#34D399"),
               ("📦", len(entries), "মোট পাসওয়ার্ড", "#F59E0B", "#FBBF24")])
    if with_hist:
        with st.container(border=True):
            sec("🏆 সবচেয়ে বেশি বদলানো")
            top = with_hist[:5]
            mx = len(top[0]["history"])
            st.markdown("".join(
                f'<div class="pb-brow"><div><span>{esc(e["title"])}</span><b>{len(e["history"])} বার</b></div>'
                f'<div class="pb-hbar"><i style="--w:{len(e["history"]) / mx * 100:.0f}%;--c:{cat_color(e["title"])}"></i></div></div>'
                for e in top), unsafe_allow_html=True)
    if not entries:
        st.info("কোনো পাসওয়ার্ড নেই।")
        return
    ordered = with_hist + [e for e in entries if not e.get("history")]
    eid = st.selectbox("পাসওয়ার্ড বেছে নিন", [e["id"] for e in ordered],
                       format_func=lambda i: f"{get_entry(i)['title']} — {len(get_entry(i).get('history', []))} বার পরিবর্তিত")
    e = get_entry(eid)
    show = st.toggle("👁 পাসওয়ার্ডগুলো দেখান", key="hist_show")
    hist = e.get("history", [])
    versions, start = [], e["created"]
    for h in hist:
        versions.append((h["pw"], start, h["at"]))
        start = h["at"]
    versions.append((e["password"], start, None))
    st.markdown(f"**{cat_icon(e['category'])} {esc(e['title'])}** — মোট {len(versions)} টি সংস্করণ")
    for idx in range(len(versions) - 1, -1, -1):
        pw, s_at, e_at = versions[idx]
        current = e_at is None
        days = days_since(s_at) if current else max((datetime.fromisoformat(e_at) - datetime.fromisoformat(s_at)).days, 0)
        with st.container(border=True):
            c1, c2, c3 = st.columns([3, 2, 1])
            tag = '<span class="pb-chip ok">বর্তমান</span>' if current else f'<span class="pb-chip">সংস্করণ {idx + 1}</span>'
            c1.markdown(f'{tag}<br><span class="pb-muted">শুরু: {fmt(s_at)}<br>{"এখনো চলছে" if current else "শেষ: " + fmt(e_at)} • {days} দিন ব্যবহৃত</span>',
                        unsafe_allow_html=True)
            c2.code(pw if show else "•" * 10, language=None)
            c2.caption(f"শক্তি: {strength(pw)[1]}")
            if not current:
                c3.button("↩️ ফিরে যান", key=f"rv_{eid}_{idx}", on_click=restore_version, args=(eid, pw))
    if not hist:
        st.info("এই পাসওয়ার্ড এখনো বদলানো হয়নি।")


# ================================================================ পেজ: রিমাইন্ডার
def add_months(d: date, n: int) -> date:
    m = d.month - 1 + n
    y, m = d.year + m // 12, m % 12 + 1
    return date(y, m, min(d.day, calendar.monthrange(y, m)[1]))


def rem_done(rid):
    r = next(x for x in S.db["reminders"] if x["id"] == rid)
    if r.get("repeat") in ("monthly", "yearly"):
        d = date.fromisoformat(r["due"])
        r["due"] = add_months(d, 1 if r["repeat"] == "monthly" else 12).isoformat()
        st.toast("🔁 পরবর্তী তারিখে সরানো হয়েছে")
    else:
        r["done"] = True
        st.toast("✅ সম্পন্ন")
    persist()


def rem_delete(rid):
    S.db["reminders"] = [x for x in S.db["reminders"] if x["id"] != rid]
    persist()


def page_reminders():
    ptitle("📅 রিমাইন্ডার", "কার্ডের মেয়াদ, ডোমেইন রিনিউ, পাসওয়ার্ড বদলানো — কিছু ভুলবেন না")
    with st.expander("➕ নতুন রিমাইন্ডার", expanded=not S.db["reminders"]):
        with st.form("add_rem", clear_on_submit=True):
            c1, c2, c3 = st.columns([3, 2, 2])
            title = c1.text_input("কী মনে করাবো? *")
            due = c2.date_input("তারিখ", value=datetime.now(TZ).date() + timedelta(days=7))
            rep = c3.selectbox("পুনরাবৃত্তি", ["none", "monthly", "yearly"],
                               format_func={"none": "একবার", "monthly": "প্রতি মাসে", "yearly": "প্রতি বছর"}.get)
            note = st.text_input("নোট (ঐচ্ছিক)")
            ok = st.form_submit_button("💾 যোগ করুন")
        if ok:
            if not title.strip():
                st.error("শিরোনাম দিন।")
            else:
                S.db["reminders"].append({"id": uuid.uuid4().hex[:10], "title": title.strip(), "due": due.isoformat(),
                                          "repeat": rep, "note": note.strip(), "done": False})
                persist()
                st.toast("📅 রিমাইন্ডার যোগ হয়েছে")
                st.rerun()
    up = upcoming_reminders(200)
    if not up:
        st.info("কোনো সক্রিয় রিমাইন্ডার নেই।")
    cols = st.columns(2)
    for i, (d, r) in enumerate(up):
        cls = "bad" if d < 0 else ("warn" if d <= 7 else "ok")
        label = f"⏰ {-d} দিন আগে শেষ হয়েছে" if d < 0 else ("🔔 আজই" if d == 0 else f"⏳ {d} দিন বাকি")
        with cols[i % 2]:
            with st.container(border=True):
                rep = {"none": "", "monthly": " • 🔁 মাসিক", "yearly": " • 🔁 বার্ষিক"}.get(r.get("repeat"), "")
                st.markdown(f'<div class="pb-title">{esc(r["title"])}</div><span class="pb-chip {cls}">{label}</span>'
                            f'<div class="pb-muted">তারিখ: {r["due"]}{rep}</div>'
                            + (f'<div class="pb-muted">📝 {esc(r.get("note"))}</div>' if r.get("note") else ""),
                            unsafe_allow_html=True)
                a, b = st.container(key="btnrow_r" + r["id"]).columns(2)
                a.button("✅ সম্পন্ন", key="rd_" + r["id"], on_click=rem_done, args=(r["id"],))
                b.button("🗑 মুছুন", key="rx_" + r["id"], on_click=rem_delete, args=(r["id"],))
    done = [r for r in S.db["reminders"] if r.get("done")]
    if done:
        with st.expander(f"✔️ সম্পন্ন ({len(done)})"):
            for r in done:
                a, b = st.columns([4, 1])
                a.markdown(f"~~{esc(r['title'])}~~ — {r['due']}")
                b.button("🗑", key="rxd_" + r["id"], on_click=rem_delete, args=(r["id"],))
    old = [e for e in active_entries() if days_since(e.get("pw_changed") or e["created"]) > S.db["settings"]["old_days"]]
    if old:
        with st.expander(f"🔄 স্বয়ংক্রিয়: বদলানোর সময় হয়েছে ({len(old)})"):
            for e in old[:30]:
                st.markdown(f"- {cat_icon(e['category'])} **{esc(e['title'])}** — {days_since(e.get('pw_changed') or e['created'])} দিন আগে")


# ================================================================ পেজ: টুলস
def human_time(secs: float) -> str:
    if secs < 1:
        return "তাৎক্ষণিক"
    for lim, unit, div in ((60, "সেকেন্ড", 1), (3600, "মিনিট", 60), (86400, "ঘণ্টা", 3600),
                           (2592000, "দিন", 86400), (31536000, "মাস", 2592000), (3153600000, "বছর", 31536000)):
        if secs < lim:
            return f"{secs / div:.0f} {unit}"
    return f"{secs / 31536000:,.0f} বছর"


def analyze_password(pw: str):
    bits = entropy_bits(pw)
    issues, tips = [], []
    low = pw.lower()
    if len(pw) < 12:
        issues.append("দৈর্ঘ্য ১২ এর কম")
        tips.append("কমপক্ষে ১২–১৬ অক্ষর ব্যবহার করুন।")
    if low in COMMON_PASSWORDS:
        issues.append("খুব জনপ্রিয় পাসওয়ার্ড")
        bits = min(bits, 12)
    if re.search(r"(.)\1{2,}", pw):
        issues.append("একই অক্ষর পরপর বারবার")
        bits -= 8
    for base in ("0123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl"):
        if any(base[i:i + 4] in low or base[i:i + 4][::-1] in low for i in range(len(base) - 3)):
            issues.append("ধারাবাহিক অক্ষর/সংখ্যা (যেমন 1234, abcd)")
            bits -= 10
            break
    if re.search(r"(19|20)\d{2}", pw):
        issues.append("সাল/জন্মবছরের মতো অংশ আছে")
        bits -= 6
    if not any(c.isupper() for c in pw):
        tips.append("বড় হাতের অক্ষর যোগ করুন।")
    if not any(c.isdigit() for c in pw):
        tips.append("সংখ্যা যোগ করুন।")
    if not any(not c.isalnum() for c in pw):
        tips.append("বিশেষ চিহ্ন (!@#) যোগ করুন।")
    return max(bits, 0), issues, tips


def text_encrypt(text: str, passphrase: str) -> str:
    salt = os.urandom(16)
    return encrypt_db({"text": text}, derive_key(passphrase, salt), salt)


def page_tools():
    ptitle("🧰 টুলস", "দরকারি ছোট ছোট নিরাপত্তা সরঞ্জাম")
    t1, t2, t3, t4 = st.tabs(["🧪 শক্তি পরীক্ষা", "✉️ ইমেইল অ্যালিয়াস", "👤 ইউজারনেম জেনারেটর", "🔐 টেক্সট এনক্রিপ্ট/ডিক্রিপ্ট"])

    with t1:
        pw = st.text_input("যেকোনো পাসওয়ার্ড লিখে পরীক্ষা করুন (কোথাও সংরক্ষিত হয় না)", type="password", key="chk_pw")
        if pw:
            bits, issues, tips = analyze_password(pw)
            score = strength(pw)[0] if not issues else min(strength(pw)[0], 55)
            st.progress(score / 100, text=f"শক্তি: {strength(pw)[1]} • এনট্রপি ≈ {bits} বিট")
            secs = (2.0 ** min(bits, 400)) / 2 / 1e10
            k1, k2 = st.columns(2)
            k1.markdown(f'<div class="pb-card"><div class="pb-muted">অফলাইন হ্যাকিং (১০ বিলিয়ন চেষ্টা/সেকেন্ড)</div>'
                        f'<div class="pb-bigtitle" style="font-size:1.6rem;font-weight:800">{human_time(secs)}</div></div>',
                        unsafe_allow_html=True)
            k2.markdown(f'<div class="pb-card"><div class="pb-muted">দৈর্ঘ্য</div>'
                        f'<div class="pb-bigtitle" style="font-size:1.6rem;font-weight:800">{len(pw)} অক্ষর</div></div>',
                        unsafe_allow_html=True)
            for i in issues:
                st.markdown(f'<span class="pb-chip bad">⚠️ {i}</span>', unsafe_allow_html=True)
            for t in tips:
                st.markdown(f'<span class="pb-chip warn">💡 {t}</span>', unsafe_allow_html=True)
            if not issues and not tips:
                st.success("🎉 চমৎকার পাসওয়ার্ড!")

    with t2:
        st.caption("একই ইমেইলে সাইন-আপ করেও ট্র্যাক করা যায় কোন সাইট আপনার তথ্য ফাঁস করেছে। (Gmail, Outlook, Proton ইত্যাদি + অ্যালিয়াস সমর্থন করে)")
        base = st.text_input("আপনার মূল ইমেইল", placeholder="name@gmail.com", key="alias_base").strip()
        site = st.text_input("সাইট/সার্ভিসের নাম", placeholder="facebook", key="alias_site").strip().lower().replace(" ", "")
        if "@" in base and site:
            user, _, dom = base.partition("@")
            rnd = "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(5))
            st.code(f"{user}+{site}@{dom}", language=None)
            st.code(f"{user}+{site}.{rnd}@{dom}", language=None)
            if dom.lower() in ("gmail.com", "googlemail.com") and len(user) > 3:
                st.code(f"{user[:2]}.{user[2:]}@{dom}", language=None)
                st.caption("Gmail এ ডট (.) দিলেও একই ইনবক্সে মেইল আসে।")

    with t3:
        if st.button("🎲 নতুন ইউজারনেম তৈরি করুন", key="un_gen") or "un_list" not in S:
            S.un_list = [f"{secrets.choice(ADJECTIVES)}_{secrets.choice(NOUNS)}{secrets.randbelow(900) + 100}" for _ in range(8)]
        for u in S.un_list:
            st.code(u, language=None)

    with t4:
        st.caption("যেকোনো লেখা পাসফ্রেজ দিয়ে এনক্রিপ্ট করুন (AES-256-GCM) — নিরাপদে মেসেজ/নোট পাঠাতে কাজে লাগবে।")
        m1, m2 = st.tabs(["🔒 এনক্রিপ্ট", "🔓 ডিক্রিপ্ট"])
        with m1:
            txt = st.text_area("মূল লেখা", key="enc_txt", height=120)
            pp = st.text_input("পাসফ্রেজ", type="password", key="enc_pp")
            if st.button("🔒 এনক্রিপ্ট করুন", key="enc_btn"):
                if not txt or len(pp) < 6:
                    st.error("লেখা দিন এবং কমপক্ষে ৬ অক্ষরের পাসফ্রেজ দিন।")
                else:
                    st.code(text_encrypt(txt, pp), language=None)
        with m2:
            blob = st.text_area("এনক্রিপ্টেড টেক্সট", key="dec_txt", height=120)
            pp2 = st.text_input("পাসফ্রেজ", type="password", key="dec_pp")
            if st.button("🔓 ডিক্রিপ্ট করুন", key="dec_btn"):
                res = decrypt_db(blob.strip(), pp2)
                if res and "text" in res[0]:
                    st.success("সফল!")
                    st.code(res[0]["text"], language=None)
                else:
                    st.error("পাসফ্রেজ ভুল বা টেক্সট সঠিক নয়।")


# ================================================================ পেজ: নিরাপদ শেয়ার / ইমার্জেন্সি কিট
def shared_open_ui(prefix: str):
    skey = f"shared_{prefix}"
    up = st.file_uploader("শেয়ার ফাইল (.pbshare)", type=["pbshare", "json", "txt"], key=f"su_{prefix}")
    txt = st.text_area("অথবা এনক্রিপ্টেড টেক্সট পেস্ট করুন", key=f"st_{prefix}", height=90)
    pp = st.text_input("পাসফ্রেজ", type="password", key=f"sp_{prefix}")
    if st.button("🔓 খুলুন", key=f"sb_{prefix}"):
        blob = up.getvalue().decode("utf-8", "ignore") if up is not None else txt.strip()
        res = decrypt_db(blob, pp) if blob else None
        if not res or res[0].get("kind") != "share":
            st.error("ফাইল/টেক্সট বা পাসফ্রেজ সঠিক নয়।")
        else:
            payload = res[0]
            exp = payload.get("expires")
            if exp and datetime.now(TZ) > datetime.fromisoformat(exp):
                st.error(f"⏰ এই শেয়ারের মেয়াদ শেষ হয়ে গেছে ({fmt(exp)})।")
            else:
                S[skey] = payload
    payload = S.get(skey)
    if payload:
        st.success(f"✅ খোলা হয়েছে • তৈরি: {fmt(payload.get('created'))}" +
                   (f" • মেয়াদ: {fmt(payload['expires'])}" if payload.get("expires") else ""))
        if payload.get("message"):
            st.info(payload["message"])
        for i, e in enumerate(payload.get("entries", [])):
            with st.container(border=True):
                st.markdown(f'<div class="pb-title">{esc(e.get("title"))}</div>'
                            f'<div class="pb-muted">{esc(e.get("url"))}</div>', unsafe_allow_html=True)
                rows = [("ইউজারনেম", e["username"])] if e.get("username") else []
                rows.append(("পাসওয়ার্ড", e.get("password", "")))
                secret_widget(rows, 20)
                if e.get("notes"):
                    st.caption(f"📝 {e['notes']}")
        c1, c2 = st.columns(2)
        if prefix != "auth" and S.db is not None:
            if c1.button("📥 আমার ভল্টে ইমপোর্ট করুন", key=f"si_{prefix}"):
                ts = now()
                for e in payload.get("entries", []):
                    S.db["entries"].append({
                        "id": uuid.uuid4().hex[:10], "title": e.get("title", "শেয়ারকৃত"), "url": e.get("url", ""),
                        "username": e.get("username", ""), "password": e.get("password", ""), "category": "Personal",
                        "notes": e.get("notes", ""), "tags": ["শেয়ারকৃত"], "totp": "", "favorite": False,
                        "created": ts, "updated": ts, "pw_changed": ts, "last_accessed": None, "deleted_at": None, "history": []})
                add_log("Created", f"শেয়ার ইমপোর্ট ({len(payload.get('entries', []))} টি)")
                persist()
                S.pop(skey, None)
                st.toast("📥 ইমপোর্ট সম্পন্ন")
                st.rerun()
        if c2.button("❌ বন্ধ করুন", key=f"sc_{prefix}"):
            S.pop(skey, None)
            st.rerun()


def page_share():
    ptitle("🔗 নিরাপদ শেয়ার", "পাসওয়ার্ড অন্য কাউকে দিতে হলে এনক্রিপ্টেড ফাইল বানান — মেয়াদসহ। একই সুবিধা ইমার্জেন্সি কিট হিসেবেও কাজ করে।")
    t1, t2 = st.tabs(["📤 শেয়ার / ইমার্জেন্সি কিট তৈরি", "📥 শেয়ার ফাইল খুলুন"])
    with t1:
        entries = active_entries()
        if not entries:
            st.info("শেয়ার করার মতো পাসওয়ার্ড নেই।")
        else:
            pick = st.multiselect("কোন পাসওয়ার্ডগুলো শেয়ার করবেন?", [e["id"] for e in entries],
                                  format_func=lambda i: f"{cat_icon(get_entry(i)['category'])} {get_entry(i)['title']}")
            c1, c2 = st.columns(2)
            pp = c1.text_input("শেয়ারের পাসফ্রেজ (কমপক্ষে ৮ অক্ষর)", type="password", key="share_pp")
            exp = c2.selectbox("মেয়াদ", [0, 1, 24, 72, 168, 720],
                               format_func=lambda h: "মেয়াদ নেই" if h == 0 else (f"{h} ঘণ্টা" if h < 24 else f"{h // 24} দিন"))
            msg = st.text_area("বার্তা / জরুরি নির্দেশনা (ঐচ্ছিক)", height=90,
                               placeholder="যেমন: আমার কিছু হলে এই অ্যাকাউন্টগুলো এভাবে সামলাবেন…")
            inc_notes = st.checkbox("নোটও অন্তর্ভুক্ত করুন")
            if st.button("🔒 এনক্রিপ্টেড কিট তৈরি করুন", key="share_make"):
                if not pick or len(pp) < 8:
                    st.error("অন্তত একটি পাসওয়ার্ড বেছে নিন এবং ৮+ অক্ষরের পাসফ্রেজ দিন।")
                else:
                    payload = {"kind": "share", "created": now(), "message": msg.strip(),
                               "expires": (datetime.now(TZ) + timedelta(hours=exp)).isoformat(timespec="seconds") if exp else None,
                               "entries": [{"title": get_entry(i)["title"], "url": get_entry(i).get("url", ""),
                                            "username": get_entry(i).get("username", ""), "password": get_entry(i)["password"],
                                            "notes": get_entry(i).get("notes", "") if inc_notes else ""} for i in pick]}
                    salt = os.urandom(16)
                    S.share_blob = encrypt_db(payload, derive_key(pp, salt), salt)
                    add_log("Created", f"নিরাপদ শেয়ার ({len(pick)} টি)")
                    persist()
            if S.get("share_blob"):
                st.success("✅ তৈরি হয়েছে। ফাইল পাঠান, আর পাসফ্রেজ আলাদা মাধ্যমে জানান।")
                st.download_button("⬇️ শেয়ার ফাইল ডাউনলোড (.pbshare)", S.share_blob.encode("utf-8"),
                                   file_name="share.pbshare", mime="application/octet-stream", key="share_dl")
                with st.expander("টেক্সট হিসেবে দেখুন"):
                    st.code(S.share_blob, language=None)
    with t2:
        shared_open_ui("main")


# ================================================================ পেজ: অ্যাক্টিভিটি
def page_activity():
    ptitle("📜 অ্যাক্টিভিটি")
    tab1, tab2, tab3 = st.tabs(["পাসওয়ার্ডের সময়রেখা", "ইভেন্ট লগ", "🔐 লগইন ইতিহাস"])
    with tab1:
        rows = [{"নাম": e["title"], "ক্যাটাগরি": e["category"], "Password Created": fmt(e["created"]),
                 "Password Updated": fmt(e["updated"]), "Password Deleted": fmt(e.get("deleted_at")),
                 "Last Accessed": fmt(e.get("last_accessed")), "পরিবর্তন": len(e.get("history", []))}
                for e in S.db["entries"]]
        st.dataframe(rows, hide_index=True) if rows else st.info("এখনো কিছু নেই।")
    with tab2:
        icons = {"Created": "🟢", "Updated": "🟡", "Deleted": "🔴", "Restored": "🔵"}
        log = [{"সময়": fmt(l["time"]), "ঘটনা": f'{icons.get(l["action"], "•")} {l["action"]}', "নাম": l["title"]}
               for l in reversed(S.db["log"])]
        st.dataframe(log, hide_index=True) if log else st.info("লগ ফাঁকা।")
    with tab3:
        lg = [{"লগইনের সময়": fmt(x["time"]), "আগের ভুল চেষ্টা": x.get("failed_before", 0),
               "ভুল চেষ্টার সময়": ", ".join(fmt(t) for t in x.get("fail_times", [])) or "—"} for x in reversed(S.db["logins"])]
        st.dataframe(lg, hide_index=True) if lg else st.info("লগইন ইতিহাস এখনো নেই।")
        st.caption("কেউ ভুল মাস্টার পাসওয়ার্ড দিয়ে চেষ্টা করলে পরবর্তী সফল লগইনে এখানে ধরা পড়ে।")


# ================================================================ পেজ: সাহায্য
def page_help():
    ptitle("❓ সাহায্য ও টিপস", "অ্যাপের সব সুবিধা এক নজরে")
    with st.expander("🚀 শুরু করার ধাপ", expanded=True):
        st.markdown("1. **➕ নতুন যোগ** থেকে প্রথম পাসওয়ার্ড সংরক্ষণ করুন।\n"
                    "2. **🎲 জেনারেটর** দিয়ে শক্তিশালী পাসওয়ার্ড বানান।\n"
                    "3. **🛡 সিকিউরিটি সেন্টারে** স্কোর দেখুন ও দুর্বলগুলো ঠিক করুন।\n"
                    "4. সাইডবারের **দ্রুত ব্যাকআপ** দিয়ে নিয়মিত ফাইল ডাউনলোড করে রাখুন।")
    with st.expander("🔑 পাসওয়ার্ড ও ইতিহাস"):
        st.markdown("পাসওয়ার্ড বদলালে আগেরটি **চিরকাল** ইতিহাসে জমা থাকে। **🕘 পাসওয়ার্ড ইতিহাস** মেনুতে প্রতিটি সংস্করণ, কত দিন ব্যবহার হয়েছে, আর এক ক্লিকে আগের পাসওয়ার্ডে ফেরার সুবিধা আছে।")
    with st.expander("🔢 2FA অথেনটিকেটর"):
        st.markdown("সাইট থেকে QR কোডের সাথে যে **সিক্রেট কী** (টেক্সট) দেয়, সেটি পাসওয়ার্ডে বা ‘শুধু 2FA’ আইটেমে দিন। প্রতি ৩০ সেকেন্ডে নতুন কোড দেখাবে।")
    with st.expander("💳 কার্ড, আইডি, ওয়াইফাই, রিকভারি কোড"):
        st.markdown("‘কার্ড ও আইডি’ মেনুতে ৭টি রেডিমেড ধরন এবং নিজের মতো কাস্টম ধরন আছে। গোপন ফিল্ড ডিফল্টভাবে লুকানো থাকে।")
    with st.expander("✈️ ট্রাভেল মোড"):
        st.markdown("সাইডবারের টগলে চালু করলে সেটিংসে বেছে নেওয়া ক্যাটাগরির (ডিফল্ট: Banking) পাসওয়ার্ড সাময়িক লুকিয়ে যায় — ভ্রমণে বা অন্যের সামনে নিরাপদ থাকতে।")
    with st.expander("🔗 নিরাপদ শেয়ার ও ইমার্জেন্সি কিট"):
        st.markdown("বিশ্বস্ত কারো জন্য মেয়াদসহ এনক্রিপ্টেড ফাইল বানান। পাসফ্রেজ আলাদা মাধ্যমে দিন। লগইন পেজেও ‘শেয়ার ফাইল খুলুন’ অপশন আছে।")
    with st.expander("🛡 ডেটা ব্রিচ স্ক্যান"):
        st.markdown("Have I Been Pwned এর k-anonymity পদ্ধতিতে পাসওয়ার্ডের হ্যাশের প্রথম ৫ অক্ষর পাঠিয়ে মেলানো হয় — আপনার আসল পাসওয়ার্ড কখনো বাইরে যায় না।")
    with st.expander("⚠️ গুরুত্বপূর্ণ সীমাবদ্ধতা"):
        st.markdown("- Streamlit Cloud এ ফাইল স্থায়ী নয়; **নিয়মিত ব্যাকআপ** নিন।\n"
                    "- মাস্টার পাসওয়ার্ড ভুলে গেলে ডেটা ফেরত পাওয়া অসম্ভব।\n"
                    "- ব্রাউজারে স্ক্রিনশট পুরোপুরি আটকানো যায় না; এখানে শুধু ট্যাব বদলালে/PrintScreen এ ঝাপসা করা হয়।\n"
                    "- CSV এক্সপোর্ট এনক্রিপ্টেড নয়, ব্যবহারের পর মুছে ফেলুন।")


# ================================================================ পেজ: ট্র্যাশ
def page_trash():
    st.markdown('<div class="pb-greet">🗑 ট্র্যাশ</div>', unsafe_allow_html=True)
    trashed = [e for e in S.db["entries"] if e.get("deleted_at")]
    if not trashed:
        st.info("ট্র্যাশ ফাঁকা।")
        return
    if st.button("🧹 ট্র্যাশ খালি করুন (স্থায়ীভাবে)", key="empty_trash"):
        S.db["entries"] = [e for e in S.db["entries"] if not e.get("deleted_at")]
        persist()
        st.rerun()
    for e in trashed:
        with st.container(border=True):
            c1, c2, c3 = st.container(key="btnrow_t" + e["id"]).columns([4, 1, 1])
            c1.markdown(f"**{cat_icon(e['category'])} {esc(e['title'])}** — মুছেছেন: {fmt(e['deleted_at'])}")
            if c2.button("♻️ ফেরত", key=f"rs_{e['id']}"):
                e["deleted_at"] = None
                add_log("Restored", e["title"])
                persist()
                st.rerun()
            if c3.button("❌ স্থায়ী", key=f"pd_{e['id']}"):
                S.db["entries"] = [x for x in S.db["entries"] if x["id"] != e["id"]]
                persist()
                st.rerun()



# ================================================================ পেজ: সেটিংস
def import_csv(text: str) -> int:
    count = 0
    rdr = csv.DictReader(io.StringIO(text))
    for row in rdr:
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        title = row.get("title") or row.get("name") or row.get("url")
        pw = row.get("password")
        if not title or not pw:
            continue
        cat = row.get("category")
        if cat not in S.db["categories"]:
            cat = "Personal"
        ts = now()
        S.db["entries"].append({
            "id": uuid.uuid4().hex[:10], "title": title, "url": row.get("url", ""),
            "username": row.get("username", ""), "password": pw, "category": cat,
            "email": row.get("email", ""), "mobile": row.get("mobile", ""), "opened": row.get("opened", ""), "custom": [],
            "notes": row.get("notes", "") or row.get("note", ""), "tags": parse_tags(row.get("tags", "")),
            "totp": "", "favorite": False, "created": ts, "updated": ts, "pw_changed": ts,
            "last_accessed": None, "deleted_at": None, "history": [],
        })
        count += 1
    if count:
        add_log("Created", f"CSV ইমপোর্ট ({count} টি)")
        persist()
    return count


def page_settings():
    st.markdown('<div class="pb-greet">⚙️ সেটিংস</div>', unsafe_allow_html=True)
    stg = S.db["settings"]
    t0, t1, t2, t3, t4, t5 = st.tabs(["🎨 থিম ও UI", "🛡 নিরাপত্তা", "📁 ক্যাটাগরি", "🔑 মাস্টার পাসওয়ার্ড", "💾 ডেটা", "☁️ Google Sheet"])
    with t5:
        settings_sheet_tab()

    with t0:
        names = list(THEMES.keys())
        th = st.radio("থিম বেছে নিন", names, index=names.index(stg["theme"]), horizontal=True)
        an = st.toggle("✨ অ্যানিমেশন চালু", stg["animations"])
        sd = st.toggle("🔊 ক্লিক সাউন্ড", stg["sound"])
        if st.button("💾 প্রয়োগ করুন", key="apply_ui"):
            stg.update(theme=th, animations=an, sound=sd)
            persist()
            st.rerun()

    with t1:
        a = st.slider("অটো-লক (মিনিট নিষ্ক্রিয় থাকলে)", 1, 60, int(stg["autolock_min"]))
        b = st.slider("ক্লিপবোর্ড অটো-ক্লিয়ার (সেকেন্ড)", 5, 120, int(stg["clipboard_sec"]))
        od = st.slider("কত দিন পর পাসওয়ার্ড ‘পুরোনো’ ধরা হবে", 30, 365, int(stg["old_days"]))
        tc = st.multiselect("✈️ ট্রাভেল মোডে যেসব ক্যাটাগরি লুকানো থাকবে", list(S.db["categories"].keys()),
                            default=[x for x in stg.get("travel_cats", []) if x in S.db["categories"]])
        c = st.toggle("🙈 স্ক্রিনশট সুরক্ষা (ট্যাব বদলালে/PrintScreen চাপলে ঝাপসা)", stg["screen_protect"])
        if st.button("💾 সেটিংস সংরক্ষণ", key="save_sec"):
            stg.update(autolock_min=a, clipboard_sec=b, old_days=od, screen_protect=c, travel_cats=tc)
            persist()
            st.success("সংরক্ষিত হয়েছে।")
            st.rerun()

    with t2:
        with st.form("add_cat", clear_on_submit=True):
            c1, c2 = st.columns([3, 1])
            name = c1.text_input("নতুন ক্যাটাগরির নাম")
            icon = c2.text_input("আইকন (ইমোজি)", "📁", max_chars=4)
            ok = st.form_submit_button("➕ যোগ করুন")
        if ok:
            name = name.strip()
            if not name:
                st.error("নাম দিন।")
            elif name in S.db["categories"]:
                st.error("এই নামে ক্যাটাগরি আছে।")
            else:
                S.db["categories"][name] = icon.strip() or "📁"
                persist()
                st.rerun()
        st.markdown("**আইকন বদলান / ক্যাটাগরি মুছুন**")
        for name, icon in list(S.db["categories"].items()):
            c1, c2, c3 = st.columns([3, 1, 1])
            c1.markdown(f"{icon} **{esc(name)}**")
            new_icon = c2.text_input("আইকন", icon, key=f"ic_{name}", label_visibility="collapsed", max_chars=4)
            if new_icon != icon and new_icon.strip():
                S.db["categories"][name] = new_icon.strip()
                persist()
                st.rerun()
            if name not in DEFAULT_CATEGORIES and c3.button("🗑", key=f"dc_{name}"):
                for e in S.db["entries"]:
                    if e["category"] == name:
                        e["category"] = "Personal"
                del S.db["categories"][name]
                persist()
                st.rerun()
        st.caption("কাস্টম ক্যাটাগরি মুছলে সেই পাসওয়ার্ডগুলো 'Personal' এ চলে যাবে।")

    with t3:
        with st.form("chg_master"):
            old = st.text_input("বর্তমান মাস্টার পাসওয়ার্ড", type="password")
            n1 = st.text_input("নতুন মাস্টার পাসওয়ার্ড", type="password")
            n2 = st.text_input("নতুন পাসওয়ার্ড আবার", type="password")
            ok = st.form_submit_button("🔁 পরিবর্তন করুন")
        if ok:
            if not hmac.compare_digest(derive_key(old, S.salt), S.key):
                st.error("বর্তমান পাসওয়ার্ড ভুল।")
            elif len(n1) < 8 or n1 != n2:
                st.error("নতুন পাসওয়ার্ড কমপক্ষে 8 অক্ষর ও দুইবার একই হতে হবে।")
            else:
                S.salt = os.urandom(16)
                S.key = derive_key(n1, S.salt)
                persist()
                st.success("মাস্টার পাসওয়ার্ড পরিবর্তন হয়েছে।")

    with t4:
        st.info("Streamlit Cloud-এ সার্ভার রিস্টার্ট হলে ফাইল মুছে যেতে পারে। তাই নিয়মিত এনক্রিপ্টেড ব্যাকআপ রাখুন।")
        st.markdown(f"**সর্বশেষ ব্যাকআপ:** {fmt(stg.get('last_backup'))}")
        if VAULT_FILE.exists():
            st.download_button("⬇️ এনক্রিপ্টেড ব্যাকআপ ডাউনলোড", VAULT_FILE.read_bytes(), file_name="vault.dat",
                               mime="application/octet-stream", on_click=mark_backup, key="dl_backup_settings")
        st.divider()
        up = st.file_uploader("ব্যাকআপ রিস্টোর (বর্তমান ডেটা বদলে যাবে)", type=["dat", "json"], key="restore_in")
        rp = st.text_input("ওই ব্যাকআপের মাস্টার পাসওয়ার্ড", type="password", key="restore_in_pw")
        if st.button("♻️ রিস্টোর", key="restore_btn"):
            if up is None:
                st.warning("ফাইল দিন।")
            else:
                res = decrypt_db(up.getvalue().decode("utf-8", "ignore"), rp)
                if res:
                    S.db, S.key, S.salt = migrate(res[0]), res[1], res[2]
                    persist()
                    st.success("রিস্টোর সম্পন্ন।")
                    st.rerun()
                else:
                    st.error("ফাইল বা পাসওয়ার্ড সঠিক নয়।")
        st.divider()
        st.markdown("**📥 CSV ইমপোর্ট** (কলাম: title/name, url, username, password, category, notes, tags — Chrome এর এক্সপোর্টও চলবে)")
        cu = st.file_uploader("CSV ফাইল", type=["csv"], key="csv_in")
        if st.button("📥 ইমপোর্ট করুন", key="csv_btn"):
            if cu is None:
                st.warning("CSV ফাইল দিন।")
            else:
                n = import_csv(cu.getvalue().decode("utf-8-sig", "ignore"))
                st.success(f"{n} টি পাসওয়ার্ড ইমপোর্ট হয়েছে।") if n else st.error("কোনো বৈধ সারি পাওয়া যায়নি।")
        st.markdown("**📤 CSV এক্সপোর্ট**")
        if st.checkbox("আমি বুঝেছি, CSV ফাইল এনক্রিপ্টেড নয় — সবাই পড়তে পারবে", key="csv_ok"):
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["title", "url", "username", "password", "category", "notes", "tags", "email", "mobile", "opened"])
            for e in S.db["entries"]:
                if not e.get("deleted_at"):
                    w.writerow([e["title"], e.get("url", ""), e.get("username", ""), e["password"], e["category"],
                                e.get("notes", ""), ", ".join(e.get("tags", [])), e.get("email", ""),
                                e.get("mobile", ""), e.get("opened", "")])
            st.download_button("⬇️ CSV ডাউনলোড", buf.getvalue().encode("utf-8-sig"), file_name="passwords.csv",
                               mime="text/csv", key="csv_dl")
        st.divider()
        st.markdown("**⚠️ বিপজ্জনক এলাকা**")
        conf = st.text_input("সম্পূর্ণ ভল্ট মুছতে DELETE লিখুন", key="wipe_conf")
        if st.button("🧨 ভল্ট চিরতরে মুছুন", key="wipe_btn"):
            if conf == "DELETE":
                VAULT_FILE.unlink(missing_ok=True)
                lock()
                st.rerun()
            else:
                st.error("DELETE লিখে নিশ্চিত করুন।")



# ================================================================ Google Sheet অটো-সিঙ্ক (Apps Script ওয়েব অ্যাপ)
APPS_SCRIPT = """// পাসওয়ার্ড বুক — Google Sheet ব্যাকআপ রিসিভার
const TOKEN = "__TOKEN__";

function doPost(e) {
  var out = function (o) {
    return ContentService.createTextOutput(JSON.stringify(o)).setMimeType(ContentService.MimeType.JSON);
  };
  try {
    var req = JSON.parse(e.postData.contents);
    if (req.token !== TOKEN) return out({ ok: false, error: "টোকেন মেলেনি" });
    var ss = SpreadsheetApp.getActiveSpreadsheet();
    var act = req.action;

    if (act === "ping") return out({ ok: true });

    if (act === "save") {
      var sh = ss.getSheetByName("Vault_Encrypted") || ss.insertSheet("Vault_Encrypted");
      sh.clearContents();
      var rows = req.chunks.map(function (c) { return [c]; });
      if (rows.length) {
        var rg = sh.getRange(1, 1, rows.length, 1);
        rg.setNumberFormat("@");
        rg.setValues(rows);
      }
      sh.getRange(1, 3).setValue("সর্বশেষ সংরক্ষণ: " + req.time);
      sh.getRange(2, 3).setValue("এটি এনক্রিপ্টেড ব্যাকআপ — এডিট বা মুছবেন না");
      return out({ ok: true, count: rows.length });
    }

    if (act === "info" || act === "load") {
      var s2 = ss.getSheetByName("Vault_Encrypted");
      if (!s2 || s2.getLastRow() === 0) return out({ ok: true, count: 0, data: [] });
      var n = s2.getLastRow();
      var t = String(s2.getRange(1, 3).getValue());
      if (act === "info") return out({ ok: true, count: n, time: t });
      var vals = s2.getRange(1, 1, n, 1).getValues().map(function (r) { return String(r[0]); });
      return out({ ok: true, count: n, data: vals, time: t });
    }

    if (act === "overview") {
      var s3 = ss.getSheetByName("Accounts") || ss.insertSheet("Accounts");
      s3.clearContents();
      var rw = req.rows;
      if (rw.length) {
        var r3 = s3.getRange(1, 1, rw.length, rw[0].length);
        r3.setNumberFormat("@");
        r3.setValues(rw);
        s3.getRange(1, 1, 1, rw[0].length).setFontWeight("bold");
        s3.setFrozenRows(1);
      }
      return out({ ok: true, rows: rw.length });
    }

    return out({ ok: false, error: "অজানা action" });
  } catch (err) {
    return out({ ok: false, error: String(err) });
  }
}
"""


def parse_ts(s):
    if not s:
        return None
    s = str(s).replace("সর্বশেষ সংরক্ষণ:", "").strip()
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def blob_ts(text):
    try:
        return parse_ts(json.loads(text).get("ts"))
    except (ValueError, AttributeError, TypeError):
        return None


def decrypt_with_key(text, key):
    """মাস্টার পাসওয়ার্ড ছাড়াই (সেশনের কী দিয়ে) ডিক্রিপ্ট; ব্যর্থ হলে None"""
    try:
        obj = json.loads(text)
        pt = AESGCM(key).decrypt(b64d(obj["nonce"]), b64d(obj["data"]), AAD)
        return json.loads(pt.decode("utf-8")), b64d(obj["salt"])
    except (InvalidTag, ValueError, KeyError, TypeError):
        return None


def local_ts():
    if not VAULT_FILE.exists():
        return None
    try:
        t = blob_ts(VAULT_FILE.read_text(encoding="utf-8"))
        return t or datetime.fromtimestamp(VAULT_FILE.stat().st_mtime, timezone.utc)
    except OSError:
        return None


def pull_remote(force=False):
    """শীটের ব্যাকআপ লোকালের চেয়ে নতুন (বা লোকাল নেই) হলে vault.dat বদলে দেয় → (বদলেছে?, ত্রুটি)"""
    cfg = sheet_cfg()
    if not cfg:
        return False, None
    info = remote_info_cached(force=force)
    if not info:
        return False, None
    if not info.get("ok"):
        return False, info.get("error")
    if info.get("count", 0) == 0:
        return False, None
    r_ts, l_ts = parse_ts(info.get("time")), local_ts()
    if l_ts is not None and r_ts is not None and r_ts <= l_ts:
        return False, None
    blob = remote_blob()
    if not blob.strip():
        return False, None
    json.loads(blob)
    VAULT_FILE.write_text(blob, encoding="utf-8")
    S.pop("ri_cache", None)
    return True, None


def sync_session():
    """প্রতিবার চালানোর সময়: (১) একই সার্ভারে অন্য ডিভাইস বদলালে (২) শীটে নতুন ডেটা থাকলে — লোড করে নেয়"""
    try:
        text = VAULT_FILE.read_text(encoding="utf-8") if VAULT_FILE.exists() else None
    except OSError:
        text = None
    if text:
        ts = blob_ts(text)
        if ts and (S.get("db_ts") is None or ts > S.db_ts):
            res = decrypt_with_key(text, S.key)
            if res:
                S.db, S.salt, S.db_ts = migrate(res[0]), res[1], ts
                S.revealed = set()
                st.toast("🔄 অন্য ডিভাইসের নতুন ডেটা লোড হয়েছে")
            else:
                lock()
                st.warning("ভল্ট অন্য ডিভাইসে বদলানো হয়েছে (মাস্টার পাসওয়ার্ড পরিবর্তন হতে পারে) — আবার লগইন করুন।")
                return
    cfg = sheet_cfg()
    if cfg and time.time() - S.get("last_remote_check", 0) > 60 and not get_sync().running:
        S.last_remote_check = time.time()
        try:
            changed, _ = pull_remote(force=True)
        except Exception:  # noqa: BLE001
            changed = False
        if changed:
            st.rerun()


def manual_pull():
    try:
        changed, err = pull_remote(force=True)
        S.pull_msg = "✅ নতুন ডেটা পাওয়া গেছে" if changed else (f"⚠️ {err}" if err else "✔️ আপনার ডেটাই সর্বশেষ")
    except Exception as ex:  # noqa: BLE001
        S.pull_msg = f"⚠️ ব্যর্থ: {ex}"


CHUNK = 40000


def gs_post(url: str, payload: dict, timeout: int = 40) -> dict:
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"),
                                 headers={"Content-Type": "text/plain;charset=utf-8"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read().decode("utf-8", "ignore")
    try:
        return json.loads(raw)
    except ValueError:
        raise RuntimeError("Apps Script থেকে সঠিক উত্তর আসেনি — Web app টি ‘Anyone’ অ্যাক্সেস দিয়ে ডিপ্লয় করা আছে কি দেখুন")


def do_push(url, token, blob, overview):
    chunks = [blob[i:i + CHUNK] for i in range(0, len(blob), CHUNK)] or [""]
    r = gs_post(url, {"token": token, "action": "save",
                     "time": (blob_ts(blob) or datetime.now(timezone.utc)).isoformat(), "chunks": chunks})
    if not r.get("ok"):
        raise RuntimeError(r.get("error", "অজানা ত্রুটি"))
    if overview is not None:
        r2 = gs_post(url, {"token": token, "action": "overview", "rows": overview})
        if not r2.get("ok"):
            raise RuntimeError(r2.get("error", "অজানা ত্রুটি"))


class SyncManager:
    """ব্যাকগ্রাউন্ডে ডিবাউন্স করে শীটে পাঠায় — অ্যাপ আটকায় না"""

    def __init__(self):
        self.lock = threading.Lock()
        self.pending = None
        self.running = False
        self.last_ok = None
        self.last_error = None
        self.pushes = 0

    def submit(self, url, token, blob, overview):
        with self.lock:
            self.pending = (url, token, blob, overview)
            if self.running:
                return
            self.running = True
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            time.sleep(2.5)
            with self.lock:
                job, self.pending = self.pending, None
                if job is None:
                    self.running = False
                    return
            try:
                do_push(*job)
                self.last_ok, self.last_error = now(), None
                self.pushes += 1
            except Exception as ex:  # noqa: BLE001
                self.last_error = f"{type(ex).__name__}: {ex}"


@st.cache_resource
def get_sync():
    return SyncManager()


def sheet_cfg():
    try:
        sec_ = st.secrets.get("gsheet", None)
        if sec_ and sec_.get("url"):
            return {"url": str(sec_["url"]), "token": str(sec_.get("token", "")), "src": "secrets"}
    except Exception:  # noqa: BLE001
        pass
    if S.db and S.db["settings"].get("gs_url"):
        stg = S.db["settings"]
        return {"url": stg["gs_url"], "token": stg.get("gs_token", ""), "src": "vault"}
    if S.get("gs_manual"):
        return {**S.gs_manual, "src": "manual"}
    return None


def overview_rows():
    stg = S.db["settings"]
    plain = bool(stg.get("gs_plain"))
    head = ["অ্যাকাউন্ট/প্ল্যাটফর্ম", "ক্যাটাগরি", "ইউজারনেম", "ইমেইল", "মোবাইল", "ওয়েবসাইট", "খোলার তারিখ", "ট্যাগ",
            "ফেভারিট", "তৈরি", "আপডেট", "কাস্টম তথ্য"] + (["পাসওয়ার্ড"] if plain else [])
    rows = [head]
    for e in S.db["entries"]:
        if e.get("deleted_at"):
            continue
        cust = "; ".join(f'{c.get("label", "")}: {c.get("value", "")}' for c in e.get("custom", []) if plain or not c.get("secret"))
        row = [e["title"], e["category"], e.get("username", ""), e.get("email", ""), e.get("mobile", ""), e.get("url", ""),
               e.get("opened", ""), ", ".join(e.get("tags", [])), "হ্যাঁ" if e.get("favorite") else "", fmt(e["created"]),
               fmt(e["updated"]), cust]
        if plain:
            row.append(e["password"])
        rows.append(row)
    return rows


def queue_sync():
    if not S.db or not S.db["settings"].get("gs_auto", True):
        return
    cfg = sheet_cfg()
    if not cfg:
        return
    blob = VAULT_FILE.read_text(encoding="utf-8")
    ov = overview_rows() if S.db["settings"].get("gs_overview") else None
    get_sync().submit(cfg["url"], cfg["token"], blob, ov)


def remote_info_cached(force=False):
    cfg = sheet_cfg()
    if not cfg:
        return None
    c = S.get("ri_cache")
    if c and not force and time.time() - c[0] < 45:
        return c[1]
    try:
        r = gs_post(cfg["url"], {"token": cfg["token"], "action": "info"}, timeout=20)
    except Exception as ex:  # noqa: BLE001
        r = {"ok": False, "error": str(ex)}
    S.ri_cache = (time.time(), r)
    return r


def remote_blob():
    cfg = sheet_cfg()
    r = gs_post(cfg["url"], {"token": cfg["token"], "action": "load"})
    if not r.get("ok"):
        raise RuntimeError(r.get("error", "অজানা ত্রুটি"))
    return "".join(r.get("data", []))


def restore_vault_file_from_sheet():
    """শীট থেকে এনক্রিপ্টেড ব্লব এনে লোকাল vault.dat বানায়; (সফল?, বার্তা)"""
    try:
        blob = remote_blob()
        if not blob.strip():
            return False, "শীটে কোনো ব্যাকআপ পাওয়া যায়নি।"
        json.loads(blob)
        VAULT_FILE.write_text(blob, encoding="utf-8")
        return True, "✅ শীট থেকে ভল্ট ফিরিয়ে আনা হয়েছে। এখন মাস্টার পাসওয়ার্ড দিয়ে আনলক করুন।"
    except Exception as ex:  # noqa: BLE001
        return False, f"রিস্টোর ব্যর্থ: {ex}"


def sheet_restore_panel(prefix: str):
    """লগইন পেজের জন্য ‘Google Sheet থেকে রিস্টোর’ প্যানেল"""
    cfg = sheet_cfg()
    if not cfg:
        st.caption("আগে শীটের Web app URL ও টোকেন দিন (সেটআপ গাইড: সেটিংস → ☁️ Google Sheet)।")
        u = st.text_input("Web app URL", key=f"gsu_{prefix}")
        t = st.text_input("টোকেন", type="password", key=f"gst_{prefix}")
        if st.button("সংযোগ করুন", key=f"gsc_{prefix}"):
            if u.strip().startswith("https://"):
                S.gs_manual = {"url": u.strip(), "token": t.strip()}
                S.pop("ri_cache", None)
                st.rerun()
            else:
                st.error("সঠিক URL দিন (https:// দিয়ে শুরু)।")
        return
    info = remote_info_cached()
    if info and info.get("ok"):
        if info.get("count", 0) > 0:
            st.success(f"☁️ শীটে ব্যাকআপ আছে • সর্বশেষ: {info.get('time', '—')}")
        else:
            st.info("শীটে এখনো কোনো ব্যাকআপ নেই।")
    elif info:
        st.error(f"শীটে সংযোগ হয়নি: {info.get('error')}")
    ok_replace = True
    if VAULT_FILE.exists():
        ok_replace = st.checkbox("বর্তমান লোকাল ভল্টের জায়গায় শীটের ব্যাকআপ বসাতে চাই", key=f"gsok_{prefix}")
    if st.button("☁️ শীট থেকে রিস্টোর করুন", key=f"gsr_{prefix}"):
        if not ok_replace:
            st.warning("আগে উপরের টিকচিহ্ন দিন।")
        else:
            good, msg = restore_vault_file_from_sheet()
            (st.success if good else st.error)(msg)
            if good:
                S.pop("ri_cache", None)
                st.rerun()


def settings_sheet_tab():
    stg = S.db["settings"]
    cfg = sheet_cfg()
    st.markdown("### ☁️ Google Sheet অটো-ব্যাকআপ")
    st.caption("অ্যাকাউন্ট: kishor3das@gmail.com")
    st.info("প্রতিটি পরিবর্তনের কয়েক সেকেন্ড পর **এনক্রিপ্টেড** ভল্ট আপনার Google Sheet-এ অটো সেভ হয়। শীটে যা থাকে তা মাস্টার পাসওয়ার্ড ছাড়া পড়া যায় না। "
            "Streamlit রিস্টার্ট হয়ে ফাইল মুছে গেলেও শীট থেকে ফেরত আনা যাবে। **পিসি, মোবাইল — যেকোনো ডিভাইসে লগইন করলেই সর্বশেষ ডেটা শীট থেকে নিজে থেকে নেমে আসবে**, আর লগইন থাকা অবস্থায় প্রায় প্রতি মিনিটে নতুন পরিবর্তন চেক হবে (সাইডবারে ‘🔄 শীট থেকে আপডেট নিন’ বাটনও আছে)।")

    m = get_sync()
    if cfg:
        st.success(f"🔗 সংযুক্ত ({'Secrets' if cfg['src'] == 'secrets' else 'ভল্ট সেটিংস' if cfg['src'] == 'vault' else 'সাময়িক'})")
        if m.last_ok:
            st.markdown(f'<span class="pb-chip ok">সর্বশেষ সফল সিঙ্ক: {fmt(m.last_ok)}</span><span class="pb-chip">মোট {m.pushes} বার</span>',
                        unsafe_allow_html=True)
        if m.last_error:
            st.error(f"সর্বশেষ ত্রুটি: {m.last_error}")
    else:
        st.warning("এখনো সংযুক্ত নয়। নিচের গাইড অনুসরণ করে URL ও টোকেন দিন।")

    if not cfg or cfg["src"] != "secrets":
        u = st.text_input("Web app URL", stg.get("gs_url", ""), key="gs_url_in", placeholder="https://script.google.com/macros/s/.../exec")
        t = st.text_input("গোপন টোকেন", stg.get("gs_token", ""), type="password", key="gs_token_in")
        c1, c2 = st.columns(2)

        def gen_token():
            S.gs_token_in = secrets.token_urlsafe(24)

        c1.button("🎲 নতুন টোকেন তৈরি", on_click=gen_token, key="gs_gen")
        if c2.button("💾 URL ও টোকেন সংরক্ষণ", key="gs_save"):
            stg["gs_url"], stg["gs_token"] = u.strip(), t.strip()
            persist()
            st.success("সংরক্ষিত হয়েছে।")
            st.rerun()

    new_auto = st.toggle("🔄 প্রতিটি পরিবর্তনে অটো সিঙ্ক", stg.get("gs_auto", True), key="gs_auto_tg")
    st.markdown("**📋 পাঠযোগ্য তালিকা (ঐচ্ছিক)**")
    ov = st.toggle("শীটে ‘Accounts’ ট্যাবে পাঠযোগ্য তালিকাও লিখুন (পাসওয়ার্ড ছাড়া: নাম, ইমেইল, মোবাইল, তারিখ ইত্যাদি)",
                   stg.get("gs_overview", False), key="gs_ov_tg")
    pl = False
    if ov:
        pl = st.checkbox("⚠️ পাসওয়ার্ডসহ লিখুন (ঝুঁকিপূর্ণ — শীটে পাসওয়ার্ড সাধারণ টেক্সটে থাকবে)", stg.get("gs_plain", False), key="gs_pl_tg")
        if pl:
            st.error("সতর্কতা: শীটে যার অ্যাক্সেস আছে সে সব পাসওয়ার্ড পড়তে পারবে। শীট প্রাইভেট রাখুন, কাউকে শেয়ার করবেন না। না লাগলে এটি বন্ধ রাখুন।")
    if (new_auto, ov, pl) != (stg.get("gs_auto", True), stg.get("gs_overview", False), stg.get("gs_plain", False)):
        stg["gs_auto"], stg["gs_overview"], stg["gs_plain"] = new_auto, ov, pl
        persist()

    if cfg:
        b1, b2, b3 = st.columns(3)
        if b1.button("🔌 সংযোগ পরীক্ষা", key="gs_ping"):
            try:
                r = gs_post(cfg["url"], {"token": cfg["token"], "action": "ping"}, timeout=25)
                (st.success if r.get("ok") else st.error)("✅ সংযোগ ঠিক আছে!" if r.get("ok") else f"ব্যর্থ: {r.get('error')}")
            except Exception as ex:  # noqa: BLE001
                st.error(f"সংযোগ হয়নি: {ex}")
        if b2.button("☁️ এখনই সিঙ্ক করুন", key="gs_now"):
            try:
                with st.spinner("পাঠানো হচ্ছে…"):
                    do_push(cfg["url"], cfg["token"], VAULT_FILE.read_text(encoding="utf-8"),
                            overview_rows() if stg.get("gs_overview") else None)
                m.last_ok, m.last_error = now(), None
                st.success("✅ শীটে সেভ হয়েছে।")
            except Exception as ex:  # noqa: BLE001
                st.error(f"ব্যর্থ: {ex}")
        with st.expander("⬇️ শীট থেকে ভল্ট ফিরিয়ে আনুন (বর্তমান ডেটা বদলে যাবে)"):
            rp = st.text_input("ব্যাকআপের মাস্টার পাসওয়ার্ড", type="password", key="gs_rest_pw")
            if st.button("♻️ রিস্টোর", key="gs_rest_btn"):
                try:
                    res = decrypt_db(remote_blob(), rp)
                except Exception as ex:  # noqa: BLE001
                    res = None
                    st.error(f"শীট পড়া যায়নি: {ex}")
                if res:
                    S.db, S.key, S.salt = migrate(res[0]), res[1], res[2]
                    persist()
                    st.success("রিস্টোর সম্পন্ন।")
                    st.rerun()
                elif res is None and rp:
                    st.error("পাসওয়ার্ড ভুল বা ব্যাকআপ নষ্ট।")

    with st.expander("📖 সেটআপ গাইড (একবারের কাজ, ~৫ মিনিট)", expanded=not cfg):
        tok = S.get("gs_token_in") or stg.get("gs_token") or "এখানে-আপনার-গোপন-টোকেন"
        st.markdown(
            "1. **kishor3das@gmail.com** দিয়ে লগইন করে [sheets.new](https://sheets.new) এ নতুন ফাঁকা শীট খুলুন (নাম দিন: *Password Book Backup*)।\n"
            "2. উপরের মেনু **Extensions → Apps Script** চাপুন।\n"
            "3. সেখানের সব কোড মুছে **নিচের কোড পেস্ট** করুন, তারপর 💾 Save চাপুন। (কোডে টোকেন বসানো আছে — উপরে ‘🎲 নতুন টোকেন তৈরি’ চেপে নিজের টোকেন নিতে পারেন।)\n"
            "4. ডান দিকের উপরে **Deploy → New deployment** → ⚙️ থেকে **Web app** বেছে নিন → *Execute as:* **Me** → *Who has access:* **Anyone** → **Deploy**।\n"
            "5. অনুমতি চাইলে **Authorize access** → আপনার Gmail → *Advanced* → *Go to … (unsafe)* → **Allow**।\n"
            "6. যে **Web app URL** (…/exec) পাবেন সেটি কপি করে এই পেজের ঘরে বসান, একই টোকেনসহ **সংরক্ষণ** চাপুন, তারপর **সংযোগ পরীক্ষা** চাপুন।\n"
            "7. **গুরুত্বপূর্ণ:** Streamlit Cloud-এর *App settings → Secrets* এও নিচের টেক্সট বসান। নইলে অ্যাপ রিস্টার্ট হলে ভল্ট ফাইল ও URL দুটোই হারাতে পারেন।")
        st.code(APPS_SCRIPT.replace("__TOKEN__", tok), language="javascript")
        st.markdown("**Streamlit Secrets-এ বসানোর টেক্সট:**")
        st.code(f'[gsheet]\nurl = "{(cfg or {}).get("url") or stg.get("gs_url") or "আপনার-Web-app-URL"}"\ntoken = "{tok}"', language="toml")
        st.caption("কোড বদলালে Deploy → Manage deployments → ✏️ → New version দিয়ে আবার ডিপ্লয় করতে হয়। শীট ও ট্যাব ইচ্ছামতো ডিলিট করবেন না।")


# ================================================================ মেইন
def set_travel():
    S.db["settings"]["travel_mode"] = bool(S.get("travel_tg"))
    persist()


def go_close(page):
    S.nav = page
    S.mmenu = False


def toggle_mmenu():
    S.mmenu = not S.get("mmenu", False)


def mobile_nav(current):
    """ছোট স্ক্রিনে নিচের নেভিগেশন বার ও ‘সব মেনু’ প্যানেল (ডেস্কটপে CSS দিয়ে লুকানো)"""
    quick = [(0, "🏠"), (1, "🔑"), (2, "➕"), (3, "🔢")]
    with st.container(key="mnav"):
        cols = st.columns(5)
        for c, (i, ic) in zip(cols, quick):
            c.button(ic, key=f"mn_{i}", on_click=go_close, args=(PAGES[i],),
                     type="primary" if PAGES[i] == current else "secondary")
        cols[4].button("☰", key="mn_more", on_click=toggle_mmenu, type="primary" if S.get("mmenu") else "secondary")
    if S.get("mmenu"):
        with st.container(key="mmenu"):
            st.markdown('<div class="pb-sec">📱 সব মেনু</div>', unsafe_allow_html=True)
            cc = st.columns(2)
            for i, pg in enumerate(PAGES):
                cc[i % 2].button(pg, key=f"mm_{i}", on_click=go_close, args=(pg,),
                                 type="primary" if pg == current else "secondary")
            st.button("🔒 ভল্ট লক করুন", on_click=lock, key="mm_lock")


PAGE_FUNCS = [page_dashboard, page_vault, page_add, page_totp, page_items, page_notes, page_files, page_security,
              page_history, page_reminders, page_generator, page_tools, page_share, page_activity, page_trash,
              page_settings, page_help]


def main():
    if S.unlocked and S.db is not None:
        if time.time() - S.last_active > S.db["settings"]["autolock_min"] * 60:
            lock()
            st.warning("নিষ্ক্রিয় থাকায় ভল্ট অটো-লক হয়েছে।")
        else:
            S.last_active = time.time()

    if S.unlocked and S.db is not None:
        sync_session()

    inject_css()

    if not S.unlocked:
        auth_screen()
        fx_script()
        return

    fx_script()

    with st.sidebar:
        st.markdown('<div class="pb-logo"><span>🔐</span><b>পাসওয়ার্ড বুক</b></div>', unsafe_allow_html=True)
        st.write("")
        if S.nav not in PAGES:
            S.nav = PAGES[0]
        page = st.radio("মেনু", PAGES, key="nav", label_visibility="collapsed")
        st.divider()
        st.toggle("✈️ ট্রাভেল মোড", value=bool(S.db["settings"].get("travel_mode")), key="travel_tg",
                  on_change=set_travel, help="সেটিংসে বেছে নেওয়া ক্যাটাগরির পাসওয়ার্ড সাময়িক লুকায়")
        if VAULT_FILE.exists():
            st.download_button("⬇️ দ্রুত ব্যাকআপ", VAULT_FILE.read_bytes(), file_name="vault.dat",
                               mime="application/octet-stream", on_click=mark_backup, key="dl_backup_side")
        st.button("🔒 এখনই লক করুন", on_click=lock, key="lock_btn")
        if sheet_cfg():
            st.button("🔄 শীট থেকে আপডেট নিন", on_click=manual_pull, key="pull_btn")
            _m = get_sync()
            st.caption("☁️ ক্লাউড সিঙ্ক চালু" + (f" • সর্বশেষ: {fmt(_m.last_ok)}" if _m.last_ok else "")
                       + (" • ⚠️ ত্রুটি" if _m.last_error else ""))
        else:
            st.caption("⚠️ ক্লাউড সিঙ্ক বন্ধ — সেটিংস → ☁️ Google Sheet")
        active = sum(1 for e in S.db["entries"] if not e.get("deleted_at"))
        st.caption(f"🛡 AES-256-GCM • {active} টি পাসওয়ার্ড • অটো-লক {S.db['settings']['autolock_min']} মি.")

    if S.get("pull_msg"):
        st.toast(S.pop("pull_msg"))
    mobile_nav(page)
    PAGE_FUNCS[PAGES.index(page)]()


main()
