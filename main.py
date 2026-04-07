"""
ESK C.A.T  v1.0  —  Cyber Analysis Toolkit
English School of Kyrenia  |  Term Project

BACKEND FEATURES:
  ✓ Password Shield  — entropy scoring, pattern detection,
                        HIBP k-anonymity breach check (live API)
  ✓ Phishing Scan    — 15-point heuristic engine + live HTTP probe
  ✓ Data Vault       — AES-256-GCM encryption, PBKDF2-HMAC-SHA256
                        key derivation, master-password lock/unlock,
                        persistent encrypted vault file, copy & delete

DEPENDENCIES (install once):
    pip install cryptography        # vault encryption
    (requests not required — stdlib urllib is used for HIBP + HTTP)
"""

# ─────────────────────────────────────────────────────────────────────────────
#  STDLIB IMPORTS
# ─────────────────────────────────────────────────────────────────────────────
import cryptography
import tkinter as tk
from tkinter import messagebox, simpledialog
import threading
import time
import random
import string
import hashlib
import json
import os
import re
import math
import urllib.parse
import urllib.request
import urllib.error
from datetime import datetime
from pathlib import Path

# ─────────────────────────────────────────────────────────────────────────────
#  OPTIONAL — cryptography (AES-256-GCM vault)
# ─────────────────────────────────────────────────────────────────────────────
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes as _ch
    CRYPTO_OK = True
except ImportError:
    CRYPTO_OK = False

# ─────────────────────────────────────────────────────────────────────────────
#  COLOUR PALETTE  &  FONTS
# ─────────────────────────────────────────────────────────────────────────────
BG_DEEP      = "#0a0f0a"
BG_PANEL     = "#0d1a0d"
BG_CARD      = "#111f11"
BG_HOVER     = "#152815"
ACCENT       = "#00ff41"
ACCENT_DIM   = "#00b32c"
ACCENT_DARK  = "#003d10"
TEXT_MAIN    = "#e0ffe0"
TEXT_MUTED   = "#4a7a4a"
BORDER       = "#1a3a1a"
WARNING      = "#ff6b35"
DANGER       = "#ff2255"
SUCCESS      = "#00ff41"

FONT_MONO    = ("Courier", 10)
FONT_MONO_SM = ("Courier", 9)
FONT_MONO_LG = ("Courier", 13, "bold")
FONT_MONO_XL = ("Courier", 20, "bold")
FONT_TITLE   = ("Courier", 28, "bold")

VAULT_FILE   = Path.home() / ".esk_cat_vault.enc"

# ─────────────────────────────────────────────────────────────────────────────
#  BACKEND — PASSWORD ENGINE
# ─────────────────────────────────────────────────────────────────────────────
COMMON_PASSWORDS = {
    "password","123456","123456789","qwerty","abc123","password1","111111",
    "iloveyou","admin","letmein","monkey","dragon","master","sunshine",
    "princess","welcome","shadow","superman","michael","football",
}
KEYBOARD_WALKS = [
    "qwerty","asdfgh","zxcvbn","qwertyuiop","asdfghjkl","1234567890",
    "0987654321","poiuytrewq",
]

def _entropy(pw: str) -> float:
    if not pw: return 0.0
    freq = {}
    for c in pw: freq[c] = freq.get(c, 0) + 1
    n = len(pw)
    return -sum((f/n)*math.log2(f/n) for f in freq.values())

def _charset(pw: str) -> int:
    s = 0
    if any(c.islower()  for c in pw): s += 26
    if any(c.isupper()  for c in pw): s += 26
    if any(c.isdigit()  for c in pw): s += 10
    if any(c in string.punctuation for c in pw): s += 32
    return max(s, 1)

def _crack_time(pw: str) -> str:
    secs = (_charset(pw) ** len(pw)) / 2 / 1e10
    if secs < 1:              return "< 1 second"
    if secs < 60:             return f"{int(secs)} seconds"
    if secs < 3600:           return f"{int(secs/60)} minutes"
    if secs < 86400:          return f"{int(secs/3600)} hours"
    if secs < 86400*365:      return f"{int(secs/86400)} days"
    if secs < 86400*365*100:  return f"{int(secs/86400/365)} years"
    return "centuries"

def _patterns(pw: str) -> list:
    w, p = [], pw.lower()
    if p in COMMON_PASSWORDS:
        w.append("  ⚠  Top common password list match!")
    for walk in KEYBOARD_WALKS:
        if walk in p:
            w.append(f"  ⚠  Keyboard walk: '{walk[:8]}'"); break
    if re.search(r'(.)\1{2,}', pw):
        w.append("  ⚠  Repeated chars detected (e.g. 'aaa')")
    if re.search(r'(012|123|234|345|456|567|678|789|890)', pw):
        w.append("  ⚠  Sequential digit run")
    if re.search(r'(19|20)\d{2}', pw):
        w.append("  ⚠  Looks like a year — easy to guess")
    return w

def score_password(pw: str):
    """Return (score 0-100, feedback_lines, bar_colour, crack_time_str)."""
    score, msgs = 0, []
    l = len(pw)
    if   l >= 20: score += 30; msgs.append("  ✓  Excellent length (≥ 20)")
    elif l >= 14: score += 22; msgs.append("  ✓  Good length (≥ 14)")
    elif l >= 10: score += 14; msgs.append("  ~  Acceptable length (≥ 10)")
    else:                       msgs.append("  ✗  Too short — aim for ≥ 14")

    if any(c.isupper() for c in pw): score += 12; msgs.append("  ✓  Uppercase present")
    else:                                           msgs.append("  ✗  Add uppercase letters")
    if any(c.islower() for c in pw): score += 12; msgs.append("  ✓  Lowercase present")
    else:                                           msgs.append("  ✗  Add lowercase letters")
    if any(c.isdigit() for c in pw): score += 13; msgs.append("  ✓  Digits present")
    else:                                           msgs.append("  ✗  Add digits")
    if any(c in string.punctuation for c in pw):
        score += 15; msgs.append("  ✓  Special characters present")
    else:
        msgs.append("  ✗  Add special characters (!@#…)")

    ent = _entropy(pw)
    if   ent >= 3.8: score += 10; msgs.append(f"  ✓  High entropy  ({ent:.1f} bits/char)")
    elif ent >= 2.8: score +=  4; msgs.append(f"  ~  Moderate entropy  ({ent:.1f} bits/char)")

    for pat in _patterns(pw):
        score = max(0, score - 18)
        msgs.append(pat)

    score = min(score, 100)
    ct    = _crack_time(pw)
    msgs.append(f"\n  ⏱  Estimated crack time: {ct}")

    color = (DANGER     if score < 30 else
             WARNING    if score < 55 else
             ACCENT_DIM if score < 80 else
             SUCCESS)
    return score, msgs, color, ct

# ─────────────────────────────────────────────────────────────────────────────
#  BACKEND — HIBP k-ANONYMITY CHECK
# ─────────────────────────────────────────────────────────────────────────────
def hibp_check(password: str):
    """Return (pwned: bool|None, count: int).  None = network error."""
    sha1   = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    url    = f"https://api.pwnedpasswords.com/range/{prefix}"
    try:
        req = urllib.request.Request(url,
              headers={"User-Agent": "ESK-CAT/1.0", "Add-Padding": "true"})
        with urllib.request.urlopen(req, timeout=6) as r:
            body = r.read().decode()
        for line in body.splitlines():
            h, _, cnt = line.partition(":")
            if h.strip() == suffix:
                return True, int(cnt.strip())
        return False, 0
    except Exception:
        return None, 0

# ─────────────────────────────────────────────────────────────────────────────
#  BACKEND — PHISHING HEURISTIC ENGINE  (15 checks)
# ─────────────────────────────────────────────────────────────────────────────
PHISH_KW = [
    "login","signin","sign-in","verify","secure","update","account","confirm",
    "banking","paypal","amazon","apple","microsoft","netflix","ebay",
    "instagram","facebook","google-login","support","helpdesk","password",
    "credential","wallet","crypto","nft","recovery",
]
SAFE_TLDS    = {".com",".org",".net",".gov",".edu",".co.uk",".ac.uk"}
RISKY_TLDS   = {".xyz",".top",".click",".tk",".ml",".ga",".cf",".gq",
                ".pw",".cc",".info",".biz",".work",".online",".site"}
IP_RE        = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$')
HEX_RE       = re.compile(r'%[0-9a-fA-F]{2}')
HOMOGLYPHS   = {"0":"o","1":"l","rn":"m","vv":"w","cl":"d"}
REDIR_PARAMS = ["redirect","url","next","goto","return","returnto",
                "returnurl","forward","dest","destination","target","link"]

def phishing_scan(url: str):
    """Return list of (delay, message, tag) for terminal output."""
    out, flags = [], 0

    def log(delay, msg, tag="info"):
        nonlocal flags
        out.append((delay, msg, tag))
        if tag in ("warn","bad"): flags += 1

    u, ul = url.strip(), url.strip().lower()
    log(0.10, f"[>]  Target  : {u}", "info")
    log(0.10, f"[>]  Started : {datetime.now().strftime('%H:%M:%S')}", "info")
    log(0.05, "─" * 54, "info")

    # 1 — scheme
    log(0.18, "[1/15]  URL scheme …", "info")
    if   ul.startswith("https://"): log(0.18, "  [✓]  HTTPS present", "ok")
    elif ul.startswith("http://"):  log(0.18, "  [!]  Plain HTTP — unencrypted", "warn")
    else:                           log(0.18, "  [!]  Unknown / missing scheme", "warn")

    try:
        full   = u if "://" in u else "http://"+u
        parsed = urllib.parse.urlparse(full)
        host   = parsed.hostname or ""
        path   = parsed.path
        query  = parsed.query
    except Exception:
        log(0.1, "  [✗]  Could not parse — malformed URL", "bad"); return out

    # 2 — IP host
    log(0.18, "[2/15]  IP-address host check …", "info")
    if IP_RE.match(host): log(0.18, f"  [!]  Raw IP as host: {host}", "warn")
    else:                 log(0.18, "  [✓]  Hostname is a domain", "ok")

    # 3 — TLD reputation
    log(0.18, "[3/15]  TLD reputation …", "info")
    tld = ("." + host.rsplit(".",1)[-1]) if "." in host else ""
    if   tld in RISKY_TLDS: log(0.18, f"  [!]  High-risk TLD: {tld}", "warn")
    elif tld in SAFE_TLDS:  log(0.18, f"  [✓]  Reputable TLD: {tld}", "ok")
    else:                   log(0.18, f"  [~]  Uncommon TLD: {tld}", "info")

    # 4 — subdomain depth
    log(0.18, "[4/15]  Subdomain depth …", "info")
    parts = host.split(".")
    if len(parts) > 4: log(0.18, f"  [!]  Deep subdomain chain ({len(parts)} labels)", "warn")
    else:              log(0.18, f"  [✓]  Normal depth ({len(parts)} labels)", "ok")

    # 5 — phishing keywords in domain
    log(0.18, "[5/15]  Phishing keywords in domain …", "info")
    kw_d = [k for k in PHISH_KW if k in host.replace("-","")]
    if kw_d: log(0.18, f"  [!]  Keywords in domain: {', '.join(kw_d[:4])}", "warn")
    else:    log(0.18, "  [✓]  No phishing keywords in domain", "ok")

    # 6 — phishing keywords in path/query
    log(0.18, "[6/15]  Phishing keywords in path/query …", "info")
    kw_p = [k for k in PHISH_KW if k in (path+query).lower()]
    if kw_p: log(0.18, f"  [!]  Keywords in path/query: {', '.join(kw_p[:3])}", "warn")
    else:    log(0.18, "  [✓]  Path/query looks clean", "ok")

    # 7 — homoglyphs
    log(0.18, "[7/15]  Lookalike character check …", "info")
    hg = [f"'{k}'→'{v}'" for k,v in HOMOGLYPHS.items() if k in host]
    if hg: log(0.18, f"  [!]  Homoglyphs found: {', '.join(hg)}", "warn")
    else:  log(0.18, "  [✓]  No lookalike characters", "ok")

    # 8 — hex encoding
    log(0.18, "[8/15]  URL encoding abuse …", "info")
    if HEX_RE.search(host): log(0.18, "  [!]  Hex-encoded chars in hostname", "warn")
    else:                   log(0.18, "  [✓]  No encoding abuse in hostname", "ok")

    # 9 — URL length
    log(0.18, "[9/15]  URL total length …", "info")
    if len(url) > 120: log(0.18, f"  [!]  Abnormally long ({len(url)} chars)", "warn")
    else:              log(0.18, f"  [✓]  Length OK ({len(url)} chars)", "ok")

    # 10 — open-redirect params
    log(0.18, "[10/15]  Open-redirect parameters …", "info")
    rp = [p for p in REDIR_PARAMS if re.search(rf'\b{p}\b', query.lower())]
    if rp: log(0.18, f"  [!]  Redirect params: {', '.join(rp)}", "warn")
    else:  log(0.18, "  [✓]  No redirect parameters", "ok")

    # 11 — @ trick
    log(0.18, "[11/15]  '@' character in URL …", "info")
    if "@" in u: log(0.18, "  [!]  '@' found — browser ignores left side", "bad")
    else:        log(0.18, "  [✓]  No '@' trick", "ok")

    # 12 — double slash obfuscation
    log(0.18, "[12/15]  Path obfuscation …", "info")
    if "//" in path: log(0.18, "  [!]  Double-slash in path", "warn")
    else:            log(0.18, "  [✓]  Path structure normal", "ok")

    # 13 — numeric subdomain
    log(0.18, "[13/15]  Subdomain character profile …", "info")
    if len(parts) > 2:
        sub = parts[0]
        dr  = sum(c.isdigit() for c in sub) / max(len(sub),1)
        if   dr > 0.5:    log(0.18, f"  [!]  Subdomain '{sub}' mostly digits", "warn")
        elif len(sub)>20: log(0.18, f"  [!]  Very long subdomain (encoded data?)", "warn")
        else:             log(0.18, "  [✓]  Subdomain looks human-readable", "ok")
    else: log(0.18, "  [✓]  No concerning subdomains", "ok")

    # 14 — live HTTP probe
    log(0.18, "[14/15]  Live HTTP HEAD request …", "info")
    try:
        req = urllib.request.Request(full, method="HEAD",
              headers={"User-Agent":"ESK-CAT/1.0"})
        with urllib.request.urlopen(req, timeout=4) as r:
            code = r.status
        log(0.10, f"  [✓]  Server responded: HTTP {code}", "ok")
        if code in (301,302,303,307,308):
            loc = r.headers.get("Location","")
            log(0.10, f"  [!]  Redirects to: {loc[:60]}", "warn")
    except urllib.error.HTTPError as e:
        log(0.10, f"  [~]  HTTP {e.code} {e.reason}", "info")
    except Exception:
        log(0.10, "  [~]  Could not connect (offline / blocked)", "info")

    # 15 — data-URI / fragment trick
    log(0.18, "[15/15]  Data-URI / fragment tricks …", "info")
    frag = parsed.fragment
    if frag.startswith("http") or "data:" in ul:
        log(0.18, "  [!]  Possible data-URI or fragment redirect", "bad")
    else:
        log(0.18, "  [✓]  No data-URI tricks detected", "ok")

    # verdict
    out.append((0.25, "─" * 54, "info"))
    label = ("SAFE  ✓"                              if flags == 0 else
             f"LOW RISK  ({flags} flag{'s' if flags!=1 else ''})"   if flags <= 2 else
             f"SUSPICIOUS  ({flags} flags)"          if flags <= 5 else
             f"HIGH RISK  ({flags} flags)")
    tag   = ("ok" if flags == 0 else "ok" if flags <= 2 else
             "warn" if flags <= 5 else "bad")
    out.append((0.10, f"  [VERDICT]  {label}", tag))
    out.append((0.05, f"[>]  Done at {datetime.now().strftime('%H:%M:%S')}", "info"))
    return out

# ─────────────────────────────────────────────────────────────────────────────
#  BACKEND — DATA VAULT  (AES-256-GCM + PBKDF2-HMAC-SHA256)
# ─────────────────────────────────────────────────────────────────────────────
class VaultBackend:
    """
    Persistent encrypted credential vault.

    File layout on disk:
        bytes  0-15 : random salt  (16 bytes)
        bytes 16-27 : random nonce (12 bytes)
        bytes 28-   : AES-256-GCM ciphertext + 16-byte auth tag

    Key derivation: PBKDF2-HMAC-SHA256, 260 000 iterations → 32-byte key
    """
    ITERS = 260_000

    def __init__(self):
        self._mp: str | None   = None
        self._entries: list    = []
        self.unlocked: bool    = False

    def _derive(self, mp: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(algorithm=_ch.SHA256(), length=32,
                         salt=salt, iterations=self.ITERS)
        return kdf.derive(mp.encode())

    def _encrypt(self, data: bytes) -> bytes:
        salt  = os.urandom(16)
        nonce = os.urandom(12)
        key   = self._derive(self._mp, salt)
        ct    = AESGCM(key).encrypt(nonce, data, None)
        return salt + nonce + ct

    def _decrypt(self, raw: bytes) -> bytes:
        salt, nonce, ct = raw[:16], raw[16:28], raw[28:]
        return AESGCM(self._derive(self._mp, salt)).decrypt(nonce, ct, None)

    def create(self, mp: str):
        self._mp = mp; self._entries = []; self.unlocked = True; self.save()

    def unlock(self, mp: str) -> bool:
        if not VAULT_FILE.exists(): return False
        self._mp = mp
        try:
            self._entries = json.loads(self._decrypt(VAULT_FILE.read_bytes()))
            self.unlocked = True; return True
        except Exception:
            self._mp = None; self.unlocked = False; return False

    def lock(self):
        self.save(); self._mp = None; self._entries = []; self.unlocked = False

    def save(self):
        if not self.unlocked: return
        VAULT_FILE.write_bytes(
            self._encrypt(json.dumps(self._entries, ensure_ascii=False).encode()))

    def add(self, service, username, password, notes="") -> dict:
        e = {"id": hashlib.sha256(os.urandom(16)).hexdigest()[:12],
             "service": service, "username": username,
             "password": password, "notes": notes,
             "created": datetime.now().isoformat(timespec="seconds")}
        self._entries.append(e); self.save(); return e

    def delete(self, eid: str):
        self._entries = [e for e in self._entries if e["id"] != eid]
        self.save()

    def all(self) -> list:
        return list(self._entries)

    def exists(self) -> bool:
        return VAULT_FILE.exists()

    def change_master(self, new_mp: str):
        self._mp = new_mp; self.save()

# ─────────────────────────────────────────────────────────────────────────────
#  WIDGETS
# ─────────────────────────────────────────────────────────────────────────────
class GlowLabel(tk.Label):
    def __init__(self, master, pulse=False, **kw):
        super().__init__(master, **kw)
        self._pulse = pulse; self._bright = True
        if pulse: self._blink()

    def _blink(self):
        if self._pulse:
            self.config(fg=ACCENT if self._bright else ACCENT_DIM)
            self._bright = not self._bright
            self.after(800, self._blink)


class SideButton(tk.Frame):
    def __init__(self, master, text, icon, command, **kw):
        super().__init__(master, bg=BG_PANEL, cursor="hand2", **kw)
        self._cmd = command; self._active = False
        self._bar = tk.Frame(self, width=4, bg=BG_PANEL)
        self._bar.pack(side="left", fill="y")
        inner = tk.Frame(self, bg=BG_PANEL, padx=14, pady=14)
        inner.pack(side="left", fill="both", expand=True)
        self._ic = tk.Label(inner, text=icon, font=("Courier",18), bg=BG_PANEL, fg=TEXT_MUTED)
        self._ic.pack(anchor="w")
        self._lb = tk.Label(inner, text=text, font=FONT_MONO,   bg=BG_PANEL, fg=TEXT_MUTED)
        self._lb.pack(anchor="w")
        for w in (self, inner, self._ic, self._lb):
            w.bind("<Enter>",    self._enter)
            w.bind("<Leave>",    self._leave)
            w.bind("<Button-1>", lambda _: self._cmd())

    def _enter(self, _=None):
        if not self._active:
            for w in (self, self._ic, self._lb): w.config(bg=BG_HOVER)
            self._bar.config(bg=ACCENT_DIM)

    def _leave(self, _=None):
        if not self._active:
            for w in (self, self._ic, self._lb): w.config(bg=BG_PANEL)
            self._bar.config(bg=BG_PANEL)

    def set_active(self, on: bool):
        self._active = on
        bg = BG_HOVER if on else BG_PANEL
        fg = ACCENT   if on else TEXT_MUTED
        for w in (self, self._ic, self._lb): w.config(bg=bg)
        self._ic.config(fg=fg); self._lb.config(fg=fg)
        self._bar.config(bg=ACCENT if on else BG_PANEL)


class TerminalBox(tk.Frame):
    def __init__(self, master, height=8, **kw):
        super().__init__(master, bg=ACCENT_DARK, bd=0, **kw)
        self.config(highlightthickness=1, highlightbackground=ACCENT_DIM,
                    highlightcolor=ACCENT)
        self.text = tk.Text(self, height=height, bg="#050f05", fg=ACCENT,
                            font=FONT_MONO_SM, bd=0, relief="flat",
                            insertbackground=ACCENT, state="disabled",
                            wrap="word", padx=10, pady=8)
        sb = tk.Scrollbar(self, command=self.text.yview, bg=BG_CARD,
                          troughcolor=BG_DEEP, activebackground=ACCENT_DIM,
                          highlightthickness=0, bd=0)
        self.text.config(yscrollcommand=sb.set)
        self.text.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.text.tag_config("ok",   foreground=SUCCESS)
        self.text.tag_config("warn", foreground=WARNING)
        self.text.tag_config("bad",  foreground=DANGER)
        self.text.tag_config("info", foreground=ACCENT_DIM)

    def write(self, msg, tag=""):
        self.text.config(state="normal")
        self.text.insert("end", msg+"\n", tag)
        self.text.see("end")
        self.text.config(state="disabled")

    def clear(self):
        self.text.config(state="normal")
        self.text.delete("1.0","end")
        self.text.config(state="disabled")


# ─────────────────────────────────────────────────────────────────────────────
#  MAIN APP
# ─────────────────────────────────────────────────────────────────────────────
class ESKCatApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("ESK C.A.T  v1.0  —  Cyber Analysis Toolkit")
        self.geometry("1060x700")
        self.minsize(860, 580)
        self.configure(bg=BG_DEEP)
        self._vault = VaultBackend() if CRYPTO_OK else None
        self._build_ui()
        self._show_home()

    # ── SKELETON ──────────────────────────────────────────────────────────────
    def _build_ui(self):
        tb = tk.Frame(self, bg=BG_PANEL, height=48)
        tb.pack(fill="x"); tb.pack_propagate(False)
        tk.Label(tb, text="◈  ESK CYBER ANALYSIS TOOLKIT",
                 font=FONT_MONO_LG, bg=BG_PANEL, fg=ACCENT).pack(side="left", padx=20)
        tk.Label(tb, text="●", font=("Courier",14), bg=BG_PANEL, fg=ACCENT).pack(side="right", padx=6)
        tk.Label(tb, text="SYSTEM ONLINE", font=FONT_MONO_SM,
                 bg=BG_PANEL, fg=ACCENT_DIM).pack(side="right", padx=2)
        tk.Frame(self, bg=ACCENT_DIM, height=1).pack(fill="x")

        body = tk.Frame(self, bg=BG_DEEP); body.pack(fill="both", expand=True)

        sb = tk.Frame(body, bg=BG_PANEL, width=205)
        sb.pack(side="left", fill="y"); sb.pack_propagate(False)
        lf = tk.Frame(sb, bg=BG_PANEL, pady=24); lf.pack(fill="x")
        GlowLabel(lf, text="C.A.T", font=FONT_TITLE, bg=BG_PANEL, fg=ACCENT, pulse=True).pack()
        tk.Label(lf, text="v1.0", font=FONT_MONO_SM, bg=BG_PANEL, fg=TEXT_MUTED).pack()
        tk.Frame(sb, bg=BORDER, height=1).pack(fill="x", padx=16, pady=4)
        tk.Label(sb, text="  MODULES", font=("Courier",8,"bold"),
                 bg=BG_PANEL, fg=TEXT_MUTED).pack(anchor="w", pady=(12,4), padx=8)

        self._nav: dict[str, SideButton] = {}
        for label, icon, cmd in [
            ("Password Shield", "🔐", self._show_password_shield),
            ("Phishing Scan",   "🎣", self._show_phishing_scan),
            ("Data Vault",      "🗄️",  self._show_data_vault),
        ]:
            b = SideButton(sb, text=label, icon=icon,
                           command=lambda l=label, c=cmd: self._go(l, c))
            b.pack(fill="x"); self._nav[label] = b

        tk.Frame(sb, bg=BORDER, height=1).pack(fill="x", padx=16, pady=12)
        tk.Label(sb, text="English School\nof Kyrenia", font=("Courier",8),
                 bg=BG_PANEL, fg=TEXT_MUTED, justify="center").pack(side="bottom", pady=16)
        tk.Frame(sb, bg=BORDER, width=1).pack(side="right", fill="y")

        self._content = tk.Frame(body, bg=BG_DEEP)
        self._content.pack(side="left", fill="both", expand=True)

    def _go(self, label, cmd):
        for k, b in self._nav.items(): b.set_active(k == label)
        cmd()

    def _clear(self):
        for w in self._content.winfo_children(): w.destroy()

    # ── HOME ──────────────────────────────────────────────────────────────────
    def _show_home(self):
        self._clear()
        for b in self._nav.values(): b.set_active(False)
        f = tk.Frame(self._content, bg=BG_DEEP); f.pack(expand=True)
        banner = ("  ██████╗  █████╗ ████████╗\n"
                  " ██╔════╝ ██╔══██╗╚══██╔══╝\n"
                  " ██║      ███████║   ██║   \n"
                  " ██║      ██╔══██║   ██║   \n"
                  " ╚██████╗ ██║  ██║   ██║   \n"
                  "  ╚═════╝ ╚═╝  ╚═╝   ╚═╝  ")
        tk.Label(f, text=banner, font=("Courier",11,"bold"),
                 bg=BG_DEEP, fg=ACCENT, justify="center").pack(pady=(40,0))
        tk.Label(f, text="ESK C.A.T  v1.0", font=FONT_MONO_XL,
                 bg=BG_DEEP, fg=TEXT_MAIN).pack(pady=(6,2))
        tk.Label(f, text="Cyber Analysis Toolkit  ·  English School of Kyrenia",
                 font=FONT_MONO_SM, bg=BG_DEEP, fg=TEXT_MUTED).pack()
        tk.Frame(f, bg=ACCENT, height=2, width=380).pack(pady=22)
        for s, ok in [
            (f"  Cryptography (vault encryption) : {'✓ available' if CRYPTO_OK else '✗ pip install cryptography'}",  CRYPTO_OK),
            (f"  Vault file on disk              : {'✓ exists' if VAULT_FILE.exists() else '○ will be created on first use'}", True),
            (f"  HIBP breach API                : ✓ stdlib urllib (no extra install)", True),
        ]:
            tk.Label(f, text=s, font=FONT_MONO_SM, bg=BG_DEEP,
                     fg=ACCENT_DIM if ok else WARNING, anchor="w").pack(anchor="w", padx=60)
        GlowLabel(f, text="▶  SYSTEM READY", font=FONT_MONO,
                  bg=BG_DEEP, fg=ACCENT, pulse=True).pack(pady=28)

    # ── PASSWORD SHIELD ───────────────────────────────────────────────────────
    def _show_password_shield(self):
        self._clear()
        # scrollable canvas wrapper
        outer = tk.Frame(self._content, bg=BG_DEEP); outer.pack(fill="both", expand=True)
        can   = tk.Canvas(outer, bg=BG_DEEP, highlightthickness=0)
        sby   = tk.Scrollbar(outer, orient="vertical", command=can.yview,
                              bg=BG_CARD, troughcolor=BG_DEEP,
                              activebackground=ACCENT_DIM, bd=0, highlightthickness=0)
        can.configure(yscrollcommand=sby.set)
        sby.pack(side="right", fill="y"); can.pack(side="left", fill="both", expand=True)
        f  = tk.Frame(can, bg=BG_DEEP, padx=32, pady=24)
        cw = can.create_window((0,0), window=f, anchor="nw")
        can.bind("<Configure>", lambda e: can.itemconfig(cw, width=e.width))
        f.bind("<Configure>",   lambda e: can.configure(scrollregion=can.bbox("all")))

        self._page_header(f, "🔐  PASSWORD SHIELD",
                          "Entropy scoring · pattern detection · HIBP breach check · generator")

        # ── Analyser ──────────────────────────────────────────────
        card = self._card(f, "REAL-TIME STRENGTH ANALYSER")
        tk.Label(card, text="Enter password:", font=FONT_MONO_SM,
                 bg=BG_CARD, fg=TEXT_MUTED).pack(anchor="w")

        pw_var   = tk.StringVar()
        show_var = tk.BooleanVar(value=False)
        pw_row   = tk.Frame(card, bg=BG_CARD); pw_row.pack(fill="x", pady=(4,10))
        pw_e = tk.Entry(pw_row, textvariable=pw_var, show="●",
                        font=FONT_MONO, bg=BG_DEEP, fg=ACCENT,
                        insertbackground=ACCENT, relief="flat",
                        highlightthickness=1,
                        highlightbackground=BORDER, highlightcolor=ACCENT)
        pw_e.pack(side="left", fill="x", expand=True, ipady=6)

        def _toggle(): pw_e.config(show="" if show_var.get() else "●")
        tk.Checkbutton(pw_row, text="show", variable=show_var, command=_toggle,
                       font=FONT_MONO_SM, bg=BG_CARD, fg=TEXT_MUTED,
                       selectcolor=BG_DEEP, activebackground=BG_CARD,
                       activeforeground=ACCENT).pack(side="left", padx=8)

        st_lbl = tk.Label(card, text="", font=FONT_MONO_LG, bg=BG_CARD, fg=ACCENT)
        st_lbl.pack(anchor="w")
        bar_f  = tk.Frame(card, bg=BORDER, height=8); bar_f.pack(fill="x", pady=4)
        bar    = tk.Frame(bar_f, bg=ACCENT, height=8); bar.place(x=0,y=0,relheight=1,width=0)
        dt_lbl = tk.Label(card, text="", font=FONT_MONO_SM, bg=BG_CARD,
                           fg=TEXT_MUTED, justify="left")
        dt_lbl.pack(anchor="w", pady=(6,0))
        hb_lbl = tk.Label(card, text="", font=FONT_MONO_SM, bg=BG_CARD,
                           fg=ACCENT, justify="left")
        hb_lbl.pack(anchor="w", pady=(4,0))

        def _analyse(*_):
            pw = pw_var.get()
            if not pw:
                st_lbl.config(text=""); bar.place(width=0)
                dt_lbl.config(text=""); hb_lbl.config(text=""); return
            sc, msgs, color, _ = score_password(pw)
            bar_f.update_idletasks()
            bar.place(x=0,y=0,relheight=1,width=int(bar_f.winfo_width()*sc/100))
            bar.config(bg=color)
            lvl = max(k for k in {0:"VERY WEAK",25:"WEAK",50:"MODERATE",
                                   75:"STRONG",90:"VERY STRONG"} if sc>=k)
            st_lbl.config(text=f"{dict(zip([0,25,50,75,90],['VERY WEAK','WEAK','MODERATE','STRONG','VERY STRONG']))[lvl]}  ({sc}%)", fg=color)
            dt_lbl.config(text="\n".join(msgs))
            hb_lbl.config(text="", fg=ACCENT_DIM)

        pw_var.trace_add("write", _analyse)

        def _hibp():
            pw = pw_var.get()
            if not pw: messagebox.showinfo("HIBP","Enter a password first.",parent=self); return
            hb_lbl.config(text="  [>]  Querying HIBP (k-anonymity) …", fg=ACCENT_DIM)
            def _run():
                pwned, cnt = hibp_check(pw)
                if pwned is None:
                    hb_lbl.config(text="  [~]  Network error — HIBP unreachable", fg=WARNING)
                elif pwned:
                    hb_lbl.config(text=f"  [✗]  BREACHED — found {cnt:,} times in data leaks!", fg=DANGER)
                else:
                    hb_lbl.config(text="  [✓]  Not found in any known breach database", fg=SUCCESS)
            threading.Thread(target=_run, daemon=True).start()

        self._cyber_btn(card, "☁  CHECK HIBP BREACH DATABASE", _hibp)

        # ── Generator ─────────────────────────────────────────────
        gc = self._card(f, "SECURE PASSWORD GENERATOR")
        or_ = tk.Frame(gc, bg=BG_CARD); or_.pack(fill="x", pady=(0,8))
        tk.Label(or_, text="Length:", font=FONT_MONO_SM, bg=BG_CARD, fg=TEXT_MUTED).pack(side="left")
        lv = tk.IntVar(value=18)
        tk.Spinbox(or_, from_=8, to=64, textvariable=lv, font=FONT_MONO_SM, width=4,
                   bg=BG_DEEP, fg=ACCENT, buttonbackground=BG_HOVER, relief="flat"
                   ).pack(side="left", padx=8)
        opts = {}
        for lbl in ("Symbols","Digits","Upper","Lower"):
            v = tk.BooleanVar(value=True); opts[lbl] = v
            tk.Checkbutton(or_, text=lbl, variable=v, font=FONT_MONO_SM,
                           bg=BG_CARD, fg=TEXT_MUTED, selectcolor=BG_DEEP,
                           activebackground=BG_CARD, activeforeground=ACCENT
                           ).pack(side="left", padx=4)

        gen_out = tk.Label(gc, text="", font=("Courier",12,"bold"),
                           bg=BG_DEEP, fg=SUCCESS, anchor="w", padx=10, pady=8)
        gen_out.pack(fill="x", pady=6)

        def _gen():
            chars = ""
            if opts["Lower"].get():   chars += string.ascii_lowercase
            if opts["Upper"].get():   chars += string.ascii_uppercase
            if opts["Digits"].get():  chars += string.digits
            if opts["Symbols"].get(): chars += "!@#$%^&*()-_=+[]{}|;:,.<>?"
            if not chars: messagebox.showwarning("No chars","Select at least one set."); return
            pw = "".join(random.SystemRandom().choices(chars, k=lv.get()))
            gen_out.config(text=pw); pw_var.set(pw)

        def _copy_gen():
            pw = gen_out.cget("text")
            if pw:
                self.clipboard_clear(); self.clipboard_append(pw)
                messagebox.showinfo("Copied","Password copied to clipboard.",parent=self)

        br = tk.Frame(gc, bg=BG_CARD); br.pack(anchor="w")
        self._cyber_btn(br, "⚡  GENERATE",  _gen,      side="left")
        self._cyber_btn(br, "📋  COPY",      _copy_gen, side="left", padx=8)

    # ── PHISHING SCAN ─────────────────────────────────────────────────────────
    def _show_phishing_scan(self):
        self._clear()
        f = tk.Frame(self._content, bg=BG_DEEP, padx=32, pady=24)
        f.pack(fill="both", expand=True)
        self._page_header(f, "🎣  PHISHING SCAN",
                          "15-point heuristic engine · live HTTP HEAD probe")

        card = self._card(f, "URL ANALYSER")
        tk.Label(card, text="Enter URL to scan:", font=FONT_MONO_SM,
                 bg=BG_CARD, fg=TEXT_MUTED).pack(anchor="w")
        uv = tk.StringVar()
        ue = tk.Entry(card, textvariable=uv, font=FONT_MONO, bg=BG_DEEP,
                      fg=TEXT_MAIN, insertbackground=ACCENT, relief="flat",
                      highlightthickness=1, highlightbackground=BORDER,
                      highlightcolor=ACCENT)
        ue.pack(fill="x", pady=(4,10), ipady=6)

        term = TerminalBox(card, height=16)
        term.pack(fill="both", expand=True, pady=6)
        term.write("[>]  Ready.  Paste a URL above and press SCAN.", "info")

        def _scan():
            url = uv.get().strip()
            if not url: messagebox.showwarning("No URL","Enter a URL first.",parent=self); return
            term.clear()
            def _run():
                for delay, msg, tag in phishing_scan(url):
                    time.sleep(delay); term.write(msg, tag)
            threading.Thread(target=_run, daemon=True).start()

        self._cyber_btn(card, "🔍  SCAN URL", _scan)
        ue.bind("<Return>", lambda _: _scan())

        tips = self._card(f, "RED FLAGS — QUICK REFERENCE")
        for t in [
            "  •  IP address as host  (e.g. http://192.168.1.1/login)",
            "  •  Homoglyphs: '0' for 'o', '1' for 'l', 'rn' for 'm'",
            "  •  More than 3 dots in the hostname",
            "  •  Open-redirect params: ?url= ?next= ?goto= ?return=",
            "  •  '@' before the real domain  (browser ignores left side)",
            "  •  High-risk TLDs: .xyz .top .tk .ml .ga .cf .gq",
        ]:
            tk.Label(tips, text=t, font=FONT_MONO_SM,
                     bg=BG_CARD, fg=TEXT_MUTED, anchor="w").pack(fill="x", pady=1)

    # ── DATA VAULT ────────────────────────────────────────────────────────────
    def _show_data_vault(self):
        self._clear()
        if not CRYPTO_OK:
            f = tk.Frame(self._content, bg=BG_DEEP, padx=40, pady=40); f.pack(expand=True)
            self._page_header(f, "🗄️  DATA VAULT", "AES-256-GCM encrypted storage")
            tk.Label(f, text=("⚠  Install the cryptography library:\n\n"
                               "    pip install cryptography\n\nThen restart."),
                     font=FONT_MONO, bg=BG_DEEP, fg=WARNING, justify="left").pack(anchor="w")
            return
        f = tk.Frame(self._content, bg=BG_DEEP, padx=32, pady=24)
        f.pack(fill="both", expand=True)
        self._page_header(f, "🗄️  DATA VAULT",
                          "AES-256-GCM · PBKDF2-SHA256 · persistent encrypted file")
        if not self._vault.unlocked:
            self._vault_login(f)
        else:
            self._vault_main(f)

    def _vault_login(self, parent):
        card = self._card(parent, "VAULT AUTHENTICATION")
        msg  = ("Vault detected. Enter master password to unlock."
                if self._vault.exists() else
                "No vault found. Set a master password to create a new encrypted vault.\n"
                "⚠  This password cannot be recovered if lost.")
        tk.Label(card, text=msg, font=FONT_MONO_SM, bg=BG_CARD,
                 fg=TEXT_MUTED if self._vault.exists() else WARNING,
                 justify="left").pack(anchor="w", pady=(0,10))

        mv = tk.StringVar()
        tk.Label(card, text="Master password:", font=FONT_MONO_SM,
                 bg=BG_CARD, fg=TEXT_MUTED).pack(anchor="w")
        me = tk.Entry(card, textvariable=mv, show="●", font=FONT_MONO,
                      bg=BG_DEEP, fg=ACCENT, insertbackground=ACCENT, relief="flat",
                      highlightthickness=1, highlightbackground=BORDER,
                      highlightcolor=ACCENT)
        me.pack(fill="x", ipady=6, pady=(4,10)); me.focus_set()
        sl = tk.Label(card, text="", font=FONT_MONO_SM, bg=BG_CARD, fg=DANGER)
        sl.pack(anchor="w")

        def _try():
            mp = mv.get()
            if len(mp) < 8: sl.config(text="  ✗  Must be ≥ 8 characters."); return
            sl.config(text="  [>]  Deriving key …  (this takes ~1 second)", fg=ACCENT_DIM)
            self.update_idletasks()
            def _run():
                if self._vault.exists():
                    ok = self._vault.unlock(mp)
                    if ok:  self._show_data_vault()
                    else:   sl.config(text="  ✗  Wrong master password.", fg=DANGER)
                else:
                    self._vault.create(mp); self._show_data_vault()
            threading.Thread(target=_run, daemon=True).start()

        self._cyber_btn(card, "🔓  UNLOCK / CREATE VAULT", _try)
        me.bind("<Return>", lambda _: _try())

    def _vault_main(self, parent):
        # Add entry
        ac = self._card(parent, "ADD CREDENTIAL")
        self._vf: dict[str, tk.Entry] = {}
        for lbl, sec in [("Service / Site",False),("Username",False),
                          ("Password",True),("Notes",False)]:
            r = tk.Frame(ac, bg=BG_CARD); r.pack(fill="x", pady=3)
            tk.Label(r, text=f"{lbl}:", font=FONT_MONO_SM, bg=BG_CARD,
                     fg=TEXT_MUTED, width=16, anchor="w").pack(side="left")
            e = tk.Entry(r, show="●" if sec else "", font=FONT_MONO_SM,
                         bg=BG_DEEP, fg=ACCENT, insertbackground=ACCENT, relief="flat",
                         highlightthickness=1, highlightbackground=BORDER,
                         highlightcolor=ACCENT)
            e.pack(side="left", fill="x", expand=True, ipady=5)
            self._vf[lbl] = e

        br = tk.Frame(ac, bg=BG_CARD); br.pack(anchor="w", pady=8)
        self._cyber_btn(br, "＋  ADD ENTRY", self._vadd, side="left")
        self._cyber_btn(br, "🗑  CLEAR",     lambda: [e.delete(0,"end") for e in self._vf.values()],
                        side="left", padx=8)

        # Entry list
        lc = self._card(parent, "STORED ENTRIES  (passwords masked)")
        self._vlist = tk.Frame(lc, bg=BG_CARD); self._vlist.pack(fill="both", expand=True)
        self._vrefresh()

        # Lock / change master
        ar = tk.Frame(parent, bg=BG_DEEP); ar.pack(anchor="w", pady=6)
        self._cyber_btn(ar, "🔒  LOCK VAULT",       self._vlock,  side="left")
        self._cyber_btn(ar, "🔑  CHANGE MASTER PW",  self._vchg,  side="left", padx=10)
        tk.Label(parent, text=f"  Vault: {VAULT_FILE}",
                 font=("Courier",8), bg=BG_DEEP, fg=TEXT_MUTED).pack(anchor="w")

    def _vadd(self):
        v = {k: e.get().strip() for k,e in self._vf.items()}
        if not all([v["Service / Site"], v["Username"], v["Password"]]):
            messagebox.showwarning("Incomplete","Service, Username and Password required.",parent=self); return
        self._vault.add(v["Service / Site"], v["Username"], v["Password"], v.get("Notes",""))
        for e in self._vf.values(): e.delete(0,"end")
        self._vrefresh()

    def _vlock(self):
        self._vault.lock(); self._show_data_vault()

    def _vchg(self):
        np = simpledialog.askstring("Change Master PW",
             "New master password (≥ 8 chars):", show="●", parent=self)
        if not np or len(np) < 8:
            messagebox.showerror("Too short","Must be ≥ 8 chars.",parent=self); return
        self._vault.change_master(np)
        messagebox.showinfo("Done","Master password updated & vault re-encrypted.",parent=self)

    def _vrefresh(self):
        for w in self._vlist.winfo_children(): w.destroy()
        entries = self._vault.all()
        if not entries:
            tk.Label(self._vlist, text="  No entries yet.",
                     font=FONT_MONO_SM, bg=BG_CARD, fg=TEXT_MUTED).pack(anchor="w", pady=6)
            return
        hdr = tk.Frame(self._vlist, bg=BG_CARD); hdr.pack(fill="x")
        for col, w in [("SERVICE",20),("USERNAME",18),("PASSWORD",14),("CREATED",20),("",14)]:
            tk.Label(hdr, text=col, font=("Courier",8,"bold"),
                     bg=BG_CARD, fg=ACCENT_DIM, width=w, anchor="w").pack(side="left", padx=2)
        tk.Frame(self._vlist, bg=BORDER, height=1).pack(fill="x", pady=3)

        for en in entries:
            row = tk.Frame(self._vlist, bg=BG_CARD, highlightthickness=1,
                           highlightbackground=BORDER)
            row.pack(fill="x", pady=1)
            masked = "●" * min(len(en["password"]),10)
            for val, w in [(en["service"],20),(en["username"],18),
                           (masked,14),(en["created"][:10],20)]:
                tk.Label(row, text=str(val)[:w], font=FONT_MONO_SM,
                         bg=BG_CARD, fg=TEXT_MAIN, width=w, anchor="w").pack(side="left", padx=2)

            def _cp(e=en):
                self.clipboard_clear(); self.clipboard_append(e["password"])
                messagebox.showinfo("Copied", f"Password for '{e['service']}' copied.", parent=self)
            def _dl(e=en):
                if messagebox.askyesno("Delete", f"Delete '{e['service']}'?", parent=self):
                    self._vault.delete(e["id"]); self._vrefresh()

            self._mini_btn(row, "COPY PW", _cp, side="left")
            self._mini_btn(row, "DEL",     _dl, side="left", fg=DANGER)

    # ── SHARED HELPERS ────────────────────────────────────────────────────────
    def _page_header(self, parent, title, subtitle=""):
        h = tk.Frame(parent, bg=BG_DEEP); h.pack(fill="x", pady=(0,16))
        tk.Label(h, text=title, font=FONT_MONO_XL, bg=BG_DEEP, fg=ACCENT).pack(anchor="w")
        if subtitle: tk.Label(h, text=subtitle, font=FONT_MONO_SM,
                              bg=BG_DEEP, fg=TEXT_MUTED).pack(anchor="w")
        tk.Frame(h, bg=ACCENT_DIM, height=1).pack(fill="x", pady=(8,0))

    def _card(self, parent, title):
        wr = tk.Frame(parent, bg=BORDER); wr.pack(fill="x", pady=5)
        inn = tk.Frame(wr, bg=BG_CARD, padx=16, pady=12)
        inn.pack(fill="both", expand=True, padx=1, pady=1)
        tk.Label(inn, text=f"[ {title} ]", font=("Courier",9,"bold"),
                 bg=BG_CARD, fg=ACCENT_DIM).pack(anchor="w", pady=(0,8))
        return inn

    def _cyber_btn(self, parent, text, command, side="top", padx=0, pady=4):
        b = tk.Label(parent, text=text, font=("Courier",10,"bold"),
                     bg=ACCENT_DARK, fg=ACCENT, padx=14, pady=7,
                     cursor="hand2", highlightthickness=1,
                     highlightbackground=ACCENT_DIM, highlightcolor=ACCENT)
        b.pack(side=side, anchor="w", padx=padx, pady=pady)
        b.bind("<Enter>",    lambda _: b.config(bg=BG_HOVER, highlightbackground=ACCENT))
        b.bind("<Leave>",    lambda _: b.config(bg=ACCENT_DARK, highlightbackground=ACCENT_DIM))
        b.bind("<Button-1>", lambda _: command())
        return b

    def _mini_btn(self, parent, text, command, side="left", fg=ACCENT_DIM):
        b = tk.Label(parent, text=text, font=("Courier",8,"bold"),
                     bg=ACCENT_DARK, fg=fg, padx=6, pady=2, cursor="hand2")
        b.pack(side=side, padx=3)
        b.bind("<Enter>",    lambda _: b.config(bg=BG_HOVER))
        b.bind("<Leave>",    lambda _: b.config(bg=ACCENT_DARK))
        b.bind("<Button-1>", lambda _: command())
        return b


# ─────────────────────────────────────────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    app = ESKCatApp()
    app.mainloop()