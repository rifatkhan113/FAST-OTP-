import hashlib
import json
import os
import re
import secrets
import smtplib
import time
import uuid
from email.message import EmailMessage
from typing import Any, Dict, List, Optional, Tuple
import aiohttp
from aiohttp import web

HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "8080"))
DATA_FILE = os.environ.get("DATA_FILE", "fast_otp_data.json")

COUNTRY_MAP: List[Tuple[str, str, str]] = [
    ("BANGLADESH", "🇧🇩", "880"),
    ("INDIA", "🇮🇳", "91"),
    ("PAKISTAN", "🇵🇰", "92"),
    ("CAMEROON", "🇨🇲", "237"),
    ("NIGERIA", "🇳🇬", "234"),
    ("GHANA", "🇬🇭", "233"),
    ("KENYA", "🇰🇪", "254"),
    ("ETHIOPIA", "🇪🇹", "251"),
    ("TANZANIA", "🇹🇿", "255"),
    ("UGANDA", "🇺🇬", "256"),
    ("EGYPT", "🇪🇬", "20"),
    ("UNITED STATES", "🇺🇸", "1"),
    ("USA", "🇺🇸", "1"),
    ("UNITED KINGDOM", "🇬🇧", "44"),
    ("UK", "🇬🇧", "44"),
    ("CANADA", "🇨🇦", "1"),
    ("GERMANY", "🇩🇪", "49"),
    ("FRANCE", "🇫🇷", "33"),
    ("TURKEY", "🇹🇷", "90"),
    ("SAUDI ARABIA", "🇸🇦", "966"),
    ("UAE", "🇦🇪", "971"),
    ("VIETNAM", "🇻🇳", "84"),
    ("INDONESIA", "🇮🇩", "62"),
]

def hash_pw(pw: str) -> str:
    return hashlib.sha256((pw or "").encode("utf-8")).hexdigest()

def detect_flag(country: str = "", number: str = "") -> Tuple[str, str]:
    c_up = re.sub(r"\s+", " ", (country or "").strip()).upper()
    digits = re.sub(r"\D", "", number or "")
    for name, flag, _ in COUNTRY_MAP:
        if name in c_up:
            return (country.strip().title() if country.strip() else name.title()), flag
    for code, name, flag in sorted([(c, n, f) for n, f, c in COUNTRY_MAP], key=lambda x: len(x[0]), reverse=True):
        if digits.startswith(code):
            return (country.strip().title() if country.strip() else name.title()), flag
    return (country.strip().title() if country.strip() else "Global"), "🌐"

def default_db() -> Dict[str, Any]:
    return {
        "brand_name": "ফাস্ট ওটিপি — Fast OTP",
        "panel_url": f"http://127.0.0.1:{PORT}",
        "panel_api_key": "fastotp_live_" + secrets.token_hex(12),
        "admin": {
            "username": "Rifat1122",
            "password_hash": hash_pw("admin1122"),
            "email": "admin@fastotp.local",
        },
        "smtp": {
            "enabled": False,
            "host": "",
            "port": 587,
            "username": "",
            "password": "",
            "from_email": "",
        },
        "external_panels": [
            {
                "id": "ivas-default",
                "name": "iVAS Live Panel",
                "base_url": "https://www.ivasms.com/api/v1",
                "live_url": "https://www.ivasms.com/portal/live/test_sms",
                "api_key": "sk_live_aq1jRluXnSsA0Omg0IvkaujKbVlEez1TMp1W2vxj",
                "header_name": "Authorization",
                "prefix": "Bearer ",
                "active": True,
            }
        ],
        "users": {},            # {email_or_id: {id, email, name, password_hash, api_key, api_status, reset_code, reset_expires}}
        "api_requests": [],     # [{id, user_id, email, note, status, api_key, created_at}]
        "email_outbox": [],     # [{id, to, subject, body, time}]
        "otps": [],             # [{id, country, flag, number, sender, code, message, source, time}]
    }

def load_db() -> Dict[str, Any]:
    db = default_db()
    if os.path.exists(DATA_FILE):
        try:
            with open(DATA_FILE, "r", encoding="utf-8") as f:
                raw = json.load(f)
            if isinstance(raw, dict):
                for k, v in raw.items():
                    if k in db and v is not None:
                        if isinstance(db[k], dict) and isinstance(v, dict):
                            merged = dict(db[k])
                            merged.update(v)
                            db[k] = merged
                        else:
                            db[k] = v
        except Exception:
            pass
    return db

def save_db(db: Dict[str, Any]) -> None:
    tmp = f"{DATA_FILE}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(db, f, ensure_ascii=False, indent=2)
    os.replace(tmp, DATA_FILE)

def send_mail_or_log(db: Dict[str, Any], to_email: str, subject: str, body: str) -> str:
    smtp_cfg = db.get("smtp") or {}
    entry = {
        "id": uuid.uuid4().hex[:8],
        "to": to_email,
        "subject": subject,
        "body": body,
        "time": time.strftime("%Y-%m-%d %I:%M:%S %p"),
    }
    db.setdefault("email_outbox", []).insert(0, entry)
    db["email_outbox"] = db["email_outbox"][:50]

    if smtp_cfg.get("enabled") and smtp_cfg.get("host"):
        try:
            msg = EmailMessage()
            msg["Subject"] = subject
            msg["From"] = smtp_cfg.get("from_email") or smtp_cfg.get("username") or "noreply@fastotp.local"
            msg["To"] = to_email
            msg.set_content(body)
            with smtplib.SMTP(smtp_cfg["host"], int(smtp_cfg.get("port") or 587), timeout=8) as srv:
                srv.starttls()
                if smtp_cfg.get("username"):
                    srv.login(smtp_cfg["username"], smtp_cfg.get("password") or "")
                srv.send_message(msg)
            return "SMTP ইমেইল পাঠানো হয়েছে"
        except Exception as e:
            return f"SMTP ব্যর্থ (Outbox-এ সেভ হয়েছে): {e}"
    return "ইমেইল Outbox-এ পাঠানো হয়েছে (SMTP অন করলে সরাসরি মেইল যাবে)"

def extract_otp_code(text: str) -> str:
    m = re.search(r"\b\d{4,8}\b", text or "")
    return m.group(0) if m else ""

async def fetch_external_otps(db: Dict[str, Any]) -> None:
    panels = db.get("external_panels") or []
    existing_keys = {(x.get("number"), x.get("code"), x.get("source")) for x in db.get("otps", [])}
    added = False

    timeout = aiohttp.ClientTimeout(total=6)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        for p in panels:
            if not p.get("active", True):
                continue
            key = (p.get("api_key") or "").strip()
            h_name = (p.get("header_name") or "Authorization").strip()
            prefix = p.get("prefix") if p.get("prefix") is not None else "Bearer "
            headers = {"User-Agent": "FastOTP/1.0", "Accept": "application/json, text/plain, */*"}
            if key:
                headers[h_name] = f"{prefix}{key}"

            urls = [u for u in [(p.get("live_url") or "").strip(), (p.get("base_url") or "").strip()] if u]
            for u in urls:
                try:
                    async with session.get(u, headers=headers, allow_redirects=True) as resp:
                        if resp.status >= 400:
                            continue
                        raw_txt = await resp.text()
                        parsed_rows: List[Tuple[str, str, str, str]] = []
                        try:
                            j = json.loads(raw_txt)
                            stack = [j]
                            while stack:
                                cur = stack.pop()
                                if isinstance(cur, dict):
                                    msg_s = str(cur.get("message") or cur.get("sms") or cur.get("otp") or cur.get("code") or "")
                                    code_s = str(cur.get("otp") or cur.get("code") or extract_otp_code(msg_s))
                                    num_s = str(cur.get("number") or cur.get("phone") or "")
                                    cnt_s = str(cur.get("country") or cur.get("country_name") or "")
                                    if code_s or msg_s:
                                        parsed_rows.append((cnt_s, num_s, code_s, msg_s))
                                    for v in cur.values():
                                        if isinstance(v, (dict, list)):
                                            stack.append(v)
                                elif isinstance(cur, list):
                                    for v in cur:
                                        if isinstance(v, (dict, list)):
                                            stack.append(v)
                        except Exception:
                            clean = re.sub(r"<[^>]+>", " ", raw_txt)
                            for m in re.finditer(r"(\+?\d{8,15}).{0,70}?(\b\d{4,8}\b)", clean):
                                parsed_rows.append(("", m.group(1), m.group(2), f"Code {m.group(2)}"))

                        for cnt_s, num_s, code_s, msg_s in parsed_rows[:15]:
                            c_name, flag = detect_flag(cnt_s, num_s)
                            final_code = code_s or extract_otp_code(msg_s)
                            if not final_code:
                                continue
                            sig = (num_s, final_code, p.get("name") or "Panel")
                            if sig not in existing_keys:
                                existing_keys.add(sig)
                                db.setdefault("otps", []).insert(0, {
                                    "id": uuid.uuid4().hex[:8],
                                    "country": c_name,
                                    "flag": flag,
                                    "number": num_s or "N/A",
                                    "sender": p.get("name") or "External Panel",
                                    "code": final_code,
                                    "message": msg_s or f"OTP: {final_code}",
                                    "source": p.get("name") or "External Panel",
                                    "time": time.strftime("%I:%M:%S %p"),
                                })
                                added = True
                        break
                except Exception:
                    continue

    if added:
        db["otps"] = db["otps"][:40]
        save_db(db)

HTML = """<!DOCTYPE html>
<html lang="bn">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ফাস্ট ওটিপি — Fast OTP</title>
<style>
  :root{--bg:#070c16;--card:#101828;--card2:#0b1220;--line:#20304d;--ink:#f8fafc;--muted:#94a3b8;--blue:#2563eb;--green:#16a34a;--amber:#d97706;--red:#dc2626}
  *{box-sizing:border-box;font-family:'Segoe UI',system-ui,sans-serif}
  body{margin:0;background:var(--bg);color:var(--ink)}
  .wrap{max-width:860px;margin:0 auto;padding:14px}
  .card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px;margin-bottom:14px}
  h2,h3,h4{margin:0 0 10px}
  .sub{font-size:12px;color:var(--muted);margin-bottom:12px}
  label{display:block;font-size:12px;color:#cbd5e1;margin:8px 0 4px;font-weight:600}
  input,select,textarea{width:100%;padding:9px 11px;border-radius:9px;border:1px solid #334155;background:var(--card2);color:#fff;font-size:13px;outline:none}
  input:focus,select:focus,textarea:focus{border-color:#60a5fa}
  .btn{width:100%;padding:10px 12px;border:none;border-radius:9px;background:var(--blue);color:#fff;font-weight:700;font-size:13px;cursor:pointer;margin-top:8px}
  .btn.green{background:var(--green)} .btn.amber{background:var(--amber)} .btn.red{background:var(--red)} .btn.gray{background:#334155} .btn.sm{padding:7px 10px;font-size:12px;width:auto;margin-top:0}
  .row2{display:grid;grid-template-columns:1fr 1fr;gap:10px}
  @media(max-width:640px){.row2{grid-template-columns:1fr}}
  .topbar{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;background:#0a111f;border:1px solid var(--line);border-radius:14px;padding:12px 16px;margin-bottom:14px}
  .tabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:14px}
  .tabs button{padding:8px 12px;border:1px solid var(--line);border-radius:9px;background:var(--card2);color:var(--muted);font-weight:700;font-size:12px;cursor:pointer}
  .tabs button.active{background:var(--blue);border-color:var(--blue);color:#fff}
  .item{background:var(--card2);border:1px solid var(--line);border-radius:11px;padding:11px 12px;margin-bottom:8px}
  .otp-pill{display:inline-block;background:#052e16;color:#4ade80;border:1px solid #16a34a;padding:2px 9px;border-radius:999px;font-family:monospace;font-weight:800;font-size:12px}
  pre{background:#050811;border:1px solid var(--line);border-radius:11px;padding:12px;overflow:auto;font-size:12px;color:#93c5fd;max-height:360px}
  .hide{display:none}
</style>
</head>
<body>
<div class="wrap">

  <!-- AUTH BOX (LOGIN / SIGN UP / FORGOT PASSWORD) -->
  <div id="authBox" class="card" style="max-width:440px;margin:28px auto">
    <h2 id="authBrand">⚡ ফাস্ট ওটিপি — Fast OTP</h2>
    <div class="sub">দ্রুত ওটিপি প্যানেল — সাইন ইন, সাইন আপ ও পাসওয়ার্ড রিসেট</div>

    <div class="tabs" style="margin-bottom:10px">
      <button id="atLogin" class="active" onclick="setAuthMode('login')">Sign In</button>
      <button id="atSignup" onclick="setAuthMode('signup')">Sign Up</button>
      <button id="atForgot" onclick="setAuthMode('forgot')">Forgot Password</button>
    </div>

    <div id="fLogin">
      <label>Email বা Admin Username</label>
      <input id="l_id" placeholder="user@example.com বা Rifat1122">
      <label>Password</label>
      <input id="l_pw" type="password" placeholder="••••••••">
      <button class="btn" onclick="doLogin()">Sign In</button>
    </div>

    <div id="fSignup" class="hide">
      <label>Full Name</label>
      <input id="s_name" placeholder="আপনার নাম">
      <label>Email</label>
      <input id="s_email" placeholder="user@example.com">
      <label>Password</label>
      <input id="s_pw" type="password" placeholder="কমপক্ষে ৬ অক্ষর">
      <button class="btn green" onclick="doSignup()">Create Account</button>
    </div>

    <div id="fForgot" class="hide">
      <label>আপনার রেজিস্টার্ড Email</label>
      <input id="fg_email" placeholder="user@example.com">
      <button class="btn amber" onclick="doForgot()">Send Reset Code</button>
      <div id="resetStep" class="hide" style="margin-top:10px">
        <label>Reset Code</label>
        <input id="fg_code" placeholder="6-digit code">
        <label>New Password</label>
        <input id="fg_newpw" type="password" placeholder="নতুন পাসওয়ার্ড">
        <button class="btn green" onclick="doResetPw()">Reset Password</button>
      </div>
    </div>
  </div>

  <!-- MAIN PANEL -->
  <div id="mainApp" class="hide">
    <div class="topbar">
      <div>
        <div id="hdrTitle" style="font-weight:800;font-size:16px">ফাস্ট ওটিপি</div>
        <div id="hdrSub" class="sub" style="margin:0"></div>
      </div>
      <button class="btn gray sm" onclick="doLogout()">Logout</button>
    </div>

    <div class="tabs">
      <button id="tabOtp" class="active" onclick="openTab('Otp')">⚡ Live OTP</button>
      <button id="tabApi" onclick="openTab('Api')">🔑 My API & Key</button>
      <button id="tabCode" onclick="openTab('Code')">💻 কোডিং ভিউ</button>
      <button id="tabAdmin" class="hide" onclick="openTab('Admin')">🛡️ Admin Control</button>
    </div>

    <!-- LIVE OTP TAB -->
    <div id="paneOtp" class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
        <div>
          <h3 style="margin:0">Live OTP Feed (Auto 3s)</h3>
          <div class="sub" style="margin:2px 0 0">কান্ট্রি পতাকা ও অটো-ফেচ OTP</div>
        </div>
        <button class="btn gray sm" onclick="pollState()">🔄 Refresh</button>
      </div>
      <div id="otpList"></div>
    </div>

    <!-- USER API KEY TAB -->
    <div id="paneApi" class="card hide">
      <h3>🔑 Panel API & Key Request</h3>
      <div class="sub">প্যানেলের API তথ্য ও আপনার API Key অনুমোদনের অবস্থা</div>
      <div class="item">
        <div><b>Panel URL:</b> <code id="pUrlTxt"></code></div>
        <div style="margin-top:6px"><b>Panel API Key:</b> <code id="pKeyTxt"></code></div>
        <div style="margin-top:6px"><b>Your API Status:</b> <span id="uApiStatus" class="otp-pill">PENDING</span></div>
        <div style="margin-top:6px"><b>Your API Key:</b> <code id="uApiKey">Not issued yet</code></div>
      </div>
      <label>API Key Request Note (ঐচ্ছিক)</label>
      <input id="apiReqNote" placeholder="আমি API ব্যবহার করতে চাই">
      <button class="btn green" onclick="reqApiKey()">📩 Request API Key (Admin Email Approval)</button>
    </div>

    <!-- CODE PREVIEW TAB -->
    <div id="paneCode" class="card hide">
      <h3>💻 কোডিং ভিউ (Panel Source / Config)</h3>
      <div class="sub">আপনার প্যানেলের বর্তমান লাইভ কনফিগারেশন ও কোড স্ন্যাপশট</div>
      <pre id="codePreview"></pre>
    </div>

    <!-- ADMIN TAB -->
    <div id="paneAdmin" class="card hide">
      <h3>🛡️ Admin Control Center</h3>

      <div class="row2">
        <div class="item">
          <h4>🔐 Change Admin Login</h4>
          <label>New Admin Username</label><input id="admNewUser">
          <label>New Admin Password</label><input id="admNewPass" type="password" placeholder="নতুন পাসওয়ার্ড">
          <label>Admin Notification Email</label><input id="admEmail">
          <button class="btn green" onclick="saveAdminCreds()">Save Admin Login</button>
        </div>

        <div class="item">
          <h4>🌐 Panel & SMTP Setup</h4>
          <label>Brand Name</label><input id="cfgBrand">
          <label>Panel URL</label><input id="cfgUrl">
          <label>Panel API Key</label><input id="cfgPanelKey">
          <label><input type="checkbox" id="smtpEn" style="width:auto"> Enable SMTP Email</label>
          <div class="row2">
            <div><label>SMTP Host</label><input id="smtpHost" placeholder="smtp.gmail.com"></div>
            <div><label>Port</label><input id="smtpPort" placeholder="587"></div>
          </div>
          <div class="row2">
            <div><label>SMTP User</label><input id="smtpUser"></div>
            <div><label>SMTP Pass</label><input id="smtpPass" type="password"></div>
          </div>
          <button class="btn" onclick="savePanelCfg()">Save Panel & SMTP</button>
        </div>
      </div>

      <div class="item" style="margin-top:10px">
        <h4>✅ API Key Requests (Accept / Reject)</h4>
        <div id="apiReqList"></div>
      </div>

      <div class="row2" style="margin-top:10px">
        <div class="item">
          <h4>🔌 Add External OTP Panel</h4>
          <label>Panel Name</label><input id="epName" placeholder="My SMS Panel">
          <label>Live URL</label><input id="epLive" placeholder="https://...">
          <label>Base API URL</label><input id="epBase" placeholder="https://.../api/v1">
          <label>API Key</label><input id="epKey" placeholder="sk_...">
          <button class="btn amber" onclick="addExtPanel()">Add External Panel</button>
        </div>

        <div class="item">
          <h4>📩 Push / Test Live OTP</h4>
          <label>Country</label><input id="mCnt" placeholder="Bangladesh">
          <label>Number</label><input id="mNum" placeholder="+8801700000000">
          <label>Sender</label><input id="mSnd" placeholder="Facebook">
          <label>Message (with OTP)</label><input id="mMsg" placeholder="Your code is 918273">
          <button class="btn green" onclick="pushManualOtp()">Add Live OTP</button>
        </div>
      </div>

      <div class="item" style="margin-top:10px">
        <h4>✉️ Email Outbox / Notifications</h4>
        <div id="outboxList"></div>
      </div>
    </div>
  </div>

</div>

<script>
let AUTH = {token:"", role:"", id:""};
let TMR = null;

async function postJson(url, body){
  const r = await fetch(url, {
    method: "POST",
    headers: {"Content-Type":"application/json"},
    body: JSON.stringify(body || {})
  });
  return r.json();
}

function setAuthMode(m){
  ["login","signup","forgot"].forEach(x=>{
    document.getElementById("f"+x.charAt(0).toUpperCase()+x.slice(1)).classList.toggle("hide", x!==m);
    document.getElementById("at"+x.charAt(0).toUpperCase()+x.slice(1)).classList.toggle("active", x===m);
  });
}

function openTab(t){
  ["Otp","Api","Code","Admin"].forEach(x=>{
    document.getElementById("pane"+x).classList.toggle("hide", x!==t);
    document.getElementById("tab"+x).classList.toggle("active", x===t);
  });
}

async function doLogin(){
  const d = await postJson("/api/login", {
    identifier: document.getElementById("l_id").value.trim(),
    password: document.getElementById("l_pw").value.trim()
  });
  if(!d.ok) return alert(d.error || "লগইন ব্যর্থ হয়েছে");
  AUTH = {token: d.token, role: d.role, id: d.id};
  document.getElementById("authBox").classList.add("hide");
  document.getElementById("mainApp").classList.remove("hide");
  document.getElementById("tabAdmin").classList.toggle("hide", d.role !== "admin");
  await pollState(true);
  if(TMR) clearInterval(TMR);
  TMR = setInterval(()=>pollState(false), 3000);
}

function doLogout(){
  AUTH = {token:"", role:"", id:""};
  if(TMR){ clearInterval(TMR); TMR = null; }
  document.getElementById("mainApp").classList.add("hide");
  document.getElementById("authBox").classList.remove("hide");
}

async function doSignup(){
  const d = await postJson("/api/signup", {
    name: document.getElementById("s_name").value.trim(),
    email: document.getElementById("s_email").value.trim(),
    password: document.getElementById("s_pw").value.trim()
  });
  alert(d.msg || (d.ok ? "অ্যাকাউন্ট তৈরি হয়েছে" : "ব্যর্থ হয়েছে"));
  if(d.ok) setAuthMode("login");
}

async function doForgot(){
  const d = await postJson("/api/forgot", {email: document.getElementById("fg_email").value.trim()});
  alert(d.msg || (d.ok ? "কোড পাঠানো হয়েছে" : "পাওয়া যায়নি"));
  if(d.ok) document.getElementById("resetStep").classList.remove("hide");
}

async function doResetPw(){
  const d = await postJson("/api/reset_password", {
    email: document.getElementById("fg_email").value.trim(),
    code: document.getElementById("fg_code").value.trim(),
    new_password: document.getElementById("fg_newpw").value.trim()
  });
  alert(d.msg || (d.ok ? "পাসওয়ার্ড রিসেট হয়েছে" : "ব্যর্থ হয়েছে"));
  if(d.ok) setAuthMode("login");
}

async function pollState(initial=false){
  if(!AUTH.token) return;
  const d = await postJson("/api/state", {token: AUTH.token});
  if(!d.ok) return;

  document.getElementById("hdrTitle").innerText = d.brand_name || "ফাস্ট ওটিপি";
  document.getElementById("hdrSub").innerText = `${AUTH.id} (${AUTH.role}) • ${new Date().toLocaleTimeString()}`;
  document.getElementById("pUrlTxt").innerText = d.panel_url || "";
  document.getElementById("pKeyTxt").innerText = d.panel_api_key || "";

  if(d.user_profile){
    document.getElementById("uApiStatus").innerText = (d.user_profile.api_status || "NONE").toUpperCase();
    document.getElementById("uApiKey").innerText = d.user_profile.api_key || "Not issued yet";
  }

  const otps = d.otps || [];
  document.getElementById("otpList").innerHTML = otps.length
    ? otps.map(o=>`<div class="item">
        <div style="display:flex;justify-content:space-between;align-items:center">
          <span style="font-weight:800;font-size:15px">${o.flag} ${o.country} • <code>${o.number}</code></span>
          <span class="otp-pill">OTP: ${o.code}</span>
        </div>
        <div class="sub" style="margin:4px 0">Source: <b>${o.source}</b> • From: ${o.sender} • ${o.time}</div>
        <div style="font-size:13px">${o.message}</div>
      </div>`).join("")
    : `<div class="item"><span class="sub">এখনো কোনো OTP আসেনি।</span></div>`;

  document.getElementById("codePreview").innerText = JSON.stringify(d.code_snapshot || {}, null, 2);

  if(AUTH.role === "admin" && d.admin_data){
    if(initial){
      document.getElementById("admNewUser").value = d.admin_data.username || "";
      document.getElementById("admEmail").value = d.admin_data.email || "";
      document.getElementById("cfgBrand").value = d.brand_name || "";
      document.getElementById("cfgUrl").value = d.panel_url || "";
      document.getElementById("cfgPanelKey").value = d.panel_api_key || "";
      const sm = d.admin_data.smtp || {};
      document.getElementById("smtpEn").checked = !!sm.enabled;
      document.getElementById("smtpHost").value = sm.host || "";
      document.getElementById("smtpPort").value = sm.port || 587;
      document.getElementById("smtpUser").value = sm.username || "";
    }
    const reqs = d.admin_data.api_requests || [];
    document.getElementById("apiReqList").innerHTML = reqs.length
      ? reqs.map(r=>`<div class="item" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <div><b>${r.email}</b> • Status: <b>${r.status}</b><div class="sub" style="margin:2px 0 0">${r.note || ""} (${r.created_at})</div></div>
          ${r.status === "pending" ? `<div>
            <button class="btn green sm" onclick="decideApi('${r.id}','accept')">Accept</button>
            <button class="btn red sm" onclick="decideApi('${r.id}','reject')">Reject</button>
          </div>` : `<code>${r.api_key || ""}</code>`}
        </div>`).join("")
      : `<div class="sub">কোনো API Key রিকোয়েস্ট নেই।</div>`;

    const ob = d.admin_data.email_outbox || [];
    document.getElementById("outboxList").innerHTML = ob.length
      ? ob.slice(0,10).map(m=>`<div class="item"><b>To: ${m.to}</b> • <span class="sub">${m.time}</span><br><b>${m.subject}</b><div style="margin-top:4px;font-size:12px">${m.body}</div></div>`).join("")
      : `<div class="sub">কোনো ইমেইল লগ নেই।</div>`;
  }
}

async function reqApiKey(){
  const d = await postJson("/api/request_api_key", {
    token: AUTH.token,
    note: document.getElementById("apiReqNote").value.trim()
  });
  alert(d.msg || "রিকোয়েস্ট পাঠানো হয়েছে");
  await pollState(false);
}

async function decideApi(req_id, action){
  const d = await postJson("/api/admin/decide_api", {token: AUTH.token, req_id, action});
  alert(d.msg || "আপডেট হয়েছে");
  await pollState(false);
}

async function saveAdminCreds(){
  const d = await postJson("/api/admin/creds", {
    token: AUTH.token,
    username: document.getElementById("admNewUser").value.trim(),
    password: document.getElementById("admNewPass").value.trim(),
    email: document.getElementById("admEmail").value.trim()
  });
  alert(d.msg || "সেভ হয়েছে");
}

async function savePanelCfg(){
  const d = await postJson("/api/admin/panel_cfg", {
    token: AUTH.token,
    brand_name: document.getElementById("cfgBrand").value.trim(),
    panel_url: document.getElementById("cfgUrl").value.trim(),
    panel_api_key: document.getElementById("cfgPanelKey").value.trim(),
    smtp: {
      enabled: document.getElementById("smtpEn").checked,
      host: document.getElementById("smtpHost").value.trim(),
      port: parseInt(document.getElementById("smtpPort").value || "587", 10),
      username: document.getElementById("smtpUser").value.trim(),
      password: document.getElementById("smtpPass").value
    }
  });
  alert(d.msg || "সেভ হয়েছে");
  await pollState(true);
}

async function addExtPanel(){
  const d = await postJson("/api/admin/add_panel", {
    token: AUTH.token,
    name: document.getElementById("epName").value.trim(),
    live_url: document.getElementById("epLive").value.trim(),
    base_url: document.getElementById("epBase").value.trim(),
    api_key: document.getElementById("epKey").value.trim()
  });
  alert(d.msg || "যুক্ত হয়েছে");
  await pollState(false);
}

async function pushManualOtp(){
  const d = await postJson("/api/admin/push_otp", {
    token: AUTH.token,
    country: document.getElementById("mCnt").value.trim(),
    number: document.getElementById("mNum").value.trim(),
    sender: document.getElementById("mSnd").value.trim(),
    message: document.getElementById("mMsg").value.trim()
  });
  alert(d.msg || "যুক্ত হয়েছে");
  await pollState(false);
}
</script>
</body>
</html>
"""

SESSIONS: Dict[str, Dict[str, str]] = {}

def get_sess(data: Dict[str, Any]) -> Optional[Dict[str, str]]:
    tok = str((data or {}).get("token") or "").strip()
    return SESSIONS.get(tok)

async def h_index(req: web.Request):
    return web.Response(text=HTML, content_type="text/html")

async def h_login(req: web.Request):
    data = await req.json()
    ident = str(data.get("identifier") or "").strip()
    pw = str(data.get("password") or "").strip()
    db = load_db()

    adm = db["admin"]
    if ident == adm.get("username") and hash_pw(pw) == adm.get("password_hash"):
        tok = secrets.token_hex(16)
        SESSIONS[tok] = {"role": "admin", "id": adm["username"]}
        return web.json_response({"ok": True, "token": tok, "role": "admin", "id": adm["username"]})

    u_key = ident.lower()
    u = db.get("users", {}).get(u_key)
    if u and hash_pw(pw) == u.get("password_hash"):
        tok = secrets.token_hex(16)
        SESSIONS[tok] = {"role": "user", "id": u["email"]}
        return web.json_response({"ok": True, "token": tok, "role": "user", "id": u["email"]})

    return web.json_response({"ok": False, "error": "ভুল User/Email বা Password"})

async def h_signup(req: web.Request):
    data = await req.json()
    name = str(data.get("name") or "").strip()
    email = str(data.get("email") or "").strip().lower()
    pw = str(data.get("password") or "").strip()
    if not email or "@" not in email or len(pw) < 6:
        return web.json_response({"ok": False, "msg": "সঠিক Email এবং কমপক্ষে ৬ অক্ষরের Password দিন"})
    db = load_db()
    if email in db.get("users", {}):
        return web.json_response({"ok": False, "msg": "এই Email দিয়ে ইতিমধ্যে অ্যাকাউন্ট আছে"})
    db.setdefault("users", {})[email] = {
        "id": uuid.uuid4().hex[:8],
        "name": name or email.split("@")[0],
        "email": email,
        "password_hash": hash_pw(pw),
        "api_key": "",
        "api_status": "none",
        "reset_code": "",
        "reset_expires": 0,
    }
    save_db(db)
    return web.json_response({"ok": True, "msg": "✅ সাইন আপ সফল হয়েছে! এখন Sign In করুন।"})

async def h_forgot(req: web.Request):
    data = await req.json()
    email = str(data.get("email") or "").strip().lower()
    db = load_db()
    u = db.get("users", {}).get(email)
    if not u:
        return web.json_response({"ok": False, "msg": "এই Email-এর কোনো অ্যাকাউন্ট পাওয়া যায়নি"})
    code = f"{secrets.randbelow(900000) + 100000}"
    u["reset_code"] = code
    u["reset_expires"] = int(time.time()) + 900
    status_txt = send_mail_or_log(
        db,
        email,
        "ফাস্ট ওটিপি — Password Reset Code",
        f"আপনার পাসওয়ার্ড রিসেট কোড: {code} (১৫ মিনিট কার্যকর)",
    )
    save_db(db)
    return web.json_response({"ok": True, "msg": f"✅ রিসেট কোড তৈরি হয়েছে ({status_txt})। কোড: {code}"})

async def h_reset_pw(req: web.Request):
    data = await req.json()
    email = str(data.get("email") or "").strip().lower()
    code = str(data.get("code") or "").strip()
    new_pw = str(data.get("new_password") or "").strip()
    db = load_db()
    u = db.get("users", {}).get(email)
    if not u or not u.get("reset_code") or u.get("reset_code") != code or int(time.time()) > int(u.get("reset_expires") or 0):
        return web.json_response({"ok": False, "msg": "রিসেট কোড ভুল বা মেয়াদ শেষ"})
    if len(new_pw) < 6:
        return web.json_response({"ok": False, "msg": "নতুন পাসওয়ার্ড কমপক্ষে ৬ অক্ষরের হতে হবে"})
    u["password_hash"] = hash_pw(new_pw)
    u["reset_code"] = ""
    save_db(db)
    return web.json_response({"ok": True, "msg": "✅ নতুন পাসওয়ার্ড সেভ হয়েছে"})

async def h_state(req: web.Request):
    data = await req.json()
    sess = get_sess(data)
    if not sess:
        return web.json_response({"ok": False, "error": "Unauthorized"}, status=401)
    db = load_db()
    await fetch_external_otps(db)

    is_adm = sess["role"] == "admin"
    user_prof = None
    if not is_adm:
        u = db.get("users", {}).get(sess["id"])
        if u:
            user_prof = {"email": u["email"], "api_status": u.get("api_status", "none"), "api_key": u.get("api_key", "")}

    code_snap = {
        "brand_name": db.get("brand_name"),
        "panel_url": db.get("panel_url"),
        "panel_api_key": db.get("panel_api_key"),
        "external_panels": [
            {k: ("***" if k == "api_key" and v else v) for k, v in p.items()}
            for p in db.get("external_panels", [])
        ],
    }

    return web.json_response({
        "ok": True,
        "brand_name": db.get("brand_name"),
        "panel_url": db.get("panel_url"),
        "panel_api_key": db.get("panel_api_key"),
        "otps": db.get("otps", []),
        "user_profile": user_prof,
        "code_snapshot": code_snap,
        "admin_data": {
            "username": db["admin"].get("username"),
            "email": db["admin"].get("email"),
            "smtp": {k: v for k, v in (db.get("smtp") or {}).items() if k != "password"},
            "api_requests": db.get("api_requests", []),
            "email_outbox": db.get("email_outbox", []),
        } if is_adm else None,
    })

async def h_req_api(req: web.Request):
    data = await req.json()
    sess = get_sess(data)
    if not sess:
        return web.json_response({"ok": False, "msg": "Unauthorized"}, status=401)
    db = load_db()
    email = sess["id"]
    u = db.get("users", {}).get(email)
    if not u:
        return web.json_response({"ok": False, "msg": "User পাওয়া যায়নি"})
    note = str(data.get("note") or "").strip()
    req_id = uuid.uuid4().hex[:8]
    u["api_status"] = "pending"
    db.setdefault("api_requests", []).insert(0, {
        "id": req_id,
        "user_id": u["id"],
        "email": email,
        "note": note,
        "status": "pending",
        "api_key": "",
        "created_at": time.strftime("%I:%M:%S %p"),
    })
    adm_mail = db["admin"].get("email") or "admin@fastotp.local"
    mail_info = send_mail_or_log(
        db,
        adm_mail,
        "ফাস্ট ওটিপি — নতুন API Key Request",
        f"ইউজার {email} একটি API Key রিকোয়েস্ট পাঠিয়েছে (ID: {req_id})। Note: {note}",
    )
    save_db(db)
    return web.json_response({"ok": True, "msg": f"✅ রিকোয়েস্ট পাঠানো হয়েছে ({mail_info})"})

async def h_decide_api(req: web.Request):
    data = await req.json()
    sess = get_sess(data)
    if not sess or sess["role"] != "admin":
        return web.json_response({"ok": False, "msg": "Unauthorized"}, status=401)
    req_id = str(data.get("req_id") or "").strip()
    act = str(data.get("action") or "").strip()
    db = load_db()
    for r in db.get("api_requests", []):
        if r.get("id") == req_id and r.get("status") == "pending":
            u = db.get("users", {}).get(r.get("email"))
            if act == "accept":
                new_key = "fotp_" + secrets.token_hex(12)
                r["status"] = "accepted"
                r["api_key"] = new_key
                if u:
                    u["api_status"] = "accepted"
                    u["api_key"] = new_key
                send_mail_or_log(db, r["email"], "ফাস্ট ওটিপি — API Key Approved", f"আপনার API Key অনুমোদিত হয়েছে: {new_key}")
            else:
                r["status"] = "rejected"
                if u:
                    u["api_status"] = "rejected"
            save_db(db)
            return web.json_response({"ok": True, "msg": f"✅ রিকোয়েস্ট {act} করা হয়েছে"})
    return web.json_response({"ok": False, "msg": "রিকোয়েস্ট পাওয়া যায়নি"})

async def h_adm_creds(req: web.Request):
    data = await req.json()
    sess = get_sess(data)
    if not sess or sess["role"] != "admin":
        return web.json_response({"ok": False, "msg": "Unauthorized"}, status=401)
    db = load_db()
    new_u = str(data.get("username") or "").strip()
    new_p = str(data.get("password") or "").strip()
    new_e = str(data.get("email") or "").strip()
    if new_u:
        db["admin"]["username"] = new_u
        sess["id"] = new_u
    if new_p:
        if len(new_p) < 6:
            return web.json_response({"ok": False, "msg": "পাসওয়ার্ড কমপক্ষে ৬ অক্ষরের হতে হবে"})
        db["admin"]["password_hash"] = hash_pw(new_p)
    if new_e:
        db["admin"]["email"] = new_e
    save_db(db)
    return web.json_response({"ok": True, "msg": "✅ অ্যাডমিন লগইন তথ্য আপডেট হয়েছে"})

async def h_adm_panel_cfg(req: web.Request):
    data = await req.json()
    sess = get_sess(data)
    if not sess or sess["role"] != "admin":
        return web.json_response({"ok": False, "msg": "Unauthorized"}, status=401)
    db = load_db()
    if data.get("brand_name"):
        db["brand_name"] = str(data["brand_name"]).strip()
    if data.get("panel_url"):
        db["panel_url"] = str(data["panel_url"]).strip()
    if data.get("panel_api_key"):
        db["panel_api_key"] = str(data["panel_api_key"]).strip()
    sm_in = data.get("smtp") or {}
    sm = db.setdefault("smtp", default_db()["smtp"])
    sm["enabled"] = bool(sm_in.get("enabled"))
    if "host" in sm_in:
        sm["host"] = str(sm_in.get("host") or "").strip()
    if "port" in sm_in:
        sm["port"] = int(sm_in.get("port") or 587)
    if "username" in sm_in:
        sm["username"] = str(sm_in.get("username") or "").strip()
    if sm_in.get("password"):
        sm["password"] = str(sm_in.get("password"))
    save_db(db)
    return web.json_response({"ok": True, "msg": "✅ প্যানেল ও SMTP সেটিংস সেভ হয়েছে"})

async def h_adm_add_panel(req: web.Request):
    data = await req.json()
    sess = get_sess(data)
    if not sess or sess["role"] != "admin":
        return web.json_response({"ok": False, "msg": "Unauthorized"}, status=401)
    db = load_db()
    db.setdefault("external_panels", []).append({
        "id": uuid.uuid4().hex[:8],
        "name": str(data.get("name") or "Custom Panel").strip(),
        "live_url": str(data.get("live_url") or "").strip(),
        "base_url": str(data.get("base_url") or "").strip(),
        "api_key": str(data.get("api_key") or "").strip(),
        "header_name": "Authorization",
        "prefix": "Bearer ",
        "active": True,
    })
    save_db(db)
    return web.json_response({"ok": True, "msg": "✅ নতুন এক্সটার্নাল প্যানেল যুক্ত হয়েছে"})

async def h_adm_push_otp(req: web.Request):
    data = await req.json()
    sess = get_sess(data)
    if not sess or sess["role"] != "admin":
        return web.json_response({"ok": False, "msg": "Unauthorized"}, status=401)
    msg = str(data.get("message") or "").strip()
    if not msg:
        return web.json_response({"ok": False, "msg": "Message দিন"})
    db = load_db()
    c_name, flag = detect_flag(data.get("country", ""), data.get("number", ""))
    code = extract_otp_code(msg) or "000000"
    db.setdefault("otps", []).insert(0, {
        "id": uuid.uuid4().hex[:8],
        "country": c_name,
        "flag": flag,
        "number": str(data.get("number") or "N/A").strip(),
        "sender": str(data.get("sender") or "FastOTP").strip(),
        "code": code,
        "message": msg,
        "source": "Manual / Panel",
        "time": time.strftime("%I:%M:%S %p"),
    })
    db["otps"] = db["otps"][:40]
    save_db(db)
    return web.json_response({"ok": True, "msg": "✅ লাইভ OTP যুক্ত হয়েছে"})

def main():
    app = web.Application()
    app.router.add_get("/", h_index)
    app.router.add_get("/{tail:.*}", h_index)
    app.router.add_post("/api/login", h_login)
    app.router.add_post("/api/signup", h_signup)
    app.router.add_post("/api/forgot", h_forgot)
    app.router.add_post("/api/reset_password", h_reset_pw)
    app.router.add_post("/api/state", h_state)
    app.router.add_post("/api/request_api_key", h_req_api)
    app.router.add_post("/api/admin/decide_api", h_decide_api)
    app.router.add_post("/api/admin/creds", h_adm_creds)
    app.router.add_post("/api/admin/panel_cfg", h_adm_panel_cfg)
    app.router.add_post("/api/admin/add_panel", h_adm_add_panel)
    app.router.add_post("/api/admin/push_otp", h_adm_push_otp)
    print(f"Fast OTP Running on http://{HOST}:{PORT}")
    web.run_app(app, host=HOST, port=PORT)

if __name__ == "__main__":
    main()