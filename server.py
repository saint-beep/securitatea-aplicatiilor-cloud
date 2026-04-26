from flask import Flask, request, jsonify, send_from_directory, Response
import os
import time
import random
import uuid
import string
import threading
import io
from datetime import datetime
from PIL import Image, ImageDraw, ImageFont

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

USERS = {
    "useradmin": "admin"
}

defense = {
    "delay":   False,
    "captcha": False,
    "lockout": False,
    "geo":     False
}

failed_attempts = {}
locked_until    = {}
next_allowed    = {}

delay_cfg = {
    "after":   3,
    "seconds": 2
}

lockout_cfg = {
    "after":    5,
    "duration": 30  # se inmulteste cu numarul de runde
}

geo_cfg = {
    "fail2ban":  True,
    "threshold": 10
}
auto_added_ips = set()

captcha_store = {}

CHARS = string.ascii_uppercase + string.digits
CHARS = ''.join(c for c in CHARS if c not in "O0I1S5")

CAPTCHA_COLORS = [
    (192, 57,  43),
    ( 36,113, 163),
    ( 30,132,  73),
    (125, 60, 152),
    (183,149,  11),
    ( 26, 82, 118),
]

def _captcha_font(size=28):
    for path in ["C:/Windows/Fonts/arial.ttf", "C:/Windows/Fonts/cour.ttf",
                 "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"]:
        try:
            return ImageFont.truetype(path, size)
        except Exception:
            pass
    return ImageFont.load_default()

def generate_captcha():
    token = str(uuid.uuid4())[:10]
    code  = ''.join(random.choices(CHARS, k=5))
    captcha_store[token] = {"code": code, "expires": time.time() + 120}
    return token

def validate_captcha(token, answer):
    entry = captcha_store.get(token)
    if not entry:
        return False
    if time.time() > entry["expires"]:
        del captcha_store[token]
        return False
    correct = entry["code"].upper() == str(answer).upper()
    del captcha_store[token]
    return correct

def render_captcha_png(token):
    entry = captcha_store.get(token)
    if not entry:
        return None
    code = entry["code"]
    font = _captcha_font(28)

    img  = Image.new("RGB", (200, 50), (245, 245, 245))
    draw = ImageDraw.Draw(img)

    for _ in range(30):
        x, y = random.randint(0, 200), random.randint(0, 50)
        draw.ellipse([x-1, y-1, x+1, y+1], fill=(180, 180, 180))
    for _ in range(5):
        draw.line(
            [(random.randint(0,200), random.randint(0,50)),
             (random.randint(0,200), random.randint(0,50))],
            fill=random.choice(CAPTCHA_COLORS), width=1
        )

    # fiecare caracter pe o panza separata, rotit, lipit pe imagine
    for i, ch in enumerate(code):
        color = random.choice(CAPTCHA_COLORS)
        angle = random.randint(-20, 20)
        tmp   = Image.new("RGBA", (40, 44), (0, 0, 0, 0))
        ImageDraw.Draw(tmp).text((4, 4), ch, font=font, fill=color + (255,))
        tmp   = tmp.rotate(angle, expand=False)
        img.paste(tmp, (10 + i * 36, random.randint(2, 10)), tmp)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()

blocked_ips = []

auto_mode = {"active": False}
auto_state = {
    "level":  0,
    "reason": "",
    "since":  None
}
ip_defense_level = {}
auto_blocked_ips = []

recent_failures = []
recent_lock     = threading.Lock()
last_activity   = {"t": time.time()}

# agresiv = date sensibile
# usor = aplicatii generale
AUTO_PROFILES = {
    "agresiv": {
        "delay_ip":      3,
        "captcha_total": 10,
        "lockout_ip":    5,
        "lockdown_total":20,
        "geo_ip":        15,
        "reset_silence": 60
    },
    "usor": {
        "delay_ip":      10,
        "captcha_total": 20,
        "lockout_ip":    100,
        "lockdown_total":200,
        "geo_ip":        200,
        "reset_silence": 120
    }
}
auto_profile    = {"name": "agresiv"}
AUTO_THRESHOLDS = AUTO_PROFILES["agresiv"].copy()

def _auto_needs_captcha():
    if not auto_mode["active"]:
        return False
    now = time.time()
    with recent_lock:
        total = len([f for f in recent_failures if f["time"] > now - 60])
    return total >= AUTO_THRESHOLDS["captcha_total"]

def _auto_set_ip_level(ip, level, reason):
    if ip_defense_level.get(ip, 0) >= level:
        return
    ip_defense_level[ip] = level
    if level >= 3 and ip not in blocked_ips:
        blocked_ips.append(ip)
        auto_blocked_ips.append(ip)
    max_level = max(ip_defense_level.values()) if ip_defense_level else 0
    if auto_state["level"] != max_level:
        auto_state["level"] = max_level
        auto_state["since"] = datetime.now().strftime("%H:%M:%S")
    auto_state["reason"] = reason

def _auto_reset():
    auto_state["level"]  = 0
    auto_state["reason"] = "fara activitate in ultimul minut, aparare dezactivata"
    auto_state["since"]  = datetime.now().strftime("%H:%M:%S")
    ip_defense_level.clear()
    for ip in auto_blocked_ips:
        if ip in blocked_ips:
            blocked_ips.remove(ip)
    auto_blocked_ips.clear()

def _check_auto_inline():
    now    = time.time()
    cutoff = now - 60
    with recent_lock:
        recent = [f for f in recent_failures if f["time"] > cutoff]
        ip_counts = {}
        for f in recent:
            ip_counts[f["ip"]] = ip_counts.get(f["ip"], 0) + 1
    total = sum(ip_counts.values())
    for ip, count in ip_counts.items():
        if count >= AUTO_THRESHOLDS["geo_ip"]:
            _auto_set_ip_level(ip, 3, f"{ip} tot insista dupa lockout ({count} greseli)")
        elif count >= AUTO_THRESHOLDS["lockout_ip"]:
            _auto_set_ip_level(ip, 2, f"{total} greseli/min, max {count} de la {ip}")
        elif count >= AUTO_THRESHOLDS["delay_ip"] or total >= AUTO_THRESHOLDS["captcha_total"]:
            _auto_set_ip_level(ip, 1, f"{count} greseli de la {ip}")

def auto_monitor():
    while True:
        time.sleep(5)
        if not auto_mode["active"]:
            continue

        now    = time.time()
        cutoff = now - 60

        with recent_lock:
            recent_failures[:] = [f for f in recent_failures if f["time"] > cutoff]
            total   = len(recent_failures)
            ip_counts = {}
            for f in recent_failures:
                ip_counts[f["ip"]] = ip_counts.get(f["ip"], 0) + 1

        if total == 0 and (now - last_activity["t"]) > AUTO_THRESHOLDS["reset_silence"]:
            if auto_state["level"] > 0:
                _auto_reset()
            continue

        total = sum(ip_counts.values())
        for ip, count in ip_counts.items():
            if count >= AUTO_THRESHOLDS["geo_ip"]:
                _auto_set_ip_level(ip, 3, f"{ip} tot insista dupa lockout ({count} greseli)")
            elif count >= AUTO_THRESHOLDS["lockout_ip"]:
                _auto_set_ip_level(ip, 2, f"{total} greseli/min, max {count} de la {ip}")
            elif count >= AUTO_THRESHOLDS["delay_ip"] or total >= AUTO_THRESHOLDS["captcha_total"]:
                _auto_set_ip_level(ip, 1, f"{count} greseli de la {ip}")

_monitor_thread = threading.Thread(target=auto_monitor, daemon=True)
_monitor_thread.start()

login_log = []

def add_log(ip, username, password, result):
    login_log.append({
        "time": datetime.now().strftime("%H:%M:%S"),
        "ip": ip,
        "username": username,
        "password": password,
        "result": result
    })

def get_real_ip():
    # in cloud, request.remote_addr e IP-ul proxy-ului; clientul real vine din X-Forwarded-For
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr

def is_geo_blocked(ip):
    for prefix in blocked_ips:
        if ip.startswith(prefix):
            return True
    return False

@app.route("/")
def index():
    return send_from_directory(BASE_DIR, "login.html")

@app.route("/dashboard")
def dashboard():
    return send_from_directory(BASE_DIR, "dashboard.html")

@app.route("/defense-state", methods=["GET"])
def defense_state():
    return jsonify(defense)

@app.route("/log", methods=["GET"])
def get_log():
    return jsonify(login_log)

@app.route("/log/clear", methods=["POST"])
def clear_log():
    login_log.clear()
    return jsonify({"ok": True})

@app.route("/status", methods=["GET"])
def status():
    actual_ip = request.remote_addr
    real_ip   = get_real_ip()
    ip_level  = ip_defense_level.get(real_ip, 0) if auto_mode["active"] else 0
    attempts  = failed_attempts.get(actual_ip, 0)
    blocked   = actual_ip in locked_until and time.time() < locked_until.get(actual_ip, 0)
    remaining = max(0, int(locked_until.get(actual_ip, 0) - time.time())) if blocked else 0
    needs_captcha = defense["captcha"] or _auto_needs_captcha()
    return jsonify({
        "attempts":      attempts,
        "blocked":       blocked,
        "remaining":     remaining,
        "needs_captcha": needs_captcha
    })

@app.route("/reset-lockout", methods=["POST"])
def reset_lockout():
    failed_attempts.clear()
    locked_until.clear()
    next_allowed.clear()
    # ip-urile adaugate automat de fail2ban se sterg; cele manuale raman
    for ip in list(auto_added_ips):
        if ip in blocked_ips:
            blocked_ips.remove(ip)
    auto_added_ips.clear()
    return jsonify({"ok": True})

@app.route("/delay-config", methods=["GET", "POST"])
def update_delay_config():
    if request.method == "POST":
        data = request.get_json()
        if "after"   in data: delay_cfg["after"]   = int(data["after"])
        if "seconds" in data: delay_cfg["seconds"] = int(data["seconds"])
    return jsonify(delay_cfg)

@app.route("/lockout-config", methods=["GET", "POST"])
def update_lockout_config():
    if request.method == "POST":
        data = request.get_json()
        if "after"    in data: lockout_cfg["after"]    = int(data["after"])
        if "duration" in data: lockout_cfg["duration"] = int(data["duration"])
    return jsonify(lockout_cfg)

@app.route("/captcha", methods=["GET"])
def captcha():
    token = generate_captcha()
    return jsonify({"token": token})

@app.route("/captcha/image/<token>", methods=["GET"])
def captcha_image(token):
    png = render_captcha_png(token)
    if not png:
        return "Not found", 404
    return Response(png, mimetype="image/png")

@app.route("/geo/list", methods=["GET"])
def geo_list():
    return jsonify([{"prefix": ip, "auto": ip in auto_added_ips} for ip in blocked_ips])

@app.route("/geo/add", methods=["POST"])
def geo_add():
    data   = request.get_json()
    prefix = data.get("prefix", "").strip()
    if prefix and prefix not in blocked_ips:
        blocked_ips.append(prefix)
    return jsonify({"ok": True})

@app.route("/geo/remove", methods=["POST"])
def geo_remove():
    data   = request.get_json()
    prefix = data.get("prefix", "").strip()
    if prefix in blocked_ips:
        blocked_ips.remove(prefix)
        auto_added_ips.discard(prefix)
    return jsonify({"ok": True})

@app.route("/geo-config", methods=["GET", "POST"])
def geo_config():
    if request.method == "POST":
        data = request.get_json()
        if "fail2ban"  in data: geo_cfg["fail2ban"]  = bool(data["fail2ban"])
        if "threshold" in data: geo_cfg["threshold"] = int(data["threshold"])
    return jsonify(geo_cfg)

@app.route("/auto/reset", methods=["POST"])
def auto_reset():
    _auto_reset()
    ip_defense_level.clear()
    recent_failures.clear()
    return jsonify({"ok": True})

@app.route("/auto/toggle", methods=["POST"])
def auto_toggle():
    auto_mode["active"] = not auto_mode["active"]
    if not auto_mode["active"]:
        _auto_reset()
    return jsonify({"active": auto_mode["active"]})

@app.route("/auto/profile", methods=["GET", "POST"])
def auto_profile_endpoint():
    if request.method == "POST":
        data = request.get_json()
        name = data.get("name", "")
        if name in AUTO_PROFILES:
            auto_profile["name"] = name
            AUTO_THRESHOLDS.update(AUTO_PROFILES[name])
            geo_cfg["threshold"] = AUTO_PROFILES[name]["geo_ip"]
    return jsonify({
        "name":       auto_profile["name"],
        "thresholds": AUTO_THRESHOLDS,
        "available":  list(AUTO_PROFILES.keys())
    })

@app.route("/auto/state", methods=["GET"])
def get_auto_state():
    with recent_lock:
        cutoff = time.time() - 60
        recent = [f for f in recent_failures if f["time"] > cutoff]
        total  = len(recent)
        ip_counts = {}
        for f in recent:
            ip_counts[f["ip"]] = ip_counts.get(f["ip"], 0) + 1
    ip_list = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)
    return jsonify({
        "active":      auto_mode["active"],
        "level":       auto_state["level"],
        "reason":      auto_state["reason"],
        "since":       auto_state["since"],
        "stats": {
            "failures_60s":    total,
            "unique_ips":      len(ip_counts),
            "max_from_one_ip": max(ip_counts.values()) if ip_counts else 0,
            "ip_list":         [{"ip": ip, "count": cnt} for ip, cnt in ip_list[:10]]
        },
        "thresholds": AUTO_THRESHOLDS
    })

@app.route("/toggle/<name>", methods=["POST"])
def toggle(name):
    if name not in defense:
        return jsonify({"error": "aparare necunoscuta"}), 400
    defense[name] = not defense[name]
    return jsonify({"name": name, "active": defense[name]})

@app.route("/login", methods=["POST"])
def login():
    real_ip   = get_real_ip()
    actual_ip = request.remote_addr
    data      = request.get_json() or {}
    username  = data.get("username", "")
    password  = data.get("password", "")

    ip_level = ip_defense_level.get(real_ip, 0) if auto_mode["active"] else 0

    # geo-blocking (manual sau auto nivel 3)
    if (defense["geo"] and is_geo_blocked(real_ip)) or ip_level >= 3:
        add_log(real_ip, username, password, "GEO-BLOCKED")
        return jsonify({"error": f"Acces refuzat. IP blocat: {real_ip}"}), 403

    # captcha (manual sau auto cand total greseli >= captcha_total)
    if defense["captcha"] or _auto_needs_captcha():
        token  = data.get("captcha_token", "")
        answer = data.get("captcha_answer", "")
        try:
            if not token or not validate_captcha(token, answer):
                with recent_lock:
                    recent_failures.append({"time": time.time(), "ip": real_ip})
                last_activity["t"] = time.time()
                if auto_mode["active"]:
                    _check_auto_inline()
                add_log(real_ip, username, password, "CAPTCHA GRESIT")
                return jsonify({"error": "CAPTCHA gresit. Incearca din nou."}), 403
        except (ValueError, TypeError):
            add_log(real_ip, username, password, "CAPTCHA INVALID")
            return jsonify({"error": "CAPTCHA invalid."}), 403

    if actual_ip not in failed_attempts:
        failed_attempts[actual_ip] = 0

    # lockout (manual sau auto nivel 2+)
    if defense["lockout"] or ip_level >= 2:
        if actual_ip in locked_until and time.time() < locked_until[actual_ip]:
            remaining = int(locked_until[actual_ip] - time.time())
            add_log(real_ip, username, password, f"LOCKOUT ({remaining}s)")
            return jsonify({"error": f"IP blocat. Mai asteapta {remaining}s."}), 403

    # delay progresiv (manual sau auto nivel 1+)
    if defense["delay"] or ip_level >= 1:
        if actual_ip in next_allowed and time.time() < next_allowed[actual_ip]:
            remaining = round(next_allowed[actual_ip] - time.time(), 1)
            add_log(real_ip, username, password, f"DELAY ({remaining}s)")
            return jsonify({"error": f"Prea rapid. Mai asteapta {remaining}s."}), 429

    if username in USERS and USERS[username] == password:
        failed_attempts[actual_ip] = 0
        add_log(real_ip, username, password, "SUCCESS")
        return jsonify({"message": "Bine ai venit!"}), 200

    failed_attempts[actual_ip] += 1
    count = failed_attempts[actual_ip]

    if (defense["delay"] or ip_level >= 1) and count >= delay_cfg["after"]:
        wait = delay_cfg["seconds"] * (count - delay_cfg["after"] + 1)
        next_allowed[actual_ip] = time.time() + wait

    # fail2ban: adauga ip-ul automat in geo dupa N greseli
    if defense["geo"] and geo_cfg["fail2ban"] and count >= geo_cfg["threshold"]:
        if real_ip not in blocked_ips:
            blocked_ips.append(real_ip)
            auto_added_ips.add(real_ip)

    if (defense["lockout"] or ip_level >= 2) and count >= lockout_cfg["after"]:
        rounds   = count // lockout_cfg["after"]
        duration = lockout_cfg["duration"] * rounds
        locked_until[actual_ip] = time.time() + duration
        add_log(real_ip, username, password, f"FAILED -> LOCKOUT {duration}s")
        return jsonify({"error": f"Prea multe incercari. IP blocat {duration}s."}), 403

    # folosim real_ip ca sa detectam spoofing prin X-Forwarded-For
    with recent_lock:
        recent_failures.append({"time": time.time(), "ip": real_ip})
    last_activity["t"] = time.time()

    # detectie inline, fara sa astepte thread-ul de monitorizare
    if auto_mode["active"]:
        _check_auto_inline()

    add_log(real_ip, username, password, "FAILED")
    return jsonify({"error": "Username sau parola gresita."}), 401

if __name__ == "__main__":
    print("Server pornit: http://localhost:5000")
    app.run(port=5000)
