#!/usr/bin/env python3
import base64
import collections
import hashlib
import hmac
import http.cookies
import http.server
import json
import os
import re
import secrets
import sqlite3
import ssl
import subprocess
import threading
import time
import urllib.parse
from socketserver import ThreadingMixIn

APP_DIR = "/opt/vpn-monitor"
DB_PATH = os.path.join(APP_DIR, "metrics.db")
AUTH_PATH = os.path.join(APP_DIR, "auth.json")
CERT_PATH = os.environ.get("TLS_CERT_PATH", "/etc/letsencrypt/live/your-domain.example/fullchain.pem")
KEY_PATH = os.environ.get("TLS_KEY_PATH", "/etc/letsencrypt/live/your-domain.example/privkey.pem")
SUB_DOMAIN = os.environ.get("SUB_DOMAIN", "your-domain.example")
HTML_PATH = os.path.join(APP_DIR, "index.html")
CHART_JS_PATH = os.path.join(APP_DIR, "chart.umd.min.js")
XRAY_CFG = "/usr/local/etc/xray/config.json"
CRED_PATH = "/root/vpn-credentials.txt"
PORT = int(os.environ.get("PANEL_PORT", "8443"))
SUB_PORT = int(os.environ.get("SUB_PORT", "8444"))

with open(AUTH_PATH, "r", encoding="utf-8") as f:
    AUTH = json.load(f)

SECRET_PATH = AUTH["secret_path"]
PASS_SALT = bytes.fromhex(AUTH["salt"])
PASS_HASH = bytes.fromhex(AUTH["pass_hash"])
COOKIE_KEY = bytes.fromhex(AUTH["cookie_key"])

SERVER_INFO = {
    "host": os.environ.get("SERVER_HOST", "YOUR_SERVER_IP"),
    "sni_main": "www.samsung.com",
    "sni_legacy": "avito.ru",
    "xhttp_path": "/stream",
    "pbk": "",
    "sid": "",
}
try:
    with open(CRED_PATH, "r", encoding="utf-8") as f:
        for line in f:
            if "=" in line:
                k, v = line.strip().split("=", 1)
                if k == "SERVER":
                    SERVER_INFO["host"] = v
                elif k == "PUB_MAIN":
                    SERVER_INFO["pbk"] = v
                elif k == "SHORT_MAIN":
                    SERVER_INFO["sid"] = v
except Exception:
    pass

# Complete Split Tunneling URI: RU apps, banks, marketplaces direct; foreign/AI/messengers via France
MOBILE_ROUTING = {
    "Name": "RU-Direct + VPN",
    "GlobalProxy": "true",
    "RouteOrder": "block-proxy-direct",
    "DomainStrategy": "IPIfNonMatch",
    "FakeDns": "false",
    "RemoteDnsType": "DoH",
    "RemoteDnsDomain": "https://1.1.1.1/dns-query",
    "RemoteDnsIp": "1.1.1.1",
    "DomesticDnsType": "UDP",
    "DomesticDnsIp": "77.88.8.8",
    "BlockIp": [],
    "BlockSites": [],
    "ProxyIp": [],
    "ProxySites": [
        "domain:whatsapp.com", "domain:whatsapp.net", "domain:wa.me",
        "domain:facebook.com", "domain:fbcdn.net", "domain:fbsbx.com", "domain:meta.com",
        "domain:telegram.org", "domain:t.me", "domain:cdn-telegram.org",
        "domain:googleapis.com", "domain:google.com", "domain:gstatic.com",
        "domain:googleusercontent.com", "domain:antigravity.google",
        "domain:gvt1.com", "domain:gvt2.com", "domain:1e100.net",
        "domain:openai.com", "domain:chatgpt.com", "domain:claude.ai", "domain:anthropic.com",
        "domain:youtube.com", "domain:googlevideo.com", "domain:ytimg.com",
        "domain:instagram.com", "domain:cdninstagram.com",
        "domain:discord.com", "domain:discord.gg", "domain:github.com",
        "domain:x.com", "domain:twitter.com", "domain:spotify.com", "domain:notion.so"
    ],
    "DirectIp": ["geoip:private", "geoip:ru"],
    "DirectSites": [
        "geosite:category-ru", "domain:ru", "domain:su", "domain:xn--p1ai",
        "domain:ozonusercontent.com", "domain:ozon.travel", "domain:ozon.st",
        "domain:wbstatic.net", "domain:wbbasket.ru",
        "domain:yandex.net", "domain:yastatic.net", "domain:yandex.com",
        "domain:vk.com", "domain:vk.me", "domain:vkuser.net", "domain:vk-cdn.net",
        "domain:userapi.com", "domain:mycdn.me", "domain:mvk.com",
        "domain:avito.st", "domain:hhcdn.ru", "domain:2gis.com", "domain:lenta.com",
        "domain:okko.tv", "domain:premier.one", "domain:emias.info",
        "domain:pobeda.aero", "domain:localhost"
    ]
}
ROUTING_URI = "happ://routing/onadd/" + base64.b64encode(
    json.dumps(MOBILE_ROUTING, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
).decode("ascii")

LOCKOUTS = {}
LOCK_MUTEX = threading.Lock()
XRAY_LOCK = threading.Lock()
LATEST = {}
LATEST_LOCK = threading.Lock()

USER_LAST_BYTES = {}
USER_LAST_ACTIVE = {}
VIOLATION_STREAK = {}
UPSTREAM_PING_CACHE = {"ts": 0, "ms": None}


def clean_label(text):
    return re.sub(r"[\U00010000-\U0010ffff\u2600-\u27bf]", "", text or "").strip()


def init_db():
    con = sqlite3.connect(DB_PATH)
    con.execute("""
        CREATE TABLE IF NOT EXISTS samples (
            ts INTEGER PRIMARY KEY,
            cpu REAL,
            ram_pct REAL,
            ram_used_mb REAL,
            swap_used_mb REAL,
            rx_mbps REAL,
            tx_mbps REAL,
            active_conns INTEGER,
            online_devices INTEGER
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            id TEXT PRIMARY KEY,
            label TEXT NOT NULL,
            tag TEXT DEFAULT 'Родные',
            uuid TEXT NOT NULL,
            device_limit INTEGER DEFAULT 1,
            auto_block INTEGER DEFAULT 1,
            enabled INTEGER DEFAULT 1,
            alert_msg TEXT DEFAULT '',
            created_at INTEGER NOT NULL,
            sub_token TEXT DEFAULT ''
        )
    """)
    try:
        con.execute("ALTER TABLE devices ADD COLUMN sub_token TEXT DEFAULT ''")
    except Exception:
        pass
    con.commit()

    for (did,) in con.execute("SELECT id FROM devices WHERE sub_token IS NULL OR sub_token=''").fetchall():
        con.execute("UPDATE devices SET sub_token=? WHERE id=?", (secrets.token_hex(16), did))
    con.commit()

    # Clean emoji prefixes in existing labels for clean UI
    for did, lbl in con.execute("SELECT id, label FROM devices").fetchall():
        cl = clean_label(lbl)
        if cl and cl != lbl:
            con.execute("UPDATE devices SET label=? WHERE id=?", (cl, did))
    con.commit()
    con.close()


def _delayed_xray_restart():
    with XRAY_LOCK:
        try:
            subprocess.check_call(["systemctl", "restart", "xray"], timeout=15)
        except Exception:
            pass


def sync_xray_clients_from_db(async_restart=True):
    """Rebuild client list in Xray config from enabled rows in SQLite and reload Xray safely."""
    with XRAY_LOCK:
        con = sqlite3.connect(DB_PATH)
        rows = con.execute("SELECT id, uuid FROM devices WHERE enabled=1 ORDER BY created_at ASC").fetchall()
        con.close()

        with open(XRAY_CFG, "r", encoding="utf-8") as f:
            cfg = json.load(f)

        for inb in cfg.get("inbounds", []):
            if inb.get("protocol") != "vless":
                continue
            port = inb.get("port")
            clients = []
            for dev_id, uid in rows:
                if port == 443:
                    clients.append({"id": uid, "email": f"{dev_id}@vds-node"})
                elif port == 8443:
                    clients.append({"id": uid, "email": f"{dev_id}-8443@vds-node", "flow": "xtls-rprx-vision"})
                else:
                    clients.append({"id": uid, "email": f"{dev_id}-{port}@vds-node"})
            inb["settings"]["clients"] = clients

        tmp_path = "/usr/local/etc/xray/config.test.json"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)

        subprocess.check_call(
            ["/usr/local/bin/xray", "run", "-test", "-config", tmp_path],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10
        )
        os.replace(tmp_path, XRAY_CFG)
    if async_restart:
        threading.Timer(0.4, _delayed_xray_restart).start()
    else:
        _delayed_xray_restart()


def make_vless_uri(uuid_str, label, mode="xhttp"):
    clean_name = urllib.parse.quote(clean_label(label) or "France-VPN")
    if mode == "xhttp":
        q = urllib.parse.urlencode({
            "encryption": "none",
            "security": "reality",
            "sni": SERVER_INFO["sni_main"],
            "fp": "chrome",
            "pbk": SERVER_INFO["pbk"],
            "sid": SERVER_INFO["sid"],
            "type": "xhttp",
            "path": SERVER_INFO["xhttp_path"],
            "mode": "auto",
        })
        return f"vless://{uuid_str}@{SERVER_INFO['host']}:443?{q}#{clean_name}"
    if mode == "vision":
        q = urllib.parse.urlencode({
            "encryption": "none",
            "security": "reality",
            "sni": SERVER_INFO["sni_main"],
            "fp": "chrome",
            "pbk": SERVER_INFO["pbk"],
            "sid": SERVER_INFO["sid"],
            "type": "tcp",
            "flow": "xtls-rprx-vision",
        })
        return f"vless://{uuid_str}@{SERVER_INFO['host']}:8443?{q}#{clean_name}"
    q = urllib.parse.urlencode({
        "encryption": "none",
        "security": "reality",
        "sni": SERVER_INFO["sni_legacy"],
        "fp": "chrome",
        "pbk": SERVER_INFO["pbk"],
        "sid": SERVER_INFO["sid"],
        "type": "tcp",
    })
    return f"vless://{uuid_str}@{SERVER_INFO['host']}:2083?{q}#{clean_name}"


def make_qr_svg(text):
    out = subprocess.check_output(
        ["qrencode", "-t", "SVG", "--svg-path", "-l", "L", "-m", "2", "--inline", text],
        timeout=5
    )
    return out.decode("utf-8", errors="replace")


def read_cpu_times():
    with open("/proc/stat") as f:
        parts = f.readline().split()[1:]
    vals = [int(x) for x in parts[:8]]
    return vals[3] + vals[4], sum(vals)


def read_net_bytes():
    rx = tx = 0
    with open("/proc/net/dev") as f:
        for line in f.readlines()[2:]:
            if ":" not in line:
                continue
            iface, rest = line.split(":", 1)
            iface = iface.strip()
            if iface in ("lo", "docker0", "amn0") or iface.startswith("veth"):
                continue
            cols = rest.split()
            rx += int(cols[0])
            tx += int(cols[8])
    return rx, tx


def read_mem():
    info = {}
    with open("/proc/meminfo") as f:
        for line in f:
            k, v = line.split(":", 1)
            info[k.strip()] = int(v.strip().split()[0])
    total = info.get("MemTotal", 1) / 1024.0
    avail = info.get("MemAvailable", 0) / 1024.0
    used = max(0.0, total - avail)
    swap_total = info.get("SwapTotal", 0) / 1024.0
    swap_free = info.get("SwapFree", 0) / 1024.0
    swap_used = max(0.0, swap_total - swap_free)
    return {
        "total_mb": round(total, 1),
        "used_mb": round(used, 1),
        "avail_mb": round(avail, 1),
        "pct": round((used / total) * 100.0, 1),
        "swap_total_mb": round(swap_total, 1),
        "swap_used_mb": round(swap_used, 1),
    }


def read_disk():
    st = os.statvfs("/")
    total = (st.f_blocks * st.f_frsize) / (1024 ** 3)
    free = (st.f_bavail * st.f_frsize) / (1024 ** 3)
    used = max(0.0, total - free)
    return {
        "total_gb": round(total, 2),
        "used_gb": round(used, 2),
        "free_gb": round(free, 2),
        "pct": round((used / total) * 100.0, 1) if total else 0.0,
    }


def read_xray_rss_mb():
    try:
        out = subprocess.check_output(["pgrep", "-x", "xray"], timeout=2).decode().strip().splitlines()
        if not out:
            return 0.0
        with open(f"/proc/{out[0]}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return round(int(line.split()[1]) / 1024.0, 1)
    except Exception:
        pass
    return 0.0


def read_tunnel_quality():
    """Measure live client RTT, retransmit ratio and active connections per port from kernel TCP info."""
    ports = {"443": 0, "8443": 0, "2083": 0}
    rtts = []
    min_rtts = []
    total_sent = 0
    total_retrans = 0
    try:
        out = subprocess.check_output(
            ["ss", "-tin", "state", "established", "( sport = :443 or sport = :8443 or sport = :2083 )"],
            timeout=2
        ).decode("utf-8", errors="ignore")
        lines = out.splitlines()[1:]
        i = 0
        while i < len(lines):
            hdr = lines[i]
            info = lines[i + 1] if (i + 1 < len(lines) and lines[i + 1].startswith("\t")) else ""
            i += 2 if info else 1
            m_port = re.search(r":(443|8443|2083)\s", hdr)
            if m_port:
                ports[m_port.group(1)] += 1
            m_rtt = re.search(r"rtt:([0-9.]+)/", info)
            if m_rtt:
                rtts.append(float(m_rtt.group(1)))
            m_min = re.search(r"minrtt:([0-9.]+)", info)
            if m_min:
                min_rtts.append(float(m_min.group(1)))
            m_sent = re.search(r"bytes_sent:(\d+)", info)
            if m_sent:
                total_sent += int(m_sent.group(1))
            m_ret = re.search(r"bytes_retrans:(\d+)", info)
            if m_ret:
                total_retrans += int(m_ret.group(1))
    except Exception:
        pass

    avg_rtt = round(sum(rtts) / len(rtts), 1) if rtts else None
    min_rtt = round(min(min_rtts), 1) if min_rtts else None
    retrans_pct = round((total_retrans / total_sent) * 100.0, 2) if total_sent > 50000 else 0.0
    total_conns = sum(ports.values())
    return {
        "conns": total_conns,
        "ports": ports,
        "avg_rtt_ms": avg_rtt,
        "min_rtt_ms": min_rtt,
        "retrans_pct": retrans_pct,
    }


def read_upstream_ping(now_ts):
    if now_ts - UPSTREAM_PING_CACHE["ts"] < 30 and UPSTREAM_PING_CACHE["ms"] is not None:
        return UPSTREAM_PING_CACHE["ms"]
    try:
        out = subprocess.check_output(["ping", "-c", "2", "-W", "2", "-q", "1.1.1.1"], timeout=5).decode()
        m = re.search(r"rtt min/avg/max/mdev = [0-9.]+/([0-9.]+)/", out)
        if m:
            UPSTREAM_PING_CACHE["ms"] = round(float(m.group(1)), 1)
            UPSTREAM_PING_CACHE["ts"] = now_ts
    except Exception:
        pass
    return UPSTREAM_PING_CACHE["ms"]


def read_xray_users(now_ts):
    con = sqlite3.connect(DB_PATH)
    db_rows = con.execute(
        "SELECT id, label, tag, device_limit, auto_block, enabled, alert_msg, created_at FROM devices ORDER BY created_at ASC"
    ).fetchall()
    con.close()

    users = {}
    for dev_id, label, tag, lim, auto_blk, enabled, alert_msg, created_at in db_rows:
        users[dev_id] = {
            "id": dev_id,
            "label": clean_label(label) or dev_id,
            "tag": tag or "Родные",
            "device_limit": int(lim),
            "auto_block": bool(auto_blk),
            "enabled": bool(enabled),
            "alert_msg": alert_msg or "",
            "created_at": int(created_at),
            "up_bytes": 0,
            "down_bytes": 0,
            "active_ips": set(),
        }

    try:
        raw = subprocess.check_output(
            ["/usr/local/bin/xray", "api", "statsquery", "--server=127.0.0.1:10085"],
            timeout=3
        ).decode()
        data = json.loads(raw)
        for item in data.get("stat", []):
            name = item.get("name", "")
            val = int(item.get("value", 0))
            m = re.match(r"^user>>>([^>]+)>>>traffic>>>(uplink|downlink)$", name)
            if m:
                em, direction = m.group(1), m.group(2)
                base = re.sub(r"-(443|2053|2083|8443|\d+|bak)$", "", em.split("@")[0])
                if base in users:
                    if direction == "uplink":
                        users[base]["up_bytes"] += val
                    else:
                        users[base]["down_bytes"] += val
    except Exception:
        pass

    try:
        raw = subprocess.check_output(
            ["/usr/local/bin/xray", "api", "statsonlineiplist", "--server=127.0.0.1:10085", "-all"],
            timeout=3
        ).decode()
        data = json.loads(raw)
        for item in data.get("users", []):
            em = item.get("email", "")
            base = re.sub(r"-(443|2053|2083|8443|\d+|bak)$", "", em.split("@")[0])
            if base not in users:
                continue
            for ip_rec in item.get("ips", []):
                ip_addr = ip_rec.get("ip", "")
                last_seen = int(ip_rec.get("lastSeen", 0))
                if ip_addr and (now_ts - last_seen) <= 45:
                    users[base]["active_ips"].add(ip_addr)
    except Exception:
        pass

    res = []
    for base, u in users.items():
        tot = u["up_bytes"] + u["down_bytes"]
        prev = USER_LAST_BYTES.get(base)
        if prev is not None and tot > prev:
            USER_LAST_ACTIVE[base] = now_ts
        elif prev is None and tot > 0:
            USER_LAST_ACTIVE[base] = now_ts
        USER_LAST_BYTES[base] = tot

        ip_count = len(u["active_ips"])
        is_active = u["enabled"] and (ip_count > 0 or ((now_ts - USER_LAST_ACTIVE.get(base, 0)) <= 90 and tot > 0))
        limit_exceeded = u["enabled"] and u["device_limit"] > 0 and ip_count > u["device_limit"]

        if limit_exceeded:
            VIOLATION_STREAK[base] = VIOLATION_STREAK.get(base, 0) + 1
            if VIOLATION_STREAK[base] >= 4:
                msg = f"{ip_count} IP одновременно (лимит {u['device_limit']})"
                if u["alert_msg"] != msg:
                    con = sqlite3.connect(DB_PATH)
                    con.execute("UPDATE devices SET alert_msg=? WHERE id=?", (msg, base))
                    con.commit()
                    con.close()
                    u["alert_msg"] = msg
        else:
            VIOLATION_STREAK[base] = 0

        res.append({
            "id": u["id"],
            "label": u["label"],
            "tag": u["tag"],
            "device_limit": u["device_limit"],
            "auto_block": u["auto_block"],
            "enabled": u["enabled"],
            "alert_msg": u["alert_msg"],
            "created_at": u["created_at"],
            "ip_count": ip_count,
            "limit_exceeded": limit_exceeded,
            "up_mb": round(u["up_bytes"] / (1024 * 1024), 2),
            "down_mb": round(u["down_bytes"] / (1024 * 1024), 2),
            "total_mb": round(tot / (1024 * 1024), 2),
            "online": is_active,
        })
    return res


def read_audit(mem, disk, cpu_pct, total_mbps, quality):
    checks = []
    try:
        cc = open("/proc/sys/net/ipv4/tcp_congestion_control").read().strip()
    except Exception:
        cc = "unknown"
    checks.append({"name": "TCP BBR + FQ", "ok": cc == "bbr", "detail": "Активно" if cc == "bbr" else cc})

    try:
        wmem = int(open("/proc/sys/net/core/wmem_max").read().strip())
        lowat = int(open("/proc/sys/net/ipv4/tcp_notsent_lowat").read().strip())
    except Exception:
        wmem, lowat = 0, 0
    buf_ok = (0 < wmem <= 4194304) and (0 < lowat <= 65536)
    checks.append({"name": "Анти-Bufferbloat", "ok": buf_ok, "detail": f"Буфер {wmem // 1048576} МБ, lowat {lowat // 1024} КБ"})

    ret_ok = quality["retrans_pct"] < 2.5
    checks.append({"name": "Потери пакетов TCP", "ok": ret_ok, "detail": f"{quality['retrans_pct']}% ретрансмитов"})

    xray_active = subprocess.call(["systemctl", "is-active", "--quiet", "xray"]) == 0
    checks.append({"name": "Xray-core (443/8443/2083)", "ok": xray_active, "detail": "XHTTP + Vision + Резерв" if xray_active else "Остановлен"})

    try:
        v6 = open("/proc/sys/net/ipv6/conf/eth0/disable_ipv6").read().strip()
    except Exception:
        v6 = "0"
    checks.append({"name": "IPv6 (отключён сломанный)", "ok": v6 == "1", "detail": "Только IPv4" if v6 == "1" else "Включён"})

    checks.append({"name": "SSL Let's Encrypt", "ok": os.path.exists(CERT_PATH), "detail": SUB_DOMAIN})
    checks.append({"name": "Память и Swap", "ok": mem["swap_total_mb"] >= 512 and mem["avail_mb"] > 200, "detail": f"Свободно {int(mem['avail_mb'])} МБ + Swap 1 ГБ"})
    checks.append({"name": "Диск", "ok": disk["free_gb"] >= 2.5, "detail": f"Свободно {disk['free_gb']} из {disk['total_gb']} ГБ"})

    score = int(round((sum(1 for c in checks if c["ok"]) / len(checks)) * 100))
    if cpu_pct > 80 or total_mbps > 85:
        score = max(50, score - 15)
    return score, checks


def collector_loop():
    prev_idle, prev_total = read_cpu_times()
    prev_rx, prev_tx = read_net_bytes()
    prev_ts = time.time()

    while True:
        time.sleep(8)
        now = time.time()
        dt = max(0.5, now - prev_ts)

        idle, total = read_cpu_times()
        cpu_pct = round((1.0 - max(0, idle - prev_idle) / max(1, total - prev_total)) * 100.0, 1)
        prev_idle, prev_total = idle, total

        rx, tx = read_net_bytes()
        rx_mbps = round(((rx - prev_rx) * 8.0) / (dt * 1_000_000.0), 2)
        tx_mbps = round(((tx - prev_tx) * 8.0) / (dt * 1_000_000.0), 2)
        prev_rx, prev_tx, prev_ts = rx, tx, now

        mem = read_mem()
        disk = read_disk()
        xray_rss = read_xray_rss_mb()
        quality = read_tunnel_quality()
        quality["upstream_ms"] = read_upstream_ping(now)
        users = read_xray_users(now)
        online_users = sum(1 for u in users if u["online"])
        enabled_users = sum(1 for u in users if u["enabled"])

        with open("/proc/loadavg") as f:
            la = [float(x) for x in f.read().split()[:3]]
        with open("/proc/uptime") as f:
            uptime_sec = int(float(f.read().split()[0]))

        total_mbps = round(rx_mbps + tx_mbps, 2)
        score, audit_checks = read_audit(mem, disk, cpu_pct, total_mbps, quality)

        comfort_max = 8
        can_add_by_load = min(
            max(0, int((85.0 - total_mbps) / 9.0)),
            max(0, int((80.0 - cpu_pct) / 8.0)),
            max(0, int((mem["avail_mb"] - 180.0) / 30.0)),
        )
        can_add_comfort = max(0, min(comfort_max - enabled_users, can_add_by_load))

        snap = {
            "ts": int(now),
            "server": {"name": "vds-node", "region": "Франция (Париж)", "plan": "1 vCPU / 1 ГБ RAM / 100 Мбит/с"},
            "uptime_sec": uptime_sec,
            "cpu": {"pct": cpu_pct, "load1": la[0], "load5": la[1], "load15": la[2]},
            "mem": mem,
            "xray_rss_mb": xray_rss,
            "disk": disk,
            "net": {
                "rx_mbps": rx_mbps,
                "tx_mbps": tx_mbps,
                "total_mbps": total_mbps,
                "limit_mbps": 100,
                "total_rx_gb": round(rx / (1024 ** 3), 2),
                "total_tx_gb": round(tx / (1024 ** 3), 2),
            },
            "quality": quality,
            "conns": quality["conns"],
            "online_users": online_users,
            "registered_users": enabled_users,
            "total_users": len(users),
            "users": users,
            "capacity": {
                "comfort_max": comfort_max,
                "registered": enabled_users,
                "online_now": online_users,
                "can_add_comfort": can_add_comfort,
                "max_registered": 15,
            },
            "audit": {"score": score, "checks": audit_checks},
        }

        with LATEST_LOCK:
            LATEST.clear()
            LATEST.update(snap)

        try:
            con = sqlite3.connect(DB_PATH)
            con.execute(
                "INSERT OR REPLACE INTO samples VALUES (?,?,?,?,?,?,?,?,?)",
                (int(now), cpu_pct, mem["pct"], mem["used_mb"], mem["swap_used_mb"], rx_mbps, tx_mbps, quality["conns"], online_users)
            )
            con.execute("DELETE FROM samples WHERE ts < ?", (int(now) - 86400,))
            con.commit()
            con.close()
        except Exception:
            pass


def make_token():
    exp = str(int(time.time()) + 7 * 86400)
    sig = hmac.new(COOKIE_KEY, exp.encode(), hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def verify_token(tok):
    if not tok or "." not in tok:
        return False
    exp, sig = tok.split(".", 1)
    if not exp.isdigit() or int(exp) < int(time.time()):
        return False
    expected = hmac.new(COOKIE_KEY, exp.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


def verify_password(pw):
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), PASS_SALT, 120000)
    return hmac.compare_digest(dk, PASS_HASH)


LOGIN_HTML = """<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Вход — VDS VPN</title>
<style>
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0a0e17;color:#e5e7eb;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,sans-serif;}
  .box{background:#111827;border:1px solid rgba(255,255,255,.08);border-radius:14px;padding:28px;width:92%;max-width:340px;}
  h1{font-size:17px;font-weight:600;margin:0 0 6px;color:#f8fafc;}
  p{font-size:13px;color:#94a3b8;margin:0 0 20px;}
  input{width:100%;padding:11px 12px;border-radius:8px;border:1px solid rgba(255,255,255,.12);background:#0a0e17;color:#fff;font-size:14px;box-sizing:border-box;margin-bottom:12px;outline:none;}
  input:focus{border-color:#38bdf8;}
  button{width:100%;padding:11px;border-radius:8px;border:none;background:#e2e8f0;color:#0a0e17;font-weight:600;font-size:14px;cursor:pointer;}
  button:hover{background:#ffffff;}
  .err{color:#f87171;font-size:13px;margin-bottom:12px;}
</style>
</head>
<body>
<div class="box">
  <h1>Приватный доступ</h1>
  <p>Панель управления VPN и мониторинг VDS</p>
  __ERR__
  <form method="POST">
    <input type="password" name="password" placeholder="Пароль" autofocus required>
    <button type="submit">Войти</button>
  </form>
</div>
</body>
</html>"""


class ThreadedHTTPServer(ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(12.0)
            if isinstance(request, ssl.SSLSocket):
                request.do_handshake()
            self.finish_request(request, client_address)
        except Exception:
            pass
        finally:
            self.shutdown_request(request)


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, format, *args):
        pass

    def _sec_headers(self):
        self.send_header("X-Robots-Tag", "noindex, nofollow, noarchive")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
        self.send_header("Cache-Control", "no-store")

    def _send_404(self):
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _send_json(self, obj, status=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._sec_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _match_prefix(self, path):
        parts = path.split("/")
        if len(parts) < 3 or parts[1] != "s":
            return None
        if not hmac.compare_digest(parts[2], SECRET_PATH):
            return None
        return "/" + "/".join(parts[3:]) if len(parts) > 3 else "/"

    def _is_authed(self):
        c_header = self.headers.get("Cookie", "")
        c = http.cookies.SimpleCookie()
        try:
            c.load(c_header)
        except Exception:
            return False
        return "vm_sess" in c and verify_token(c["vm_sess"].value)

    def _check_lockout(self):
        ip = self.client_address[0]
        with LOCK_MUTEX:
            rec = LOCKOUTS.get(ip)
            return bool(rec and rec["until"] > time.time())

    def _record_fail(self):
        ip = self.client_address[0]
        with LOCK_MUTEX:
            rec = LOCKOUTS.get(ip, {"fails": 0, "until": 0})
            rec["fails"] += 1
            if rec["fails"] >= 5:
                rec["until"] = time.time() + 900
                rec["fails"] = 0
            LOCKOUTS[ip] = rec

    def _clear_fail(self):
        ip = self.client_address[0]
        with LOCK_MUTEX:
            LOCKOUTS.pop(ip, None)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        sub = self._match_prefix(parsed.path)
        if sub is None:
            return self._send_404()

        prefix = f"/s/{SECRET_PATH}"

        if sub == "/logout":
            self.send_response(302)
            self._sec_headers()
            self.send_header("Set-Cookie", f"vm_sess=; Path={prefix}; Max-Age=0; HttpOnly; Secure; SameSite=Strict")
            self.send_header("Location", prefix)
            self.end_headers()
            return

        if not self._is_authed():
            if sub.startswith("/api/"):
                return self._send_json({"error": "unauthorized"}, 401)
            body = LOGIN_HTML.replace("__ERR__", "").encode("utf-8")
            self.send_response(200)
            self._sec_headers()
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if sub == "/chart.umd.min.js":
            with open(CHART_JS_PATH, "rb") as f:
                body = f.read()
            self.send_response(200)
            self._sec_headers()
            self.send_header("Content-Type", "application/javascript; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if sub in ("/", ""):
            with open(HTML_PATH, "r", encoding="utf-8") as f:
                html = f.read().replace("__API_BASE__", prefix)
            body = html.encode("utf-8")
            self.send_response(200)
            self._sec_headers()
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if sub == "/api/live":
            with LATEST_LOCK:
                return self._send_json(LATEST)

        if sub == "/api/history":
            qs = urllib.parse.parse_qs(parsed.query)
            rng = qs.get("range", ["15m"])[0]
            secs = {"15m": 900, "1h": 3600, "6h": 21600, "24h": 86400}.get(rng, 900)
            since = int(time.time()) - secs
            con = sqlite3.connect(DB_PATH)
            rows = con.execute(
                "SELECT ts, cpu, ram_pct, rx_mbps, tx_mbps, active_conns, online_devices FROM samples WHERE ts >= ? ORDER BY ts ASC",
                (since,)
            ).fetchall()
            con.close()
            step = max(1, len(rows) // 180)
            rows = rows[::step]
            return self._send_json([
                {"ts": r[0], "cpu": r[1], "ram": r[2], "rx": r[3], "tx": r[4], "conns": r[5], "devs": r[6]}
                for r in rows
            ])

        if sub == "/api/devices/qr":
            qs = urllib.parse.parse_qs(parsed.query)
            dev_id = qs.get("id", [""])[0]
            con = sqlite3.connect(DB_PATH)
            row = con.execute("SELECT id, label, tag, uuid, device_limit, auto_block, enabled, sub_token FROM devices WHERE id=?", (dev_id,)).fetchone()
            con.close()
            if not row:
                return self._send_json({"error": "not_found"}, 404)
            sub_url = f"https://{SUB_DOMAIN}:{SUB_PORT}/sub/{row[7]}"
            return self._send_json({
                "id": row[0],
                "label": clean_label(row[1]),
                "tag": row[2],
                "device_limit": row[4],
                "auto_block": bool(row[5]),
                "enabled": bool(row[6]),
                "sub_url": sub_url,
                "vless_xhttp": make_vless_uri(row[3], row[1], "xhttp"),
                "vless_vision": make_vless_uri(row[3], row[1], "vision"),
                "qr_svg": make_qr_svg(sub_url),
            })

        return self._send_404()

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        sub = self._match_prefix(parsed.path)
        if sub is None:
            return self._send_404()

        prefix = f"/s/{SECRET_PATH}"

        if sub in ("/", ""):
            if self._check_lockout():
                body = LOGIN_HTML.replace("__ERR__", '<div class="err">Слишком много попыток. Пауза 15 минут.</div>').encode("utf-8")
                self.send_response(429)
                self._sec_headers()
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
                return

            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(min(length, 1024)).decode("utf-8", errors="ignore")
            form = urllib.parse.parse_qs(raw)
            pw = form.get("password", [""])[0]

            if verify_password(pw):
                self._clear_fail()
                tok = make_token()
                self.send_response(302)
                self._sec_headers()
                self.send_header("Set-Cookie", f"vm_sess={tok}; Path={prefix}; Max-Age={7*86400}; HttpOnly; Secure; SameSite=Strict")
                self.send_header("Location", prefix)
                self.end_headers()
            else:
                time.sleep(1.0)
                self._record_fail()
                body = LOGIN_HTML.replace("__ERR__", '<div class="err">Неверный пароль</div>').encode("utf-8")
                self.send_response(401)
                self._sec_headers()
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
            return

        if not self._is_authed():
            return self._send_json({"error": "unauthorized"}, 401)

        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(min(length, 8192)).decode("utf-8", errors="ignore")
        try:
            body = json.loads(raw) if raw else {}
        except Exception:
            return self._send_json({"error": "bad_json"}, 400)

        if sub == "/api/devices/create":
            label = clean_label(str(body.get("label", "")))[:40]
            tag = str(body.get("tag", "Родные")).strip()[:24] or "Родные"
            limit = int(body.get("device_limit", 1))
            if limit < 0 or limit > 10:
                limit = 1
            auto_block = 1 if body.get("auto_block", True) else 0
            if not label:
                return self._send_json({"error": "Укажи имя устройства"}, 400)

            dev_id = "u" + secrets.token_hex(4)
            sub_token = secrets.token_hex(16)
            uid = subprocess.check_output(["/usr/local/bin/xray", "uuid"], timeout=5).decode().strip()
            now = int(time.time())

            con = sqlite3.connect(DB_PATH)
            con.execute(
                "INSERT INTO devices (id, label, tag, uuid, device_limit, auto_block, enabled, alert_msg, created_at, sub_token) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (dev_id, label, tag, uid, limit, auto_block, 1, "", now, sub_token)
            )
            con.commit()
            con.close()

            sync_xray_clients_from_db()
            sub_url = f"https://{SUB_DOMAIN}:{SUB_PORT}/sub/{sub_token}"
            return self._send_json({
                "ok": True,
                "id": dev_id,
                "label": label,
                "tag": tag,
                "device_limit": limit,
                "auto_block": bool(auto_block),
                "sub_url": sub_url,
                "vless_xhttp": make_vless_uri(uid, label, "xhttp"),
                "vless_vision": make_vless_uri(uid, label, "vision"),
                "qr_svg": make_qr_svg(sub_url),
            })

        if sub == "/api/devices/toggle":
            dev_id = str(body.get("id", "")).strip()
            con = sqlite3.connect(DB_PATH)
            row = con.execute("SELECT enabled FROM devices WHERE id=?", (dev_id,)).fetchone()
            if not row:
                con.close()
                return self._send_json({"error": "not_found"}, 404)
            new_state = 0 if row[0] else 1
            con.execute("UPDATE devices SET enabled=?, alert_msg='' WHERE id=?", (new_state, dev_id))
            con.commit()
            con.close()
            sync_xray_clients_from_db()
            return self._send_json({"ok": True, "enabled": bool(new_state)})

        if sub == "/api/devices/delete":
            dev_id = str(body.get("id", "")).strip()
            if dev_id in ("pc", "phone"):
                return self._send_json({"error": "Основные ключи ПК и Телефон защищены от удаления"}, 400)
            con = sqlite3.connect(DB_PATH)
            con.execute("DELETE FROM devices WHERE id=?", (dev_id,))
            con.commit()
            con.close()
            sync_xray_clients_from_db()
            return self._send_json({"ok": True})

        return self._send_404()


class SubHandler(http.server.BaseHTTPRequestHandler):
    """Stealth HTTPS subscription server delivering XHTTP + Vision + Backup + RU Split Tunneling."""
    protocol_version = "HTTP/1.1"
    server_version = "nginx"
    sys_version = ""

    def log_message(self, format, *args):
        pass

    def _send_404(self):
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if not path.startswith("/sub/"):
            return self._send_404()
        tok = path[5:].strip("/")
        if len(tok) != 32 or not re.match(r"^[a-f0-9]{32}$", tok):
            return self._send_404()

        con = sqlite3.connect(DB_PATH)
        row = con.execute("SELECT label, uuid, enabled FROM devices WHERE sub_token=?", (tok,)).fetchone()
        con.close()
        if not row or not row[2]:
            return self._send_404()

        label, uid = row[0], row[1]
        clean_title = clean_label(label) or "France VPN"
        links = "\n".join([
            make_vless_uri(uid, f"Франция (Основной XHTTP) - {clean_title}", "xhttp"),
            make_vless_uri(uid, f"Франция (Низкий пинг Vision) - {clean_title}", "vision"),
            make_vless_uri(uid, f"Франция (Резерв TCP) - {clean_title}", "tcp"),
        ])
        body = base64.b64encode(links.encode("utf-8"))

        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Profile-Title", "base64:" + base64.b64encode(f"VPN Франция - {clean_title}".encode("utf-8")).decode("ascii"))
        self.send_header("Profile-Update-Interval", "12")
        self.send_header("Routing-Enable", "1")
        self.send_header("Routing", ROUTING_URI)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def run_sub_server():
    sub_srv = ThreadedHTTPServer(("0.0.0.0", SUB_PORT), SubHandler)
    sub_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sub_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    sub_ctx.load_cert_chain(certfile=CERT_PATH, keyfile=KEY_PATH)
    sub_srv.socket = sub_ctx.wrap_socket(sub_srv.socket, server_side=True, do_handshake_on_connect=False)
    sub_srv.serve_forever()


if __name__ == "__main__":
    init_db()
    threading.Thread(target=collector_loop, daemon=True).start()
    threading.Thread(target=run_sub_server, daemon=True).start()
    srv = ThreadedHTTPServer(("0.0.0.0", PORT), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=CERT_PATH, keyfile=KEY_PATH)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    srv.serve_forever()
