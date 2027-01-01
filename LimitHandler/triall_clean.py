#!/usr/bin/env python3
"""
Auto Trial Cleaner (dijalankan tiap menit oleh triall.timer)
Menghapus akun trial yang expired / multi login.

Memakai fungsi bersama dari monitor.py (harus berada di folder yang sama: /usr/bin).
"""
import os, sys, json, time, html, re
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import monitor as M
except ImportError as e:
    print(f"monitor.py tidak ditemukan/rusak: {e}", file=sys.stderr)
    sys.exit(1)

FILES = {
    "zivpn": "/etc/lunatic/triall/ziv-triall.json",
    "vmess": "/etc/lunatic/triall/vme-triall.json",
    "vless": "/etc/lunatic/triall/vle-triall.json",
    "trojan": "/etc/lunatic/triall/tro-triall.json",
    "ssh": "/etc/lunatic/triall/ssh-triall.json",
}

# Registri trial SSH dari BOT: baris '#trial# ssh <user> <ip> <YYYY-MM-DD HH:MM>'
TXT_FILES = {
    "ssh": "/etc/lunatic/triall/triall.db",
}
TRIAL_TXT_RE = re.compile(r"^#trial#\s+ssh\s+(\S+)\s+(\S+)\s+(.+?)\s*$")
TRIAL_FILE_CLEAN = [
    "/etc/lunatic/triall/ip/{u}",
    "/etc/lunatic/triall/detail/{u}.txt",
    "/var/www/html/ssh-{u}.txt",
]

ZIV_DB = "/etc/zivpn/users.db"
ZIV_CFG = "/etc/zivpn/config.json"

DATE_FORMATS = (
    "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d",
    "%d %b %Y %H:%M:%S", "%d %b %Y %H:%M", "%d %b %Y",
    "%d-%m-%Y %H:%M:%S", "%d-%m-%Y %H:%M", "%d-%m-%Y",
    "%Y/%m/%d %H:%M:%S", "%Y/%m/%d %H:%M", "%Y/%m/%d",
)


# ===============================
# BASIC
# ===============================
def now():
    return int(time.time())


def parse(t):
    """Ubah teks/angka tanggal menjadi epoch. 0 = tidak bisa dibaca."""
    if isinstance(t, (int, float)):
        v = float(t)
    else:
        t = str(t or "").strip()
        if not t:
            return 0
        if t.replace(".", "", 1).isdigit():
            v = float(t)
        else:
            for fmt in DATE_FORMATS:
                try:
                    return int(datetime.strptime(t, fmt).timestamp())
                except ValueError:
                    continue
            return 0
    return int(v / 1000) if v > 1e11 else int(v)      # milidetik -> detik


def load_list(path):
    """[] jika file belum ada, None jika ada tapi tidak bisa dibaca (JANGAN ditimpa)."""
    if not os.path.exists(path):
        return []
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, list) else None


# ===============================
# CLEANERS
# ===============================
def clean_zivpn(user):
    """Return True jika berhasil (atau user memang tidak ada)."""
    try:
        if os.path.exists(ZIV_DB):
            with open(ZIV_DB) as f:
                lines = f.readlines()
            keep = [l for l in lines if not l.startswith(user + ":")]
            if len(keep) != len(lines):
                M.atomic_write(ZIV_DB, "".join(keep))

        if os.path.exists(ZIV_CFG):
            with open(ZIV_CFG) as f:
                data = json.load(f)
            auth = data.get("auth", {}) if isinstance(data, dict) else {}
            if isinstance(auth.get("config"), list) and user in auth["config"]:
                auth["config"] = [x for x in auth["config"] if x != user]
                M.atomic_write(ZIV_CFG, json.dumps(data, indent=2))
        return True
    except (OSError, ValueError) as e:
        M.log(f"zivpn: gagal hapus {user}: {e}")
        return False


def remove_user(proto, user):
    """Return (ok, xray_berubah, zivpn_berubah)."""
    if proto == "zivpn":
        return clean_zivpn(user), False, True
    ok, xray_changed = M.delete_user(user, proto)
    if ok:
        M.cleanup_files(proto, user)
    return ok, xray_changed, False


# ===============================
# MAIN
# ===============================
def load_txt(path):
    """[(baris_mentah, info|None)] ; info = dict username/limit_ip/expired. None jika tak terbaca."""
    if not os.path.exists(path):
        return []
    try:
        with open(path) as f:
            raw_lines = f.read().split("\n")
    except OSError:
        return None
    out = []
    for raw in raw_lines:
        if not raw.strip():
            continue
        m = TRIAL_TXT_RE.match(raw)
        if m:
            out.append((raw, {"username": m.group(1), "limit_ip": m.group(2), "expired": m.group(3)}))
        else:
            out.append((raw, None))
    return out


def decide(user, u, proto, xr, ss):
    """Alasan penghapusan ('EXPIRED' / 'MULTI x/y') atau None."""
    exp = parse(u.get("expired", ""))
    try:
        limit = int(u.get("limit_ip", 0))
    except (TypeError, ValueError):
        limit = 0
    if exp and exp < now():
        return "EXPIRED"
    if proto != "zivpn" and limit > 0:
        ips = (ss if proto == "ssh" else xr).get(user, set())
        if len(ips) > limit:
            return f"MULTI {len(ips)}/{limit}"
    return None


def main():
    xr, ss = M.xray_ips(), M.ssh_ips()
    deleted = []
    restart_xray = restart_ziv = False

    # 1) registri JSON (trial dari menu)
    for proto, path in FILES.items():
        data = load_list(path)
        if data is None:
            M.log(f"{path} tidak bisa dibaca, dilewati")
            continue

        keep, changed = [], False
        for u in data:
            user = str(u.get("username") or u.get("password") or "") if isinstance(u, dict) else ""
            if not user:
                keep.append(u)
                continue

            reason = decide(user, u, proto, xr, ss)
            if not reason:
                keep.append(u)
                continue

            ok, xray_changed, ziv_changed = remove_user(proto, user)
            if not ok:
                keep.append(u)          # coba lagi menit berikutnya
                continue

            changed = True
            restart_xray |= xray_changed
            restart_ziv |= ziv_changed
            deleted.append(f"{user} ({proto})" + ("" if reason == "EXPIRED" else f" [{reason}]"))

        if changed:
            M.atomic_write(path, json.dumps(keep, indent=2))

    # 2) registri teks (trial SSH dari bot, triall.db)
    for proto, path in TXT_FILES.items():
        entries = load_txt(path)
        if entries is None:
            M.log(f"{path} tidak bisa dibaca, dilewati")
            continue

        keep, changed = [], False
        for raw, info in entries:
            if info is None:
                keep.append(raw)
                continue
            user = info["username"]
            reason = decide(user, info, proto, xr, ss)
            if not reason:
                keep.append(raw)
                continue

            ok, xray_changed, ziv_changed = remove_user(proto, user)
            if not ok:
                keep.append(raw)
                continue

            for pat in TRIAL_FILE_CLEAN:
                try:
                    os.remove(pat.format(u=user))
                except OSError:
                    pass
            changed = True
            restart_xray |= xray_changed
            restart_ziv |= ziv_changed
            deleted.append(f"{user} ({proto})" + ("" if reason == "EXPIRED" else f" [{reason}]"))

        if changed:
            M.atomic_write(path, "\n".join(keep) + "\n")

    # restart SETELAH config diubah, satu kali saja
    if restart_xray:
        M.run(["systemctl", "restart", "xray"], timeout=30)
    if restart_ziv:
        M.run(["systemctl", "restart", "zivpn"], timeout=30)

    if deleted:
        msg = "<b>🔥 TRIAL GUARD</b>\n━━━━━━━━━━━━━━\n\n"
        for x in deleted:
            msg += f"• <code>{html.escape(x)}</code>\n"
        msg += "\n━━━━━━━━━━━━━━\n"
        msg += f"<b>Time :</b> <code>{datetime.now():%Y-%m-%d %H:%M:%S}</code>"
        M.telegram_post("main", msg)
        M.log("trial dihapus: " + ", ".join(deleted))


if __name__ == "__main__":
    main()
