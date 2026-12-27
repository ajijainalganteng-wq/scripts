#!/usr/bin/env python3
"""
Lunatic Unified Monitor
- Multi login detection (Xray via access.log, SSH/Dropbear via socket aktif)
- Quota enforcement (akumulasi pemakaian, tahan restart Xray)
- Auto kill + delete akun yang melanggar

Hanya memakai library bawaan Python (tanpa requests/jq) -> aman untuk
Python 3.12 / 3.13 / 3.14 di Ubuntu terbaru.
"""
import os, re, json, time, pwd, fcntl, shutil, html, ipaddress, tempfile
import subprocess, traceback
import urllib.parse, urllib.request
from pathlib import Path
from datetime import datetime
from contextlib import contextmanager

# ================= CONFIG =================
SERVICES = {
    "vmess": "/etc/lunatic/vmess",
    "vless": "/etc/lunatic/vless",
    "trojan": "/etc/lunatic/trojan",
    "ssh": "/etc/lunatic/ssh",
}

LUNATIC_DIR = "/etc/lunatic"
XRAY_LOG = "/var/log/xray/access.log"
XRAY_CONFIG = "/etc/xray/config.json"
TELEGRAM = "/etc/lunatic/telegram.json"
LOCK_FILE = "/run/lock/lunatic-xray.lock"

CHECK_INTERVAL = 3        # detik antar pengecekan
MULTI_WINDOW = 120        # IP dihitung jika terlihat dalam N detik terakhir
STRIKES_NEEDED = 2        # pelanggaran berturut-turut sebelum akun dihapus
LOG_TAIL_BYTES = 2 * 1024 * 1024
RETRY_DELAY = 60          # jeda ulang jika penghapusan gagal

NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
EMAIL_RE = re.compile(r"email:\s*(\S+)\s*$")

strikes = {}
retry_after = {}


# ================= UTIL =================
def log(msg):
    print(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {msg}", flush=True)


def run(cmd, timeout=15):
    """Jalankan perintah (list, tanpa shell). Return exit code."""
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=timeout).returncode
    except (OSError, subprocess.SubprocessError):
        return -1


def load_json(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {} if default is None else default


def read_int(path, default=None):
    try:
        return int(Path(path).read_text().strip())
    except (OSError, ValueError):
        return default


def atomic_write(path, text):
    """Tulis file lewat file sementara supaya tidak pernah setengah jadi."""
    path = str(path)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=".tmp-")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        try:
            st = os.stat(path)
            os.chmod(tmp, st.st_mode & 0o7777)
            os.chown(tmp, st.st_uid, st.st_gid)
        except OSError:
            os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


@contextmanager
def config_lock():
    """Kunci bersama supaya monitor & triall tidak menulis config.json bersamaan."""
    os.makedirs(os.path.dirname(LOCK_FILE), exist_ok=True)
    fd = open(LOCK_FILE, "a")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        fd.close()


# ================= TELEGRAM =================
def telegram_post(section, text):
    try:
        conf = load_json(TELEGRAM, {})
        sec = conf.get(section, {}) if isinstance(conf, dict) else {}
        key, chat = sec.get("bot_key"), sec.get("chat_id")
        if not key or not chat:
            return
        data = urllib.parse.urlencode(
            {"chat_id": chat, "text": text, "parse_mode": "HTML"}).encode()
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{key}/sendMessage", data=data)
        urllib.request.urlopen(req, timeout=5).read()
    except Exception as e:
        log(f"telegram gagal: {type(e).__name__}")


def send(title, user, service, info="", ips=None):
    ip_text = ""
    if ips:
        ip_text = "\n🌐 IP : " + ", ".join(ips)
    msg = f"""
<b>━━━━━━━━━━━━━━━━━━</b>
<b>{html.escape(title)}</b>
<b>━━━━━━━━━━━━━━━━━━</b>

👤 User    : <code>{html.escape(user)}</code>
📡 Service : <b>{html.escape(service.upper())}</b>{ip_text}

💥 Action  : <b>KILLED + DELETED</b>
📊 Info    : <b>{html.escape(str(info))}</b>

⏰ Time    : {datetime.now().strftime('%d %b %Y %H:%M:%S')}
<b>━━━━━━━━━━━━━━━━━━</b>
"""
    telegram_post("monitor", msg)


# ================= XRAY CONFIG =================
def parse_config(text):
    """config.json berisi baris marker (#vless, #trojanws, ...) -> buang baris # dulu."""
    clean = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    try:
        cfg = json.loads(clean)
    except ValueError:
        return None
    return cfg if isinstance(cfg, dict) else None


def read_xray_config():
    try:
        return parse_config(Path(XRAY_CONFIG).read_text())
    except OSError:
        return None


def clients_of(cfg, proto=None):
    for ib in cfg.get("inbounds", []):
        if proto and ib.get("protocol") != proto:
            continue
        for c in (ib.get("settings") or {}).get("clients") or []:
            if isinstance(c, dict):
                yield c


def has_user(cfg, user):
    return any(c.get("email") == user or c.get("password") == user
               for c in clients_of(cfg))


def xray_bin():
    return shutil.which("xray") or "/usr/local/bin/xray"


def xray_test_ok(text):
    """Validasi config baru dengan Xray sendiri (dilewati jika binary tidak ada)."""
    b = xray_bin()
    if not os.path.exists(b):
        return True
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as t:
        t.write(text)
        name = t.name
    try:
        return run([b, "run", "-test", "-config", name], timeout=20) == 0
    finally:
        os.unlink(name)


def _object_span(lines, idx):
    """(awal, akhir) baris objek JSON yang memuat baris idx. Baris marker '#' diabaikan."""
    depth, start = 0, None
    for k in range(idx, -1, -1):
        if lines[k].lstrip().startswith("#"):
            continue
        for ch in reversed(lines[k]):
            if ch == "}":
                depth += 1
            elif ch == "{":
                if depth == 0:
                    start = k
                    break
                depth -= 1
        if start is not None:
            break
    if start is None:
        return None
    depth = 0
    for k in range(start, len(lines)):
        if lines[k].lstrip().startswith("#"):
            continue
        for ch in lines[k]:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return start, k
    return None


def remove_client_block(text, user):
    """
    Hapus objek klien yang ditulis banyak baris (mis. oleh jq) dan memuat user.
    Marker '#' dibiarkan utuh. Return teks baru, atau None jika gagal.
    """
    pat = re.compile(r'"(?:email|password)"\s*:\s*"' + re.escape(user) + r'"')
    changed = False
    for _ in range(20):
        lines = text.split("\n")
        hits = [i for i, l in enumerate(lines)
                if pat.search(l) and not l.lstrip().startswith("#")]
        if not hits:
            break
        span = _object_span(lines, hits[0])
        if span is None:
            return None
        s, e = span
        lines[s:e + 1] = [l for l in lines[s:e + 1] if l.lstrip().startswith("#")]
        # koma yang tertinggal sebelum ']' atau '}' (marker boleh di antaranya)
        text = re.sub(r",(\s*(?:#[^\n]*\n\s*)*[\]}])", r"\1", "\n".join(lines))
        changed = True
    return text if changed else None


def remove_xray_user(user):
    """
    Hapus user dari config.json TANPA merusak marker (#vless dst).
    Return: 'removed' | 'absent' | 'failed'
    """
    pat = re.compile(r'"(?:email|password)"\s*:\s*"' + re.escape(user) + r'"')
    note = re.compile(r'^\s*#[&!]\s+' + re.escape(user) + r'(\s|$)')

    with config_lock():
        try:
            text = Path(XRAY_CONFIG).read_text()
        except OSError:
            return "failed"
        cfg = parse_config(text)
        if cfg is None:
            return "failed"
        if not has_user(cfg, user):
            return "absent"

        lines = text.split("\n")
        # entri akun disisipkan satu baris berawalan "},{" di bawah marker
        kept = [l for l in lines
                if not ((pat.search(l) and l.lstrip().startswith("},{")) or note.match(l))]
        new_text = "\n".join(kept)
        new_cfg = parse_config(new_text)

        if new_cfg is None or has_user(new_cfg, user):
            # klien yang ditulis banyak baris (jq): hapus objeknya, marker '#' tetap utuh
            block = remove_client_block(text, user)
            if block is not None:
                new_text, new_cfg = block, parse_config(block)

        if new_cfg is None or has_user(new_cfg, user):
            # fallback hanya jika config tidak memakai marker sama sekali
            if any(l.lstrip().startswith("#") for l in lines):
                return "failed"
            for ib in cfg.get("inbounds", []):
                st = ib.get("settings") or {}
                if isinstance(st.get("clients"), list):
                    st["clients"] = [c for c in st["clients"]
                                     if not (isinstance(c, dict) and
                                             (c.get("email") == user or c.get("password") == user))]
            new_text = json.dumps(cfg, indent=2)

        if not xray_test_ok(new_text):
            log(f"config baru ditolak xray, user {user} tidak dihapus")
            return "failed"

        try:
            shutil.copy2(XRAY_CONFIG, XRAY_CONFIG + ".bak")
            atomic_write(XRAY_CONFIG, new_text)
        except OSError as e:
            log(f"gagal menulis config: {e}")
            return "failed"
        return "removed"


# ================= IP PARSING =================
def clean_ip(tok):
    tok = re.sub(r"^(tcp|udp):", "", tok.strip())
    if tok.startswith("["):
        end = tok.find("]")
        if end == -1:
            return None
        ip = tok[1:end]
    elif tok.count(":") == 1:
        ip = tok.split(":")[0]
    else:
        ip = tok
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.is_loopback or addr.is_unspecified:
        return None
    return str(addr)


def tail_lines(path, max_bytes):
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            if size > max_bytes:
                f.seek(size - max_bytes)
                f.readline()
            return f.read().decode("utf-8", "ignore").splitlines()
    except OSError:
        return []


def parse_xray_log(lines, cutoff):
    """{email: {ip,...}} dari baris 'accepted' yang lebih baru dari cutoff."""
    res = {}
    for line in lines:
        if line[:19] < cutoff or "accepted" not in line:
            continue
        m = EMAIL_RE.search(line)
        if not m:
            continue
        tokens = line.split()
        try:
            raw = tokens[tokens.index("from") + 1] if "from" in tokens else tokens[2]
        except (ValueError, IndexError):
            continue
        ip = clean_ip(raw)
        if ip:
            res.setdefault(m.group(1), set()).add(ip)
    return res


def xray_ips(window=None):
    window = window or MULTI_WINDOW
    cutoff = datetime.fromtimestamp(time.time() - window).strftime("%Y/%m/%d %H:%M:%S")
    return parse_xray_log(tail_lines(XRAY_LOG, LOG_TAIL_BYTES), cutoff)


def resolve_pid(pid):
    """(nama proses, username) untuk pid, atau None."""
    try:
        comm = Path(f"/proc/{pid}/comm").read_text().strip()
        for l in Path(f"/proc/{pid}/status").read_text().splitlines():
            if l.startswith("Uid:"):
                uid = int(l.split()[1])
                break
        else:
            return None
        if uid == 0:
            return None
        return comm, pwd.getpwuid(uid).pw_name
    except (OSError, ValueError, KeyError):
        return None


def parse_ss(text, resolve=resolve_pid):
    """{user: {ip,...}} dari koneksi TCP aktif milik proses sshd*/dropbear."""
    res = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        ip = clean_ip(parts[3])
        if not ip:
            continue
        for pid in set(re.findall(r"pid=(\d+)", line)):
            info = resolve(int(pid))
            if not info:
                continue
            comm, user = info
            # OpenSSH >= 9.8 memakai proses 'sshd-session'
            if comm.startswith("sshd") or comm == "dropbear":
                res.setdefault(user, set()).add(ip)
    return res


def ssh_ips():
    try:
        out = subprocess.run(["ss", "-Htnp", "state", "established"],
                             capture_output=True, text=True, timeout=8).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    return parse_ss(out)


# ================= XRAY USAGE QUOTA =================
def api_port(cfg):
    for ib in cfg.get("inbounds", []):
        if ib.get("tag") == "api":
            try:
                return int(ib.get("port"))
            except (TypeError, ValueError):
                break
    return 10000


def fetch_stats(port):
    try:
        out = subprocess.run([xray_bin(), "api", "statsquery", f"--server=127.0.0.1:{port}"],
                             capture_output=True, text=True, timeout=8).stdout
        data = json.loads(out or "{}")
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    res = {}
    for s in data.get("stat", []) or []:
        try:
            res[s["name"]] = int(s.get("value", 0))
        except (KeyError, TypeError, ValueError):
            continue
    return res


def calc_usage(cur, used, last):
    """Counter Xray kembali ke 0 setiap Xray restart -> akumulasikan selisihnya."""
    if last is None:            # baseline baru (akun baru / habis renew)
        return used, cur
    delta = cur - last if cur >= last else cur
    return used + delta, cur


def update_usage():
    cfg = read_xray_config()
    if not cfg:
        return
    counters = fetch_stats(api_port(cfg))
    if counters is None:
        return

    for proto in ("vmess", "vless", "trojan"):
        base = Path(LUNATIC_DIR) / proto / "quota"
        for d in ("used", "last"):
            (base / d).mkdir(parents=True, exist_ok=True)

        users = {c.get("email") for c in clients_of(cfg, proto) if c.get("email")}
        for user in users:
            if not NAME_RE.match(user):
                continue
            cur = (counters.get(f"user>>>{user}>>>traffic>>>uplink", 0)
                   + counters.get(f"user>>>{user}>>>traffic>>>downlink", 0))
            used = read_int(base / "used" / user, 0)
            last = read_int(base / "last" / user, None)
            new_used, new_last = calc_usage(cur, used, last)
            try:
                (base / "used" / user).write_text(str(new_used))
                (base / "last" / user).write_text(str(new_last))
            except OSError:
                continue


# ================= KILL & DELETE =================
def kill_ssh_user(user):
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        return True          # user sudah tidak ada: tidak ada yang perlu dihapus
    if pw.pw_uid < 1000:        # jangan pernah menyentuh akun sistem
        return False
    run(["pkill", "-KILL", "-u", user])
    return True


def remove_from_db(service, user):
    path = Path(f"{SERVICES[service]}/{service}.json")
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return
    if isinstance(data, list):
        new = [d for d in data if not (isinstance(d, dict) and d.get("username") == user)]
        if len(new) != len(data):
            atomic_write(path, json.dumps(new, indent=2))


def cleanup_files(service, user):
    base = SERVICES[service]
    for p in (f"{base}/ip/{user}", f"{base}/detail/{user}.txt",
              f"{base}/quota/usage/{user}", f"{base}/quota/used/{user}",
              f"{base}/quota/today/{user}", f"{base}/quota/last/{user}"):
        try:
            os.remove(p)
        except OSError:
            pass
    try:
        remove_from_db(service, user)
    except OSError:
        pass


def delete_user(user, service):
    """
    Return (ok, xray_berubah).
    Urutan benar: ubah config DULU, restart Xray sesudahnya (dilakukan satu kali
    di akhir check()), supaya akun tidak hidup lagi setelah restart.
    """
    if service == "ssh":
        if not kill_ssh_user(user):
            return False, False
        run(["userdel", "-r", "-f", user])
        return True, False

    result = remove_xray_user(user)
    if result == "failed":
        return False, False
    return True, result == "removed"


def punish(service, user, title, info, ips):
    ok, xray_changed = delete_user(user, service)
    if not ok:
        retry_after[(service, user)] = time.time() + RETRY_DELAY
        log(f"gagal menghapus {user} ({service}), coba lagi {RETRY_DELAY}s")
        return False, False
    cleanup_files(service, user)
    log(f"{title}: {user} ({service}) {info}")
    send(title, user, service, info, ips)
    return True, xray_changed


# ================= CHECK =================
def check():
    xr, ss = xray_ips(), ssh_ips()
    need_restart = False
    now_t = time.time()

    for service, base in SERVICES.items():
        ip_dir = Path(base) / "ip"
        usage_dir = Path(base) / "quota" / "usage"
        used_dir = Path(base) / "quota" / "used"
        if not ip_dir.is_dir():
            continue

        for f in ip_dir.iterdir():
            user = f.name
            key = (service, user)
            if not NAME_RE.match(user) or retry_after.get(key, 0) > now_t:
                continue

            limit_ip = read_int(f)
            if limit_ip is None:
                continue
            ips = sorted((ss if service == "ssh" else xr).get(user, set()))

            # MULTI LOGIN (harus terjadi berturut-turut, bukan sekali lewat)
            if limit_ip > 0 and len(ips) > limit_ip:
                strikes[key] = strikes.get(key, 0) + 1
                if strikes[key] >= STRIKES_NEEDED:
                    done, changed = punish(service, user, "🚨 MULTI LOGIN",
                                           f"{len(ips)}/{limit_ip}", ips)
                    need_restart |= changed
                    if done:
                        strikes.pop(key, None)
                    continue
            else:
                strikes.pop(key, None)

            # QUOTA
            quota = read_int(usage_dir / user)
            used = read_int(used_dir / user)
            if quota and quota > 0 and used is not None and used >= quota:
                done, changed = punish(service, user, "🔥 QUOTA EXCEEDED",
                                       f"{used}/{quota}", ips)
                need_restart |= changed

    if need_restart:
        run(["systemctl", "restart", "xray"], timeout=30)


# ================= MAIN =================
if __name__ == "__main__":
    log("monitor started")
    while True:
        try:
            update_usage()
            check()
        except Exception:
            log("error:\n" + traceback.format_exc())
        time.sleep(CHECK_INTERVAL)
