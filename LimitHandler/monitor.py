#!/usr/bin/env python3
import os, subprocess, time, json, requests
from pathlib import Path
from datetime import datetime

# ================= CONFIG =================
SERVICES = {
    "vmess": "/etc/lunatic/vmess",
    "vless": "/etc/lunatic/vless",
    "trojan": "/etc/lunatic/trojan",
    "ssh": "/etc/lunatic/limit/ssh"
}

XRAY_LOG = "/var/log/xray/access.log"
XRAY_CONFIG = "/etc/xray/config.json"
TELEGRAM = "/etc/lunatic/telegram.json"

CHECK_INTERVAL = 60

# ================= UTIL =================
def run(cmd):
    subprocess.run(cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def load_json(path):
    try: return json.load(open(path))
    except: return {}

# ================= TELEGRAM =================
def send(title, user, service, info="", ips=None):
    try:
        conf = load_json(TELEGRAM)
        key = conf.get("monitor", {}).get("bot_key")
        chat = conf.get("monitor", {}).get("chat_id")

        if not key or not chat:
            return

        ip_text = ""
        if ips:
            ip_text = "\n🌐 IP : " + ", ".join(ips)

        msg = f"""
<b>━━━━━━━━━━━━━━━━━━</b>
<b>{title}</b>
<b>━━━━━━━━━━━━━━━━━━</b>

👤 User    : <code>{user}</code>
📡 Service : <b>{service.upper()}</b>{ip_text}

💥 Action  : <b>KILLED + DELETED</b>
📊 Info    : <b>{info}</b>

⏰ Time    : {datetime.now().strftime('%d %b %Y %H:%M:%S')}
<b>━━━━━━━━━━━━━━━━━━</b>
"""
        requests.post(
            f"https://api.telegram.org/bot{key}/sendMessage",
            data={"chat_id": chat, "text": msg, "parse_mode": "HTML"},
            timeout=5
        )
    except:
        pass

# ================= XRAY USAGE QUOTA =================
def update_usage():
    try:
        stats_raw = subprocess.check_output(
            ["xray", "api", "statsquery", "--server=127.0.0.1:10000"],
            stderr=subprocess.DEVNULL,
            timeout=15
        ).decode()

        stats_data = json.loads(stats_raw)
        traffic = {}

        for item in stats_data.get("stat", []):
            name = item.get("name", "")
            value = item.get("value", 0)

            parts = name.split(">>>")
            if len(parts) == 5 and parts[0] == "user" and parts[2] == "traffic":
                user = parts[1]
                direction = parts[4]

                if direction in ("uplink", "downlink"):
                    traffic.setdefault(user, {"uplink": 0, "downlink": 0})
                    traffic[user][direction] = int(value)

    except Exception as e:
        print(f"[ERROR] Gagal mengambil statistik Xray: {e}")
        return

    try:
        with open(XRAY_CONFIG, encoding="utf-8") as f:
            config_text = f.read()

        config_text = "\n".join(
            line for line in config_text.splitlines()
            if not line.lstrip().startswith("#")
        )

        config = json.loads(config_text)

    except Exception as e:
        print(f"[ERROR] Gagal membaca konfigurasi Xray: {e}")
        return

    for proto in ["vmess", "vless", "trojan"]:
        base = Path(f"/etc/lunatic/{proto}/quota")
        used_dir = base / "used"

        try:
            used_dir.mkdir(parents=True, exist_ok=True)

            users = {
                client.get("email")
                for inbound in config.get("inbounds", [])
                if inbound.get("protocol") == proto
                for client in inbound.get("settings", {}).get("clients", [])
                if client.get("email")
                and not client["email"].startswith("${")
            }

            for user in users:
                data = traffic.get(user, {})
                total = data.get("uplink", 0) + data.get("downlink", 0)

                (used_dir / user).write_text(str(total))

        except Exception as e:
            print(f"[ERROR] Update quota {proto}: {e}")
# ================= SSH DETECTION =================
def get_ssh_ips(user):
    ips = set()
    log = "/var/log/auth.log" if os.path.exists("/var/log/auth.log") else "/var/log/secure"

    if os.path.exists(log):
        data = subprocess.getoutput(
            f"tail -n 200 {log} | grep -E 'Accepted password|Accepted publickey' | grep {user}"
        )
        for line in data.splitlines():
            try:
                ip = line.split()[line.split().index("from")+1]
                ips.add(ip)
            except:
                pass

    return list(ips)

# ================= XRAY DETECTION =================
def get_xray_ips(user):
    ips = set()
    if os.path.exists(XRAY_LOG):
        for line in open(XRAY_LOG):
            if user in line:
                try:
                    ip = line.split()[2].split(":")[0].replace("tcp://","")
                    ips.add(ip)
                except:
                    pass
    return list(ips)

# ================= FORCE DC =================
def force_dc(user, service, ips):
    for ip in ips:
        run(f"iptables -I INPUT -s {ip} -j DROP")
        run(f"iptables -I OUTPUT -d {ip} -j DROP")

    run(f"pkill -9 -u {user}")
    run(f"pkill -9 -f {user}")

    if service == "ssh":
        run("systemctl restart ssh")
        run("systemctl restart sshd")
        run("systemctl restart dropbear")
        run("systemctl restart ws")
    else:
        run("systemctl restart xray")

    for ip in ips:
        run(f"iptables -D INPUT -s {ip} -j DROP")
        run(f"iptables -D OUTPUT -d {ip} -j DROP")

# ================= DELETE =================
def delete_user(user, service):
    base = Path(SERVICES[service])

    if service == "ssh":
        result = subprocess.run(
            ["userdel", "-r", user],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True
        )

        if result.returncode != 0:
            print(f"[ERROR] Gagal menghapus SSH: {result.stderr}")
            return False

    else:
        import tempfile
        import shutil

        try:
            config_path = Path(XRAY_CONFIG)
            original = config_path.read_text(encoding="utf-8")

            # Marker komentar diabaikan hanya saat parsing.
            # Panjang dan posisi karakter harus tetap sama.
            lines = original.splitlines(keepends=True)
            sanitized_lines = []

            for line in lines:
                if line.lstrip().startswith("#"):
                    ending = "\n" if line.endswith("\n") else ""
                    body = line[:-1] if ending else line
                    sanitized_lines.append(" " * len(body) + ending)
                else:
                    sanitized_lines.append(line)

            sanitized = "".join(sanitized_lines)

            # Pastikan konfigurasi awal valid.
            json.loads(sanitized)

            # Cari object client yang email/password-nya cocok.
            spans = []

            def find_end(text, start, opening, closing):
                depth = 0
                quoted = False
                escaped = False

                for i in range(start, len(text)):
                    c = text[i]

                    if quoted:
                        if escaped:
                            escaped = False
                        elif c == "\\":
                            escaped = True
                        elif c == '"':
                            quoted = False
                        continue

                    if c == '"':
                        quoted = True
                    elif c == opening:
                        depth += 1
                    elif c == closing:
                        depth -= 1
                        if depth == 0:
                            return i

                raise ValueError("Struktur JSON tidak berpasangan")

            for match in re.finditer(r'"clients"\s*:\s*\[', sanitized):
                arr_start = sanitized.find("[", match.start())
                arr_end = find_end(
                    sanitized, arr_start, "[", "]"
                )

                pos = arr_start + 1

                while pos < arr_end:
                    while pos < arr_end and (
                        sanitized[pos].isspace()
                        or sanitized[pos] == ","
                    ):
                        pos += 1

                    if pos >= arr_end:
                        break

                    if sanitized[pos] != "{":
                        pos += 1
                        continue

                    obj_end = find_end(
                        sanitized, pos, "{", "}"
                    )

                    client = json.loads(
                        sanitized[pos:obj_end + 1]
                    )

                    if (
                        client.get("email") == user
                        or client.get("password") == user
                    ):
                        spans.append((pos, obj_end + 1))

                    pos = obj_end + 1

            if not spans:
                print(f"[ERROR] Akun {user} tidak ditemukan")
                return False

            # Hapus object dari belakang agar offset tetap benar.
            updated = original
            sanitized_updated = sanitized

            for start, end in sorted(spans, reverse=True):
                j = end

                while (
                    j < len(sanitized_updated)
                    and sanitized_updated[j].isspace()
                ):
                    j += 1

                if (
                    j < len(sanitized_updated)
                    and sanitized_updated[j] == ","
                ):
                    updated = updated[:start] + updated[j + 1:]
                    sanitized_updated = (
                        sanitized_updated[:start]
                        + sanitized_updated[j + 1:]
                    )
                else:
                    k = start - 1

                    while (
                        k >= 0
                        and sanitized_updated[k].isspace()
                    ):
                        k -= 1

                    if k >= 0 and sanitized_updated[k] == ",":
                        updated = updated[:k] + updated[end:]
                        sanitized_updated = (
                            sanitized_updated[:k]
                            + sanitized_updated[end:]
                        )
                    else:
                        updated = updated[:start] + updated[end:]
                        sanitized_updated = (
                            sanitized_updated[:start]
                            + sanitized_updated[end:]
                        )

            # Validasi JSON hasil penghapusan.
            json.loads(
                "\n".join(
                    line for line in updated.splitlines()
                    if not line.lstrip().startswith("#")
                )
            )

            # Backup konfigurasi asli.
            backup = str(config_path) + ".bak"
            shutil.copy2(config_path, backup)

            # Simpan file sementara di direktori yang sama.
            fd, temp_path = tempfile.mkstemp(
                prefix="xray-monitor-",
                suffix=".json",
                dir=str(config_path.parent)
            )

            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(updated)
                    f.flush()
                    os.fsync(f.fileno())

                test = subprocess.run(
                    [
                        "xray", "run", "-test",
                        "-config", temp_path
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30
                )

                if test.returncode != 0:
                    print("[ERROR] Validasi Xray gagal:")
                    print(test.stderr)
                    return False

                os.replace(temp_path, config_path)

            finally:
                if os.path.exists(temp_path):
                    os.unlink(temp_path)

            print(f"[OK] Akun Xray {user} berhasil dihapus")
            print(f"[BACKUP] {backup}")

            # Restart hanya setelah konfigurasi tervalidasi.
            restart = subprocess.run(
                ["systemctl", "restart", "xray"],
                capture_output=True,
                text=True,
                timeout=45
            )

            if restart.returncode != 0:
                print("[ERROR] Restart Xray gagal:")
                print(restart.stderr)
                return False

        except Exception as e:
            print(f"[ERROR] Penghapusan {user} gagal: {e}")
            return False

    # Hapus database akun setelah penghapusan berhasil.
    for p in [
        f"{base}/ip/{user}",
        f"{base}/detail/{user}.txt",
        f"{base}/quota/usage/{user}",
        f"{base}/quota/used/{user}",
        f"{base}/quota/today/{user}",
        f"{base}/quota/last/{user}",
    ]:
        try:
            Path(p).unlink(missing_ok=True)
        except Exception as e:
            print(f"[WARNING] Gagal menghapus {p}: {e}")

    return True
# ================= CHECK =================
def check():
    for service, base in SERVICES.items():

        ip_dir = Path(f"{base}/ip")
        usage_dir = Path(f"{base}/quota/usage")
        used_dir = Path(f"{base}/quota/used")

        if not ip_dir.exists():
            continue

        for file in ip_dir.iterdir():
            user = file.name

            try:
                limit_ip = int(file.read_text())
            except:
                continue

            ips = get_ssh_ips(user) if service == "ssh" else get_xray_ips(user)

            # MULTI LOGIN
            if limit_ip > 0 and len(ips) > limit_ip:
                force_dc(user, service, ips)
                delete_user(user, service)
                send("🚨 MULTI LOGIN", user, service, f"{len(ips)}/{limit_ip}", ips)
                continue

            # QUOTA
            if usage_dir.exists() and (usage_dir/user).exists():
                try:
                    quota = int((usage_dir/user).read_text())
                    used = int((used_dir/user).read_text())
                except:
                    continue

                if quota > 0 and used >= quota:
                    force_dc(user, service, ips)
                    delete_user(user, service)
                    send("🔥 QUOTA EXCEEDED", user, service, f"{used}/{quota}", ips)

# ================= MAIN =================
if __name__ == "__main__":
    while True:
        update_usage()   # 🔥 INI KUNCI NYA
        check()
        time.sleep(CHECK_INTERVAL)
