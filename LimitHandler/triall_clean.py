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
