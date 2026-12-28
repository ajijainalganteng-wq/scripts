#!/bin/bash
# =====================================================
#  SETUP JALUR XRAY · HAProxy (TLS) + PROXY protocol + Nginx (SSH WS & web)
# =====================================================
#  Alur koneksi:
#    80/8080/8880/2080/2082   SSH banner -> Dropbear | WS/HTTP ke Xray -> backend Xray | lainnya -> Nginx
#    443 / 8443 / 2083        TLS dibuka di HAProxy, lalu:
#                               h2 (gRPC)               -> frontend gRPC -> inbound Xray
#                               SSH banner (443)        -> Dropbear
#                               WS Xray (path cocok)    -> inbound Xray
#                               lainnya                 -> Nginx 8001 (SSH WS, web)
#    Routing HTTP/1.1 hanya memakai baris request, tanpa parsing HTTP di HAProxy,
#    sehingga header Upgrade untuk SSH WS dan WebSocket Xray tidak diubah.
#    Setiap backend Xray memakai send-proxy-v2, jadi IP klien terbaca di Xray.
#  Semua file diperiksa dulu. Bila ada langkah yang gagal, file dikembalikan dari backup.
# =====================================================
set -uo pipefail

[[ $EUID -eq 0 ]] || { echo "✖ jalankan sebagai root" >&2; exit 1; }

XRAY_CONF=${XRAY_CONF:-/etc/xray/config.json}
CERT=${CERT:-/etc/xray/xray.crt}
KEY=${KEY:-/etc/xray/xray.key}
HAP_CONF=${HAP_CONF:-/etc/haproxy/haproxy.cfg}
HAP_PEM=${HAP_PEM:-/etc/haproxy/hap.pem}
NGX_MAIN=${NGX_MAIN:-/etc/nginx/nginx.conf}
NGX_CONF=${NGX_CONF:-/etc/nginx/conf.d/xray.conf}
NGX_DEFAULT=${NGX_DEFAULT:-/etc/nginx/sites-enabled/default}
CRON_FILE=${CRON_FILE:-/etc/cron.d/haproxy-cert}
BK="${BK_ROOT:-/root}/backup-setup-$(date +%Y%m%d-%H%M%S)"

# ---------- prasyarat ----------
for dep in jq haproxy nginx systemctl ss; do
    command -v "$dep" >/dev/null 2>&1 || { echo "✖ '$dep' tidak ditemukan" >&2; exit 1; }
done
if [[ ! -s "$CERT" || ! -s "$KEY" ]]; then
    echo "✖ $CERT atau $KEY belum ada. Buat sertifikat dulu." >&2
    exit 1
fi
[[ -s "$XRAY_CONF" ]] || { echo "✖ $XRAY_CONF tidak ada" >&2; exit 1; }

# ---------- backup ----------
mkdir -p "$BK" || exit 1
backup() {   # $1 = file asli, $2 = nama di folder backup
    if [[ -e "$1" ]]; then cp -a "$1" "$BK/$2" || exit 1; fi
}
backup "$XRAY_CONF"   config.json
backup "$NGX_CONF"    nginx-xray.conf
backup "$NGX_DEFAULT" nginx-default
backup "$HAP_CONF"    haproxy.cfg
backup "$HAP_PEM"     hap.pem
backup "$CRON_FILE"   cron-haproxy-cert
echo "backup: $BK"

# ---------- fungsi bantu ----------
restore() {   # $1 = nama backup, $2 = tujuan: kembalikan, atau hapus bila sebelumnya tidak ada
    if [[ -e "$BK/$1" ]]; then cp -a "$BK/$1" "$2"; else rm -f "$2"; fi
}
restore_files() {
    restore config.json       "$XRAY_CONF"
    restore nginx-xray.conf   "$NGX_CONF"
    restore nginx-default     "$NGX_DEFAULT"
    restore haproxy.cfg       "$HAP_CONF"
    restore hap.pem           "$HAP_PEM"
    restore cron-haproxy-cert "$CRON_FILE"
}
reload_or_start() {   # reload bila sudah aktif, start bila belum
    if systemctl is-active --quiet "$1"; then
        systemctl reload "$1"
    else
        systemctl restart "$1"
    fi
}
fail() {   # gagal sebelum service disentuh: cukup kembalikan file
    echo "✖ $1" >&2
    restore_files
    exit 1
}
rollback() {   # gagal setelah service diterapkan: kembalikan file lalu muat ulang service
    echo "⚠ mengembalikan konfigurasi dari $BK" >&2
    restore_files
    systemctl restart xray
    reload_or_start nginx
    reload_or_start haproxy
    exit 1
}
render() {   # $1 = tujuan, stdin = template; placeholder diganti path asli
    sed -e "s#__HAP_PEM__#$HAP_PEM#g" -e "s#__CERT__#$CERT#g" -e "s#__KEY__#$KEY#g" > "$1"
}

# ---------- 1) sertifikat gabungan untuk HAProxy ----------
echo "→ sertifikat gabungan HAProxy"
mkdir -p "$(dirname "$HAP_PEM")"
cat "$CERT" "$KEY" > "$HAP_PEM.new" && chmod 600 "$HAP_PEM.new" && mv -f "$HAP_PEM.new" "$HAP_PEM" \
    || fail "gagal membuat $HAP_PEM"

# ---------- 2) haproxy.cfg ----------
echo "→ konfigurasi HAProxy"
mkdir -p "$(dirname "$HAP_CONF")"
render "$HAP_CONF" <<'EOF'
# =====================================================
#  HAProxy · TLS di 443/8443/2083, routing TCP, PROXY protocol ke Xray
# =====================================================
#  HTTP/1.1 (SSH WS dan WebSocket Xray) diteruskan sebagai TCP murni.
#  Pilihan backend hanya berdasarkan baris request, tanpa parsing HTTP,
#  jadi header Upgrade tidak diubah. Setiap Xray WS punya backend TCP
#  sendiri dengan send-proxy-v2, sehingga IP klien terbaca di Xray.
#  gRPC (h2) memakai frontend mode http, karena path gRPC ada di dalam HTTP/2.
# =====================================================

global
    daemon
    tune.ssl.default-dh-param 2048
    ssl-default-bind-options no-sslv3 no-tlsv10 no-tlsv11
    log /dev/log local0

defaults
    mode tcp
    option dontlognull
    option tcp-smart-accept
    option tcp-smart-connect
    timeout connect 5s
    timeout client 1h
    timeout server 1h
    timeout tunnel 1h

# ---- Port non-TLS: 80, 8080, 8880, 2080, 2082 ----
frontend http_ws
    bind *:80
    bind *:8080
    bind *:8880
    bind *:2080
    bind *:2082
    mode tcp
    tcp-request inspect-delay 1s
    acl is_ssh  req.payload(0,7) -m bin 5353482d322e30
    acl is_http req.proto_http
    acl p_vmess  req.payload(0,0) -m reg ^[A-Z]+[[:space:]]+([a-z]+://[^/[:space:]]+)?/vmess[/?[:space:]]
    acl p_vless  req.payload(0,0) -m reg ^[A-Z]+[[:space:]]+([a-z]+://[^/[:space:]]+)?/vless[/?[:space:]]
    acl p_trojan req.payload(0,0) -m reg ^[A-Z]+[[:space:]]+([a-z]+://[^/[:space:]]+)?/trojan-ws[/?[:space:]]
    acl p_ss     req.payload(0,0) -m reg ^[A-Z]+[[:space:]]+([a-z]+://[^/[:space:]]+)?/ss-ws[/?[:space:]]
    tcp-request content accept if is_ssh
    tcp-request content accept if is_http
    tcp-request content accept if WAIT_END
    use_backend dropbear_backend if is_ssh
    use_backend x_vmess_tcp      if p_vmess
    use_backend x_vless_tcp      if p_vless
    use_backend x_trojan_tcp     if p_trojan
    use_backend x_ss_tcp         if p_ss
    default_backend nginx_h1

# ---- Port 443: TLS dibuka di sini, SNI/bug host bebas ----
frontend tls_443
    bind *:443 ssl crt __HAP_PEM__ alpn h2,http/1.1
    mode tcp
    tcp-request inspect-delay 1s
    acl is_h2   ssl_fc_alpn -i h2
    acl is_ssh  req.payload(0,7) -m bin 5353482d322e30
    acl is_http req.proto_http
    acl p_vmess  req.payload(0,0) -m reg ^[A-Z]+[[:space:]]+([a-z]+://[^/[:space:]]+)?/vmess[/?[:space:]]
    acl p_vless  req.payload(0,0) -m reg ^[A-Z]+[[:space:]]+([a-z]+://[^/[:space:]]+)?/vless[/?[:space:]]
    acl p_trojan req.payload(0,0) -m reg ^[A-Z]+[[:space:]]+([a-z]+://[^/[:space:]]+)?/trojan-ws[/?[:space:]]
    acl p_ss     req.payload(0,0) -m reg ^[A-Z]+[[:space:]]+([a-z]+://[^/[:space:]]+)?/ss-ws[/?[:space:]]
    tcp-request content accept if is_h2
    tcp-request content accept if is_ssh
    tcp-request content accept if is_http
    use_backend xray_grpc_in     if is_h2
    use_backend dropbear_backend if is_ssh
    use_backend x_vmess_tcp      if p_vmess
    use_backend x_vless_tcp      if p_vless
    use_backend x_trojan_tcp     if p_trojan
    use_backend x_ss_tcp         if p_ss
    use_backend nginx_h1         if is_http
    default_backend dropbear_backend

# ---- Port 8443 & 2083: TLS dibuka di sini (Xray WS/gRPC, selain itu ke Nginx) ----
frontend https_xray
    bind *:8443 ssl crt __HAP_PEM__ alpn h2,http/1.1
    bind *:2083 ssl crt __HAP_PEM__ alpn h2,http/1.1
    mode tcp
    tcp-request inspect-delay 1s
    acl is_h2 ssl_fc_alpn -i h2
    acl p_vmess  req.payload(0,0) -m reg ^[A-Z]+[[:space:]]+([a-z]+://[^/[:space:]]+)?/vmess[/?[:space:]]
    acl p_vless  req.payload(0,0) -m reg ^[A-Z]+[[:space:]]+([a-z]+://[^/[:space:]]+)?/vless[/?[:space:]]
    acl p_trojan req.payload(0,0) -m reg ^[A-Z]+[[:space:]]+([a-z]+://[^/[:space:]]+)?/trojan-ws[/?[:space:]]
    acl p_ss     req.payload(0,0) -m reg ^[A-Z]+[[:space:]]+([a-z]+://[^/[:space:]]+)?/ss-ws[/?[:space:]]
    tcp-request content accept if is_h2
    tcp-request content accept if p_vmess
    tcp-request content accept if p_vless
    tcp-request content accept if p_trojan
    tcp-request content accept if p_ss
    tcp-request content accept if WAIT_END
    use_backend xray_grpc_in if is_h2
    use_backend x_vmess_tcp  if p_vmess
    use_backend x_vless_tcp  if p_vless
    use_backend x_trojan_tcp if p_trojan
    use_backend x_ss_tcp     if p_ss
    default_backend nginx_h1

# ---- Backend TCP ke inbound Xray (PROXY v2: Xray melihat IP klien) ----
backend x_vmess_tcp
    mode tcp
    server vmess_ws 127.0.0.1:10002 send-proxy-v2

backend x_vless_tcp
    mode tcp
    server vless_ws 127.0.0.1:10001 send-proxy-v2

backend x_trojan_tcp
    mode tcp
    server trojan_ws 127.0.0.1:10003 send-proxy-v2

backend x_ss_tcp
    mode tcp
    server ss_ws 127.0.0.1:10004 send-proxy-v2

# ---- gRPC: TCP ke frontend h2 internal, lalu routing per service ----
backend xray_grpc_in
    mode tcp
    server xray_grpc_in 127.0.0.1:10101 send-proxy-v2

frontend xray_grpc
    bind 127.0.0.1:10101 accept-proxy proto h2
    mode http
    timeout http-request 10s
    acl g_vmess  path_beg /vmess-grpc
    acl g_vless  path_beg /vless-grpc
    acl g_trojan path_beg /trojan-grpc
    acl g_ss     path_beg /ss-grpc
    use_backend x_vmess_grpc  if g_vmess
    use_backend x_vless_grpc  if g_vless
    use_backend x_trojan_grpc if g_trojan
    use_backend x_ss_grpc     if g_ss
    default_backend nginx_h2_http

backend x_vmess_grpc
    mode http
    http-reuse never
    server vmess_grpc 127.0.0.1:10006 proto h2 send-proxy-v2

backend x_vless_grpc
    mode http
    http-reuse never
    server vless_grpc 127.0.0.1:10005 proto h2 send-proxy-v2

backend x_trojan_grpc
    mode http
    http-reuse never
    server trojan_grpc 127.0.0.1:10007 proto h2 send-proxy-v2

backend x_ss_grpc
    mode http
    http-reuse never
    server ss_grpc 127.0.0.1:10008 proto h2 send-proxy-v2

# ---- Nginx: path non-Xray (ws.py SSH WS, web biasa) ----
backend nginx_h1
    mode tcp
    server nginx_h1 127.0.0.1:8001

backend nginx_h2_http
    mode http
    server nginx_h2 127.0.0.1:8002 ssl verify none alpn h2

# ---- SSH: Dropbear ----
backend dropbear_backend
    mode tcp
    server dropbear 127.0.0.1:109

EOF
if ! out=$(haproxy -c -f "$HAP_CONF" 2>&1); then
    echo "$out" | grep -E 'ALERT|error' | tail -5 >&2
    fail "konfigurasi HAProxy tidak valid"
fi

# ---------- 3) nginx: hanya SSH WS dan web; jalur Xray tidak lewat nginx lagi ----------
echo "→ konfigurasi Nginx"
rm -f "$NGX_DEFAULT"   # default site Ubuntu ikut listen :80 dan bentrok dengan HAProxy
mkdir -p "$(dirname "$NGX_CONF")"
render "$NGX_CONF" <<'EOF'
# ============================================================
#  Nginx internal, dipanggil HAProxy
#  8001 : HTTP   <- HAProxy: SSH WS (ws.py) dan web biasa
#  8002 : HTTPS  <- HAProxy: h2 non-gRPC dan fallback
#  Jalur Xray (WS & gRPC) TIDAK lewat Nginx: HAProxy mengirimnya langsung
#  ke inbound Xray dengan PROXY protocol agar IP klien terbaca.
#  SSH WS: 80/443 -> HAProxy -> Nginx -> ws.py:10015 -> Dropbear:109
# ============================================================

server {
    listen 8001;
    server_name _;

    # SSH WebSocket (path eksplisit, dipakai client SSH app)
    location /ssh {
        proxy_pass http://127.0.0.1:10015;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }

    # Root: SSH WebSocket bila ada "Upgrade: websocket", selain itu halaman web biasa
    location / {
        if ($http_upgrade ~* "websocket") {
            proxy_pass http://127.0.0.1:10015;
        }
        root /var/www/html;
        index index.html;
    }
}

server {
    listen 8002 ssl http2;
    server_name _;

    ssl_certificate     __CERT__;
    ssl_certificate_key __KEY__;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         HIGH:!aNULL:!MD5;
    ssl_session_cache   shared:SSL:10m;
    ssl_session_timeout 10m;

    location /ssh {
        proxy_pass http://127.0.0.1:10015;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }

    location / {
        if ($http_upgrade ~* "websocket") {
            proxy_pass http://127.0.0.1:10015;
        }
        root /var/www/html;
        index index.html;
    }
}

EOF
if ! out=$(nginx -t -c "$NGX_MAIN" 2>&1); then
    echo "$out" | tail -5 >&2
    fail "konfigurasi Nginx tidak valid"
fi
if nginx -T -c "$NGX_MAIN" 2>/dev/null \
    | grep -Eq '^[[:space:]]*listen[[:space:]]+(\[::\]:)?(80|443)[[:space:];]'; then
    fail "masih ada server Nginx yang listen di port 80/443 (bentrok dengan HAProxy). Cek: nginx -T"
fi

# ---------- 4) Xray: tambahkan acceptProxyProtocol di setiap inbound ber-streamSettings ----------
echo "→ inbound Xray: acceptProxyProtocol"
if ! grep -q '"acceptProxyProtocol"' "$XRAY_CONF"; then
    sed -i 's/"streamSettings": {/"streamSettings": {\n        "sockopt": { "acceptProxyProtocol": true },/' "$XRAY_CONF"
fi
# Baris '#' dibuang dulu: config memakainya sebagai penanda akun
if ! sed '/^[[:space:]]*#/d' "$XRAY_CONF" | jq -e '
        [.inbounds[] | select(.streamSettings != null)
                     | (.streamSettings.sockopt.acceptProxyProtocol == true)]
        | (length > 0 and all)' >/dev/null 2>&1; then
    fail "config Xray tidak valid, atau acceptProxyProtocol belum ada di semua inbound (cek manual)"
fi
echo "  inbound dengan PROXY protocol: $(grep -c '"acceptProxyProtocol": true' "$XRAY_CONF")"

# ---------- 5) sertifikat diperbarui tiap hari (atomik, lalu reload haproxy) ----------
echo "→ jadwal pembaruan sertifikat HAProxy (tiap hari 03:00)"
mkdir -p "$(dirname "$CRON_FILE")"
cat > "$CRON_FILE" <<EOF
0 3 * * * root cat $CERT $KEY > $HAP_PEM.new && chmod 600 $HAP_PEM.new && mv -f $HAP_PEM.new $HAP_PEM && systemctl reload haproxy
EOF

# ---------- 6) terapkan: xray dulu (harus siap menerima PROXY), lalu nginx, lalu haproxy ----------
echo "→ menerapkan: xray, nginx, haproxy"
systemctl restart xray || { echo "✖ xray gagal restart" >&2; rollback; }
sleep 2
systemctl is-active --quiet xray || { echo "✖ xray tidak aktif setelah restart" >&2; rollback; }
reload_or_start nginx   || { echo "✖ nginx gagal dimuat ulang" >&2; rollback; }
reload_or_start haproxy || { echo "✖ haproxy gagal dimuat ulang" >&2; rollback; }
sleep 1

# stunnel tidak dipakai lagi: HAProxy yang membuka TLS di 443
systemctl disable --now stunnel4 >/dev/null 2>&1 || true

# ---------- 7) verifikasi port ----------
echo "→ cek port"
for p in 80 443 8443 2083 8001 8002 10015 109 10100 10101; do
    if ss -ltnH | awk '{print $4}' | grep -qE "[:.]$p\$"; then
        echo "  ✔ :$p"
    else
        echo "  ✖ :$p tidak listen (ws.py atau dropbear mungkin belum jalan)"
    fi
done

echo ""
echo "✔ selesai. Backup: $BK"
echo "  Tes satu akun (WS dan gRPC), lalu jalankan: vmess-monitor"
echo "  IP yang muncul harus IP klien, bukan 127.0.0.1."
