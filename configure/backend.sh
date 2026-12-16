#!/bin/bash

clear

cat > /etc/nginx/conf.d/xray.conf <<'EOF'
# ============================================================
  # Nginx internal — dipanggil oleh HAProxy
  # Port 8001 : HTTP  (dari HAProxy port 80/8080/8880/2080/2082 dan WS di 443)
  # Port 8002 : HTTPS (dari HAProxy: gRPC h2 di 443, dan jalur cadangan 8443/2083)
  #
  # ALUR SSH WebSocket:
  #   Port 80/443 → HAProxy → Nginx 8001/8002 → ws.py:10015 → Dropbear:109
  #   SSH TIDAK masuk Xray (config.json) — hanya lewat Nginx → ws.py
  # ============================================================

  server {
      listen 8001;
      server_name _;

      # ================= Shadowsocks WS =================
      location /ss-ws {
          proxy_pass http://127.0.0.1:10004;
          proxy_http_version 1.1;
          proxy_set_header Upgrade $http_upgrade;
          proxy_set_header Connection "upgrade";
          proxy_set_header Host $http_host;
          proxy_read_timeout 1h;
      }

      # ================= VMess WS =================
      location /vmess {
          proxy_pass http://127.0.0.1:10002;
          proxy_http_version 1.1;
          proxy_set_header Upgrade $http_upgrade;
          proxy_set_header Connection "upgrade";
          proxy_set_header Host $host;
          proxy_set_header X-Real-IP $remote_addr;
          proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
          proxy_read_timeout 300s;
          proxy_send_timeout 300s;
      }

      # ================= VLess WS =================
      location /vless {
          proxy_pass http://127.0.0.1:10001;
          proxy_http_version 1.1;
          proxy_set_header Upgrade $http_upgrade;
          proxy_set_header Connection "upgrade";
          proxy_set_header Host $host;
          proxy_set_header X-Real-IP $remote_addr;
          proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
          proxy_read_timeout 300s;
          proxy_send_timeout 300s;
      }

      # ================= Trojan WS =================
      # Pastikan client setting: Security=None, Transport=WS, Path=/trojan-ws
      location /trojan-ws {
          proxy_pass http://127.0.0.1:10003;
          proxy_http_version 1.1;
          proxy_set_header Upgrade $http_upgrade;
          proxy_set_header Connection "upgrade";
          proxy_set_header Host $host;
          proxy_set_header X-Real-IP $remote_addr;
          proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
          proxy_read_timeout 300s;
          proxy_send_timeout 300s;
      }

      # ================= SSH WS (path eksplisit) =================
      # ws.py listen :10015 → Dropbear:109
      # Client SSH app set path = /ssh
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

      # ================= Root / : SSH WS fallback + Fake Web =================
      # Jika ada header "Upgrade: websocket" → SSH (ws.py:10015)
      # Jika HTTP biasa → static page (stealth / fake web)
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

      ssl_certificate     /etc/xray/xray.crt;
      ssl_certificate_key /etc/xray/xray.key;
      ssl_protocols       TLSv1.2 TLSv1.3;
      ssl_ciphers         HIGH:!aNULL:!MD5;
      ssl_session_cache   shared:SSL:10m;
      ssl_session_timeout 10m;

      # ================= Shadowsocks WS =================
      location /ss-ws {
          proxy_pass http://127.0.0.1:10004;
          proxy_http_version 1.1;
          proxy_set_header Upgrade $http_upgrade;
          proxy_set_header Connection "upgrade";
          proxy_set_header Host $http_host;
          proxy_read_timeout 1h;
      }

      # ================= Shadowsocks gRPC =================
      location /ss-grpc {
          grpc_pass grpc://127.0.0.1:10008;
          grpc_set_header Host $host;
      }

      # ================= VMess WS + TLS =================
      location /vmess {
          proxy_pass http://127.0.0.1:10002;
          proxy_http_version 1.1;
          proxy_set_header Upgrade $http_upgrade;
          proxy_set_header Connection "upgrade";
          proxy_set_header Host $host;
          proxy_set_header X-Real-IP $remote_addr;
          proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
          proxy_set_header X-Forwarded-Proto https;
          proxy_read_timeout 300s;
          proxy_send_timeout 300s;
      }

      # ================= VLess WS + TLS =================
      location /vless {
          proxy_pass http://127.0.0.1:10001;
          proxy_http_version 1.1;
          proxy_set_header Upgrade $http_upgrade;
          proxy_set_header Connection "upgrade";
          proxy_set_header Host $host;
          proxy_set_header X-Real-IP $remote_addr;
          proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
          proxy_set_header X-Forwarded-Proto https;
          proxy_read_timeout 300s;
          proxy_send_timeout 300s;
      }

      # ================= Trojan WS + TLS =================
      location /trojan-ws {
          proxy_pass http://127.0.0.1:10003;
          proxy_http_version 1.1;
          proxy_set_header Upgrade $http_upgrade;
          proxy_set_header Connection "upgrade";
          proxy_set_header Host $host;
          proxy_set_header X-Real-IP $remote_addr;
          proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
          proxy_set_header X-Forwarded-Proto https;
          proxy_read_timeout 300s;
          proxy_send_timeout 300s;
      }

      # ================= SSH WS + TLS (path eksplisit) =================
      # ws.py listen :10015 → Dropbear:109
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

      # ================= VLess XHTTP =================
      location /xhttp {
          proxy_pass http://127.0.0.1:10009;
          proxy_http_version 1.1;
          proxy_set_header Host $host;
          proxy_set_header X-Real-IP $remote_addr;
          proxy_set_header Connection "";
          proxy_buffering off;
          proxy_request_buffering off;
          proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
          proxy_set_header X-Forwarded-Proto https;
      }

      # ================= VLess gRPC =================
      location /vless-grpc {
          grpc_pass grpc://127.0.0.1:10005;
          grpc_set_header Host $host;
          grpc_set_header X-Real-IP $remote_addr;
      }

      # ================= VMess gRPC =================
      location /vmess-grpc {
          grpc_pass grpc://127.0.0.1:10006;
          grpc_set_header Host $host;
          grpc_set_header X-Real-IP $remote_addr;
      }

      # ================= Trojan gRPC =================
      location /trojan-grpc {
          grpc_pass grpc://127.0.0.1:10007;
          grpc_set_header Host $host;
          grpc_set_header X-Real-IP $remote_addr;
      }

      # ================= Root / : SSH WS TLS fallback + Fake Web =================
      location / {
          if ($http_upgrade ~* "websocket") {
              proxy_pass http://127.0.0.1:10015;
          }
          root /var/www/html;
          index index.html;
      }
  }
EOF

cat > /etc/haproxy/haproxy.cfg <<'EOF'
# ===== HAProxy: TLS dibuka di HAProxy, lalu dipisah menurut isi koneksi =====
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
# Banner SSH -> Dropbear (SSH tanpa payload), HTTP -> Nginx WS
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
    tcp-request content accept if is_ssh
    tcp-request content accept if is_http
    use_backend dropbear_backend if is_ssh
    default_backend nginx_h1

# ---- Port 443: TLS dibuka di sini, SNI/bug host bebas ----
# ALPN h2 -> gRPC, banner SSH -> Dropbear, HTTP -> WS, selain itu -> Dropbear
frontend tls_443
    bind *:443 ssl crt /etc/haproxy/hap.pem alpn h2,http/1.1
    mode tcp
    tcp-request inspect-delay 1s
    acl is_h2   ssl_fc_alpn -i h2
    acl is_ssh  req.payload(0,7) -m bin 5353482d322e30
    acl is_http req.proto_http
    tcp-request content accept if is_h2
    tcp-request content accept if is_ssh
    tcp-request content accept if is_http
    use_backend nginx_h2         if is_h2
    use_backend dropbear_backend if is_ssh
    use_backend nginx_h1         if is_http
    default_backend dropbear_backend

# ---- Port 8443 & 2083: TLS diteruskan apa adanya ke Nginx (jalur cadangan Xray) ----
frontend https_xray
    bind *:8443
    bind *:2083
    mode tcp
    default_backend nginx_https

backend nginx_h1
    server nginx_h1 127.0.0.1:8001

backend nginx_h2
    server nginx_h2 127.0.0.1:8002 ssl verify none alpn h2

backend nginx_https
    server nginx_https 127.0.0.1:8002

backend dropbear_backend
    server dropbear 127.0.0.1:109
EOF

# ---- Sertifikat gabungan untuk HAProxy (TLS dibuka di HAProxy) ----
if [ ! -s /etc/xray/xray.crt ] || [ ! -s /etc/xray/xray.key ]; then
    echo "ERROR: /etc/xray/xray.crt atau xray.key belum ada. Buat sertifikat dulu."
    exit 1
fi
cat /etc/xray/xray.crt /etc/xray/xray.key > /etc/haproxy/hap.pem
chmod 600 /etc/haproxy/hap.pem

# Perbarui hap.pem otomatis tiap hari supaya ikut sertifikat yang diperpanjang
cat > /etc/cron.d/haproxy-cert <<'EOF'
0 3 * * * root cat /etc/xray/xray.crt /etc/xray/xray.key > /etc/haproxy/hap.pem && chmod 600 /etc/haproxy/hap.pem && systemctl reload haproxy
EOF

# Stunnel tidak dipakai lagi (HAProxy yang membuka TLS di 443)
systemctl stop stunnel4 2>/dev/null
systemctl disable stunnel4 2>/dev/null

# Cek config sebelum restart
nginx -t || { echo "ERROR: config nginx salah"; exit 1; }
haproxy -c -f /etc/haproxy/haproxy.cfg || { echo "ERROR: config haproxy salah"; exit 1; }

systemctl daemon-reload
systemctl restart xray
systemctl restart nginx
systemctl restart haproxy
