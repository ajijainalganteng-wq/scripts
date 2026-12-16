#!/bin/bash

clear

cat > /etc/nginx/conf.d/xray.conf <<'EOF'
# ============================================================
  # Nginx internal — dipanggil oleh HAProxy
  # Port 8001 : HTTP  (dari HAProxy port 80/8080/8880/2082)
  # Port 8002 : HTTPS (dari HAProxy port 443/8443/2083)
  #
  # ALUR SSH WebSocket:
  #   Port 80/443 → HAProxy → Nginx 8001/8002 → ws.py:10015 → Dropbear:109
  #   SSH TIDAK masuk Xray (config.json) — hanya lewat Nginx → ws.py
  # ============================================================

  server {
      listen 127.0.0.1:8001 proxy_protocol;
      real_ip_header proxy_protocol;
      set_real_ip_from 127.0.0.1;
      server_name _;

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

      # ================= VLess XHTTP (HTTP/1.1) =================
      location /xhttp {
          proxy_pass http://127.0.0.1:10009;
          proxy_http_version 1.1;
          proxy_set_header Host $host;
          proxy_set_header X-Real-IP $remote_addr;
          proxy_set_header Connection "";
          proxy_buffering off;
          proxy_request_buffering off;
          proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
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
      listen 127.0.0.1:8002 ssl http2 proxy_protocol;
      real_ip_header proxy_protocol;
      set_real_ip_from 127.0.0.1;
      server_name _;

      ssl_certificate     /etc/xray/xray.crt;
      ssl_certificate_key /etc/xray/xray.key;
      ssl_protocols       TLSv1.2 TLSv1.3;
      ssl_ciphers         HIGH:!aNULL:!MD5;
      ssl_session_cache   shared:SSL:10m;
      ssl_session_timeout 10m;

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

  # Port 8003 : h2c (HTTP/2 tanpa TLS) dari HAProxy untuk ALPN h2 (gRPC, XHTTP)
  server {
      listen 127.0.0.1:8003 http2 proxy_protocol;
      real_ip_header proxy_protocol;
      set_real_ip_from 127.0.0.1;
      server_name _;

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

      location /vless-grpc {
          grpc_pass grpc://127.0.0.1:10005;
          grpc_set_header Host $host;
          grpc_set_header X-Real-IP $remote_addr;
      }

      location /vmess-grpc {
          grpc_pass grpc://127.0.0.1:10006;
          grpc_set_header Host $host;
          grpc_set_header X-Real-IP $remote_addr;
      }

      location /trojan-grpc {
          grpc_pass grpc://127.0.0.1:10007;
          grpc_set_header Host $host;
          grpc_set_header X-Real-IP $remote_addr;
      }

      location / {
          root /var/www/html;
          index index.html;
      }
  }
EOF

[ -f /etc/haproxy/hap.pem ] || cat /etc/xray/xray.crt /etc/xray/xray.key > /etc/haproxy/hap.pem
chmod 600 /etc/haproxy/hap.pem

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
    timeout client 300s
    timeout server 300s

# ---- Port non-TLS: 80, 8080, 8880, 2082 ----
# Banner SSH -> Dropbear (SSH tanpa payload), selain itu -> Nginx WS
frontend http_ws
    bind *:80
    bind *:8080
    bind *:8880
    bind *:2082
    mode tcp
    tcp-request inspect-delay 500ms
    tcp-request content accept if { req.ssl_hello_type 1 }
    acl is_ssh req.payload(0,7) -m bin 5353482d322e30
    use_backend dropbear_backend if is_ssh
    default_backend nginx_h1

# ---- Port 443: TLS dibuka di sini, SNI/bug host bebas ----
# Banner SSH -> OpenSSH, ALPN h2 -> Nginx h2c (gRPC/XHTTP), selain itu -> Nginx WS
frontend tls_443
    bind *:443 ssl crt /etc/haproxy/hap.pem alpn h2,http/1.1
    mode tcp
    tcp-request inspect-delay 500ms
    tcp-request content accept if { req.ssl_hello_type 1 }
    acl is_ssh req.payload(0,7) -m bin 5353482d322e30
    acl is_h2 ssl_fc_alpn -i h2
    use_backend openssh_backend if is_ssh
    use_backend nginx_h2 if is_h2
    default_backend nginx_h1

# ---- Port 8443 & 2083: TLS diteruskan apa adanya ke Nginx (jalur cadangan Xray) ----
frontend https_xray
    bind *:8443
    bind *:2083
    mode tcp
    default_backend nginx_https

backend nginx_h1
    mode tcp
    server nginx_h1 127.0.0.1:8001 send-proxy

backend nginx_h2
    mode tcp
    server nginx_h2 127.0.0.1:8003 send-proxy

backend nginx_https
    mode tcp
    server nginx_https 127.0.0.1:8002 send-proxy

backend openssh_backend
    mode tcp
    server openssh 127.0.0.1:22

backend dropbear_backend
    mode tcp
    server dropbear 127.0.0.1:109
EOF

nginx -t >/dev/null 2>&1 || echo "PERINGATAN: nginx -t gagal, cek /etc/nginx/conf.d/xray.conf"
haproxy -c -f /etc/haproxy/haproxy.cfg >/dev/null 2>&1 || echo "PERINGATAN: haproxy -c gagal, cek /etc/haproxy/haproxy.cfg"

systemctl daemon-reload
systemctl restart xray
systemctl restart nginx
systemctl restart haproxy
