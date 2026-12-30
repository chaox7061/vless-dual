#!/bin/sh
# vless-dual one-click install: sh vless-dual.sh <domain> <port>
# uninstall: sh vless-dual.sh uninstall
set -e
BASE_URL=https://raw.githubusercontent.com/chaox7061/vless-dual/main/bin
BIN=/usr/local/bin/vless-dual
CONF=/etc/vless-dual.conf
INFO=/root/vless_ws_thread_node.txt

if [ "$1" = uninstall ]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now vless-dual 2>/dev/null || true
    rm -f /etc/systemd/system/vless-dual.service
    systemctl daemon-reload 2>/dev/null || true
  fi
  if command -v rc-service >/dev/null 2>&1; then
    rc-service vless-dual stop 2>/dev/null || true
    rc-update del vless-dual 2>/dev/null || true
    rm -f /etc/init.d/vless-dual
  fi
  rm -f "$BIN" "$CONF" "$INFO"
  echo "uninstalled"
  exit 0
fi

DOMAIN=$1; PORT=$2
[ -n "$DOMAIN" ] && [ -n "$PORT" ] || { echo "usage: sh $0 <domain> <port> | uninstall"; exit 1; }

case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "unsupported arch: $(uname -m)"; exit 1 ;;
esac

UUID=$(cat /proc/sys/kernel/random/uuid)
WSPATH=/$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')

curl -fsSL "$BASE_URL/vless-dual-$ARCH" -o "$BIN.tmp"
chmod +x "$BIN.tmp"
mv "$BIN.tmp" "$BIN"

# uuid/path in 600 conf, service reads it; keep out of ps via wrapper
printf 'PORT=%s\nUUID=%s\nWSPATH=%s\n' "$PORT" "$UUID" "$WSPATH" > "$CONF"
chmod 600 "$CONF"

cat > /usr/local/bin/vless-dual-run <<'EOF'
#!/bin/sh
. /etc/vless-dual.conf
exec /usr/local/bin/vless-dual -l 0.0.0.0:$PORT -u $UUID -w $WSPATH -m both
EOF
chmod +x /usr/local/bin/vless-dual-run

if command -v systemctl >/dev/null 2>&1; then
  cat > /etc/systemd/system/vless-dual.service <<EOF
[Unit]
Description=vless-dual
After=network.target
[Service]
ExecStart=/usr/local/bin/vless-dual-run
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now vless-dual
elif command -v rc-service >/dev/null 2>&1; then
  cat > /etc/init.d/vless-dual <<'EOF'
#!/sbin/openrc-run
command=/usr/local/bin/vless-dual-run
command_background=true
pidfile=/run/vless-dual.pid
depend() { need net; }
EOF
  chmod +x /etc/init.d/vless-dual
  rc-update add vless-dual default
  rc-service vless-dual restart
else
  echo "no systemd/openrc found"; exit 1
fi

sleep 1
CODE=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 \
  -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
  -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
  "http://127.0.0.1:$PORT$WSPATH" || echo 000)
echo "local ws handshake: $CODE"

LINK="vless://$UUID@$DOMAIN:443?encryption=none&security=tls&sni=$DOMAIN&fp=chrome&alpn=h2&type=xhttp&mode=packet-up&host=$DOMAIN&path=$(printf %s "$WSPATH" | sed 's|/|%2F|')#CF-XHTTP-thread"
printf 'domain: %s\nport: %s\nuuid: %s\npath: %s\nlink: %s\n' "$DOMAIN" "$PORT" "$UUID" "$WSPATH" "$LINK" > "$INFO"
echo "$LINK"
echo "saved: $INFO"
