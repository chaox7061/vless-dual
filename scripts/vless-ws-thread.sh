#!/bin/sh
# vless-ws-thread one-click install: sh vless-ws-thread.sh <domain> <port>
# uninstall: sh vless-ws-thread.sh uninstall
set -e
BASE_URL=https://raw.githubusercontent.com/chaox7061/vless-ws-thread/optimized/bin
BIN=/usr/local/bin/vless-ws-thread
CONF=/etc/vless-ws-thread.conf
INFO=/root/vless_ws_thread_node.txt

if [ "$1" = uninstall ]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now vless-ws-thread 2>/dev/null || true
    rm -f /etc/systemd/system/vless-ws-thread.service
    systemctl daemon-reload 2>/dev/null || true
  fi
  if command -v rc-service >/dev/null 2>&1; then
    rc-service vless-ws-thread stop 2>/dev/null || true
    rc-update del vless-ws-thread 2>/dev/null || true
    rm -f /etc/init.d/vless-ws-thread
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

curl -fsSL "$BASE_URL/vless-ws-thread-$ARCH" -o "$BIN.tmp"
chmod +x "$BIN.tmp"
mv "$BIN.tmp" "$BIN"

# uuid/path in 600 conf, service reads it; keep out of ps via wrapper
printf 'PORT=%s\nUUID=%s\nWSPATH=%s\n' "$PORT" "$UUID" "$WSPATH" > "$CONF"
chmod 600 "$CONF"

cat > /usr/local/bin/vless-ws-thread-run <<'EOF'
#!/bin/sh
. /etc/vless-ws-thread.conf
exec /usr/local/bin/vless-ws-thread -l 0.0.0.0:$PORT -u $UUID -w $WSPATH -m both
EOF
chmod +x /usr/local/bin/vless-ws-thread-run

if command -v systemctl >/dev/null 2>&1; then
  cat > /etc/systemd/system/vless-ws-thread.service <<EOF
[Unit]
Description=vless-ws-thread
After=network.target
[Service]
ExecStart=/usr/local/bin/vless-ws-thread-run
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now vless-ws-thread
elif command -v rc-service >/dev/null 2>&1; then
  cat > /etc/init.d/vless-ws-thread <<'EOF'
#!/sbin/openrc-run
command=/usr/local/bin/vless-ws-thread-run
command_background=true
pidfile=/run/vless-ws-thread.pid
depend() { need net; }
EOF
  chmod +x /etc/init.d/vless-ws-thread
  rc-update add vless-ws-thread default
  rc-service vless-ws-thread restart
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
