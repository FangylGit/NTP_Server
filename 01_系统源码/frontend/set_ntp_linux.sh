#!/bin/sh
# ============================================================
#  NTP Time Sync Setup for Linux (chrony preferred, fallback to ntp)
#  Sets the NTP server address(es) and the sync poll interval.
#  Supports REDUNDANCY: specify two servers separated by a comma,
#  and chrony/ntp will fail over automatically if one goes down.
#  Run as root:  sudo sh set_ntp_linux.sh
# ============================================================

# ---- EDIT THESE VALUES ----
NTP_SERVER="192.168.1.10,192.168.1.11"   # comma-separated; two = redundant
MINPOLL=4      # minimum poll interval: 2^4 = 16 seconds
MAXPOLL=8      # maximum poll interval: 2^8 = 256 seconds
# ----------------------------
#  NTP_SERVER : NTP server(s), comma-separated (two = redundant)
#  MINPOLL/MAXPOLL : sync interval range (power of two seconds)

if [ "$(id -u)" -ne 0 ]; then
    echo "[ERROR] Please run as root (use sudo)."
    exit 1
fi

# --- detect the time service: chrony first, then ntp ---
SERVICE=""
CONF=""
if command -v chronyc >/dev/null 2>&1; then
    SERVICE="chronyd"
    CONF="/etc/chrony.conf"
    [ -f /etc/chrony/chrony.conf ] && CONF="/etc/chrony/chrony.conf"
elif command -v ntpd >/dev/null 2>&1; then
    SERVICE="ntpd"
    CONF="/etc/ntp.conf"
fi

if [ -z "$SERVICE" ] || [ ! -f "$CONF" ]; then
    echo "[ERROR] Neither chrony nor ntp is installed, or config not found."
    exit 1
fi

echo "Configuring $SERVICE : $NTP_SERVER (minpoll=$MINPOLL maxpoll=$MAXPOLL)"

# --- back up the original config ---
cp -a "$CONF" "${CONF}.bak.$(date +%Y%m%d%H%M%S)"

# --- comment out any existing server/pool lines (avoid mixing with public sources) ---
if grep -qE '^[[:space:]]*(server|pool)[[:space:]]' "$CONF"; then
    sed -i -E 's/^([[:space:]]*(server|pool)[[:space:]])/#\1/' "$CONF"
fi

# --- append our server line(s); multiple servers = automatic failover ---
for srv in $(echo "$NTP_SERVER" | tr ',' ' '); do
    echo "server ${srv} iburst minpoll ${MINPOLL} maxpoll ${MAXPOLL}" >> "$CONF"
done

# --- restart the service ---
systemctl restart "$SERVICE" 2>/dev/null || service "$SERVICE" restart 2>/dev/null

echo "Done. Verifying status ..."
case "$SERVICE" in
    chronyd) chronyc sources -v 2>/dev/null || chronyc tracking 2>/dev/null ;;
    ntpd)    ntpq -p 2>/dev/null ;;
esac
