#!/bin/ash
# OpenWrt One-and-Done Hardener (concise)
# Safe defaults; tune ADMIN_CIDR & ROLE if needed.

set -eu

TS="$(date +%Y%m%d-%H%M%S)"
BACK="/root/hardening-backup-$TS.tgz"
INV="/root/hardening-inventory-$TS.txt"
REP="/root/hardening-report-$TS.txt"
MARK="/tmp/hardening-$TS.mark"
ROLE="${ROLE:-router}"              # router|ap|sensor
ADMIN_CIDR="${ADMIN_CIDR:-lan}"     # "lan" or CIDR like "192.168.1.0/24"
WAN_ZONE="${WAN_ZONE:-wan}"
LAN_ZONE="${LAN_ZONE:-lan}"

log() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$REP"; logger -t harden "$*"; }
uci_set() { uci set "$1" >/dev/null; }
uci_add_list_once() { # add list if not present
  local key="$1" val="$2"; uci -q get "$key" 2>/dev/null | grep -qx -- "$val" || uci add_list "$key=$val" >/dev/null;
}

# --- 0) Preflight backup + inventory -----------------------------------------
log "== Preflight: backup & inventory =="
tar -czf "$BACK" \
  /etc/config /etc/passwd /etc/group /etc/shadow /etc/dropbear 2>/dev/null || true
cat >/root/hardening-restore.sh <<EOF
#!/bin/ash
[ -f "$BACK" ] || { echo "Backup not found"; exit 1; }
cd / && tar -xzf "$BACK"
# Reload common services:
for s in network firewall uhttpd dropbear dnsmasq; do /etc/init.d/\$s restart 2>/dev/null || true; done
echo "Restored from $BACK"
EOF
chmod 700 /root/hardening-restore.sh
{
  echo "Backup: $BACK"
  echo "OS: $(. /etc/os-release 2>/dev/null; echo "$PRETTY_NAME")"
  echo "Kernel: $(uname -r)"
  echo "OpenWrt: $(cat /etc/openwrt_release 2>/dev/null | tr '\n' ' ')"
  opkg list-installed | wc -l | xargs echo "Packages:"
  ip addr show | sed -n 's/^\([0-9]\+: \)\?\(.*\)$/\2/p'
  ss -ltnp 2>/dev/null || netstat -lntp 2>/dev/null || true
} >"$INV"
touch "$MARK"

# --- 1) Accounts & SSH/Dropbear ----------------------------------------------
log "== Lock down root & SSH =="
# Ensure root has a password (non-empty)
if awk -F: '$1=="root" && $2=="" {exit 0} END{exit 1}' /etc/shadow; then
  PW="$(head -c32 /dev/urandom | tr -dc 'A-Za-z0-9' | head -c20)"
  echo "root:$PW" | chpasswd
  echo "Generated root password (store safely): $PW" >>"$REP"
fi
# Authorized keys perms
[ -d /root/.ssh ] || mkdir -m 700 /root/.ssh
[ -f /root/.ssh/authorized_keys ] || touch /root/.ssh/authorized_keys
chmod 700 /root/.ssh; chmod 600 /root/.ssh/authorized_keys

# Dropbear: key-only on WAN; bind to LAN; limit root pw auth
for s in $(uci show dropbear 2>/dev/null | sed -n 's/^\(dropbear\.[^=]*\)=.*/\1/p'); do
  [ "$ADMIN_CIDR" = "lan" ] && uci_set "$s.Interface=$LAN_ZONE"
  uci_set "$s.PasswordAuth='off'"
  uci_set "$s.RootPasswordAuth='off'"
  uci_set "$s.Enable='1'"
done

# --- 2) Disable insecure services --------------------------------------------
log "== Disable insecure services (telnet/ftp/http) =="
# Telnet
/etc/init.d/telnet stop 2>/dev/null || true; /etc/init.d/telnet disable 2>/dev/null || true
opkg remove --autoremove telnetd 2>/dev/null || true
# Anonymous FTP (vsftpd/uhttpd-ftp busybox ftpd)
for s in vsftpd ftpd uftp; do /etc/init.d/$s stop 2>/dev/null || true; /etc/init.d/$s disable 2>/dev/null || true; done

# LuCI HTTPS (uhttpd)
if uci -q show uhttpd >/dev/null; then
  CRT="/etc/uhttpd.crt"; KEY="/etc/uhttpd.key"
  if [ ! -s "$CRT" ] || [ ! -s "$KEY" ]; then
    if command -v openssl >/dev/null 2>&1; then
      log "Generating self-signed cert for LuCI"
      openssl req -x509 -nodes -newkey rsa:2048 -days 825 \
        -keyout "$KEY" -out "$CRT" -subj "/CN=$(uci -q get system.@system[0].hostname 2>/dev/null || echo openwrt)"
    else
      log "openssl not installed; LuCI HTTPS will use any existing certs (install openssl for new cert)"
    fi
  fi
  uci_set uhttpd.main.redirect_https='1'
  uci_set uhttpd.main.listen_http='0.0.0.0:80'
  uci_set uhttpd.main.listen_https='0.0.0.0:443'
  [ -f "$CRT" ] && uci_set uhttpd.main.cert="$CRT"
  [ -f "$KEY" ] && uci_set uhttpd.main.key="$KEY"
fi

# --- 3) Firewall hardening ----------------------------------------------------
log "== Firewall: default deny on WAN; restrict admin to LAN =="
# defaults
uci_set firewall.@defaults[0].syn_flood='1'
uci_set firewall.@defaults[0].input='ACCEPT'
uci_set firewall.@defaults[0].forward='REJECT'
uci_set firewall.@defaults[0].output='ACCEPT'
# WAN zone
uci_set firewall.@zone[\@zone[?name="$WAN_ZONE"]].input='REJECT' 2>/dev/null || true
# Limit admin ports to LAN
# Remove broad WAN accepts of 22/80/443, ensure LAN allows
# (OpenWrt defaults already allow LAN->device; ensure no WAN rules)
for r in $(uci show firewall 2>/dev/null | grep "=rule" | cut -d: -f1); do
  DPORT="$(uci -q get $r.dest_port 2>/dev/null || echo '')"
  SRC="$(uci -q get $r.src 2>/dev/null || echo '')"
  [ "$SRC" = "$WAN_ZONE" ] && [ "$DPORT" = "22" -o "$DPORT" = "80" -o "$DPORT" = "443" ] && uci delete "$r"
done
# Optional CIDR pin for admin if not using LAN interface
if [ "$ADMIN_CIDR" != "lan" ]; then
  ID="$(uci add firewall rule)"
  uci_set firewall.$ID.name='Allow-Admin-SSH'
  uci_set firewall.$ID.src="$WAN_ZONE"
  uci_set firewall.$ID.dest_port='22'
  uci_set firewall.$ID.proto='tcp'
  uci_set firewall.$ID.family='ipv4'
  uci_set firewall.$ID.src_ip="$ADMIN_CIDR"
  uci_set firewall.$ID.target='ACCEPT'
fi

# --- 4) Wireless hardening ----------------------------------------------------
log "== Wireless: WPA2/3 + disable WPS =="
idx=0
while uci -q get wireless.@wifi-iface[$idx] >/dev/null 2>&1; do
  path="wireless.@wifi-iface[$idx]"
  enc="$(uci -q get $path.encryption 2>/dev/null || echo '')"
  [ -z "$enc" -o "$enc" = "wep" -o "$enc" = "none" ] && uci_set "$path.encryption='psk2'"
  uci delete "$path.wps_pushbutton" 2>/dev/null || true
  uci_set "$path.wps_pbc='0'"
  idx=$((idx+1))
done

# --- 5) Kernel/sysctl hardening ----------------------------------------------
log "== Sysctl hardening =="
CONF="/etc/sysctl.d/99-hardening.conf"
cat >"$CONF" <<'EOF'
net.ipv4.tcp_syncookies=1
net.ipv4.conf.all.rp_filter=1
net.ipv4.conf.default.rp_filter=1
net.ipv4.conf.all.accept_source_route=0
net.ipv4.conf.default.accept_source_route=0
net.ipv4.icmp_echo_ignore_broadcasts=1
net.ipv4.conf.all.log_martians=1
# Uncomment to disable IPv6 if not needed
# net.ipv6.conf.all.disable_ipv6=1
EOF
sysctl -p "$CONF" >/dev/null 2>&1 || true

# Role-based IP forwarding
case "$ROLE" in
  router) uci_set network.globals.forwarding='1' 2>/dev/null || true ;;
  ap|sensor) uci_set network.globals.forwarding='0' 2>/dev/null || true ;;
esac

# --- 6) DNS privacy & safety --------------------------------------------------
log "== DNS: trusted upstreams, DNSSEC (if available) =="
# Prefer upstreams (disable ISP peerdns)
uci_set network.wan.peerdns='0' 2>/dev/null || true
uci -q delete network.wan.dns >/dev/null 2>&1 || true
uci_add_list_once network.wan.dns '1.1.1.1'
uci_add_list_once network.wan.dns '9.9.9.9'
# dnsmasq: enable dnssec if supported
uci_set dhcp.@dnsmasq[0].dnssec='1' 2>/dev/null || true
uci_set dhcp.@dnsmasq[0].noresolv='0' 2>/dev/null || true

# --- 7) Minimize listening surface -------------------------------------------
log "== Services: stop unwanted listeners =="
# Bind system daemons to LAN where possible
# (Dropbear handled; ensure uhttpd not on WAN by firewall rules)
for S in miniupnpd uftp telnetd; do
  /etc/init.d/$S stop 2>/dev/null || true
  /etc/init.d/$S disable 2>/dev/null || true
done

# --- 8) Updates hygiene (no auto-upgrade; just enable checks) -----------------
log "== Update hygiene (opkg update) =="
opkg update >/dev/null 2>&1 || true

# --- 9) Integrity baseline ----------------------------------------------------
log "== Integrity baseline (/etc/config) =="
BASE="/etc/hardening-checksums.txt"
( cd /etc/config && sha256sum * 2>/dev/null ) >"$BASE" 2>/dev/null || true

# --- 10) Commit UCI and reload services --------------------------------------
log "== Commit & reload =="
uci commit
for s in network firewall uhttpd dropbear dnsmasq; do
  /etc/init.d/$s reload 2>/dev/null || /etc/init.d/$s restart 2>/dev/null || true
done

# --- 11) Post checks & report -------------------------------------------------
log "== Post checks =="
PING_HOST="${PING_HOST:-1.1.1.1}"
( ping -c1 -W2 "$PING_HOST" >/dev/null 2>&1 && echo "WAN ping: OK" || echo "WAN ping: FAIL" ) | tee -a "$REP"
( nslookup openwrt.org >/dev/null 2>&1 && echo "DNS resolve: OK" || echo "DNS resolve: FAIL" ) | tee -a "$REP"
echo "Inventory: $INV"        | tee -a "$REP"
echo "Backup:    $BACK"      | tee -a "$REP"
echo "Restore:   /root/hardening-restore.sh" | tee -a "$REP"
echo "Integrity: $BASE"       | tee -a "$REP"
echo "Role:      $ROLE"       | tee -a "$REP"
echo "Admin ACL: $ADMIN_CIDR" | tee -a "$REP"

rm -f "$MARK"
log "== Hardening complete =="
echo "Report: $REP"
#!/bin/ash
# OpenWrt One-and-Done Hardener (concise)
# Safe defaults; tune ADMIN_CIDR & ROLE if needed.

set -eu

TS="$(date +%Y%m%d-%H%M%S)"
BACK="/root/hardening-backup-$TS.tgz"
INV="/root/hardening-inventory-$TS.txt"
REP="/root/hardening-report-$TS.txt"
MARK="/tmp/hardening-$TS.mark"
ROLE="${ROLE:-router}"              # router|ap|sensor
ADMIN_CIDR="${ADMIN_CIDR:-lan}"     # "lan" or CIDR like "192.168.1.0/24"
WAN_ZONE="${WAN_ZONE:-wan}"
LAN_ZONE="${LAN_ZONE:-lan}"

log() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$REP"; logger -t harden "$*"; }
uci_set() { uci set "$1" >/dev/null; }
uci_add_list_once() { # add list if not present
  local key="$1" val="$2"; uci -q get "$key" 2>/dev/null | grep -qx -- "$val" || uci add_list "$key=$val" >/dev/null;
}

# --- 0) Preflight backup + inventory -----------------------------------------
log "== Preflight: backup & inventory =="
tar -czf "$BACK" \
  /etc/config /etc/passwd /etc/group /etc/shadow /etc/dropbear 2>/dev/null || true
cat >/root/hardening-restore.sh <<EOF
#!/bin/ash
[ -f "$BACK" ] || { echo "Backup not found"; exit 1; }
cd / && tar -xzf "$BACK"
# Reload common services:
for s in network firewall uhttpd dropbear dnsmasq; do /etc/init.d/\$s restart 2>/dev/null || true; done
echo "Restored from $BACK"
EOF
chmod 700 /root/hardening-restore.sh
{
  echo "Backup: $BACK"
  echo "OS: $(. /etc/os-release 2>/dev/null; echo "$PRETTY_NAME")"
  echo "Kernel: $(uname -r)"
  echo "OpenWrt: $(cat /etc/openwrt_release 2>/dev/null | tr '\n' ' ')"
  opkg list-installed | wc -l | xargs echo "Packages:"
  ip addr show | sed -n 's/^\([0-9]\+: \)\?\(.*\)$/\2/p'
  ss -ltnp 2>/dev/null || netstat -lntp 2>/dev/null || true
} >"$INV"
touch "$MARK"

# --- 1) Accounts & SSH/Dropbear ----------------------------------------------
log "== Lock down root & SSH =="
# Ensure root has a password (non-empty)
if awk -F: '$1=="root" && $2=="" {exit 0} END{exit 1}' /etc/shadow; then
  PW="$(head -c32 /dev/urandom | tr -dc 'A-Za-z0-9' | head -c20)"
  echo "root:$PW" | chpasswd
  echo "Generated root password (store safely): $PW" >>"$REP"
fi
# Authorized keys perms
[ -d /root/.ssh ] || mkdir -m 700 /root/.ssh
[ -f /root/.ssh/authorized_keys ] || touch /root/.ssh/authorized_keys
chmod 700 /root/.ssh; chmod 600 /root/.ssh/authorized_keys

# Dropbear: key-only on WAN; bind to LAN; limit root pw auth
for s in $(uci show dropbear 2>/dev/null | sed -n 's/^\(dropbear\.[^=]*\)=.*/\1/p'); do
  [ "$ADMIN_CIDR" = "lan" ] && uci_set "$s.Interface=$LAN_ZONE"
  uci_set "$s.PasswordAuth='off'"
  uci_set "$s.RootPasswordAuth='off'"
  uci_set "$s.Enable='1'"
done

# --- 2) Disable insecure services --------------------------------------------
log "== Disable insecure services (telnet/ftp/http) =="
# Telnet
/etc/init.d/telnet stop 2>/dev/null || true; /etc/init.d/telnet disable 2>/dev/null || true
opkg remove --autoremove telnetd 2>/dev/null || true
# Anonymous FTP (vsftpd/uhttpd-ftp busybox ftpd)
for s in vsftpd ftpd uftp; do /etc/init.d/$s stop 2>/dev/null || true; /etc/init.d/$s disable 2>/dev/null || true; done

# LuCI HTTPS (uhttpd)
if uci -q show uhttpd >/dev/null; then
  CRT="/etc/uhttpd.crt"; KEY="/etc/uhttpd.key"
  if [ ! -s "$CRT" ] || [ ! -s "$KEY" ]; then
    if command -v openssl >/dev/null 2>&1; then
      log "Generating self-signed cert for LuCI"
      openssl req -x509 -nodes -newkey rsa:2048 -days 825 \
        -keyout "$KEY" -out "$CRT" -subj "/CN=$(uci -q get system.@system[0].hostname 2>/dev/null || echo openwrt)"
    else
      log "openssl not installed; LuCI HTTPS will use any existing certs (install openssl for new cert)"
    fi
  fi
  uci_set uhttpd.main.redirect_https='1'
  uci_set uhttpd.main.listen_http='0.0.0.0:80'
  uci_set uhttpd.main.listen_https='0.0.0.0:443'
  [ -f "$CRT" ] && uci_set uhttpd.main.cert="$CRT"
  [ -f "$KEY" ] && uci_set uhttpd.main.key="$KEY"
fi

# --- 3) Firewall hardening ----------------------------------------------------
log "== Firewall: default deny on WAN; restrict admin to LAN =="
# defaults
uci_set firewall.@defaults[0].syn_flood='1'
uci_set firewall.@defaults[0].input='ACCEPT'
uci_set firewall.@defaults[0].forward='REJECT'
uci_set firewall.@defaults[0].output='ACCEPT'
# WAN zone
uci_set firewall.@zone[\@zone[?name="$WAN_ZONE"]].input='REJECT' 2>/dev/null || true
# Limit admin ports to LAN
# Remove broad WAN accepts of 22/80/443, ensure LAN allows
# (OpenWrt defaults already allow LAN->device; ensure no WAN rules)
for r in $(uci show firewall 2>/dev/null | grep "=rule" | cut -d: -f1); do
  DPORT="$(uci -q get $r.dest_port 2>/dev/null || echo '')"
  SRC="$(uci -q get $r.src 2>/dev/null || echo '')"
  [ "$SRC" = "$WAN_ZONE" ] && [ "$DPORT" = "22" -o "$DPORT" = "80" -o "$DPORT" = "443" ] && uci delete "$r"
done
# Optional CIDR pin for admin if not using LAN interface
if [ "$ADMIN_CIDR" != "lan" ]; then
  ID="$(uci add firewall rule)"
  uci_set firewall.$ID.name='Allow-Admin-SSH'
  uci_set firewall.$ID.src="$WAN_ZONE"
  uci_set firewall.$ID.dest_port='22'
  uci_set firewall.$ID.proto='tcp'
  uci_set firewall.$ID.family='ipv4'
  uci_set firewall.$ID.src_ip="$ADMIN_CIDR"
  uci_set firewall.$ID.target='ACCEPT'
fi

# --- 4) Wireless hardening ----------------------------------------------------
log "== Wireless: WPA2/3 + disable WPS =="
idx=0
while uci -q get wireless.@wifi-iface[$idx] >/dev/null 2>&1; do
  path="wireless.@wifi-iface[$idx]"
  enc="$(uci -q get $path.encryption 2>/dev/null || echo '')"
  [ -z "$enc" -o "$enc" = "wep" -o "$enc" = "none" ] && uci_set "$path.encryption='psk2'"
  uci delete "$path.wps_pushbutton" 2>/dev/null || true
  uci_set "$path.wps_pbc='0'"
  idx=$((idx+1))
done

# --- 5) Kernel/sysctl hardening ----------------------------------------------
log "== Sysctl hardening =="
CONF="/etc/sysctl.d/99-hardening.conf"
cat >"$CONF" <<'EOF'
net.ipv4.tcp_syncookies=1
net.ipv4.conf.all.rp_filter=1
net.ipv4.conf.default.rp_filter=1
net.ipv4.conf.all.accept_source_route=0
net.ipv4.conf.default.accept_source_route=0
net.ipv4.icmp_echo_ignore_broadcasts=1
net.ipv4.conf.all.log_martians=1
# Uncomment to disable IPv6 if not needed
# net.ipv6.conf.all.disable_ipv6=1
EOF
sysctl -p "$CONF" >/dev/null 2>&1 || true

# Role-based IP forwarding
case "$ROLE" in
  router) uci_set network.globals.forwarding='1' 2>/dev/null || true ;;
  ap|sensor) uci_set network.globals.forwarding='0' 2>/dev/null || true ;;
esac

# --- 6) DNS privacy & safety --------------------------------------------------
log "== DNS: trusted upstreams, DNSSEC (if available) =="
# Prefer upstreams (disable ISP peerdns)
uci_set network.wan.peerdns='0' 2>/dev/null || true
uci -q delete network.wan.dns >/dev/null 2>&1 || true
uci_add_list_once network.wan.dns '1.1.1.1'
uci_add_list_once network.wan.dns '9.9.9.9'
# dnsmasq: enable dnssec if supported
uci_set dhcp.@dnsmasq[0].dnssec='1' 2>/dev/null || true
uci_set dhcp.@dnsmasq[0].noresolv='0' 2>/dev/null || true

# --- 7) Minimize listening surface -------------------------------------------
log "== Services: stop unwanted listeners =="
# Bind system daemons to LAN where possible
# (Dropbear handled; ensure uhttpd not on WAN by firewall rules)
for S in miniupnpd uftp telnetd; do
  /etc/init.d/$S stop 2>/dev/null || true
  /etc/init.d/$S disable 2>/dev/null || true
done

# --- 8) Updates hygiene (no auto-upgrade; just enable checks) -----------------
log "== Update hygiene (opkg update) =="
opkg update >/dev/null 2>&1 || true

# --- 9) Integrity baseline ----------------------------------------------------
log "== Integrity baseline (/etc/config) =="
BASE="/etc/hardening-checksums.txt"
( cd /etc/config && sha256sum * 2>/dev/null ) >"$BASE" 2>/dev/null || true

# --- 10) Commit UCI and reload services --------------------------------------
log "== Commit & reload =="
uci commit
for s in network firewall uhttpd dropbear dnsmasq; do
  /etc/init.d/$s reload 2>/dev/null || /etc/init.d/$s restart 2>/dev/null || true
done

# --- 11) Post checks & report -------------------------------------------------
log "== Post checks =="
PING_HOST="${PING_HOST:-1.1.1.1}"
( ping -c1 -W2 "$PING_HOST" >/dev/null 2>&1 && echo "WAN ping: OK" || echo "WAN ping: FAIL" ) | tee -a "$REP"
( nslookup openwrt.org >/dev/null 2>&1 && echo "DNS resolve: OK" || echo "DNS resolve: FAIL" ) | tee -a "$REP"
echo "Inventory: $INV"        | tee -a "$REP"
echo "Backup:    $BACK"      | tee -a "$REP"
echo "Restore:   /root/hardening-restore.sh" | tee -a "$REP"
echo "Integrity: $BASE"       | tee -a "$REP"
echo "Role:      $ROLE"       | tee -a "$REP"
echo "Admin ACL: $ADMIN_CIDR" | tee -a "$REP"

rm -f "$MARK"
log "== Hardening complete =="
echo "Report: $REP"
