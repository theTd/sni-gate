#!/bin/sh
# refresh-proxy-stack.sh — Phase 4 daily proxy/DNS maintenance (Mihomo TPROXY + sni-gate).
set -u

LOCKFILE=/var/lock/refresh-proxy-stack.lock
LOGDIR=/root/logs
LOGFILE=$LOGDIR/refresh-proxy-stack.log
MAXLINES=2000
mkdir -p "$LOGDIR" /var/lock

log() { logger -t refresh-stack "$1"; echo "$(date "+%F %T") $1" >> "$LOGFILE"; }

exec 7>"$LOCKFILE" || exit 1
if ! flock -x -n 7; then
	log "refresh already running, skipping overlapping invocation"
	exit 0
fi

if [ -f "$LOGFILE" ] && [ "$(wc -l < "$LOGFILE" 2>/dev/null)" -gt "$MAXLINES" ] 2>/dev/null; then
	tail -n "$MAXLINES" "$LOGFILE" > "$LOGFILE.tmp" && mv -f "$LOGFILE.tmp" "$LOGFILE"
fi

rc=0
log "=== refresh start (Phase 4) ==="

if http_proxy=http://127.0.0.1:7898 https_proxy=http://127.0.0.1:7898 bash /root/scripts/dnsupdate.bash >/tmp/refresh-dnsupdate.log 2>&1; then
	log "dnsupdate: OK"
	_dm_conf=$(ls /var/etc/dnsmasq.conf.* 2>/dev/null | head -n 1 || true)
	[ -n "$_dm_conf" ] || _dm_conf=/var/etc/dnsmasq.conf.cfg01411c
	if /usr/sbin/dnsmasq --test -C "$_dm_conf" >/tmp/refresh-dnsmasq-test.log 2>&1; then
		if /etc/init.d/dnsmasq restart; then
			log "dnsmasq restart: OK"
		else
			log "dnsmasq restart: FAILED rc=$?"; rc=1
		fi
	else
		log "dnsmasq restart: SKIPPED (pre-restart --test failed; see /tmp/refresh-dnsmasq-test.log)"; rc=1
	fi
else
	log "dnsupdate: FAILED rc=$? (skipping dnsmasq restart; see /tmp/refresh-dnsupdate.log)"; rc=1
fi

if http_proxy=http://127.0.0.1:7898 https_proxy=http://127.0.0.1:7898 bash /root/cnroutes/update.sh >/tmp/refresh-cnroutes.log 2>&1; then
	log "cnroutes: OK"
	_cn_tmp="/root/.config/mihomo/rules/.chnroute.txt.tmp.$$"
	if grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$' /etc/chinadns_chnroute.txt > "$_cn_tmp" 2>/dev/null && [ -s "$_cn_tmp" ]; then
		mv -f "$_cn_tmp" /root/.config/mihomo/rules/chnroute.txt
		_sec=$(tr -d '\r\n' < /etc/sni-gate/mihomo.secret 2>/dev/null || true)
		if curl -fsS --connect-timeout 5 --max-time 15 -X PUT -H "Authorization: Bearer $_sec" http://127.0.0.1:9092/providers/rules/chnroute >/dev/null 2>&1; then
			log "mihomo chnroute provider reload: OK"
		else
			log "mihomo chnroute provider reload: FAILED rc=$?"; rc=1
		fi
	else
		rm -f "$_cn_tmp"
		log "mihomo chnroute rules filter: FAILED"; rc=1
	fi
else
	log "cnroutes: FAILED rc=$? (see /tmp/refresh-cnroutes.log)"; rc=1
fi

# Re-assert Phase 4 firewall chains and TPROXY policy routing atomically in strict order
if [ -x /usr/sbin/sni-gate-fw.sh ]; then
	if /usr/sbin/sni-gate-fw.sh apply >/tmp/refresh-sni-fw.log 2>&1; then
		log "sni-gate-fw apply: OK"
	else
		log "sni-gate-fw apply: FAILED rc=$?"; rc=1
	fi
fi

if [ -x /usr/sbin/mihomo-normal-tproxy-fw.sh ]; then
	if /usr/sbin/mihomo-normal-tproxy-fw.sh apply >/tmp/refresh-normal-fw.log 2>&1; then
		log "mihomo-normal-tproxy-fw apply: OK"
	else
		log "mihomo-normal-tproxy-fw apply: FAILED rc=$?"; rc=1
	fi
fi

log "=== refresh done rc=$rc ==="
exit $rc
