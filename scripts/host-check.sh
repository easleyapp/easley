#!/bin/sh
# Read-only Easley host check for an external uptime monitor or cron job.
# It changes nothing, prints one line per check and exits non-zero when a
# threshold is exceeded or a check fails. Run it as root or with privileges
# that let easley network-init -check read the firewall policy.
#
# This is not a replacement for an external uptime monitor. See GUIDE.md.

set -u

DATA_DIR=${EASLEY_DATA_DIR:-/var/lib/easley}
BACKUP_DIR=${EASLEY_BACKUP_DIR:-/var/backups/easley}
HEALTH_URL=${EASLEY_HEALTH_URL:-http://127.0.0.1:8080/healthz}
HEALTH_HOST=${EASLEY_HEALTH_HOST:-}
HEALTH_TIMEOUT=${EASLEY_HEALTH_TIMEOUT:-5}
UNIT=${EASLEY_UNIT:-easley-network-init}
EASLEY_BIN=${EASLEY_BIN:-/usr/local/bin/easley}
TIMEOUT_BIN=${EASLEY_TIMEOUT_BIN:-/usr/bin/timeout}
NETWORK_CHECK_TIMEOUT=${EASLEY_NETWORK_CHECK_TIMEOUT:-30}
DISK_MAX_PERCENT=${EASLEY_DISK_MAX_PERCENT:-85}
BACKUP_MAX_AGE_HOURS=${EASLEY_BACKUP_MAX_AGE_HOURS:-36}

fail=0

check_disk() {
	dir=$1
	if [ ! -d "$dir" ]; then
		printf 'FAIL disk %s: directory missing\n' "$dir"
		fail=1
		return
	fi
	used=$(df -Pk "$dir" 2>/dev/null | awk 'NR==2 {gsub("%", "", $5); print $5}')
	if [ -z "$used" ]; then
		printf 'FAIL disk %s: cannot read usage\n' "$dir"
		fail=1
		return
	fi
	free=$((100 - used))
	if [ "$used" -gt "$DISK_MAX_PERCENT" ]; then
		printf 'FAIL disk %s: %s%% free (%s%% used, threshold %s%% used)\n' \
			"$dir" "$free" "$used" "$DISK_MAX_PERCENT"
		fail=1
	else
		printf 'ok   disk %s: %s%% free (%s%% used, threshold %s%% used)\n' \
			"$dir" "$free" "$used" "$DISK_MAX_PERCENT"
	fi
}

check_health() {
	set -- -fsS --max-time "$HEALTH_TIMEOUT"
	if [ -n "$HEALTH_HOST" ]; then
		set -- "$@" -H "Host: $HEALTH_HOST"
	fi
	if command -v curl >/dev/null 2>&1 && curl "$@" "$HEALTH_URL" >/dev/null 2>&1; then
		printf 'ok   health %s: responding\n' "$HEALTH_URL"
	else
		printf 'FAIL health %s: no healthy response\n' "$HEALTH_URL"
		fail=1
	fi
}

check_backup() {
	if [ ! -d "$BACKUP_DIR" ]; then
		printf 'FAIL backup %s: directory missing\n' "$BACKUP_DIR"
		fail=1
		return
	fi
	newest=$(find "$BACKUP_DIR" -mindepth 1 -maxdepth 1 -type d -name 'easley-backup-*' \
		-exec sh -c '
			for backup do
				database=$backup/database.sqlite
				manifest=$backup/manifest.json
				if [ -f "$database" ] && [ ! -L "$database" ] && [ -s "$database" ] &&
					[ -f "$manifest" ] && [ ! -L "$manifest" ] && [ -s "$manifest" ]; then
					stat -c "%Y %n" -- "$backup"
				fi
			done
		' sh {} + 2>/dev/null | sort -rn | head -n 1)
	if [ -z "$newest" ]; then
		printf 'FAIL backup %s: no completed backup directory\n' "$BACKUP_DIR"
		fail=1
		return
	fi
	seconds=${newest%% *}
	path=${newest#* }
	now=$(date +%s)
	age_hours=$(( (now - seconds) / 3600 ))
	if [ "$age_hours" -gt "$BACKUP_MAX_AGE_HOURS" ]; then
		printf 'FAIL backup %s: newest %s is %sh old (threshold %sh)\n' \
			"$BACKUP_DIR" "$path" "$age_hours" "$BACKUP_MAX_AGE_HOURS"
		fail=1
	else
		printf 'ok   backup %s: newest %s is %sh old (threshold %sh)\n' \
			"$BACKUP_DIR" "$path" "$age_hours" "$BACKUP_MAX_AGE_HOURS"
	fi
}

check_unit() {
	if systemctl is-active --quiet "$UNIT"; then
		printf 'ok   unit %s: active\n' "$UNIT"
	else
		printf 'FAIL unit %s: not active\n' "$UNIT"
		fail=1
	fi
}

check_network_policy() {
	case "$NETWORK_CHECK_TIMEOUT" in
		''|*[!0-9.]*|.*|*.|*..*|*.*.*)
			printf 'FAIL network-policy: EASLEY_NETWORK_CHECK_TIMEOUT must be a positive number of seconds\n'
			fail=1
			return
			;;
		*[1-9]*) ;;
		*)
			printf 'FAIL network-policy: EASLEY_NETWORK_CHECK_TIMEOUT must be a positive number of seconds\n'
			fail=1
			return
			;;
	esac
	case "$EASLEY_BIN" in
		/*) ;;
		*)
			printf 'FAIL network-policy: EASLEY_BIN must be an absolute path\n'
			fail=1
			return
			;;
	esac
	case "$TIMEOUT_BIN" in
		/*) ;;
		*)
			printf 'FAIL network-policy: EASLEY_TIMEOUT_BIN must be an absolute path\n'
			fail=1
			return
			;;
	esac
	if [ ! -f "$EASLEY_BIN" ]; then
		printf 'FAIL network-policy: easley command missing at %s\n' "$EASLEY_BIN"
		fail=1
		return
	fi
	if [ ! -x "$EASLEY_BIN" ]; then
		printf 'FAIL network-policy: easley command is not executable at %s\n' "$EASLEY_BIN"
		fail=1
		return
	fi
	if [ ! -x "$TIMEOUT_BIN" ]; then
		printf 'FAIL network-policy: timeout command unavailable at %s\n' "$TIMEOUT_BIN"
		fail=1
		return
	fi
	"$TIMEOUT_BIN" --kill-after=1 "${NETWORK_CHECK_TIMEOUT}s" \
		"$EASLEY_BIN" network-init -check >/dev/null 2>&1
	status=$?
	if [ "$status" -eq 0 ]; then
		printf 'ok   network-policy: verified\n'
		return
	fi
	case "$status" in
		124|137)
			printf 'FAIL network-policy: easley network-init -check timed out after %ss\n' \
				"$NETWORK_CHECK_TIMEOUT"
			;;
		1)
			printf 'FAIL network-policy: easley network-init -check failed (policy drift or insufficient privileges)\n'
			;;
		*)
			printf 'FAIL network-policy: easley network-init -check failed (status %s)\n' "$status"
			;;
	esac
	fail=1
}

check_disk "$DATA_DIR"
check_disk "$BACKUP_DIR"
check_health
check_backup
check_unit
check_network_policy

exit "$fail"
