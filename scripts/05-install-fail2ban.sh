#!/usr/bin/env bash
# 安装并配置 fail2ban 的 sshd jail。
set -Eeuo pipefail
PHASE_NAME="fail2ban"
source "${RRB_PROJECT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}/scripts/00-lib.sh"
require_root
load_config
require_supported_os

if [[ "$ENABLE_FAIL2BAN" != "true" ]]; then
  info "ENABLE_FAIL2BAN=false，跳过 fail2ban。"
  exit 0
fi

backup_path /etc/fail2ban || true
if is_alpine; then
  pkg_install fail2ban
  prepare_ssh_log
  backend=polling
  logpath_line="logpath = $FAIL2BAN_SSH_LOG"
else
  # Debian 12+ minimal cloud templates omit rsyslog (/var/log/auth.log) and only
  # list python3-systemd under Suggests; systemd backend crashes after startup without it.
  pkg_install fail2ban python3-systemd
  backend=systemd
  logpath_line=""
fi

if is_dry_run; then
  log "DRY-RUN: mkdir -p /etc/fail2ban/jail.d"
else
  mkdir -p /etc/fail2ban/jail.d
fi
write_root_file /etc/fail2ban/jail.d/sshd.local 0644 <<EOF
# Managed by surelay.
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1
bantime = 1h
findtime = 10m
maxretry = 5
bantime.increment = true
backend = $backend
usedns = no

[sshd]
enabled = true
port = ${SSH_PORT}
filter = sshd
backend = $backend
$logpath_line
maxretry = 5
findtime = 10m
bantime = 1h
EOF

if ! is_dry_run; then
  fail2ban-client -t >>"$LOG_FILE" 2>&1
  service_enable fail2ban
  service_restart fail2ban
  f2b_ready=false
  for ((f2b_try=0; f2b_try<10; f2b_try++)); do
    if service_active fail2ban && fail2ban-client ping >>"$LOG_FILE" 2>&1; then
      f2b_ready=true
      break
    fi
    sleep 0.5
  done
  [[ "$f2b_ready" == "true" ]] || die "fail2ban 未运行或初始化失败；完整日志见 $LOG_FILE"
  info "fail2ban 服务已启动。"
  if [[ "$RRB_VERBOSE" == "true" ]]; then
    fail2ban-client status sshd 2>&1 | tee -a "$LOG_FILE" || true
  else
    fail2ban-client status sshd >>"$LOG_FILE" 2>&1 || true
  fi
else
  log "DRY-RUN: fail2ban-client -t"
  service_enable fail2ban
  service_restart fail2ban
fi
