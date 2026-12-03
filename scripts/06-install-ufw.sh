#!/usr/bin/env bash
# 安装 UFW，并先放行当前 SSH 端口。不要在这里删除任何旧规则。
set -Eeuo pipefail
PHASE_NAME="ufw"
source "${RRB_PROJECT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}/scripts/00-lib.sh"
require_root
load_config
require_supported_os

if [[ "$ENABLE_UFW" != "true" ]]; then
  info "ENABLE_UFW=false，跳过 UFW 安装。"
  exit 0
fi

backup_path /etc/ufw || true
if [[ "${RRB_SKIP_PACKAGE_INSTALL:-false}" != true ]] || ! command -v ufw >/dev/null 2>&1; then
  pkg_install ufw
fi
ensure_ufw_ipv6

if [[ "${RRB_INSTALL_FLOW:-false}" == "true" && -n "${SSH_CONNECTION:-}" ]]; then
  read -r _ssh_client_ip _ssh_client_port _ssh_local_ip _ssh_connected_port <<<"$SSH_CONNECTION" || true
  if [[ "${_ssh_connected_port:-}" =~ ^[0-9]+$ ]] \
    && (( _ssh_connected_port >= 1 && _ssh_connected_port <= 65535 )) \
    && [[ "$_ssh_connected_port" != "$SSH_PORT" ]] \
    && python3 -c 'import ipaddress, sys; ipaddress.ip_address(sys.argv[1])' "${_ssh_client_ip:-}" >/dev/null 2>&1; then
    run ufw allow proto tcp from "$_ssh_client_ip" to any port "$_ssh_connected_port" comment "surelay SSH install session"
    info "已临时保护当前安装会话来源 ${_ssh_client_ip} -> tcp/${_ssh_connected_port}，部署完成后自动移除。"
  fi
fi

if [[ -n "${SSH_SOURCE_ALLOWLIST:-}" ]]; then
  _ssh_sync_args=(--config-env "$RRB_CONFIG_FILE" --ssh-only)
  is_dry_run && _ssh_sync_args+=(--dry-run)
  [[ "${RRB_FORCE_SSH_ALLOWLIST:-false}" != "true" ]] || _ssh_sync_args+=(--force-ssh-allowlist)
  _ssh_sync_err_file="$(mktemp)"
  if ! python3 "$SCRIPT_DIR/carpool_hardening.py" "${_ssh_sync_args[@]}" >>"$LOG_FILE" 2>"$_ssh_sync_err_file"; then
    _ssh_sync_detail="$(awk '{sub(/^ERROR:[[:space:]]*/, ""); if (NF) out = (out ? out "；" : "") $0} END {print out}' "$_ssh_sync_err_file")"
    rm -f -- "$_ssh_sync_err_file"
    die "SSH 来源白名单规则同步失败${_ssh_sync_detail:+：$_ssh_sync_detail}"
  fi
  rm -f -- "$_ssh_sync_err_file"
  info "已按 SSH_SOURCE_ALLOWLIST 放行 SSH 端口 $SSH_PORT/tcp。启用 UFW 后必须另开窗口测试 SSH。"
else
  run ufw allow "${SSH_PORT}/tcp" comment "surelay SSH current port"
  if command -v ufw >/dev/null 2>&1 && ! is_dry_run; then
    python3 "$SCRIPT_DIR/carpool_hardening.py" --config-env "$RRB_CONFIG_FILE" --ssh-only >>"$LOG_FILE" || true
  fi
  info "已先放行当前 SSH 端口 $SSH_PORT/tcp。启用 UFW 后必须另开窗口测试 SSH。"
fi
