#!/usr/bin/env bash
# 可选自有域名：Cloudflare DNS-01 证书 + 本机 Nginx TLS fallback。
set -Eeuo pipefail
PHASE_NAME="custom-domain"
source "${RRB_PROJECT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}/scripts/00-lib.sh"
require_root
load_config
require_supported_os

if custom_domain_enabled && [[ "${RRB_CERTIFICATES_ONLY:-false}" != true && "${RRB_SOURCE_POLICY_READY:-false}" != true ]]; then
  bash "$SCRIPT_DIR/09-apply-firewall.sh"
fi

if ! custom_domain_enabled; then
  info "ENABLE_CUSTOM_DOMAIN=false，跳过自有域名和 Nginx fallback 配置。"
  exit 0
fi

disable_nginx_defaults() {
  local output
  local -a args=(python3 "$SCRIPT_DIR/nginx_safety.py" disable-default --backup-dir "$BACKUP_DIR")
  is_dry_run && args+=(--dry-run)
  output="$("${args[@]}")" || return "$?"
  log "$output"
  if [[ "$output" != *'"disabled": []'* ]] && ! is_dry_run && service_active nginx; then
    run nginx -t || return "$?"
    service_reload nginx || return "$?"
  fi
}

# Remove only verified factory default nodes, before package actions and again
# afterwards in case a fresh package creates them. Backups are individual files.
init_backup_dir
disable_nginx_defaults || die "无法安全禁用 Nginx 默认站点。"
if [[ "${RRB_CERTIFICATES_ONLY:-false}" == true ]]; then
  # DNS-01 certificates do not need a web server or its package auto-start.
  pkg_install ca-certificates curl openssl
elif is_alpine; then
  pkg_install ca-certificates curl nginx openssl
else
  nginx_package_args=(python3 "$SCRIPT_DIR/nginx_safety.py" guarded-install)
  is_dry_run && nginx_package_args+=(--dry-run)
  "${nginx_package_args[@]}" -- bash -c 'source "$1/scripts/00-lib.sh"; shift; pkg_install "$@"' \
    nginx-packages "$RRB_PROJECT_DIR" ca-certificates curl nginx openssl \
    || die "Nginx 软件包安装失败；原服务启动策略已恢复。"
fi
disable_nginx_defaults || die "无法安全禁用 Nginx 默认站点。"
install_certbot

backup_path "$CLOUDFLARE_API_TOKEN_FILE" || true
backup_path "$NGINX_FALLBACK_CONF" || true
backup_path /etc/nginx/nginx.conf || true

ensure_cloudflare_credentials() {
  local dir
  dir="$(dirname "$CLOUDFLARE_API_TOKEN_FILE")"
  if is_dry_run; then
    if [[ -n "$CLOUDFLARE_API_TOKEN" ]]; then
      log "DRY-RUN: write Cloudflare DNS API token credentials to $CLOUDFLARE_API_TOKEN_FILE"
    else
      log "DRY-RUN: use existing Cloudflare credentials file $CLOUDFLARE_API_TOKEN_FILE"
    fi
    return 0
  fi

  mkdir -p "$dir"
  chmod 700 "$dir" 2>/dev/null || true
  if [[ -n "$CLOUDFLARE_API_TOKEN" ]]; then
    umask 077
    printf 'dns_cloudflare_api_token = %s\n' "$CLOUDFLARE_API_TOKEN" >"$CLOUDFLARE_API_TOKEN_FILE"
  fi
  [[ -s "$CLOUDFLARE_API_TOKEN_FILE" ]] || die "找不到 Cloudflare credentials：请设置 CLOUDFLARE_API_TOKEN 或准备 $CLOUDFLARE_API_TOKEN_FILE"
  chmod 600 "$CLOUDFLARE_API_TOKEN_FILE"
}

request_certificate() {
  local certbot_args
  ensure_egress_family_preference
  info "正在向 Let's Encrypt 申请 TLS 证书：$CUSTOM_DOMAIN（等待 DNS 生效 ${CLOUDFLARE_DNS_PROPAGATION_SECONDS}s）"
  certbot_args=(
    certonly
    --non-interactive
    --agree-tos
    --email "$LE_EMAIL"
    --dns-cloudflare
    --dns-cloudflare-credentials "$CLOUDFLARE_API_TOKEN_FILE"
    --dns-cloudflare-propagation-seconds "$CLOUDFLARE_DNS_PROPAGATION_SECONDS"
    --cert-name "$CUSTOM_DOMAIN"
    -d "$CUSTOM_DOMAIN"
    --keep-until-expiring
  )
  if [[ "$LE_STAGING" == "true" ]]; then
    certbot_args+=(--staging)
  fi
  if [[ "${RRB_PREFER_IPV4_EGRESS:-false}" == "true" || ( -z "${SERVER_IP_IPV6:-}" && -n "${SERVER_IP_IPV4:-}" ) ]]; then
    run python3 "$SCRIPT_DIR/run_prefer_ipv4.py" "$CERTBOT_BIN" "${certbot_args[@]}"
  else
    run "$CERTBOT_BIN" "${certbot_args[@]}"
  fi
}

write_fallback_site() {
  run install -d -m 0755 -o root -g root "$NGINX_FALLBACK_ROOT"
  write_root_file "$NGINX_FALLBACK_ROOT/index.html" 0644 <<'EOF'
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Digital Notes</title>
  <style>
    body {
      max-width: 760px;
      margin: 60px auto;
      padding: 0 20px;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      line-height: 1.6;
      color: #222;
    }

    h1 {
      font-size: 32px;
    }

    .muted {
      color: #666;
    }
  </style>
</head>
<body>
  <main>
    <h1>Digital Notes</h1>
    <p class="muted">A small collection of technical notes, references, and project updates.</p>

    <h2>About</h2>
    <p>This site hosts lightweight static pages and public notes.</p>

    <h2>Status</h2>
    <p>All services are running normally.</p>
  </main>
</body>
</html>
EOF

  write_root_file "$NGINX_FALLBACK_ROOT/robots.txt" 0644 <<'EOF'
User-agent: *
Allow: /
EOF

  write_root_file "$NGINX_FALLBACK_ROOT/favicon.ico" 0644 <<'EOF'
EOF
}

write_nginx_site() {
  local conf_dir subscription_block enabled_name
  conf_dir="$(dirname "$NGINX_FALLBACK_CONF")"
  run mkdir -p "$conf_dir"

  subscription_block=""
  if [[ "$ENABLE_SUBSCRIPTION_SERVER" == "true" ]]; then
    subscription_block="$(cat <<EOF

  location /sub/ {
    proxy_pass http://127.0.0.1:$SUBSCRIPTION_LISTEN_PORT;
    proxy_http_version 1.1;
    proxy_set_header Host \$host;
    proxy_set_header X-Real-IP \$remote_addr;
    proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;
  }
EOF
)"
  fi

  write_root_file "$NGINX_FALLBACK_CONF" 0644 <<EOF
# Managed by surelay.
# Public tcp/443 is handled by sing-box Reality; ordinary TLS is forwarded here.
server {
  listen $NGINX_FALLBACK_HOST:$NGINX_FALLBACK_PORT ssl http2;
  server_name $CUSTOM_DOMAIN;

  ssl_certificate /etc/letsencrypt/live/$CUSTOM_DOMAIN/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/$CUSTOM_DOMAIN/privkey.pem;
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_session_cache shared:RRBFallbackSSL:10m;
  ssl_session_timeout 1d;

  root $NGINX_FALLBACK_ROOT;
  index index.html;

  location = /healthz {
    access_log off;
    default_type text/plain;
    return 200 "ok\n";
  }
$subscription_block

  location / {
    try_files \$uri \$uri/ /index.html;
  }
}
EOF

  if is_alpine; then
    enabled_name="/etc/nginx/http.d/$(basename "$NGINX_FALLBACK_CONF")"
    if [[ "$NGINX_FALLBACK_CONF" != "$enabled_name" ]]; then
      run mkdir -p /etc/nginx/http.d
      run ln -sf "$NGINX_FALLBACK_CONF" "$enabled_name"
    fi
  elif [[ -d /etc/nginx/sites-enabled ]]; then
    enabled_name="/etc/nginx/sites-enabled/$(basename "$NGINX_FALLBACK_CONF")"
    if is_dry_run; then
      log "DRY-RUN: ln -sf $NGINX_FALLBACK_CONF $enabled_name"
    else
      ln -sf "$NGINX_FALLBACK_CONF" "$enabled_name"
    fi
  fi
}

write_renew_hook() {
  local hook="/etc/letsencrypt/renewal-hooks/deploy/surelay-nginx.sh" auditor
  auditor="$(python3 "$SCRIPT_DIR/08-generate-singbox-config.py" --export-reality-auditor)" || return "$?"
  [[ -n "$auditor" ]] || return 1
  [[ ! -f /etc/letsencrypt/renewal-hooks/deploy/reality-relay-bootstrap-nginx.sh ]] || hook=/etc/letsencrypt/renewal-hooks/deploy/reality-relay-bootstrap-nginx.sh
  run mkdir -p "$(dirname "$hook")"
  {
    printf '#!/usr/bin/env bash\n'
    printf 'surelay_config=%q\n' "$SINGBOX_CONFIG_PATH"
    printf 'surelay_source_plan=%q\n' "$RRB_STATE_DIR/source-guard.json"
    cat <<'EOF'
set -Eeuo pipefail
check_reality_fallback() {
  python3 - "$surelay_config" <<'SURELAY_REALITY_AUDITOR' || return "$?"
EOF
    printf '%s\n' "$auditor"
    cat <<'EOF'
SURELAY_REALITY_AUDITOR
  python3 /usr/local/lib/surelay/source_guard.py --plan "$surelay_source_plan" --service sing-box
}
if [[ -x /sbin/openrc-run ]]; then
  if rc-service nginx status >/dev/null 2>&1; then
    rc-service nginx reload || rc-service nginx restart
  fi
  if rc-service sing-box status >/dev/null 2>&1; then
    check_reality_fallback || exit "$?"
    rc-service sing-box restart
  fi
else
  if systemctl is-active --quiet nginx; then
    systemctl reload nginx || systemctl restart nginx
  fi
  if systemctl is-active --quiet sing-box; then
    check_reality_fallback || exit "$?"
    systemctl restart sing-box
  fi
fi
EOF
  } | write_root_file "$hook" 0755
  if is_alpine; then
    pkg_install busybox-openrc
    run mkdir -p /etc/periodic/daily
    local renewal=/etc/periodic/daily/surelay-certbot
    [[ ! -f /etc/periodic/daily/reality-relay-certbot ]] || renewal=/etc/periodic/daily/reality-relay-certbot
    write_root_file "$renewal" 0755 <<EOF
#!/bin/sh
exec "$CERTBOT_BIN" renew --quiet
EOF
    service_enable crond
    if ! service_active crond; then service_restart crond; fi
  fi
}

reload_nginx() {
  run nginx -t
  service_enable nginx
  service_reload nginx
  if ! is_dry_run; then
    service_wait_active nginx && info "Nginx fallback 已运行：$NGINX_FALLBACK_HOST:$NGINX_FALLBACK_PORT" || die "Nginx 未运行"
  fi
}

curl_fallback_url() {
  local resolve_arg="$1" url="$2" err output
  err="$(mktemp)"
  if ! output="$(timeout 10 curl --noproxy '*' -k -fsS --resolve "$resolve_arg" "$url" 2>"$err")"; then
    {
      printf 'fallback curl failed: %s\n' "$url"
      cat "$err"
    } >>"$LOG_FILE"
    rm -f "$err"
    die "Nginx fallback 请求失败：$url；curl 错误已写入 $LOG_FILE"
  fi
  rm -f "$err"
  printf '%s' "$output"
}

verify_fallback() {
  local resolve_arg base_url body robots health
  if is_dry_run; then
    log "DRY-RUN: verify local Nginx fallback TLS on $NGINX_FALLBACK_HOST:$NGINX_FALLBACK_PORT"
    log "DRY-RUN: verify fallback site content through https://$CUSTOM_DOMAIN:$NGINX_FALLBACK_PORT/"
    return 0
  fi
  wait_for_port_listener "$NGINX_FALLBACK_PORT" 15 || die "Nginx fallback 未监听端口：$NGINX_FALLBACK_PORT"
  timeout 10 openssl s_client -brief -connect "$NGINX_FALLBACK_HOST:$NGINX_FALLBACK_PORT" -servername "$CUSTOM_DOMAIN" </dev/null >>"$LOG_FILE" 2>&1 \
    || die "本机 Nginx fallback TLS 验证失败：$NGINX_FALLBACK_HOST:$NGINX_FALLBACK_PORT"

  resolve_arg="$CUSTOM_DOMAIN:$NGINX_FALLBACK_PORT:$NGINX_FALLBACK_HOST"
  base_url="https://$CUSTOM_DOMAIN:$NGINX_FALLBACK_PORT"

  body="$(curl_fallback_url "$resolve_arg" "$base_url/")"
  if [[ "$body" != *"<title>Digital Notes</title>"* ]]; then
    {
      printf 'fallback homepage mismatch: %s/\n' "$base_url"
      printf '%s\n' "$body" | sed -n '1,40p'
    } >>"$LOG_FILE"
    die "Nginx fallback 首页内容验证失败：$base_url/；返回内容前 40 行已写入 $LOG_FILE"
  fi

  robots="$(curl_fallback_url "$resolve_arg" "$base_url/robots.txt")"
  [[ "$robots" == *"User-agent: *"* && "$robots" == *"Allow: /"* ]] || die "Nginx fallback robots.txt 验证失败：$base_url/robots.txt"

  health="$(curl_fallback_url "$resolve_arg" "$base_url/healthz")"
  [[ "$health" == "ok" ]] || die "Nginx fallback healthz 验证失败：$base_url/healthz"

  info "Nginx fallback 静态站点正常：$base_url/"
}

ensure_cloudflare_credentials
request_certificate
if [[ "${RRB_CERTIFICATES_ONLY:-false}" == "true" ]]; then
  write_renew_hook
  info "域名证书已准备，后续生成 HY2 配置时可直接加载。"
  exit 0
fi
write_fallback_site
write_nginx_site
write_renew_hook
reload_nginx
verify_fallback

cat <<EOF

自有域名 fallback 已配置：

  DNS:      Cloudflare DNS 灰云，$CUSTOM_DOMAIN 指向本机公网 IP
  Listen:   tcp/$DIRECT_PORT -> sing-box Reality
  Fallback: $NGINX_FALLBACK_HOST:$NGINX_FALLBACK_PORT -> Nginx TLS
  Cert:     /etc/letsencrypt/live/$CUSTOM_DOMAIN/fullchain.pem

请确认 Cloudflare 记录为 DNS only / 灰云，服务商放行并映射 tcp/$DIRECT_PORT。
EOF
