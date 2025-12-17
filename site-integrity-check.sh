#!/usr/bin/env bash
set -euo pipefail

BASE_DIR="/var/www/html"
STATE_DIR="/var/lib/site-integrity"
EMAIL_TO="alert@example.com"
HOSTNAME_FALLBACK="$(hostname -f 2>/dev/null || hostname)"

DEPLOY_WINDOW_START="02:00"
DEPLOY_WINDOW_END="06:00"

TRUSTED_OWNERS_REGEX="^(root|deploy|gitlab-runner|www-data)$"

mkdir -p "$STATE_DIR"

send_alert() {
  local subject="$1"
  local body="$2"

  if command -v sendmail >/dev/null 2>&1; then
    {
      printf "To: %s\n" "$EMAIL_TO"
      printf "Subject: %s\n" "$subject"
      printf "Content-Type: text/plain; charset=UTF-8\n"
      printf "\n%s\n" "$body"
    } | sendmail -t
    return 0
  fi

  if command -v mail >/dev/null 2>&1; then
    printf "%s\n" "$body" | mail -s "$subject" "$EMAIL_TO"
    return 0
  fi

  if command -v mailx >/dev/null 2>&1; then
    printf "%s\n" "$body" | mailx -s "$subject" "$EMAIL_TO"
    return 0
  fi

  return 1
}

time_to_minutes() {
  local t="$1"
  local h="${t%%:*}"
  local m="${t##*:}"
  printf "%d\n" "$((10#$h*60 + 10#$m))"
}

in_deploy_window() {
  local now_hm
  now_hm="$(date +%H:%M)"

  local now_m start_m end_m
  now_m="$(time_to_minutes "$now_hm")"
  start_m="$(time_to_minutes "$DEPLOY_WINDOW_START")"
  end_m="$(time_to_minutes "$DEPLOY_WINDOW_END")"

  if [ "$start_m" -le "$end_m" ]; then
    [ "$now_m" -ge "$start_m" ] && [ "$now_m" -le "$end_m" ]
  else
    [ "$now_m" -ge "$start_m" ] || [ "$now_m" -le "$end_m" ]
  fi
}

site_inventory() {
  local site_path="$1"

  find "$site_path" -xdev -type f \
    -not -path "*/.git/*" \
    -not -path "*/node_modules/*" \
    -not -path "*/vendor/*" \
    -not -path "*/storage/*" \
    -not -path "*/cache/*" \
    -not -path "*/wp-content/cache/*" \
    -not -path "*/wp-content/wflogs/*" \
    -not -path "*/wp-content/upgrade/*" \
    -printf "%P\n" \
    | LC_ALL=C sort
}

hash_file() {
  local f="$1"
  if [ -f "$f" ]; then
    sha256sum "$f" | awk '{print $1}'
  else
    printf "MISSING\n"
  fi
}

file_owner() {
  local f="$1"
  stat -c "%U" "$f" 2>/dev/null || printf "UNKNOWN\n"
}

suspicious_php_content() {
  local f="$1"
  [ -f "$f" ] || return 1

  grep -Eqi 'eval\s*\(|base64_decode\s*\(|gzinflate\s*\(|gzuncompress\s*\(|str_rot13\s*\(|shell_exec\s*\(|passthru\s*\(|proc_open\s*\(|popen\s*\(|assert\s*\(|php://input|php://filter|curl_exec\s*\(|fsockopen\s*\(|preg_replace\s*\(.*/e' "$f"
}

looks_random_name() {
  local p="$1"
  local b
  b="$(basename "$p")"
  printf "%s" "$b" | grep -Eqi '^[a-z0-9]{12,}\.(php|phtml)$'
}

critical_file_for_site() {
  local site="$1"

  if [ -f "$site/wp-config.php" ]; then
    printf "%s\n" "$site/index.php"
    return
  fi

  if [ -f "$site/artisan" ] && [ -f "$site/public/index.php" ]; then
    printf "%s\n" "$site/public/index.php"
    return
  fi

  printf "%s\n" "$site/index.php"
}

for site in "$BASE_DIR"/*; do
  [ -d "$site" ] || continue

  site_name="$(basename "$site")"

  inv_now="$STATE_DIR/${site_name}.files.now"
  inv_prev="$STATE_DIR/${site_name}.files.prev"
  crit_now="$STATE_DIR/${site_name}.critical.now"
  crit_prev="$STATE_DIR/${site_name}.critical.prev"

  site_inventory "$site" > "$inv_now"

  critical_path="$(critical_file_for_site "$site")"
  printf "%s\n" "$(hash_file "$critical_path")" > "$crit_now"

  if [ -f "$inv_prev" ] && [ -f "$crit_prev" ]; then
    added="$(comm -13 "$inv_prev" "$inv_now" || true)"
    removed="$(comm -23 "$inv_prev" "$inv_now" || true)"

    prev_hash="$(cat "$crit_prev")"
    now_hash="$(cat "$crit_now")"

    suspicious_reasons=()

    if [ -n "$added" ]; then
      while IFS= read -r rel; do
        [ -n "$rel" ] || continue
        abs="$site/$rel"

        if printf "%s\n" "$rel" | grep -Eqi '^wp-content/uploads/.*\.(php|phtml)$'; then
          suspicious_reasons+=("PHP file added in uploads: $rel")
          continue
        fi

        if printf "%s\n" "$rel" | grep -Eqi '(^|/)\.[^/]+\.php$'; then
          suspicious_reasons+=("Hidden PHP file added: $rel")
          continue
        fi

        if looks_random_name "$rel"; then
          suspicious_reasons+=("Random-looking PHP filename: $rel")
          continue
        fi

        if [ -f "$abs" ]; then
          owner="$(file_owner "$abs")"
          if ! printf "%s" "$owner" | grep -Eq "$TRUSTED_OWNERS_REGEX"; then
            suspicious_reasons+=("Untrusted file owner ($owner): $rel")
            continue
          fi
        fi
      done <<< "$added"
    fi

    if [ "$prev_hash" != "$now_hash" ]; then
      if suspicious_php_content "$critical_path"; then
        suspicious_reasons+=("Critical file modified with suspicious PHP patterns")
      elif ! in_deploy_window; then
        suspicious_reasons+=("Critical file modified outside deploy window")
      fi
    fi

    if [ "${#suspicious_reasons[@]}" -gt 0 ]; then
      subject="[ALERT] Suspicious activity detected on $site_name ($HOSTNAME_FALLBACK)"
      body="Site: $site
Date: $(date -Is)

Reasons:
$(printf " - %s\n" "${suspicious_reasons[@]}")

Added files:
${added:-None}

Removed files:
${removed:-None}
"
      send_alert "$subject" "$body" || true
    fi
  fi

  mv -f "$inv_now" "$inv_prev"
  mv -f "$crit_now" "$crit_prev"
done

