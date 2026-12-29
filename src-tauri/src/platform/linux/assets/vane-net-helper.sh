#!/bin/sh
set -eu

umask 022
LC_ALL=C
export LC_ALL
PATH="/usr/sbin:/sbin:/usr/bin:/bin"
export PATH

EXPECTED_NFQWS_SHA256="@@EXPECTED_NFQWS_SHA256@@"
STAGE_DIR="/var/lib/vane"
STAGED_NFQWS_PATH="/var/lib/vane/nfqws-x86_64-unknown-linux-gnu"
MAX_NFQWS_BYTES=2097152
MAX_NFQWS_READ_BYTES=2097153
MAX_PORT_ENTRIES=64
MAX_MULTIPORT_SLOTS=15

die() {
  printf 'vane-net-helper: %s\n' "$1" >&2
  exit 1
}

is_uint() {
  case "$1" in
    '' | *[!0-9]*) return 1 ;;
    *) return 0 ;;
  esac
}

is_hex64_lower() {
  [ "${#1}" -eq 64 ] || return 1
  case "$1" in
    *[!0-9a-f]*) return 1 ;;
    *) return 0 ;;
  esac
}

validate_backend() {
  case "$1" in
    nft | iptables) return 0 ;;
    *) die "invalid backend: must be nft or iptables" ;;
  esac
}

validate_ipv6_flag() {
  case "$1" in
    0 | 1) return 0 ;;
    *) die "invalid ipv6 flag: must be 0 or 1" ;;
  esac
}

validate_prefixed_ident() {
  value="$1"
  prefix="$2"
  min_suffix="$3"
  max_suffix="$4"

  case "$value" in
    "${prefix}"*) ;;
    *) die "invalid identifier prefix" ;;
  esac

  suffix="${value#"$prefix"}"
  suffix_len="${#suffix}"
  if [ "$suffix_len" -lt "$min_suffix" ] || [ "$suffix_len" -gt "$max_suffix" ]; then
    die "invalid identifier length"
  fi
  case "$suffix" in
    '' | *[!A-Za-z0-9_-]*) die "invalid identifier characters" ;;
  esac
}

validate_filter_table() {
  validate_prefixed_ident "$1" "vane_tbl_" 3 23
}

validate_filter_chain() {
  validate_prefixed_ident "$1" "vane_chn_" 3 19
}

validate_killswitch_table() {
  validate_prefixed_ident "$1" "vane_ks_" 3 20
}

validate_dns_nat_table() {
  value="$1"
  case "$value" in
    vane_dns_nat_*) ;;
    *) die "invalid dns-nat table prefix" ;;
  esac
  suffix="${value#vane_dns_nat_}"
  suffix_len="${#suffix}"
  if [ "$suffix_len" -lt 1 ] || [ "$suffix_len" -gt 15 ]; then
    die "invalid dns-nat table length"
  fi
  case "$suffix" in
    '' | *[!0-9]*) die "invalid dns-nat table suffix" ;;
  esac
}

validate_uint_range() {
  value="$1"
  min_val="$2"
  max_val="$3"
  label="$4"

  is_uint "$value" || die "invalid $label: must be an unsigned decimal integer"
  case "$value" in
    0?*) die "invalid $label: leading zeros are not permitted" ;;
  esac
  if [ "${#value}" -gt 5 ]; then
    die "invalid $label: out of range"
  fi
  if [ "$value" -lt "$min_val" ] || [ "$value" -gt "$max_val" ]; then
    die "invalid $label: out of range"
  fi
}

validate_rev() {
  value="$1"
  is_uint "$value" || die "invalid revision"
  if [ "${#value}" -lt 1 ] || [ "${#value}" -gt 20 ]; then
    die "invalid revision length"
  fi
}

validate_ports_csv() {
  csv="$1"
  if [ -z "$csv" ] || [ "$csv" = "-" ]; then
    return 0
  fi
  case "$csv" in
    *[!0-9,-]* | ,* | *, | *,,*) die "invalid port specification" ;;
  esac

  count=0
  old_ifs="$IFS"
  IFS=','
  set -f
  for token in $csv; do
    count=$((count + 1))
    if [ "$count" -gt "$MAX_PORT_ENTRIES" ]; then
      IFS="$old_ifs"
      set +f
      die "too many port entries"
    fi
    case "$token" in
      *-*)
        start="${token%%-*}"
        end="${token#*-}"
        case "$end" in
          *-*)
            IFS="$old_ifs"
            set +f
            die "invalid port range syntax"
            ;;
        esac
        validate_uint_range "$start" 1 65535 "port"
        validate_uint_range "$end" 1 65535 "port"
        if [ "$start" -gt "$end" ]; then
          IFS="$old_ifs"
          set +f
          die "invalid port range order"
        fi
        ;;
      *)
        validate_uint_range "$token" 1 65535 "port"
        ;;
    esac
  done
  IFS="$old_ifs"
  set +f
}

is_empty_ports() {
  [ -z "$1" ] || [ "$1" = "-" ]
}

ipv6_kernel_enabled() {
  if [ -r /proc/sys/net/ipv6/conf/all/disable_ipv6 ]; then
    val="$(tr -d '[:space:]' < /proc/sys/net/ipv6/conf/all/disable_ipv6)"
    [ "$val" = "0" ]
    return $?
  fi
  return 1
}

format_nft_ports() {
  csv="$1"
  out=""
  old_ifs="$IFS"
  IFS=','
  set -f
  for token in $csv; do
    if [ -z "$out" ]; then
      out="$token"
    else
      out="${out}, ${token}"
    fi
  done
  IFS="$old_ifs"
  set +f
  printf '%s' "$out"
}

run_nft_batch() {
  nft_bin="$(command -v nft)" || die "nft binary not found"
  printf '%s' "$1" | "$nft_bin" -f -
}

clean_nft_table() {
  family="$1"
  table="$2"
  nft_bin="$(command -v nft)" || die "nft binary not found"
  rc=0
  err_out="$(printf 'delete table %s %s\n' "$family" "$table" | "$nft_bin" -f - 2>&1 >/dev/null)" || rc=$?
  if [ "$rc" -ne 0 ]; then
    case "$err_out" in
      *"No such file or directory"*) return 0 ;;
      *)
        printf '%s\n' "$err_out" >&2
        return "$rc"
        ;;
    esac
  fi
  return 0
}

is_iptables_enoent() {
  case "$1" in
    *"No chain/target/match"* | *"does not exist"* | *"doesn't exist"* | *"Bad rule"* | *"table does not exist"* | *"No such file or directory"*)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

run_iptables_idempotent() {
  tool="$1"
  shift
  rc=0
  err_out="$("$tool" "$@" 2>&1 >/dev/null)" || rc=$?
  if [ "$rc" -ne 0 ]; then
    if is_iptables_enoent "$err_out"; then
      return 0
    fi
    printf '%s\n' "$err_out" >&2
    return "$rc"
  fi
  return 0
}

ensure_iptables_chain() {
  tool="$1"
  table="$2"
  chain="$3"
  rc=0
  err_out="$("$tool" -w -t "$table" -N "$chain" 2>&1 >/dev/null)" || rc=$?
  if [ "$rc" -ne 0 ]; then
    case "$err_out" in
      *"Chain already exists"*) ;;
      *)
        printf '%s\n' "$err_out" >&2
        return "$rc"
        ;;
    esac
  fi
  "$tool" -w -t "$table" -F "$chain"
}

unlink_iptables_output_jumps() {
  tool="$1"
  table="$2"
  chain="$3"
  i=0
  while [ "$i" -lt 16 ]; do
    i=$((i + 1))
    rc=0
    err_out="$("$tool" -w -t "$table" -D OUTPUT -j "$chain" 2>&1 >/dev/null)" || rc=$?
    if [ "$rc" -ne 0 ]; then
      if is_iptables_enoent "$err_out"; then
        return 0
      fi
      printf '%s\n' "$err_out" >&2
      return "$rc"
    fi
  done
  return 0
}

clean_iptables_chain() {
  tool="$1"
  table="$2"
  chain="$3"
  unlink_iptables_output_jumps "$tool" "$table" "$chain"
  run_iptables_idempotent "$tool" -w -t "$table" -F "$chain"
  run_iptables_idempotent "$tool" -w -t "$table" -X "$chain"
}

append_iptables_multiport_rules() {
  tool="$1"
  chain="$2"
  proto="$3"
  csv="$4"
  qnum="$5"
  comment="$6"

  chunk=""
  slots=0
  old_ifs="$IFS"
  IFS=','
  set -f
  for token in $csv; do
    case "$token" in
      *-*)
        cost=2
        spec="${token%-*}:${token#*-}"
        ;;
      *)
        cost=1
        spec="$token"
        ;;
    esac
    if [ "$slots" -gt 0 ] && [ $((slots + cost)) -gt "$MAX_MULTIPORT_SLOTS" ]; then
      "$tool" -w -t mangle -A "$chain" -p "$proto" -m multiport --dports "$chunk" \
        -j NFQUEUE --queue-num "$qnum" --queue-bypass \
        -m comment --comment "$comment"
      chunk=""
      slots=0
    fi
    if [ -z "$chunk" ]; then
      chunk="$spec"
    else
      chunk="${chunk},${spec}"
    fi
    slots=$((slots + cost))
  done
  IFS="$old_ifs"
  set +f

  if [ -n "$chunk" ]; then
    "$tool" -w -t mangle -A "$chain" -p "$proto" -m multiport --dports "$chunk" \
      -j NFQUEUE --queue-num "$qnum" --queue-bypass \
      -m comment --comment "$comment"
  fi
}

apply_filter_iptables_family() {
  tool="$1"
  family="$2"
  chain="$3"
  qnum="$4"
  tcp_csv="$5"
  udp_csv="$6"
  comment="Vane DPI ${chain}"

  ensure_iptables_chain "$tool" mangle "$chain"
  if ! (
    set -e
    "$tool" -w -t mangle -A "$chain" -o lo -j RETURN
    "$tool" -w -t mangle -A "$chain" -m mark --mark 0x40000000/0x40000000 -j ACCEPT
    if [ "$family" = "ip" ]; then
      for doh_ip in 1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4; do
        "$tool" -w -t mangle -A "$chain" -d "$doh_ip" -p tcp --dport 443 -j RETURN
        "$tool" -w -t mangle -A "$chain" -d "$doh_ip" -p tcp --dport 853 -j RETURN
      done
    else
      for doh_ip in 2606:4700:4700::1111 2606:4700:4700::1001 2001:4860:4860::8888 2001:4860:4860::8844; do
        "$tool" -w -t mangle -A "$chain" -d "$doh_ip" -p tcp --dport 443 -j RETURN
        "$tool" -w -t mangle -A "$chain" -d "$doh_ip" -p tcp --dport 853 -j RETURN
      done
    fi
    if ! is_empty_ports "$tcp_csv"; then
      append_iptables_multiport_rules "$tool" "$chain" tcp "$tcp_csv" "$qnum" "$comment"
    fi
    if ! is_empty_ports "$udp_csv"; then
      append_iptables_multiport_rules "$tool" "$chain" udp "$udp_csv" "$qnum" "$comment"
    fi
    unlink_iptables_output_jumps "$tool" mangle "$chain"
    "$tool" -w -t mangle -I OUTPUT 1 -j "$chain"
  ); then
    clean_iptables_chain "$tool" mangle "$chain" || true
    return 1
  fi
}

cmd_filter_apply() {
  [ "$#" -eq 7 ] || die "filter-apply expects 7 arguments"
  backend="$1"
  table="$2"
  chain="$3"
  qnum="$4"
  ipv6="$5"
  tcp_csv="$6"
  udp_csv="$7"

  validate_backend "$backend"
  validate_filter_table "$table"
  validate_filter_chain "$chain"
  validate_uint_range "$qnum" 0 65535 "queue number"
  validate_ipv6_flag "$ipv6"
  validate_ports_csv "$tcp_csv"
  validate_ports_csv "$udp_csv"

  if is_empty_ports "$tcp_csv" && is_empty_ports "$udp_csv"; then
    die "at least one TCP or UDP port specification is required"
  fi

  use_ipv6=0
  if [ "$ipv6" = "1" ] && ipv6_kernel_enabled; then
    use_ipv6=1
  fi

  if [ "$backend" = "nft" ]; then
    batch="add table ip ${table}
flush table ip ${table}
add chain ip ${table} ${chain} { type filter hook output priority mangle; policy accept; }
add rule ip ${table} ${chain} oifname \"lo\" return
add rule ip ${table} ${chain} meta mark & 0x40000000 != 0 accept
add rule ip ${table} ${chain} ip daddr { 1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4 } tcp dport { 443, 853 } return
"
    if ! is_empty_ports "$tcp_csv"; then
      nft_tcp="$(format_nft_ports "$tcp_csv")"
      batch="${batch}add rule ip ${table} ${chain} tcp dport { ${nft_tcp} } queue num ${qnum} bypass
"
    fi
    if ! is_empty_ports "$udp_csv"; then
      nft_udp="$(format_nft_ports "$udp_csv")"
      batch="${batch}add rule ip ${table} ${chain} udp dport { ${nft_udp} } queue num ${qnum} bypass
"
    fi
    if [ "$use_ipv6" -eq 1 ]; then
      batch="${batch}add table ip6 ${table}
flush table ip6 ${table}
add chain ip6 ${table} ${chain} { type filter hook output priority mangle; policy accept; }
add rule ip6 ${table} ${chain} oifname \"lo\" return
add rule ip6 ${table} ${chain} meta mark & 0x40000000 != 0 accept
add rule ip6 ${table} ${chain} ip6 daddr { 2606:4700:4700::1111, 2606:4700:4700::1001, 2001:4860:4860::8888, 2001:4860:4860::8844 } tcp dport { 443, 853 } return
"
      if ! is_empty_ports "$tcp_csv"; then
        nft_tcp="$(format_nft_ports "$tcp_csv")"
        batch="${batch}add rule ip6 ${table} ${chain} tcp dport { ${nft_tcp} } queue num ${qnum} bypass
"
      fi
      if ! is_empty_ports "$udp_csv"; then
        nft_udp="$(format_nft_ports "$udp_csv")"
        batch="${batch}add rule ip6 ${table} ${chain} udp dport { ${nft_udp} } queue num ${qnum} bypass
"
      fi
    fi
    run_nft_batch "$batch"
  else
    ipt_bin="$(command -v iptables)" || die "iptables binary not found"
    apply_filter_iptables_family "$ipt_bin" "ip" "$chain" "$qnum" "$tcp_csv" "$udp_csv"
    if [ "$use_ipv6" -eq 1 ] && command -v ip6tables >/dev/null 2>&1; then
      ip6t_bin="$(command -v ip6tables)"
      if ! apply_filter_iptables_family "$ip6t_bin" "ip6" "$chain" "$qnum" "$tcp_csv" "$udp_csv"; then
        clean_iptables_chain "$ipt_bin" mangle "$chain" || true
        die "ip6tables filter-apply failed; rolled back iptables chain"
      fi
    fi
  fi
}

cmd_filter_cleanup() {
  [ "$#" -eq 4 ] || die "filter-cleanup expects 4 arguments"
  backend="$1"
  table="$2"
  chain="$3"
  ipv6="$4"

  validate_backend "$backend"
  validate_filter_table "$table"
  validate_filter_chain "$chain"
  validate_ipv6_flag "$ipv6"

  if [ "$backend" = "nft" ]; then
    clean_nft_table ip "$table"
    if [ "$ipv6" = "1" ] && ipv6_kernel_enabled; then
      clean_nft_table ip6 "$table"
    fi
  else
    ipt_bin="$(command -v iptables)" || die "iptables binary not found"
    clean_iptables_chain "$ipt_bin" mangle "$chain"
    if [ "$ipv6" = "1" ] && ipv6_kernel_enabled && command -v ip6tables >/dev/null 2>&1; then
      ip6t_bin="$(command -v ip6tables)"
      clean_iptables_chain "$ip6t_bin" mangle "$chain"
    fi
  fi
}

apply_killswitch_iptables_family() {
  tool="$1"
  chain="$2"
  loopback="$3"
  rev="$4"
  comment="Vane DNS KillSwitch rev=${rev}"

  ensure_iptables_chain "$tool" filter "$chain"
  if ! (
    set -e
    "$tool" -w -t filter -A "$chain" -d "$loopback" -p udp --dport 53 -j ACCEPT
    "$tool" -w -t filter -A "$chain" -d "$loopback" -p tcp --dport 53 -j ACCEPT
    "$tool" -w -t filter -A "$chain" -p udp --dport 53 -m comment --comment "$comment" -j DROP
    "$tool" -w -t filter -A "$chain" -p tcp --dport 53 -m comment --comment "$comment" -j DROP
    unlink_iptables_output_jumps "$tool" filter "$chain"
    "$tool" -w -t filter -I OUTPUT 1 -j "$chain"
  ); then
    clean_iptables_chain "$tool" filter "$chain" || true
    return 1
  fi
}

cmd_killswitch_apply() {
  [ "$#" -eq 3 ] || die "killswitch-apply expects 3 arguments"
  backend="$1"
  table="$2"
  rev="$3"

  validate_backend "$backend"
  validate_killswitch_table "$table"
  validate_rev "$rev"

  if [ "$backend" = "nft" ]; then
    batch="add table ip ${table}
flush table ip ${table}
add chain ip ${table} ${table} { type filter hook output priority filter; policy accept; }
add rule ip ${table} ${table} ip daddr 127.0.0.0/8 udp dport 53 accept
add rule ip ${table} ${table} ip daddr 127.0.0.0/8 tcp dport 53 accept
add rule ip ${table} ${table} udp dport 53 drop comment \"Vane DNS KillSwitch rev=${rev}\"
add rule ip ${table} ${table} tcp dport 53 drop comment \"Vane DNS KillSwitch rev=${rev}\"
"
    if ipv6_kernel_enabled; then
      batch="${batch}add table ip6 ${table}
flush table ip6 ${table}
add chain ip6 ${table} ${table} { type filter hook output priority filter; policy accept; }
add rule ip6 ${table} ${table} ip6 daddr ::1 udp dport 53 accept
add rule ip6 ${table} ${table} ip6 daddr ::1 tcp dport 53 accept
add rule ip6 ${table} ${table} udp dport 53 drop comment \"Vane DNS KillSwitch rev=${rev}\"
add rule ip6 ${table} ${table} tcp dport 53 drop comment \"Vane DNS KillSwitch rev=${rev}\"
"
    fi
    run_nft_batch "$batch"
  else
    ipt_bin="$(command -v iptables)" || die "iptables binary not found"
    apply_killswitch_iptables_family "$ipt_bin" "$table" "127.0.0.0/8" "$rev"
    if ipv6_kernel_enabled && command -v ip6tables >/dev/null 2>&1; then
      ip6t_bin="$(command -v ip6tables)"
      if ! apply_killswitch_iptables_family "$ip6t_bin" "$table" "::1" "$rev"; then
        clean_iptables_chain "$ipt_bin" filter "$table" || true
        die "ip6tables killswitch-apply failed; rolled back iptables chain"
      fi
    fi
  fi
}

cmd_killswitch_cleanup() {
  [ "$#" -eq 3 ] || die "killswitch-cleanup expects 3 arguments"
  backend="$1"
  table="$2"
  rev="$3"

  validate_backend "$backend"
  validate_killswitch_table "$table"
  validate_rev "$rev"

  if [ "$backend" = "nft" ]; then
    clean_nft_table ip "$table"
    if ipv6_kernel_enabled; then
      clean_nft_table ip6 "$table"
    fi
  else
    ipt_bin="$(command -v iptables)" || die "iptables binary not found"
    clean_iptables_chain "$ipt_bin" filter "$table"
    if ipv6_kernel_enabled && command -v ip6tables >/dev/null 2>&1; then
      ip6t_bin="$(command -v ip6tables)"
      clean_iptables_chain "$ip6t_bin" filter "$table"
    fi
  fi
}

apply_dns_nat_iptables_family() {
  tool="$1"
  chain="$2"
  loopback="$3"
  target_port="$4"

  ensure_iptables_chain "$tool" nat "$chain"
  if ! (
    set -e
    "$tool" -w -t nat -A "$chain" -d "$loopback" -p udp --dport 53 -j REDIRECT --to-ports "$target_port"
    "$tool" -w -t nat -A "$chain" -d "$loopback" -p tcp --dport 53 -j REDIRECT --to-ports "$target_port"
    unlink_iptables_output_jumps "$tool" nat "$chain"
    "$tool" -w -t nat -I OUTPUT 1 -j "$chain"
  ); then
    clean_iptables_chain "$tool" nat "$chain" || true
    return 1
  fi
}

cmd_dns_nat_apply() {
  [ "$#" -eq 3 ] || die "dns-nat-apply expects 3 arguments"
  backend="$1"
  table="$2"
  target_port="$3"

  validate_backend "$backend"
  validate_dns_nat_table "$table"
  validate_uint_range "$target_port" 1025 65535 "target port"

  if [ "$backend" = "nft" ]; then
    batch="add table ip ${table}
flush table ip ${table}
add chain ip ${table} ${table} { type nat hook output priority -100; policy accept; }
add rule ip ${table} ${table} ip daddr 127.0.0.1 udp dport 53 redirect to :${target_port}
add rule ip ${table} ${table} ip daddr 127.0.0.1 tcp dport 53 redirect to :${target_port}
"
    if ipv6_kernel_enabled; then
      batch="${batch}add table ip6 ${table}
flush table ip6 ${table}
add chain ip6 ${table} ${table} { type nat hook output priority -100; policy accept; }
add rule ip6 ${table} ${table} ip6 daddr ::1 udp dport 53 redirect to :${target_port}
add rule ip6 ${table} ${table} ip6 daddr ::1 tcp dport 53 redirect to :${target_port}
"
    fi
    run_nft_batch "$batch"
  else
    ipt_bin="$(command -v iptables)" || die "iptables binary not found"
    apply_dns_nat_iptables_family "$ipt_bin" "$table" "127.0.0.1" "$target_port"
    if ipv6_kernel_enabled && command -v ip6tables >/dev/null 2>&1; then
      ip6t_bin="$(command -v ip6tables)"
      if ! apply_dns_nat_iptables_family "$ip6t_bin" "$table" "::1" "$target_port"; then
        clean_iptables_chain "$ipt_bin" nat "$table" || true
        die "ip6tables dns-nat-apply failed; rolled back iptables nat chain"
      fi
    fi
  fi
}

cmd_dns_nat_cleanup() {
  [ "$#" -eq 3 ] || die "dns-nat-cleanup expects 3 arguments"
  backend="$1"
  table="$2"
  target_port="$3"

  validate_backend "$backend"
  validate_dns_nat_table "$table"
  validate_uint_range "$target_port" 1025 65535 "target port"

  if [ "$backend" = "nft" ]; then
    clean_nft_table ip "$table"
    if ipv6_kernel_enabled; then
      clean_nft_table ip6 "$table"
    fi
  else
    ipt_bin="$(command -v iptables)" || die "iptables binary not found"
    clean_iptables_chain "$ipt_bin" nat "$table"
    if ipv6_kernel_enabled && command -v ip6tables >/dev/null 2>&1; then
      ip6t_bin="$(command -v ip6tables)"
      clean_iptables_chain "$ip6t_bin" nat "$table"
    fi
  fi
}

group_exists() {
  target_group="$1"
  if command -v getent >/dev/null 2>&1; then
    getent group "$target_group" >/dev/null 2>&1 && return 0
    return 1
  fi
  if [ -r /etc/group ] && command -v awk >/dev/null 2>&1; then
    awk -F: -v g="$target_group" '$1 == g { found = 1 } END { exit !found }' /etc/group
    return $?
  fi
  return 1
}

resolve_uid_user() {
  target_uid="$1"
  is_uint "$target_uid" || return 1
  if command -v getent >/dev/null 2>&1; then
    user="$(getent passwd "$target_uid" 2>/dev/null | cut -d: -f1 || true)"
    if [ -n "$user" ]; then
      printf '%s' "$user"
      return 0
    fi
    return 1
  fi
  if [ -r /etc/passwd ] && command -v awk >/dev/null 2>&1; then
    user="$(awk -F: -v u="$target_uid" '$3 == u { print $1; exit }' /etc/passwd || true)"
    if [ -n "$user" ]; then
      printf '%s' "$user"
      return 0
    fi
  fi
  return 1
}

user_in_group() {
  target_user="$1"
  target_group="$2"
  command -v id >/dev/null 2>&1 || return 1
  groups_out="$(id -Gn "$target_user" 2>/dev/null || true)"
  set -f
  for grp in $groups_out; do
    if [ "$grp" = "$target_group" ]; then
      set +f
      return 0
    fi
  done
  set +f
  return 1
}

resolve_stage_group() {
  invoking_uid="${PKEXEC_UID:-${SUDO_UID:-}}"
  if [ -n "$invoking_uid" ] && is_uint "$invoking_uid" && [ "$invoking_uid" -gt 0 ]; then
    invoking_user="$(resolve_uid_user "$invoking_uid" || true)"
    if [ -n "$invoking_user" ]; then
      if user_in_group "$invoking_user" "wheel" && group_exists "wheel"; then
        printf '%s' "wheel"
        return 0
      fi
      if user_in_group "$invoking_user" "sudo" && group_exists "sudo"; then
        printf '%s' "sudo"
        return 0
      fi
      if command -v id >/dev/null 2>&1; then
        primary_gid="$(id -g "$invoking_user" 2>/dev/null || true)"
        if [ -n "$primary_gid" ] && is_uint "$primary_gid" && [ "$primary_gid" -gt 0 ]; then
          printf '%s' "$primary_gid"
          return 0
        fi
      fi
    fi
  fi
  if group_exists "wheel"; then
    printf '%s' "wheel"
    return 0
  fi
  if group_exists "sudo"; then
    printf '%s' "sudo"
    return 0
  fi
  printf '%s' "0"
}

cmd_stage_nfqws() {
  [ "$#" -eq 0 ] || die "stage-nfqws takes no arguments"
  is_hex64_lower "$EXPECTED_NFQWS_SHA256" || die "helper expected nfqws sha256 is not configured"

  install_bin="$(command -v install)" || die "install binary not found"
  mktemp_bin="$(command -v mktemp)" || die "mktemp binary not found"
  head_bin="$(command -v head)" || die "head binary not found"
  wc_bin="$(command -v wc)" || die "wc binary not found"
  sha256_bin="$(command -v sha256sum)" || die "sha256sum binary not found"
  chown_bin="$(command -v chown)" || die "chown binary not found"
  chmod_bin="$(command -v chmod)" || die "chmod binary not found"
  setcap_bin="$(command -v setcap)" || die "setcap binary not found"
  mv_bin="$(command -v mv)" || die "mv binary not found"

  stage_group="$(resolve_stage_group)"
  "$install_bin" -d -o 0 -g "$stage_group" -m 0750 "$STAGE_DIR"
  "$chown_bin" "0:${stage_group}" "$STAGE_DIR"
  "$chmod_bin" 0750 "$STAGE_DIR"

  tmp_file="$("$mktemp_bin" "${STAGE_DIR}/.nfqws-stage.XXXXXX")"
  trap 'if [ -n "${tmp_file:-}" ]; then rm -f "$tmp_file"; fi' EXIT HUP INT TERM
  "$chmod_bin" 0600 "$tmp_file"

  "$head_bin" -c "$MAX_NFQWS_READ_BYTES" > "$tmp_file"
  byte_count="$("$wc_bin" -c < "$tmp_file" | tr -d '[:space:]')"
  is_uint "$byte_count" || die "failed to measure staged nfqws size"
  if [ "$byte_count" -eq 0 ] || [ "$byte_count" -gt "$MAX_NFQWS_BYTES" ]; then
    die "staged nfqws size out of bounds"
  fi

  digest_line="$("$sha256_bin" "$tmp_file")"
  actual_sha256="${digest_line%% *}"
  if [ "$actual_sha256" != "$EXPECTED_NFQWS_SHA256" ]; then
    die "staged nfqws sha256 mismatch"
  fi

  "$chown_bin" "0:${stage_group}" "$tmp_file"
  "$chmod_bin" 0550 "$tmp_file"
  "$setcap_bin" cap_net_admin,cap_net_raw=ep "$tmp_file"
  "$mv_bin" -f "$tmp_file" "$STAGED_NFQWS_PATH"
  tmp_file=""
}

if [ "$#" -lt 1 ]; then
  die "missing subcommand"
fi

subcommand="$1"
shift

case "$subcommand" in
  filter-apply) cmd_filter_apply "$@" ;;
  filter-cleanup) cmd_filter_cleanup "$@" ;;
  killswitch-apply) cmd_killswitch_apply "$@" ;;
  killswitch-cleanup) cmd_killswitch_cleanup "$@" ;;
  dns-nat-apply) cmd_dns_nat_apply "$@" ;;
  dns-nat-cleanup) cmd_dns_nat_cleanup "$@" ;;
  stage-nfqws) cmd_stage_nfqws "$@" ;;
  *) die "unknown subcommand" ;;
esac
