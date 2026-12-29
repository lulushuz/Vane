#!/bin/sh
set -eu

case "${1:-}" in
  remove|purge) ;;
  *) exit 0 ;;
esac

ROOT="${VANE_UNINSTALL_ROOT:-}"

clean_nft_tables() {
  nft_bin=""
  if [ -x /usr/sbin/nft ]; then
    nft_bin="/usr/sbin/nft"
  elif [ -x /sbin/nft ]; then
    nft_bin="/sbin/nft"
  else
    return 0
  fi

  "$nft_bin" list tables 2>/dev/null | while IFS=' ' read -r kw family table _rest; do
    [ "$kw" = "table" ] || continue
    case "$family" in
      ip|ip6|inet) ;;
      *) continue ;;
    esac
    case "$table" in
      vane_tbl_*|vane_ks_*|vane_dns_nat_*) ;;
      *) continue ;;
    esac
    case "$table" in
      ''|*[!A-Za-z0-9_-]*) continue ;;
    esac
    "$nft_bin" delete table "$family" "$table" >/dev/null 2>&1 || true
  done
}

clean_iptables_table_tool() {
  tool="$1"
  table="$2"
  prefix="$3"

  "$tool" -w -t "$table" -S 2>/dev/null | while IFS=' ' read -r flag chain _rest; do
    [ "$flag" = "-N" ] || continue
    [ -z "${_rest:-}" ] || continue
    case "$chain" in
      "${prefix}"*) ;;
      *) continue ;;
    esac
    case "$chain" in
      ''|*[!A-Za-z0-9_-]*) continue ;;
    esac
    i=0
    while [ "$i" -lt 16 ]; do
      i=$((i + 1))
      "$tool" -w -t "$table" -D OUTPUT -j "$chain" >/dev/null 2>&1 || break
    done
    "$tool" -w -t "$table" -F "$chain" >/dev/null 2>&1 || true
    "$tool" -w -t "$table" -X "$chain" >/dev/null 2>&1 || true
  done
}

clean_iptables_chains() {
  for bin_name in iptables ip6tables; do
    tool_bin=""
    if [ -x "/usr/sbin/${bin_name}" ]; then
      tool_bin="/usr/sbin/${bin_name}"
    elif [ -x "/sbin/${bin_name}" ]; then
      tool_bin="/sbin/${bin_name}"
    else
      continue
    fi
    clean_iptables_table_tool "$tool_bin" mangle vane_chn_
    clean_iptables_table_tool "$tool_bin" filter vane_ks_
    clean_iptables_table_tool "$tool_bin" nat vane_dns_nat_
  done
}

stop_vane_processes() {
  matched_pids=""
  for comm_path in /proc/[0-9]*/comm; do
    [ -r "$comm_path" ] || continue
    pid="${comm_path#/proc/}"
    pid="${pid%/comm}"
    case "$pid" in
      ''|1|*[!0-9]*) continue ;;
    esac
    [ "$pid" != "$$" ] || continue
    IFS= read -r comm < "$comm_path" || continue
    case "$comm" in
      vane-dpi|nfqws|nfqws-*)
        kill -TERM "$pid" >/dev/null 2>&1 || true
        matched_pids="${matched_pids} ${pid}"
        ;;
    esac
  done
  if [ -n "$matched_pids" ]; then
    sleep 1 >/dev/null 2>&1 || true
    for pid in $matched_pids; do
      kill -KILL "$pid" >/dev/null 2>&1 || true
    done
  fi
}

is_loopback_only_dns() {
  family="$1"
  raw="$2"
  raw_unescaped="$(printf '%s' "$raw" | sed 's/\\:/:/g')"
  count=0
  old_ifs="$IFS"
  IFS=', 	'
  for token in $raw_unescaped; do
    [ -n "$token" ] || continue
    token="${token%%#*}"
    [ -n "$token" ] || continue
    [ "$token" = "--" ] && { IFS="$old_ifs"; return 1; }
    count=$((count + 1))
    case "$family:$token" in
      v4:127.0.0.1|v6:::1|any:127.0.0.1|any:::1) ;;
      *)
        IFS="$old_ifs"
        return 1
        ;;
    esac
  done
  IFS="$old_ifs"
  [ "$count" -gt 0 ]
}

restore_nmcli_loopback_dns() {
  nmcli_bin=""
  if [ -x "/usr/bin/nmcli" ]; then
    nmcli_bin="/usr/bin/nmcli"
  elif [ -x "/bin/nmcli" ]; then
    nmcli_bin="/bin/nmcli"
  else
    return 0
  fi

  "$nmcli_bin" -t -f NAME connection show --active 2>/dev/null | while IFS= read -r raw_conn; do
    [ -n "$raw_conn" ] || continue
    conn="$(printf '%s' "$raw_conn" | sed 's/\\:/:/g; s/\\\\/\\/g')"
    v4_dns="$("$nmcli_bin" -g ipv4.dns connection show "$conn" 2>/dev/null || true)"
    v6_dns="$("$nmcli_bin" -g ipv6.dns connection show "$conn" 2>/dev/null || true)"
    modified=0
    if is_loopback_only_dns v4 "$v4_dns"; then
      "$nmcli_bin" connection modify "$conn" ipv4.dns "" ipv4.ignore-auto-dns no >/dev/null 2>&1 || true
      modified=1
    fi
    if is_loopback_only_dns v6 "$v6_dns"; then
      "$nmcli_bin" connection modify "$conn" ipv6.dns "" ipv6.ignore-auto-dns no >/dev/null 2>&1 || true
      modified=1
    fi
    if [ "$modified" -eq 1 ]; then
      "$nmcli_bin" connection up "$conn" >/dev/null 2>&1 || true
    fi
  done
}

restore_resolvectl_loopback_dns() {
  resolvectl_bin=""
  if [ -x "/usr/bin/resolvectl" ]; then
    resolvectl_bin="/usr/bin/resolvectl"
  elif [ -x "/bin/resolvectl" ]; then
    resolvectl_bin="/bin/resolvectl"
  else
    return 0
  fi

  current_link=""
  in_dns_servers=0
  collected_dns=""
  flush_link() {
    if [ -n "$current_link" ] && is_loopback_only_dns any "$collected_dns"; then
      case "$current_link" in
        ''|*[!A-Za-z0-9_.:-]*) ;;
        *) "$resolvectl_bin" revert "$current_link" >/dev/null 2>&1 || true ;;
      esac
    fi
  }

  "$resolvectl_bin" status 2>/dev/null | {
    while IFS= read -r line; do
      case "$line" in
        Link\ *"("*")"*)
          flush_link
          in_dns_servers=0
          collected_dns=""
          current_link="${line#*(}"
          current_link="${current_link%%)*}"
          ;;
        Global)
          flush_link
          in_dns_servers=0
          collected_dns=""
          current_link=""
          ;;
        *"DNS Servers:"*)
          if [ -n "$current_link" ]; then
            in_dns_servers=1
            vals="${line#*DNS Servers:}"
            collected_dns="${collected_dns} ${vals}"
          fi
          ;;
        *:* )
          in_dns_servers=0
          ;;
        *)
          if [ "$in_dns_servers" -eq 1 ] && [ -n "$current_link" ]; then
            collected_dns="${collected_dns} ${line}"
          fi
          ;;
      esac
    done
    flush_link
  }
}

restore_loopback_dns() {
  restore_nmcli_loopback_dns
  restore_resolvectl_loopback_dns
}

if [ -z "$ROOT" ]; then
  stop_vane_processes
  clean_nft_tables
  clean_iptables_chains
  restore_loopback_dns
fi

rm -f \
  "${ROOT}/usr/local/libexec/vane-net-helper" \
  "${ROOT}/usr/share/polkit-1/actions/com.vane.dpi.net-helper.policy" \
  "${ROOT}/etc/polkit-1/rules.d/50-vane-dpi.rules" \
  "${ROOT}/var/lib/vane/nfqws-x86_64-unknown-linux-gnu"

rmdir "${ROOT}/var/lib/vane" 2>/dev/null || true
