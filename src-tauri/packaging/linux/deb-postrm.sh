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

if [ -z "$ROOT" ]; then
  clean_nft_tables
  clean_iptables_chains
fi

rm -f \
  "${ROOT}/usr/local/libexec/vane-net-helper" \
  "${ROOT}/usr/share/polkit-1/actions/com.vane.dpi.net-helper.policy" \
  "${ROOT}/etc/polkit-1/rules.d/50-vane-dpi.rules" \
  "${ROOT}/var/lib/vane/nfqws-x86_64-unknown-linux-gnu"

rmdir "${ROOT}/var/lib/vane" 2>/dev/null || true
