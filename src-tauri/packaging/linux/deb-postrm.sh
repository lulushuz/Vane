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

if [ -z "$ROOT" ]; then
  clean_nft_tables
fi

rm -f \
  "${ROOT}/usr/local/libexec/vane-net-helper" \
  "${ROOT}/usr/share/polkit-1/actions/com.vane.dpi.net-helper.policy" \
  "${ROOT}/etc/polkit-1/rules.d/50-vane-dpi.rules" \
  "${ROOT}/var/lib/vane/nfqws-x86_64-unknown-linux-gnu"

rmdir "${ROOT}/var/lib/vane" 2>/dev/null || true
