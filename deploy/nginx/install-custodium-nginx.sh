#!/usr/bin/env bash
# Root install of deploy/nginx/custodium.arcanada.ai.conf on the production host, from a checkout of main.
#
#   install-custodium-nginx.sh <sha256 of the conf>   install, test, reload; restore the previous file on any failure
#
# The digest argument pins the reviewed bytes: a conf that does not hash to it is refused before anything changes.
# nginx -t runs before the change (a broken host config is not made worse) and after it; a failed test or reload
# restores the previous file (or removes the new one) and reloads again.
set -euo pipefail
IFS=$'\n\t'
readonly PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
[[ "$(id -u)" -eq 0 ]] || { echo 'must run as root' >&2; exit 1; }
[[ $# -eq 1 && "$1" =~ ^[0-9a-f]{64}$ ]] || { echo 'usage: install-custodium-nginx.sh <sha256>' >&2; exit 2; }
src="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/custodium.arcanada.ai.conf"
[[ -f "$src" && ! -L "$src" ]] || { echo "no conf at $src" >&2; exit 1; }
actual="$(sha256sum "$src" | cut -d' ' -f1)"
[[ "$actual" == "$1" ]] || { echo "conf sha256 mismatch: $actual" >&2; exit 1; }
avail=/etc/nginx/sites-available/custodium.arcanada.ai.conf
enabled=/etc/nginx/sites-enabled/custodium.arcanada.ai.conf
nginx -t -q || { echo 'nginx -t fails before the change; nothing installed' >&2; exit 1; }
backup=""
if [[ -e "$avail" ]]; then
  backup="$(mktemp /root/custodium-nginx-backup.XXXXXXXX)"
  cp -p "$avail" "$backup"
fi
had_link=no; [[ -L "$enabled" || -e "$enabled" ]] && had_link=yes
rollback() {
  echo 'install failed; restoring' >&2
  if [[ -n "$backup" ]]; then cp -p "$backup" "$avail"; else rm -f "$avail"; fi
  [[ "$had_link" == no ]] && rm -f "$enabled"
  nginx -t -q && systemctl reload nginx || echo 'ROLLBACK_NGINX_TEST_FAILED: inspect by hand' >&2
  exit 1
}
install -m 0644 -o root -g root "$src" "$avail.new"
mv -T "$avail.new" "$avail"
[[ -L "$enabled" ]] || ln -s "$avail" "$enabled"
nginx -t -q || rollback
systemctl reload nginx || rollback
echo "CUSTODIUM_NGINX_INSTALLED sha256=$actual backup=${backup:-none}"
