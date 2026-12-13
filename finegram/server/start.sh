#!/bin/sh
set -eu

client_secret=${MTPROXY_SECRET:?Set MTPROXY_SECRET in a local environment file}
case "$client_secret" in
    *[!0-9a-f]*) printf '%s\n' 'MTPROXY_SECRET must contain lowercase hex digits.' >&2; exit 1 ;;
esac
test "${#client_secret}" -eq 32 || {
    printf '%s\n' 'MTPROXY_SECRET must be 16 bytes (32 hex digits).' >&2
    exit 1
}
unset MTPROXY_SECRET

refresh() {
    source_url=$1
    filename=$2
    temp=$(mktemp "./$filename.XXXXXX")
    if curl --proto '=https' -fsS --connect-timeout 8 --max-time 25 -o "$temp" "$source_url" && test -s "$temp"; then
        mv -f "$temp" "$filename"
    else
        rm -f "$temp"
        test -s "$filename"
    fi
}

refresh https://core.telegram.org/getProxySecret proxy-secret
refresh https://core.telegram.org/getProxyConfig proxy-multi.conf

exec /usr/local/bin/mtproto-proxy -u nobody -p 8888 -H 8443 -S "$client_secret" \
    --aes-pwd proxy-secret proxy-multi.conf -M 1
