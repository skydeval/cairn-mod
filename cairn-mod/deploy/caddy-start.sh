#!/bin/sh
# Starts Caddy for the compose setup and keeps its certificate handling in
# step with what cairn says about Cloudflare.
#
# cairn writes cloudflare.caddy into the folder it shares with this
# container when the site is behind Cloudflare's proxy (the setup wizard's
# checkbox, or Configure, Proxy), and removes it when it is not. This script
# reads that every few seconds and reloads Caddy on a change:
#
#   no file                  a public certificate for the domain; Caddy's
#                            internal certificate is served until one is
#                            issued.
#   the file, and an origin  no public certificate is asked for; the origin
#   certificate              certificate is served (Cloudflare SSL mode
#                            "Full (strict)").
#   the file alone           no public certificate is asked for; the internal
#                            certificate is served (SSL mode "Full").
#
# With the file, Caddy takes the client address from CF-Connecting-IP on
# connections from Cloudflare's addresses (the file lists them). Cloudflare's
# "Flexible" mode is not supported: plain HTTP is only ever redirected.
#
# The origin certificate is config/proxy/cloudflare-origin.pem and its key
# config/proxy/cloudflare-origin.key, beside docker-compose.yml.
#
# `sh caddy-start.sh validate` checks the Caddyfile as it would run now.
set -eu

proxy_dir=/srv/cairn-proxy
cert=/etc/cairn-proxy/cloudflare-origin.pem
key=/etc/cairn-proxy/cloudflare-origin.key
config=/etc/caddy/Caddyfile

mode() {
  if [ -f "$proxy_dir/cloudflare.caddy" ]; then
    if [ -f "$cert" ] && [ -f "$key" ]; then echo origin; else echo internal; fi
  else
    echo public
  fi
}

# The mode and the file's contents: a change to either is applied.
stamp() {
  echo "$(mode) $(cksum "$proxy_dir/cloudflare.caddy" 2>/dev/null || true)"
}

apply() {
  CAIRN_TLS="$1"
  case "$1" in
    public)
      CAIRN_CADDY_GLOBAL=""
      echo "cairn-proxy: not behind Cloudflare's proxy: getting a public certificate for ${CAIRN_DOMAIN:-the domain}; the internal certificate is served until one is issued"
      ;;
    origin)
      CAIRN_CADDY_GLOBAL="import $proxy_dir/cloudflare.caddy"
      echo "cairn-proxy: behind Cloudflare's proxy: serving the origin certificate in config/proxy; set Cloudflare's SSL mode to Full (strict). Flexible is not supported"
      ;;
    internal)
      CAIRN_CADDY_GLOBAL="import $proxy_dir/cloudflare.caddy"
      echo "cairn-proxy: behind Cloudflare's proxy: serving Caddy's internal certificate; set Cloudflare's SSL mode to Full. Flexible is not supported. For Full (strict), put an origin certificate in config/proxy (cloudflare-origin.pem and cloudflare-origin.key)"
      ;;
  esac
  # The twin's site takes the same certificate handling once it has a host.
  case "${CAIRN_KRYPHOCRON_DOMAIN:-http://}" in
    http://*) CAIRN_TWIN_TLS="" ;;
    *) CAIRN_TWIN_TLS="import tls_$1" ;;
  esac
  export CAIRN_TLS CAIRN_CADDY_GLOBAL CAIRN_TWIN_TLS
}

if [ "${1:-}" = validate ]; then
  apply "$(mode)"
  exec caddy validate --config "$config" --adapter caddyfile
fi

current="$(stamp)"
apply "$(mode)"
caddy run --config "$config" --adapter caddyfile &
pid=$!
trap 'kill -TERM "$pid" 2>/dev/null || true; wait "$pid" || true; exit 0' TERM INT

while kill -0 "$pid" 2>/dev/null; do
  sleep 5 &
  wait $! || true
  now="$(stamp)"
  if [ "$now" != "$current" ]; then
    apply "$(mode)"
    if caddy reload --config "$config" --adapter caddyfile; then
      current="$now"
    else
      echo "cairn-proxy: the reload failed; trying again"
    fi
  fi
done
wait "$pid"
