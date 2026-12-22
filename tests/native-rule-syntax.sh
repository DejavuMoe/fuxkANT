#!/usr/bin/env bash
# Run from the repository root. No firewall rules are applied.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

if [[ ${GITHUB_ACTIONS:-} == true ]] || ! command -v caddy >/dev/null; then
    curl -fsSL --retry 3 -o "$tmp/caddy.tar.gz" \
        https://github.com/caddyserver/caddy/releases/download/v2.11.9/caddy_2.11.9_linux_amd64.tar.gz
    echo "0e85544340290a16ce4bfb76fe7d65e9de1bf3a6e67f5ccfff30b30d27ea4c73e078077b7bf3e58ae60b6b12e44327705287059c775bca5782e8ee85ea7edd75  $tmp/caddy.tar.gz" | sha512sum -c -
    tar -xzf "$tmp/caddy.tar.gz" -C "$tmp" caddy
    export PATH="$tmp:$PATH"
fi

for profile in strict active-only; do
    echo "Checking $profile"
    rules="$PWD/rules/$profile"
    cat > "$tmp/nginx.conf" <<EOF
pid "$tmp/nginx.pid";
error_log stderr;
events {}
http {
    access_log off;
    client_body_temp_path "$tmp/body";
    proxy_temp_path "$tmp/proxy";
    fastcgi_temp_path "$tmp/fastcgi";
    uwsgi_temp_path "$tmp/uwsgi";
    scgi_temp_path "$tmp/scgi";
    include "$rules/nginx/00-anthropic-block-maps.conf";
    server {
        listen 127.0.0.1:8080;
        include "$rules/nginx/block-anthropic.conf";
    }
}
EOF
    nginx -t -e stderr -p "$tmp/" -c "$tmp/nginx.conf"

    cat > "$tmp/Caddyfile" <<EOF
{
	order abort before handle
}
import "$rules/caddy/block_anthropic.caddy"
http://127.0.0.1:8080 {
	import block_anthropic
	handle {
		respond "ok"
	}
}
EOF
    caddy validate --config "$tmp/Caddyfile" --adapter caddyfile
    sudo nft --check --file "$rules/nftables/anthropic.nft"
done

shopt -s globstar
for script in rules/**/*.sh; do
    bash -n "$script"
    shellcheck "$script"
done
