<div align="center">

# fuxkANT

**Comprehensive, self-updating L3/L4 & L7 firewall, reverse-proxy, WAF, and `robots.txt` rules to block Anthropic (`AP-2440`) infrastructure, crawlers, agentic browsers, CLI fetchers, and desktop browsers.**

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)
[![CI](https://github.com/DejavuMoe/fuxkANT/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)

**English** | [简体中文](docs/i18n/README.zh-CN.md) | [繁體中文](docs/i18n/README.zh-TW.md) | [日本語](docs/i18n/README.ja.md) | [한국어](docs/i18n/README.ko.md) | [Español](docs/i18n/README.es.md) | [Français](docs/i18n/README.fr.md) | [Deutsch](docs/i18n/README.de.md) | [Português](docs/i18n/README.pt-BR.md) | [Русский](docs/i18n/README.ru.md) | [العربية](docs/i18n/README.ar.md) | [हिन्दी](docs/i18n/README.hi.md)

</div>

---

## Why `fuxkANT`?

Blocking `AS399358` or `ClaudeBot` alone misses most Anthropic traffic:

1. **5 ASNs, not 1**: Under ARIN OrgID `AP-2440` (*Anthropic, PBC*), Anthropic holds **5 ASNs** (`AS399358`, `AS60808`, `AS4167`, `AS400243`, `AS401551`). `AS60808` actively announces `209.249.57.0/24` (frequently omitted by community blocklists), while the 3 silent reserve ASNs are pre-blocked at the WAF edge for zero-delay protection.
2. **90.9% of active IPs run outside Anthropic's own ASNs**: Anthropic's own ASNs announce only 768 IPv4 addresses; the remaining **7,702 active IPv4 addresses** are announced via **AWS (`AS16509`)** and **Google Cloud (`AS396982`)** (BYOIP + dedicated crawler/browser clusters), including `claude.com/crawling/bots.json` and the cloud-hosted agentic browser feed `claude.com/.well-known/sail` (zero overlap with `bots.json`).
3. **Local clients use residential/corporate IPs**: **Claude Code (`WebFetch`)** and the **Claude Desktop / Cowork** embedded Chromium browser originate from end-user networks and can only be blocked at Layer 7 via User-Agent fingerprints.
4. **Defense-in-depth against spoofing & container bypasses**:
   - Unconditional L7 User-Agent blocking also drops credential scanners spoofing `ClaudeBot` to probe `/.env`, `/.git`, and `/.claude/settings.json`.
   - Host firewall rules (`nftables`, `ufw`, `iptables`/`ipset`) explicitly hook **`FORWARD` / `ufw route` / `DOCKER-USER`** so Docker/Podman port-mapped containers cannot bypass `INPUT`.
   - Retired GCP `/32` IPs and false positives such as `Haiku-SearchBot` (operated by Clerk SAS, unrelated to Anthropic) are strictly excluded.

---

## Two Build Profiles

All rules and plain-text lists are deterministically generated from [`data/sources.json`](data/sources.json):

| Profile | Path | IPv4 Coverage | IPv6 Coverage | Best For |
| :--- | :--- | :--- | :--- | :--- |
| **`strict`** *(Recommended)* | [`rules/strict/`](rules/strict/) / [`lists/strict/`](lists/strict/) | **26 CIDRs (68,886 IPs)** — full ARIN `AP-2440` supernets (`153.61.0.0/16`, `160.79.104.0/21`) + `209.249.57.0/24` + `216.73.216.0/22` + 22 GCP `/32`s | **1 supernet (`2607:6bc0::/32`)** | Zero-blindspot blocking; automatically blocks new subnets allocated inside Anthropic's ARIN space |
| **`active-only`** | [`rules/active-only/`](rules/active-only/) / [`lists/active-only/`](lists/active-only/) | **27 CIDRs (8,470 IPs)** — narrows `153.61.0.0/16` to `153.61.208.0/20` + `153.61.224.0/22` | **3 active `/48`s** (`2607:6bc0::/48`, `2607:6bc0:11::/48`, `2607:6bc0:301::/48`) | Environments that only want actively announced/documented subnets |

---

## Quick Start (Copy & Deploy)

Replace `strict` with `active-only` in any path below if you prefer the narrowed profile.

### 1. Cloudflare WAF *(Free, Pro, Business & Enterprise)*

- **Recommended (All Plans, including Free)**: Copy [`rules/strict/cloudflare/waf-custom-rule-inline.txt`](rules/strict/cloudflare/waf-custom-rule-inline.txt) (~1,034 chars, well under the 4,096-char limit, zero `matches` operators, uses only 1 Custom Rule slot).
  - Go to **Security → Security rules → Create rule → Custom rules → Edit expression**, paste the expression, and set Action to **Block**.
- **Multi-zone Account List**: Import the headerless CSV [`rules/strict/cloudflare/anthropic_sources.csv`](rules/strict/cloudflare/anthropic_sources.csv) into an IP list named `anthropic_sources` (**Manage Account → Configurations → Lists**), then deploy [`rules/strict/cloudflare/waf-custom-rule-list.txt`](rules/strict/cloudflare/waf-custom-rule-list.txt).
- **Enterprise Bot Management**: Use [`rules/strict/cloudflare/waf-custom-rule-enterprise.txt`](rules/strict/cloudflare/waf-custom-rule-enterprise.txt) (includes Bot Detection IDs `33563859`, `33564301`, `33564303`).
- Do **not** use legacy *IP Access Rules* — Cloudflare rejects `/21`, `/22`, and `/32` IPv4 prefixes there.

### 2. Caddy (v2.8–v2.11+)

```bash
sudo install -d /etc/caddy/snippets
sudo cp rules/strict/caddy/block_anthropic.caddy /etc/caddy/snippets/block_anthropic.caddy
```

In your main `/etc/caddy/Caddyfile` (see [`rules/strict/caddy/Caddyfile.example`](rules/strict/caddy/Caddyfile.example)):

```caddyfile
{
	order abort before handle
}

import /etc/caddy/snippets/block_anthropic.caddy

example.com {
	import block_anthropic
	reverse_proxy 127.0.0.1:8080
}
```

```bash
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy
```

### 3. Nginx

```bash
sudo cp rules/strict/nginx/00-anthropic-block-maps.conf /etc/nginx/conf.d/
sudo install -d /etc/nginx/snippets
sudo cp rules/strict/nginx/block-anthropic.conf /etc/nginx/snippets/
```

Include the snippet near the top of every `server {}` block:

```nginx
include /etc/nginx/snippets/block-anthropic.conf;
```

```bash
sudo nginx -t && sudo systemctl reload nginx
```

### 4. nftables *(Recommended Linux Host Firewall — Host + Docker/Podman)*

```bash
sudo install -d /etc/nftables.d
sudo cp rules/strict/nftables/anthropic.nft /etc/nftables.d/anthropic.nft
sudo nft --check --file /etc/nftables.d/anthropic.nft
sudo nft --file /etc/nftables.d/anthropic.nft
```

Persist across reboots by appending `include "/etc/nftables.d/anthropic.nft"` to `/etc/nftables.conf` and enabling `nftables`:

```bash
sudo systemctl enable --now nftables
```

Rollback anytime: `sudo nft delete table inet block_anthropic`.

### 5. UFW *(Ubuntu / Debian)*

```bash
sudo bash rules/strict/ufw/block-anthropic-ufw.sh apply
# Remove:
sudo bash rules/strict/ufw/block-anthropic-ufw.sh remove
```

Uses `ufw prepend deny` and `ufw route prepend deny` so deny rules stay above existing allow rules across IPv4 and IPv6.

### 6. iptables / ip6tables *(with automatic `ipset` O(1) swap & `DOCKER-USER`)*

```bash
sudo bash rules/strict/iptables/block-anthropic-iptables.sh apply
# Remove:
sudo bash rules/strict/iptables/block-anthropic-iptables.sh remove
```

Automatically uses `ipset` (`hash:net` + atomic `ipset swap`) if installed, or falls back to standalone `ANTHROPIC_BLOCK` / `ANTHROPIC_BLOCK6` chains while protecting `INPUT`, `FORWARD`, and `DOCKER-USER`.

### 7. Protocol-Level Opt-Out (`robots.txt` + IETF AIPREF)

Deploy [`rules/robots/robots.txt`](rules/robots/robots.txt) at `/robots.txt` on your apex domain **and every subdomain**. It pairs all named tokens (`ClaudeBot`, `Claude-SearchBot`, `Claude-User`, `Claude-Agent`, `claude-code`, `Claude-Code`, `Claude-Web`, `anthropic-ai`) with IETF AIPREF `__usage_ai-training` so named-group precedence cannot override your training opt-out.

---

## Important Operational Caveats

- **Outbound calls to `api.anthropic.com`**: `160.79.104.0/21`, `153.61.0.0/16`, and `2607:6bc0::/32` include Anthropic's API endpoints. Stateless `input`/`forward` drops create a full bidirectional blackhole. If your server must still make outbound calls to Claude API, uncomment `# ct state established,related accept` in `anthropic.nft` (or filter inbound traffic at Cloudflare/Nginx/Caddy only).
- **Behind a CDN or Reverse Proxy**: Configure `trusted_proxies` (Caddy) or `ngx_http_realip_module` (Nginx) so client IP matchers inspect the real visitor IP rather than your proxy's IP.
- **RFC 9309 (`robots.txt`)**: Dropping connections silently (`DROP` / Nginx `444` / Caddy `abort`) avoids the RFC 9309 pitfall where a `403` on `/robots.txt` is treated by crawlers as "no restrictions".
- **Known Protocol Blind Spots**:
  - **Claude in Chrome extension**: Runs inside the end-user's Chrome browser using residential IP and standard Chrome UA — indistinguishable at the HTTP layer.
  - **Third-party search index (Brave Search)**: Claude's web search tool uses Brave Search as a subprocessor. Even when direct Anthropic crawling is blocked, snippets indexed by Brave may still be retrieved unless you also restrict general search indexing (`noindex` / `Googlebot` robots directives).

---

## Post-Deployment Verification

Run these 4 checks after deploying your rules (expect `Empty reply from server` on Nginx/Caddy, or `HTTP 403` on Cloudflare):

```bash
# 1. Official pretraining crawler (ClaudeBot)
curl -i -A "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)" https://your-domain.example/

# 2. Cloud-hosted agentic browser (Claude-Agent)
curl -i -A "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-Agent/1.0) Chrome/153.0.0.0 Safari/537.36" https://your-domain.example/

# 3. Local developer CLI (Claude Code WebFetch)
curl -i -A "Claude-User (claude-code/2.1.84; +https://support.anthropic.com)" https://your-domain.example/

# 4. Claude Desktop / Cowork embedded browser
curl -i -A "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude/1.40609.0 Chrome/148.0.7778.280 Safari/537.36" https://your-domain.example/
```

On Linux hosts, inspect live firewall packet/byte drop counters:

```bash
sudo nft list table inet block_anthropic
# or
sudo iptables -L -v -n
```

---

## Automated Upstream Sync & Safety Circuit Breakers

[`scripts/sync_upstream.py`](scripts/sync_upstream.py) aggregates 4 unauthenticated official sources (ARIN RDAP `AP-2440`, RIPEstat BGP with `min_peers_seeing=10`, `claude.com/crawling/bots.json`, and `claude.com/.well-known/sail`) and passes every prefix through strict circuit breakers before updating [`data/sources.json`](data/sources.json) and regenerating all artifacts:

- Rejects any IPv4 prefix broader than `/16` or IPv6 prefix broader than `/32`
- Rejects private, CGNAT, loopback, link-local, multicast, and reserved bogon ranges
- Excludes Cloudflare (`AS13335`) edge ranges to prevent self-lockout
- Excludes retired GCP `/32` elastic IPs

```bash
python scripts/sync_upstream.py --dry-run
python scripts/generate.py --check
python scripts/validate.py
```

---

## Contributing & Maintenance

- **Contributors**: See [`CONTRIBUTING.md`](CONTRIBUTING.md) for how to submit IP/ASN updates, User-Agent additions, new firewall/WAF generators, and translations.
- **Maintainers & Coding Agents**: See [`AGENTS.md`](AGENTS.md) for architectural invariants and CI validation requirements.

## License

Licensed under the **MIT + NO CLAUDE License (`LicenseRef-MITNC-1.0`)** — see [`LICENSE`](LICENSE) (based on [the-shop/mitnc](https://github.com/the-shop/mitnc)).
