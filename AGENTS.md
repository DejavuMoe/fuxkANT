# AGENTS.md — Maintainer & AI Agent Guide for fuxkANT

This document defines the architecture, invariants, safety rules, and maintenance workflows for `fuxkANT`. Both human maintainers and automated coding agents must follow these guidelines.

## 1. Repository Purpose & Scope

`fuxkANT` is an open-source, multi-platform network and application-layer rule repository for blocking **Anthropic, PBC** (ARIN OrgID `AP-2440`) infrastructure, crawlers, cloud-hosted agentic browsers, CLI fetchers, desktop embedded browsers, and server-side connectors.

- **Default branch**: `master`
- **License**: MIT + NO CLAUDE License (`LicenseRef-MITNC-1.0`, see `LICENSE`). Never relicense files or strip Section 2 (NO CLAUDE EXCLUSION).
- **Single Source of Truth**: [`data/sources.json`](data/sources.json).

## 2. Repository Architecture

```text
data/
  sources.json                 # Canonical dataset (ASNs, CIDRs, UAs, Bot IDs, safety circuit breakers)
scripts/
  common.py                    # CIDR parsing, collapsing, and safety circuit breakers
  generate.py                  # Deterministic generator for lists/ and rules/ (supports --check)
  sync_upstream.py             # Unauthenticated upstream aggregator (ARIN RDAP, RIPEstat, bots.json, SAIL)
  validate.py                  # Rule syntax, semantic, regex, limit, and safety validator
lists/
  strict/                      # Plain-text lists (ipv4.txt, ipv6.txt, cidrs.txt, asns.txt, user-agents.txt)
  active-only/                 # Narrowed active-subnet plain-text lists
rules/
  strict/                      # Recommended zero-blindspot configs (68,886 IPv4 + 1 IPv6 /32)
    caddy/                     # block_anthropic.caddy + Caddyfile.example
    nginx/                     # 00-anthropic-block-maps.conf + block-anthropic.conf
    nftables/                  # anthropic.nft (dual-stack inet table, input + forward hooks)
    ufw/                       # block-anthropic-ufw.sh (prepend + route prepend)
    iptables/                  # block-anthropic-iptables.sh (ipset swap + pure-chain fallback + DOCKER-USER)
    cloudflare/                # Free inline rule, Account List rule, Enterprise Bot ID rule, CSV list
  active-only/                 # Active-subnet-only configs (8,470 IPv4 + 3 IPv6 /48)
  robots/
    robots.txt                 # Named tokens + IETF AIPREF __usage_ai-training
docs/
  i18n/                        # Localized README translations (11 languages + root English README.md)
tests/                         # Automated unit, generator, safety, and syntax validation tests
.github/
  workflows/                   # CI validation and scheduled upstream synchronization workflows
```

## 3. Golden Rules for Edits

1. **Never hand-edit generated files** under `lists/` or `rules/`. Always modify `data/sources.json` or `scripts/generate.py`, then regenerate:
   ```bash
   python scripts/generate.py
   python scripts/generate.py --check
   ```
2. **Preserve LF line endings (`\n`)** across all scripts, configs, lists, and workflows (`.gitattributes` enforces LF; Windows CRLF breaks bash scripts and Linux firewall configs).
3. **Keep core scripts dependency-free**: `scripts/common.py`, `scripts/generate.py`, `scripts/sync_upstream.py`, and `scripts/validate.py` must run on Python 3.11+ standard library only (`ipaddress`, `json`, `tomllib`, `urllib`, `re`, `pathlib`).
4. **Never add unverified or unrelated ranges/tokens**:
   - Do **not** add `Haiku-SearchBot` (operated by Clerk SAS, a French legal AI company unrelated to Anthropic).
   - Do **not** re-introduce retired GCP `/32` IPs (`34.162.46.92/32`, `34.162.102.82/32`, `34.162.136.91/32`, `34.162.142.92/32`, `34.162.183.95/32`) — released cloud IPs are reassigned to unrelated tenants.
   - Do **not** use reverse DNS (PTR) validation for Anthropic IPs; `160.79.104.0/23` retains stale third-party PTR records (`juilliard.edu`, `lincolncenter.org`) and Anthropic publishes no rDNS verification scheme.

## 4. Safety Circuit Breakers (Non-Negotiable)

All changes to `data/sources.json` and all upstream sync runs must pass these invariants in `scripts/common.py`:

- **Prefix-length floor**: Reject any IPv4 prefix broader than `/16` and any IPv6 prefix broader than `/32`.
- **No bogons or private space**: Reject RFC1918, CGNAT (`100.64.0.0/10`), loopback, link-local, multicast, documentation, or reserved ranges.
- **No infrastructure self-lockout**: Reject any range overlapping Cloudflare (`AS13335`) edge ranges (`safety.protected_cidrs`).
- **Retired IP guard**: Reject any prefix matching `safety.retired_ips`.
- **Canonical collapsed profiles**: Within each profile (`strict` and `active-only`), prefixes must be strictly canonical (`strict=True`), deduplicated, and free of overlaps.

## 5. Platform-Specific Syntax Invariants

Do not weaken or simplify these engineering safeguards when modifying `scripts/generate.py`:

- **Caddy**:
  - `Caddyfile.example` must declare `order abort before handle` in the global options block because Caddy's default directive order executes `handle`/`handle_path`/`route` before `abort`.
  - Keep `@anthropic_client_ip`, `@anthropic_remote_ip`, `@anthropic_ua`, and `@anthropic_referer` as **separate named matchers** (conditions inside one matcher block are AND-ed).
- **Nginx**:
  - Use `geo` (radix tree) in `http {}` and `map` for UA/Referer regexes, returning `444` with `reset_timedout_connection on;` in `server {}`.
  - Double-escape backslashes inside single-quoted Nginx regex strings (`\\b`, `\\.`).
- **nftables**:
  - Begin with `table inet block_anthropic` followed by `delete table inet block_anthropic` for atomic idempotent reloads via `nft -f`.
  - Use `flags interval` and `auto-merge` on both sets.
  - Hook **both** `input` and `forward` at `priority -10` so Docker/Podman DNAT traffic cannot bypass host filtering.
  - Retain commented `# ct state established,related accept` hints for hosts that need outbound calls to `api.anthropic.com`.
- **UFW**:
  - Always use `ufw prepend deny` and `ufw route prepend deny` (never plain `ufw deny` or `ufw insert 1`, which fail on existing allow rules or dual-stack IPv6 numbering).
- **iptables / ip6tables**:
  - Prefer `ipset` (`hash:net` + temp-set `ipset swap`) with automatic fallback to dedicated `ANTHROPIC_BLOCK` / `ANTHROPIC_BLOCK6` chains.
  - Hook `INPUT`, `FORWARD`, and `DOCKER-USER` (when present) for both IPv4 and IPv6.
- **Cloudflare**:
  - Never recommend legacy IP Access Rules (they reject `/21`, `/22`, and `/32` subnets).
  - `waf-custom-rule-inline.txt` must stay **under 4,096 characters** and must **never use `matches`** (Business/Enterprise-only operator) so Free-tier users can paste it directly into a single Custom Rule.
  - `anthropic_sources.csv` must be **headerless** (`cidr,description`).
- **robots.txt**:
  - List every named Anthropic token (`ClaudeBot`, `Claude-SearchBot`, `Claude-User`, `Claude-Agent`, `claude-code`, `Claude-Code`, `Claude-Web`, `anthropic-ai`) **alongside** `__usage_ai-training` because Anthropic gives named groups precedence over the generic IETF AIPREF group.

## 6. Upstream Sources & Sync Cadence

| Source | Endpoint | Format | Recommended Cadence |
| :--- | :--- | :--- | :--- |
| ARIN RDAP (`AP-2440`) | `https://rdap.arin.net/registry/entity/AP-2440` | `rdap+json` | Every 24h |
| RIPEstat BGP | `https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}` | JSON (`min_peers_seeing=10`) | Every 24h |
| Anthropic Crawlers | `https://claude.com/crawling/bots.json` | JSON | Every 1–6h |
| Anthropic SAIL | `https://claude.com/.well-known/sail` | TOML (`draft-kelley-webbotauth-sail-00`) | Every 45–60m (never < 30m) |

Note: `.well-known/sail` may list bare IPv4/IPv6 addresses without prefix masks; `sync_upstream.py` normalizes bare IPs to `/32` or `/128`.

## 7. Local Validation Commands

Run the full validation suite before committing or opening a PR:

```bash
python scripts/generate.py --check
python scripts/validate.py
python -m unittest discover -s tests -v
```

When running on Linux (or in CI), also verify with native tooling:
- `nginx -t` (with a wrapper test config including `00-anthropic-block-maps.conf` and `block-anthropic.conf`)
- `caddy validate` (with a wrapper config importing `block_anthropic.caddy`)
- `nft --check --file rules/<profile>/nftables/anthropic.nft`
- `bash -n` and `shellcheck` on all `.sh` scripts

## 8. Documentation & i18n Maintenance

- `README.md` (English) is the canonical user-facing documentation.
- Translations live in `docs/i18n/README.<locale>.md` (`zh-CN`, `zh-TW`, `ja`, `ko`, `es`, `fr`, `de`, `pt-BR`, `ru`, `ar`, `hi`).
- When updating IP counts, deployment paths, or verification commands in `README.md`, update the corresponding numbers/paths in `docs/i18n/README.*.md` and ensure every language switcher link remains valid.
