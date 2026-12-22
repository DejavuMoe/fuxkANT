# Contributing to fuxkANT

Thank you for helping keep `fuxkANT` accurate, safe, and comprehensive! Because firewall and WAF rules directly affect production servers, all contributions must follow strict verification and safety standards.

## License Agreement

By submitting a pull request or contribution to this repository, you agree that your contribution is licensed under the **MIT + NO CLAUDE License (`LicenseRef-MITNC-1.0`)** as specified in [`LICENSE`](LICENSE).

## Core Principle: Single Source of Truth

**Never edit generated files under `rules/` or `lists/` by hand.**

All platform rules and raw lists are deterministically generated from [`data/sources.json`](data/sources.json) by [`scripts/generate.py`](scripts/generate.py). Pull requests that edit generated artifacts without updating `data/sources.json` or `scripts/generate.py` will fail CI drift checks.

---

## 1. Updating IP Ranges (CIDRs) or ASNs

### Option A: Automated Upstream Sync (Preferred)

Run the upstream sync tool to query ARIN RDAP (`AP-2440`), RIPEstat BGP (`min_peers_seeing=10`), `claude.com/crawling/bots.json`, and `claude.com/.well-known/sail`:

```bash
python scripts/sync_upstream.py --dry-run
python scripts/sync_upstream.py --generate
```

### Option B: Manual Update to `data/sources.json`

When adding or removing an ASN or CIDR manually, include **authoritative provenance** in your PR description:

- **ARIN RDAP / WHOIS**: Direct link or RDAP snippet showing ownership by `AP-2440` (`Anthropic, PBC` / `ANTHR5-ARIN`).
- **BGP Announcement**: RIPEstat or Looking Glass evidence showing the prefix is actively announced by an `AP-2440` ASN with at least `min_peers_seeing >= 10` (to avoid transient BGP route leaks).
- **Official Anthropic Feed / Docs**: Snapshot timestamp from `https://claude.com/crawling/bots.json`, `https://claude.com/.well-known/sail`, or official Anthropic IP documentation.

#### Profile Placement Guidelines

- **`strict`** (default recommended): Use full ARIN-owned supernets (`153.61.0.0/16`, `160.79.104.0/21`, `2607:6bc0::/32`) plus external cloud/ASN prefixes (`209.249.57.0/24`, `216.73.216.0/22`, and GCP `/32` nodes outside the supernets).
- **`active-only`**: Replace broad supernets with only actively announced/documented subnets (e.g., `153.61.208.0/20`, `153.61.224.0/22`, and active IPv6 `/48`s).
- **Retiring Cloud IPs**: When Anthropic removes a GCP or AWS `/32` elastic IP from `bots.json` or `.well-known/sail`, remove it from `prefixes` and add it to `safety.retired_ips` in `data/sources.json` so future syncs or PRs cannot accidentally re-block an IP reassigned to an unrelated cloud tenant.

#### Safety Requirements

Your change must pass all circuit breakers:
- No IPv4 prefix broader than `/16`; no IPv6 prefix broader than `/32`.
- No private, CGNAT, loopback, link-local, multicast, or bogon ranges.
- No overlap with Cloudflare (`AS13335`) or other protected CDN ranges.
- No uncollapsed or overlapping CIDRs within the same profile.

---

## 2. Adding or Updating User-Agent Signatures

To add a new Anthropic User-Agent token or Cloudflare Bot Management ID:

1. Provide **observed raw HTTP User-Agent samples** (server logs, official Anthropic documentation, or Cloudflare Bot Directory references).
2. Verify **zero false positives** against unrelated bots or browsers.
   - Example: Do **not** submit `Haiku-SearchBot` (operated by Clerk SAS, unrelated to Anthropic).
3. Update `user_agents` in `data/sources.json` (and regex patterns in `scripts/generate.py` if needed).
4. Verify that:
   - `rules/strict/cloudflare/waf-custom-rule-inline.txt` stays well below Cloudflare's **4,096-character** limit and uses only Free-tier operators (no `matches`).
   - `rules/robots/robots.txt` includes the new token alongside `__usage_ai-training` (unless it is a local browser prefix like `Claude/` that does not parse `robots.txt`).
5. Add positive and negative matching test cases in `tests/`.

---

## 3. Adding a New Platform / Firewall Target

Contributions adding new platforms (for example: HAProxy, Traefik, Apache httpd, OpenBSD `pf`, MikroTik RouterOS, Envoy, AWS WAF, Fastly VCL) are welcome!

1. Implement a deterministic render function in `scripts/generate.py` generating outputs for both `strict` and `active-only` profiles under `rules/<profile>/<platform>/`.
2. Handle platform-specific pitfalls explicitly (e.g., proxy real-IP headers, Docker/NAT bypasses, IPv4+IPv6 dual-stack, atomic reload, and uninstall/rollback commands).
3. Add syntax and semantic checks for the new platform in `scripts/validate.py`, `tests/`, and `.github/workflows/`.
4. Document deployment and verification commands in `README.md`.

---

## 4. Updating Translations (`docs/i18n/`)

- Keep `README.md` (English) as the canonical reference.
- Translated files live at `docs/i18n/README.<locale>.md` using BCP-47 tags (`zh-CN`, `zh-TW`, `ja`, `ko`, `es`, `fr`, `de`, `pt-BR`, `ru`, `ar`, `hi`).
- Preserve all code blocks, paths (`../../rules/...`, `../../lists/...`), and the top language navigation bar across every README.

---

## 5. Pre-Submission Checklist

Before opening a pull request against `master`:

```bash
# 1. Regenerate all artifacts deterministically
python scripts/generate.py

# 2. Verify zero drift between data/sources.json and generated artifacts
python scripts/generate.py --check

# 3. Run comprehensive rule, syntax, regex, and safety validation
python scripts/validate.py

# 4. Run unit tests
python -m unittest discover -s tests -v
```

Please keep PRs focused (separate data updates from generator refactors or translation updates) and describe how you verified your changes.
