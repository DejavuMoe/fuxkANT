<div align="center">

# fuxkANT

**Umfassende, automatisch aktualisierbare L3/L4- und L7-Firewall-, Reverse-Proxy-, WAF- und `robots.txt`-Regeln zur Blockierung der gesamten Anthropic-Infrastruktur (`AP-2440`), Crawler, Cloud-Agent-Browser, CLI-Tools und integrierter Desktop-Browser.**

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](../../LICENSE)
[![CI](https://github.com/DejavuMoe/fuxkANT/actions/workflows/ci.yml/badge.svg)](../../.github/workflows/ci.yml)

[English](../../README.md) | [简体中文](./README.zh-CN.md) | [繁體中文](./README.zh-TW.md) | [日本語](./README.ja.md) | [한국어](./README.ko.md) | [Español](./README.es.md) | [Français](./README.fr.md) | **Deutsch** | [Português](./README.pt-BR.md) | [Русский](./README.ru.md) | [العربية](./README.ar.md) | [हिन्दी](./README.hi.md)

</div>

---

## Warum `fuxkANT`?

Das alleinige Blockieren von `AS399358` oder `ClaudeBot` verfehlt den Großteil des Anthropic-Datenverkehrs:

1. **5 ASNs statt nur 1**: Unter der ARIN-OrgID `AP-2440` (*Anthropic, PBC*) besitzt Anthropic **5 ASNs** (`AS399358`, `AS60808`, `AS4167`, `AS400243`, `AS401551`). `AS60808` kündigt aktiv `209.249.57.0/24` an (in gängigen Community-Listen oft übersehen), während die 3 Reserve-ASNs präventiv an der WAF-Edge blockiert werden.
2. **90,9 % der aktiven IPs liegen außerhalb eigener ASNs**: Eigene ASNs annoncieren nur 768 IPv4-Adressen; die übrigen **7.702 aktiven IPv4-Adressen** laufen über **AWS (`AS16509`)** und **Google Cloud (`AS396982`)**, einschließlich `claude.com/crawling/bots.json` und dem Cloud-Browser-Feed `claude.com/.well-known/sail`.
3. **Lokale Clients nutzen normale Endnutzer-IPs**: **Claude Code (`WebFetch`)** und der integrierte Browser von **Claude Desktop / Cowork** stammen aus privaten oder Unternehmensnetzen und erfordern eine L7-Filterung per User-Agent.
4. **Defense-in-Depth & Schutz vor Docker-Umgehung**:
   - L7-User-Agent-Filterung blockiert zugleich Credential-Scanner, die sich als `ClaudeBot` ausgeben, um `/.env`, `/.git` und `/.claude/settings.json` abzufragen.
   - `nftables`, `ufw` und `iptables`/`ipset` sichern **`FORWARD` / `ufw route` / `DOCKER-USER`** ab, sodass Docker/Podman-Portweiterleitungen `INPUT` nicht umgehen können.
   - Ausgemusterte GCP-`/32`-IPs sowie Fehlzuordnungen wie `Haiku-SearchBot` (betrieben von Clerk SAS, nicht Anthropic) sind strikt ausgeschlossen.

---

## Zwei Build-Profile

Alle Regeln und Listen werden deterministisch aus [`data/sources.json`](../../data/sources.json) über [`scripts/generate.py`](../../scripts/generate.py) generiert:

| Profil | Pfad | IPv4-Abdeckung | IPv6-Abdeckung | Geeignet für |
| :--- | :--- | :--- | :--- | :--- |
| **`strict`** *(Empfohlen)* | [`rules/strict/`](../../rules/strict/) / [`lists/strict/`](../../lists/strict/) | **26 CIDRs (68.886 IPs)** — vollständige ARIN-Supernets (`153.61.0.0/16`, `160.79.104.0/21`) + `209.249.57.0/24` + `216.73.216.0/22` + 22 GCP-`/32` | **1 Supernet (`2607:6bc0::/32`)** | Lückenlose Blockierung ohne blinde Flecken |
| **`active-only`** | [`rules/active-only/`](../../rules/active-only/) / [`lists/active-only/`](../../lists/active-only/) | **27 CIDRs (8.470 IPs)** — grenzt `153.61.0.0/16` auf `153.61.208.0/20` + `153.61.224.0/22` ein | **3 aktive `/48`** (`2607:6bc0::/48`, `2607:6bc0:11::/48`, `2607:6bc0:301::/48`) | Umgebungen, die nur aktuell aktive Subnetze sperren möchten |

---

## Schnellstart

Ersetzen Sie `strict` durch `active-only`, falls Sie das eingegrenzte Profil bevorzugen.

### 1. Cloudflare WAF *(Free, Pro, Business & Enterprise)*

- **Empfohlen (inkl. Free-Tarif)**: Kopieren Sie [`rules/strict/cloudflare/waf-custom-rule-inline.txt`](../../rules/strict/cloudflare/waf-custom-rule-inline.txt) (~1.034 Zeichen, Limit 4.096, kein `matches`-Operator, nur 1 Custom Rule) unter **Security → Security rules → Custom rules → Edit expression** mit Aktion **Block**.
- **Account-Liste für mehrere Domains**: Importieren Sie die CSV ohne Kopfzeile [`rules/strict/cloudflare/anthropic_sources.csv`](../../rules/strict/cloudflare/anthropic_sources.csv) als `anthropic_sources` und nutzen Sie [`rules/strict/cloudflare/waf-custom-rule-list.txt`](../../rules/strict/cloudflare/waf-custom-rule-list.txt).
- **Enterprise Bot Management**: Nutzen Sie [`rules/strict/cloudflare/waf-custom-rule-enterprise.txt`](../../rules/strict/cloudflare/waf-custom-rule-enterprise.txt).
- Verwenden Sie **nicht** die alten *IP Access Rules* (diese lehnen `/21`, `/22` und `/32` ab).

### 2. Caddy, Nginx, nftables, UFW, iptables & `robots.txt`

```bash
# Caddy (`order abort before handle` im globalen Block deklarieren — siehe rules/strict/caddy/Caddyfile.example)
sudo install -d /etc/caddy/snippets
sudo cp rules/strict/caddy/block_anthropic.caddy /etc/caddy/snippets/block_anthropic.caddy
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy

# Nginx (`include /etc/nginx/snippets/block-anthropic.conf;` oben in jedem server {}-Block einfügen)
sudo cp rules/strict/nginx/00-anthropic-block-maps.conf /etc/nginx/conf.d/
sudo install -d /etc/nginx/snippets && sudo cp rules/strict/nginx/block-anthropic.conf /etc/nginx/snippets/
sudo nginx -t && sudo systemctl reload nginx

# nftables (empfohlen: Host + Docker/Podman)
sudo install -d /etc/nftables.d && sudo cp rules/strict/nftables/anthropic.nft /etc/nftables.d/anthropic.nft
sudo nft --check --file /etc/nftables.d/anthropic.nft && sudo nft --file /etc/nftables.d/anthropic.nft

# UFW & iptables/ipset
sudo bash rules/strict/ufw/block-anthropic-ufw.sh apply
sudo bash rules/strict/iptables/block-anthropic-iptables.sh apply
```

Stellen Sie [`rules/robots/robots.txt`](../../rules/robots/robots.txt) unter `/robots.txt` Ihrer Hauptdomain und jeder Subdomain bereit (alle benannten Tokens + `__usage_ai-training`).

---

## Überprüfung nach dem Deployment

```bash
curl -i -A "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)" https://your-domain.example/
curl -i -A "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-Agent/1.0) Chrome/153.0.0.0 Safari/537.36" https://your-domain.example/
curl -i -A "Claude-User (claude-code/2.1.84; +https://support.anthropic.com)" https://your-domain.example/
curl -i -A "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude/1.40609.0 Chrome/148.0.7778.280 Safari/537.36" https://your-domain.example/
```

---

## Betriebshinweise, Mitwirkung & Lizenz

- Falls Ihr Server selbst ausgehend `api.anthropic.com` ansprechen muss, entfernen Sie die Auskommentierung bei `# ct state established,related accept` in `anthropic.nft` oder filtern Sie ausschließlich auf L7.
- Bekannte Protokollgrenzen: **Claude in Chrome**-Erweiterung (nutzt reguläre Nutzer-IP und Chrome-UA) sowie Such-Snippets über **Brave Search**.
- **Mitwirkung & Wartung**: siehe [`CONTRIBUTING.md`](../../CONTRIBUTING.md) und [`AGENTS.md`](../../AGENTS.md).
- **Lizenz**: **MIT + NO CLAUDE License (`LicenseRef-MITNC-1.0`)** — siehe [`LICENSE`](../../LICENSE) (basierend auf [the-shop/mitnc](https://github.com/the-shop/mitnc)).
