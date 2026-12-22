<div align="center">

# fuxkANT

**Règles complètes et auto-synchronisables de pare-feu L3/L4 et L7, reverse proxy, WAF et `robots.txt` pour bloquer l'infrastructure d'Anthropic (`AP-2440`), ses robots d'indexation, ses navigateurs agentiques cloud, ses outils CLI et ses navigateurs intégrés de bureau.**

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](../../LICENSE)
[![CI](https://github.com/DejavuMoe/fuxkANT/actions/workflows/ci.yml/badge.svg)](../../.github/workflows/ci.yml)

[English](../../README.md) | [简体中文](./README.zh-CN.md) | [繁體中文](./README.zh-TW.md) | [日本語](./README.ja.md) | [한국어](./README.ko.md) | [Español](./README.es.md) | **Français** | [Deutsch](./README.de.md) | [Português](./README.pt-BR.md) | [Русский](./README.ru.md) | [العربية](./README.ar.md) | [हिन्दी](./README.hi.md)

</div>

---

## Pourquoi `fuxkANT` ?

Bloquer uniquement `AS399358` ou `ClaudeBot` laisse passer la grande majorité du trafic lié à Anthropic :

1. **5 ASN, et non 1 seul** : Sous l'OrgID ARIN `AP-2440` (*Anthropic, PBC*), Anthropic détient **5 ASN** (`AS399358`, `AS60808`, `AS4167`, `AS400243`, `AS401551`). `AS60808` annonce activement `209.249.57.0/24` (souvent omis des listes existantes), et les 3 ASN de réserve sont pré-bloqués côté WAF.
2. **90,9 % des IP actives opèrent hors des ASN propres** : Les ASN propres n'annoncent que 768 adresses IPv4 ; les **7 702 adresses IPv4 actives** restantes passent par **AWS (`AS16509`)** et **Google Cloud (`AS396982`)**, en agrégeant `claude.com/crawling/bots.json` et le flux de navigateurs cloud `claude.com/.well-known/sail`.
3. **Les clients locaux utilisent des IP résidentielles/d'entreprise** : **Claude Code (`WebFetch`)** et le navigateur intégré **Claude Desktop / Cowork** nécessitent un filtrage L7 par User-Agent.
4. **Défense en profondeur et protection Docker** :
   - Le blocage L7 des User-Agent stoppe également les scanners malveillants usurpant `ClaudeBot` pour sonder `/.env`, `/.git` et `/.claude/settings.json`.
   - Les règles `nftables`, `ufw` et `iptables`/`ipset` couvrent **`FORWARD` / `ufw route` / `DOCKER-USER`** afin d'empêcher les conteneurs Docker/Podman de contourner la chaîne `INPUT`.
   - Les anciennes IP `/32` GCP retirées et les faux positifs tels que `Haiku-SearchBot` (opéré par Clerk SAS, sans lien avec Anthropic) sont strictement exclus.

---

## Deux profils générés

Tous les artefacts sont compilés de manière déterministe depuis [`data/sources.json`](../../data/sources.json) via [`scripts/generate.py`](../../scripts/generate.py) :

| Profil | Chemin | Couverture IPv4 | Couverture IPv6 | Cas d'usage |
| :--- | :--- | :--- | :--- | :--- |
| **`strict`** *(Recommandé)* | [`rules/strict/`](../../rules/strict/) / [`lists/strict/`](../../lists/strict/) | **26 CIDR (68 886 IP)** — super-réseaux ARIN complets (`153.61.0.0/16`, `160.79.104.0/21`) + `209.249.57.0/24` + `216.73.216.0/22` + 22 `/32` GCP | **1 super-réseau (`2607:6bc0::/32`)** | Blocage sans angle mort |
| **`active-only`** | [`rules/active-only/`](../../rules/active-only/) / [`lists/active-only/`](../../lists/active-only/) | **27 CIDR (8 470 IP)** — restreint `153.61.0.0/16` à `153.61.208.0/20` + `153.61.224.0/22` | **3 `/48` actifs** (`2607:6bc0::/48`, `2607:6bc0:11::/48`, `2607:6bc0:301::/48`) | Filtrage limité aux sous-réseaux actifs |

---

## Déploiement rapide

Remplacez `strict` par `active-only` dans les chemins ci-dessous si vous préférez le profil restreint.

### 1. Cloudflare WAF *(Free, Pro, Business & Enterprise)*

- **Recommandé (compatible plan Free)** : Copiez [`rules/strict/cloudflare/waf-custom-rule-inline.txt`](../../rules/strict/cloudflare/waf-custom-rule-inline.txt) (~1 034 caractères, limite 4 096, sans opérateur `matches`, 1 seule règle) dans **Security → Security rules → Custom rules → Edit expression** avec l'action **Block**.
- **Liste de compte multi-zones** : Importez le CSV sans en-tête [`rules/strict/cloudflare/anthropic_sources.csv`](../../rules/strict/cloudflare/anthropic_sources.csv) sous le nom `anthropic_sources` puis appliquez [`rules/strict/cloudflare/waf-custom-rule-list.txt`](../../rules/strict/cloudflare/waf-custom-rule-list.txt).
- **Enterprise Bot Management** : Utilisez [`rules/strict/cloudflare/waf-custom-rule-enterprise.txt`](../../rules/strict/cloudflare/waf-custom-rule-enterprise.txt).
- N'utilisez **pas** les anciennes *IP Access Rules* (elles rejettent `/21`, `/22` et `/32`).

### 2. Caddy, Nginx, nftables, UFW, iptables & `robots.txt`

```bash
# Caddy (ajoutez `order abort before handle` dans le bloc global — voir rules/strict/caddy/Caddyfile.example)
sudo install -d /etc/caddy/snippets
sudo cp rules/strict/caddy/block_anthropic.caddy /etc/caddy/snippets/block_anthropic.caddy
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy

# Nginx (ajoutez `include /etc/nginx/snippets/block-anthropic.conf;` dans chaque bloc server {})
sudo cp rules/strict/nginx/00-anthropic-block-maps.conf /etc/nginx/conf.d/
sudo install -d /etc/nginx/snippets && sudo cp rules/strict/nginx/block-anthropic.conf /etc/nginx/snippets/
sudo nginx -t && sudo systemctl reload nginx

# nftables (recommandé : hôte + Docker/Podman)
sudo install -d /etc/nftables.d && sudo cp rules/strict/nftables/anthropic.nft /etc/nftables.d/anthropic.nft
sudo nft --check --file /etc/nftables.d/anthropic.nft && sudo nft --file /etc/nftables.d/anthropic.nft

# UFW & iptables/ipset
sudo bash rules/strict/ufw/block-anthropic-ufw.sh apply
sudo bash rules/strict/iptables/block-anthropic-iptables.sh apply
```

Déployez [`rules/robots/robots.txt`](../../rules/robots/robots.txt) à la racine `/robots.txt` du domaine principal et de chaque sous-domaine (jetons nommés + `__usage_ai-training`).

---

## Vérification après déploiement

```bash
curl -i -A "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)" https://your-domain.example/
curl -i -A "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-Agent/1.0) Chrome/153.0.0.0 Safari/537.36" https://your-domain.example/
curl -i -A "Claude-User (claude-code/2.1.84; +https://support.anthropic.com)" https://your-domain.example/
curl -i -A "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude/1.40609.0 Chrome/148.0.7778.280 Safari/537.36" https://your-domain.example/
```

---

## Précautions, contribution & licence

- Si votre serveur doit appeler `api.anthropic.com` en sortie, décommentez `# ct state established,related accept` dans `anthropic.nft` ou filtrez uniquement au niveau L7.
- Angles morts protocolaires connus : l'extension **Claude in Chrome** (IP et UA natifs de l'utilisateur) et les extraits indexés par **Brave Search**.
- **Contribution & maintenance** : voir [`CONTRIBUTING.md`](../../CONTRIBUTING.md) et [`AGENTS.md`](../../AGENTS.md).
- **Licence** : **MIT + NO CLAUDE License (`LicenseRef-MITNC-1.0`)** — voir [`LICENSE`](../../LICENSE) (basé sur [the-shop/mitnc](https://github.com/the-shop/mitnc)).
