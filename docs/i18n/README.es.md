<div align="center">

# fuxkANT

**Reglas completas y autoactualizables de firewall L3/L4 y L7, proxy inverso, WAF y `robots.txt` para bloquear la infraestructura de Anthropic (`AP-2440`), rastreadores, navegadores agénticos en la nube, clientes CLI y navegadores integrados de escritorio.**

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](../../LICENSE)
[![CI](https://github.com/DejavuMoe/fuxkANT/actions/workflows/ci.yml/badge.svg)](../../.github/workflows/ci.yml)

[English](../../README.md) | [简体中文](./README.zh-CN.md) | [繁體中文](./README.zh-TW.md) | [日本語](./README.ja.md) | [한국어](./README.ko.md) | **Español** | [Français](./README.fr.md) | [Deutsch](./README.de.md) | [Português](./README.pt-BR.md) | [Русский](./README.ru.md) | [العربية](./README.ar.md) | [हिन्दी](./README.hi.md)

</div>

---

## ¿Por qué `fuxkANT`?

Bloquear solo `AS399358` o `ClaudeBot` deja pasar la mayor parte del tráfico de Anthropic:

1. **5 ASN, no 1**: Bajo el OrgID ARIN `AP-2440` (*Anthropic, PBC*), Anthropic posee **5 ASN** (`AS399358`, `AS60808`, `AS4167`, `AS400243`, `AS401551`). `AS60808` anuncia activamente `209.249.57.0/24` (frecuentemente omitido en listas comunitarias), y los 3 ASN de reserva también se bloquean preventivamente en el WAF.
2. **El 90,9% de las IP activas operan fuera de los ASN propios**: Sus ASN propios solo anuncian 768 direcciones IPv4; las **7.702 direcciones IPv4 activas** restantes se anuncian desde **AWS (`AS16509`)** y **Google Cloud (`AS396982`)**, incluyendo `claude.com/crawling/bots.json` y el feed de navegadores en la nube `claude.com/.well-known/sail`.
3. **Los clientes locales usan IP residenciales/corporativas**: **Claude Code (`WebFetch`)** y el navegador integrado de **Claude Desktop / Cowork** se originan en redes de usuarios finales y requieren bloqueo en Capa 7 mediante User-Agent.
4. **Defensa en profundidad y protección para contenedores**:
   - El bloqueo L7 de User-Agent también neutraliza escáneres maliciosos que falsifican `ClaudeBot` para sondear `/.env`, `/.git` y `/.claude/settings.json`.
   - Las reglas de `nftables`, `ufw` e `iptables`/`ipset` cubren **`FORWARD` / `ufw route` / `DOCKER-USER`** para evitar que contenedores Docker/Podman eludan la cadena `INPUT`.
   - Se excluyen estrictamente las IP `/32` retiradas de GCP y falsos positivos como `Haiku-SearchBot` (operado por Clerk SAS, ajeno a Anthropic).

---

## Dos perfiles de compilación

Generados de forma determinista desde [`data/sources.json`](../../data/sources.json) mediante [`scripts/generate.py`](../../scripts/generate.py):

| Perfil | Ruta | Cobertura IPv4 | Cobertura IPv6 | Ideal para |
| :--- | :--- | :--- | :--- | :--- |
| **`strict`** *(Recomendado)* | [`rules/strict/`](../../rules/strict/) / [`lists/strict/`](../../lists/strict/) | **26 CIDR (68.886 IP)** — superredes ARIN completas (`153.61.0.0/16`, `160.79.104.0/21`) + `209.249.57.0/24` + `216.73.216.0/22` + 22 `/32` de GCP | **1 superred (`2607:6bc0::/32`)** | Bloqueo sin puntos ciegos |
| **`active-only`** | [`rules/active-only/`](../../rules/active-only/) / [`lists/active-only/`](../../lists/active-only/) | **27 CIDR (8.470 IP)** — acota `153.61.0.0/16` a `153.61.208.0/20` + `153.61.224.0/22` | **3 `/48` activos** (`2607:6bc0::/48`, `2607:6bc0:11::/48`, `2607:6bc0:301::/48`) | Entornos que solo desean bloquear subredes activas |

---

## Inicio rápido

Sustituya `strict` por `active-only` en cualquier ruta si prefiere el perfil reducido.

### 1. Cloudflare WAF *(Free, Pro, Business y Enterprise)*

- **Recomendado (compatible con plan Free)**: Copie [`rules/strict/cloudflare/waf-custom-rule-inline.txt`](../../rules/strict/cloudflare/waf-custom-rule-inline.txt) (~1.034 caracteres, muy por debajo del límite de 4.096, sin operador `matches`, ocupa 1 sola regla) en **Security → Security rules → Custom rules → Edit expression** con acción **Block**.
- **Lista de cuenta multidominio**: Importe el CSV sin cabecera [`rules/strict/cloudflare/anthropic_sources.csv`](../../rules/strict/cloudflare/anthropic_sources.csv) como `anthropic_sources` y aplique [`rules/strict/cloudflare/waf-custom-rule-list.txt`](../../rules/strict/cloudflare/waf-custom-rule-list.txt).
- **Enterprise Bot Management**: Use [`rules/strict/cloudflare/waf-custom-rule-enterprise.txt`](../../rules/strict/cloudflare/waf-custom-rule-enterprise.txt).
- **No** use las antiguas *IP Access Rules* (rechazan subredes `/21`, `/22` y `/32`).

### 2. Caddy, Nginx, nftables, UFW, iptables y `robots.txt`

```bash
# Caddy (declare `order abort before handle` en el bloque global — vea rules/strict/caddy/Caddyfile.example)
sudo install -d /etc/caddy/snippets
sudo cp rules/strict/caddy/block_anthropic.caddy /etc/caddy/snippets/block_anthropic.caddy
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy

# Nginx (añada `include /etc/nginx/snippets/block-anthropic.conf;` en cada bloque server {})
sudo cp rules/strict/nginx/00-anthropic-block-maps.conf /etc/nginx/conf.d/
sudo install -d /etc/nginx/snippets && sudo cp rules/strict/nginx/block-anthropic.conf /etc/nginx/snippets/
sudo nginx -t && sudo systemctl reload nginx

# nftables (recomendado: host + Docker/Podman)
sudo install -d /etc/nftables.d && sudo cp rules/strict/nftables/anthropic.nft /etc/nftables.d/anthropic.nft
sudo nft --check --file /etc/nftables.d/anthropic.nft && sudo nft --file /etc/nftables.d/anthropic.nft

# UFW e iptables/ipset
sudo bash rules/strict/ufw/block-anthropic-ufw.sh apply
sudo bash rules/strict/iptables/block-anthropic-iptables.sh apply
```

Publique [`rules/robots/robots.txt`](../../rules/robots/robots.txt) en `/robots.txt` del dominio raíz y de cada subdominio (incluye todos los tokens nombrados más `__usage_ai-training`).

---

## Verificación posterior al despliegue

```bash
curl -i -A "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)" https://your-domain.example/
curl -i -A "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-Agent/1.0) Chrome/153.0.0.0 Safari/537.36" https://your-domain.example/
curl -i -A "Claude-User (claude-code/2.1.84; +https://support.anthropic.com)" https://your-domain.example/
curl -i -A "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude/1.40609.0 Chrome/148.0.7778.280 Safari/537.36" https://your-domain.example/
```

---

## Notas operativas, contribución y licencia

- Si su servidor necesita realizar llamadas salientes a `api.anthropic.com`, descomente `# ct state established,related accept` en `anthropic.nft` o bloquee solo tráfico entrante en L7.
- Puntos ciegos conocidos a nivel de protocolo: extensión **Claude in Chrome** (usa IP y UA reales del usuario) y resultados indexados vía **Brave Search**.
- **Contribución y mantenimiento**: consulte [`CONTRIBUTING.md`](../../CONTRIBUTING.md) y [`AGENTS.md`](../../AGENTS.md).
- **Licencia**: **MIT + NO CLAUDE License (`LicenseRef-MITNC-1.0`)** — consulte [`LICENSE`](../../LICENSE) (basado en [the-shop/mitnc](https://github.com/the-shop/mitnc)).
