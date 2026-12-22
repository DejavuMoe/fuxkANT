<div align="center">

# fuxkANT

**Regras completas e atualizáveis automaticamente de firewall L3/L4 e L7, proxy reverso, WAF e `robots.txt` para bloquear toda a infraestrutura da Anthropic (`AP-2440`), rastreadores, navegadores agênticos em nuvem, clientes CLI e navegadores desktop integrados.**

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](../../LICENSE)
[![CI](https://github.com/DejavuMoe/fuxkANT/actions/workflows/ci.yml/badge.svg)](../../.github/workflows/ci.yml)

[English](../../README.md) | [简体中文](./README.zh-CN.md) | [繁體中文](./README.zh-TW.md) | [日本語](./README.ja.md) | [한국어](./README.ko.md) | [Español](./README.es.md) | [Français](./README.fr.md) | [Deutsch](./README.de.md) | **Português** | [Русский](./README.ru.md) | [العربية](./README.ar.md) | [हिन्दी](./README.hi.md)

</div>

---

## Por que `fuxkANT`?

Bloquear apenas `AS399358` ou `ClaudeBot` deixa passar a maior parte do tráfego da Anthropic:

1. **5 ASNs, não apenas 1**: Sob o OrgID ARIN `AP-2440` (*Anthropic, PBC*), a Anthropic detém **5 ASNs** (`AS399358`, `AS60808`, `AS4167`, `AS400243`, `AS401551`). O `AS60808` anuncia ativamente `209.249.57.0/24` (frequentemente omitido em listas da comunidade), e os 3 ASNs de reserva já ficam bloqueados na borda do WAF.
2. **90,9% dos IPs ativos operam fora dos ASNs próprios**: Apenas 768 endereços IPv4 são anunciados pelos ASNs próprios; os outros **7.702 endereços IPv4 ativos** são anunciados via **AWS (`AS16509`)** e **Google Cloud (`AS396982`)**, integrando `claude.com/crawling/bots.json` e o feed de navegadores em nuvem `claude.com/.well-known/sail`.
3. **Clientes locais usam IPs residenciais/corporativos**: **Claude Code (`WebFetch`)** e o navegador integrado do **Claude Desktop / Cowork** originam-se das redes dos usuários finais e precisam de bloqueio em Camada 7 por User-Agent.
4. **Defesa em profundidade e proteção para Docker**:
   - O bloqueio L7 de User-Agent também barra scanners maliciosos falsificando `ClaudeBot` para sondar `/.env`, `/.git` e `/.claude/settings.json`.
   - As regras de `nftables`, `ufw` e `iptables`/`ipset` cobrem **`FORWARD` / `ufw route` / `DOCKER-USER`**, impedindo contêineres Docker/Podman de contornar a cadeia `INPUT`.
   - IPs `/32` aposentados do GCP e falsos positivos como `Haiku-SearchBot` (operado pela Clerk SAS, sem relação com a Anthropic) são estritamente excluídos.

---

## Dois perfis de compilação

Gerados de forma determinística a partir de [`data/sources.json`](../../data/sources.json) por [`scripts/generate.py`](../../scripts/generate.py):

| Perfil | Caminho | Cobertura IPv4 | Cobertura IPv6 | Ideal para |
| :--- | :--- | :--- | :--- | :--- |
| **`strict`** *(Recomendado)* | [`rules/strict/`](../../rules/strict/) / [`lists/strict/`](../../lists/strict/) | **26 CIDRs (68.886 IPs)** — super-redes ARIN completas (`153.61.0.0/16`, `160.79.104.0/21`) + `209.249.57.0/24` + `216.73.216.0/22` + 22 `/32` do GCP | **1 super-rede (`2607:6bc0::/32`)** | Bloqueio sem pontos cegos |
| **`active-only`** | [`rules/active-only/`](../../rules/active-only/) / [`lists/active-only/`](../../lists/active-only/) | **27 CIDRs (8.470 IPs)** — restringe `153.61.0.0/16` para `153.61.208.0/20` + `153.61.224.0/22` | **3 `/48` ativos** (`2607:6bc0::/48`, `2607:6bc0:11::/48`, `2607:6bc0:301::/48`) | Ambientes que desejam bloquear apenas sub-redes ativas |

---

## Início rápido

Substitua `strict` por `active-only` em qualquer caminho abaixo se preferir o perfil reduzido.

### 1. Cloudflare WAF *(Free, Pro, Business e Enterprise)*

- **Recomendado (compatível com plano Free)**: Copie [`rules/strict/cloudflare/waf-custom-rule-inline.txt`](../../rules/strict/cloudflare/waf-custom-rule-inline.txt) (~1.034 caracteres, limite de 4.096, sem operador `matches`, consome apenas 1 regra) em **Security → Security rules → Custom rules → Edit expression** com ação **Block**.
- **Lista de conta multi-domínio**: Importe o CSV sem cabeçalho [`rules/strict/cloudflare/anthropic_sources.csv`](../../rules/strict/cloudflare/anthropic_sources.csv) como `anthropic_sources` e aplique [`rules/strict/cloudflare/waf-custom-rule-list.txt`](../../rules/strict/cloudflare/waf-custom-rule-list.txt).
- **Enterprise Bot Management**: Utilize [`rules/strict/cloudflare/waf-custom-rule-enterprise.txt`](../../rules/strict/cloudflare/waf-custom-rule-enterprise.txt).
- **Não** utilize as antigas *IP Access Rules* (elas rejeitam `/21`, `/22` e `/32`).

### 2. Caddy, Nginx, nftables, UFW, iptables e `robots.txt`

```bash
# Caddy (declare `order abort before handle` no bloco global — veja rules/strict/caddy/Caddyfile.example)
sudo install -d /etc/caddy/snippets
sudo cp rules/strict/caddy/block_anthropic.caddy /etc/caddy/snippets/block_anthropic.caddy
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy

# Nginx (adicione `include /etc/nginx/snippets/block-anthropic.conf;` em cada bloco server {})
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

Publique [`rules/robots/robots.txt`](../../rules/robots/robots.txt) em `/robots.txt` do domínio principal e de cada subdomínio (tokens nomeados + `__usage_ai-training`).

---

## Verificação após implantação

```bash
curl -i -A "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)" https://your-domain.example/
curl -i -A "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-Agent/1.0) Chrome/153.0.0.0 Safari/537.36" https://your-domain.example/
curl -i -A "Claude-User (claude-code/2.1.84; +https://support.anthropic.com)" https://your-domain.example/
curl -i -A "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude/1.40609.0 Chrome/148.0.7778.280 Safari/537.36" https://your-domain.example/
```

---

## Notas operacionais, contribuição e licença

- Caso seu servidor precise fazer chamadas de saída para `api.anthropic.com`, descomente `# ct state established,related accept` em `anthropic.nft` ou filtre apenas em L7.
- Pontos cegos conhecidos de protocolo: extensão **Claude in Chrome** (IP e UA nativos do usuário) e trechos indexados via **Brave Search**.
- **Contribuição e manutenção**: veja [`CONTRIBUTING.md`](../../CONTRIBUTING.md) e [`AGENTS.md`](../../AGENTS.md).
- **Licença**: **MIT + NO CLAUDE License (`LicenseRef-MITNC-1.0`)** — veja [`LICENSE`](../../LICENSE) (baseada em [the-shop/mitnc](https://github.com/the-shop/mitnc)).
