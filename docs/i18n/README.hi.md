<div align="center">

# fuxkANT

**Anthropic (`AP-2440`) के संपूर्ण नेटवर्क इन्फ्रास्ट्रक्चर, क्रॉलर, क्लाउड एजेंटिक ब्राउज़र, CLI टूल और डेस्कटॉप एम्बेडेड ब्राउज़र को ब्लॉक करने के लिए व्यापक, स्व-अपडेट होने वाले L3/L4 और L7 फ़ायरवॉल, रिवर्स-प्रॉक्सी, WAF और `robots.txt` नियम।**

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](../../LICENSE)
[![CI](https://github.com/DejavuMoe/fuxkANT/actions/workflows/ci.yml/badge.svg)](../../.github/workflows/ci.yml)

[English](../../README.md) | [简体中文](./README.zh-CN.md) | [繁體中文](./README.zh-TW.md) | [日本語](./README.ja.md) | [한국어](./README.ko.md) | [Español](./README.es.md) | [Français](./README.fr.md) | [Deutsch](./README.de.md) | [Português](./README.pt-BR.md) | [Русский](./README.ru.md) | [العربية](./README.ar.md) | **हिन्दी**

</div>

---

## `fuxkANT` क्यों?

केवल `AS399358` या `ClaudeBot` को ब्लॉक करने से अधिकांश Anthropic ट्रैफ़िक छूट जाता है:

1. **1 नहीं, बल्कि 5 ASN**: ARIN OrgID `AP-2440` (*Anthropic, PBC*) के अंतर्गत Anthropic के पास **5 ASN** (`AS399358`, `AS60808`, `AS4167`, `AS400243`, `AS401551`) हैं। `AS60808` सक्रिय रूप से `209.249.57.0/24` प्रसारित करता है (जो अक्सर सामुदायिक सूचियों में छूट जाता है), और 3 रिज़र्व ASN को भी WAF एज पर पहले से ब्लॉक किया गया है।
2. **90.9% सक्रिय IP अपने ASN के बाहर चलते हैं**: अपने ASN केवल 768 IPv4 पते प्रसारित करते हैं; शेष **7,702 सक्रिय IPv4 पते** **AWS (`AS16509`)** और **Google Cloud (`AS396982`)** से प्रसारित होते हैं, जिनमें `claude.com/crawling/bots.json` और क्लाउड ब्राउज़र फ़ीड `claude.com/.well-known/sail` शामिल हैं।
3. **लोकल क्लाइंट उपयोगकर्ता के IP का उपयोग करते हैं**: **Claude Code (`WebFetch`)** और **Claude Desktop / Cowork** का इनबिल्ट ब्राउज़र घरेलू/कॉर्पोरेट नेटवर्क से अनुरोध भेजते हैं और इन्हें केवल L7 User-Agent से ब्लॉक किया जा सकता है।
4. **बहु-स्तरीय सुरक्षा और Docker बायपास रोकथाम**:
   - L7 User-Agent ब्लॉकिंग `ClaudeBot` की नकल कर `/.env`, `/.git` और `/.claude/settings.json` स्कैन करने वाले हमलावरों को भी रोकती है।
   - `nftables`, `ufw`, और `iptables`/`ipset` नियम **`FORWARD` / `ufw route` / `DOCKER-USER`** को भी कवर करते हैं ताकि Docker/Podman कंटेनर `INPUT` को बायपास न कर सकें।
   - रिटायर किए गए GCP `/32` IP और ग़लत पहचान वाले बॉट जैसे `Haiku-SearchBot` (Clerk SAS द्वारा संचालित, Anthropic से असंबंधित) को सख्ती से हटाया गया है।

---

## दो बिल्ड प्रोफ़ाइल

सभी नियम और सूचियाँ [`data/sources.json`](../../data/sources.json) से [`scripts/generate.py`](../../scripts/generate.py) द्वारा नियतात्मक रूप से बनाई जाती हैं:

| प्रोफ़ाइल | पथ | IPv4 कवरेज | IPv6 कवरेज | उपयुक्तता |
| :--- | :--- | :--- | :--- | :--- |
| **`strict`** *(अनुशंसित)* | [`rules/strict/`](../../rules/strict/) / [`lists/strict/`](../../lists/strict/) | **26 CIDR (68,886 IP)** — पूर्ण ARIN सुपरनेट (`153.61.0.0/16`, `160.79.104.0/21`) + `209.249.57.0/24` + `216.73.216.0/22` + 22 GCP `/32` | **1 सुपरनेट (`2607:6bc0::/32`)** | बिना किसी ब्लाइंड-स्पॉट के पूर्ण ब्लॉकिंग |
| **`active-only`** | [`rules/active-only/`](../../rules/active-only/) / [`lists/active-only/`](../../lists/active-only/) | **27 CIDR (8,470 IP)** — `153.61.0.0/16` को `153.61.208.0/20` + `153.61.224.0/22` तक सीमित करता है | **3 सक्रिय `/48`** (`2607:6bc0::/48`, `2607:6bc0:11::/48`, `2607:6bc0:301::/48`) | केवल सक्रिय सबनेट ब्लॉक करने के लिए |

---

## त्वरित शुरुआत

यदि आप सीमित प्रोफ़ाइल चाहते हैं तो नीचे किसी भी पथ में `strict` को `active-only` से बदलें।

### 1. Cloudflare WAF *(Free, Pro, Business और Enterprise)*

- **अनुशंसित (Free प्लान सहित)**: [`rules/strict/cloudflare/waf-custom-rule-inline.txt`](../../rules/strict/cloudflare/waf-custom-rule-inline.txt) (~1,034 अक्षर, 4,096 सीमा से काफी कम, `matches` ऑपरेटर के बिना, केवल 1 कस्टम नियम) को **Security → Security rules → Custom rules → Edit expression** में पेस्ट करें और Action को **Block** सेट करें।
- **मल्टी-डोमेन अकाउंट सूची**: हेडर-रहित CSV [`rules/strict/cloudflare/anthropic_sources.csv`](../../rules/strict/cloudflare/anthropic_sources.csv) को `anthropic_sources` के रूप में आयात करें और [`rules/strict/cloudflare/waf-custom-rule-list.txt`](../../rules/strict/cloudflare/waf-custom-rule-list.txt) लागू करें।
- **Enterprise Bot Management**: [`rules/strict/cloudflare/waf-custom-rule-enterprise.txt`](../../rules/strict/cloudflare/waf-custom-rule-enterprise.txt) का उपयोग करें।
- पुराने *IP Access Rules* का उपयोग **न करें** (वे `/21`, `/22` और `/32` को अस्वीकार करते हैं)।

### 2. Caddy, Nginx, nftables, UFW, iptables और `robots.txt`

```bash
# Caddy (ग्लोबल ब्लॉक में `order abort before handle` जोड़ें — rules/strict/caddy/Caddyfile.example देखें)
sudo install -d /etc/caddy/snippets
sudo cp rules/strict/caddy/block_anthropic.caddy /etc/caddy/snippets/block_anthropic.caddy
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy

# Nginx (प्रत्येक server {} ब्लॉक में `include /etc/nginx/snippets/block-anthropic.conf;` जोड़ें)
sudo cp rules/strict/nginx/00-anthropic-block-maps.conf /etc/nginx/conf.d/
sudo install -d /etc/nginx/snippets && sudo cp rules/strict/nginx/block-anthropic.conf /etc/nginx/snippets/
sudo nginx -t && sudo systemctl reload nginx

# nftables (अनुशंसित: होस्ट + Docker/Podman)
sudo install -d /etc/nftables.d && sudo cp rules/strict/nftables/anthropic.nft /etc/nftables.d/anthropic.nft
sudo nft --check --file /etc/nftables.d/anthropic.nft && sudo nft --file /etc/nftables.d/anthropic.nft

# UFW और iptables/ipset
sudo bash rules/strict/ufw/block-anthropic-ufw.sh apply
sudo bash rules/strict/iptables/block-anthropic-iptables.sh apply
```

अपने मुख्य डोमेन और हर सबडोमेन के `/robots.txt` पर [`rules/robots/robots.txt`](../../rules/robots/robots.txt) तैनात करें (सभी नामित टोकन + `__usage_ai-training`)।

---

## तैनाती के बाद सत्यापन

```bash
curl -i -A "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)" https://your-domain.example/
curl -i -A "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-Agent/1.0) Chrome/153.0.0.0 Safari/537.36" https://your-domain.example/
curl -i -A "Claude-User (claude-code/2.1.84; +https://support.anthropic.com)" https://your-domain.example/
curl -i -A "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude/1.40609.0 Chrome/148.0.7778.280 Safari/537.36" https://your-domain.example/
```

---

## संचालन नोट्स, योगदान और लाइसेंस

- यदि आपके सर्वर को बाहर से `api.anthropic.com` कॉल करना आवश्यक है, तो `anthropic.nft` में `# ct state established,related accept` को अनकमेंट करें या केवल L7 स्तर पर ब्लॉक करें।
- ज्ञात प्रोटोकॉल सीमाएँ: **Claude in Chrome** एक्सटेंशन (उपयोगकर्ता का सामान्य IP व Chrome UA) और **Brave Search** द्वारा इंडेक्स किए गए स्निपेट।
- **योगदान और रखरखाव**: [`CONTRIBUTING.md`](../../CONTRIBUTING.md) और [`AGENTS.md`](../../AGENTS.md) देखें।
- **लाइसेंस**: **MIT + NO CLAUDE License (`LicenseRef-MITNC-1.0`)** — [`LICENSE`](../../LICENSE) देखें ([the-shop/mitnc](https://github.com/the-shop/mitnc) पर आधारित)।
