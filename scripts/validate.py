#!/usr/bin/env python3
"""Check source safety, generated rule semantics and repository links offline."""

from __future__ import annotations

import csv
import re
import shlex
import sys
from datetime import date, datetime
from pathlib import Path
from urllib.parse import unquote, urlsplit

import generate
from common import REPO_ROOT, load_sources, parse_network, resolve_profile_entries

ASNS = [4167, 60808, 399358, 400243, 401551]
BOT_IDS = {"ClaudeBot": 33563859, "Claude-SearchBot": 33564301, "Claude-User": 33564303}
ROBOTS = {*BOT_IDS, "Claude-Agent", "claude-code", "Claude-Code", "Claude-Web", "anthropic-ai"}
LICENSE = "LicenseRef-MITNC-1.0"
EXCLUDED = "Haiku-SearchBot"
# Validate the guardrails themselves before trusting them to validate the feeds.
RETIRED = {f"34.162.{host}/32" for host in ("46.92", "102.82", "136.91", "142.92", "183.95")}
CLOUDFLARE = set("""
    173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18
    108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17
    162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22
    2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32
    2a06:98c0::/29 2c0f:f248::/32
""".split())


def require(condition, message: str) -> None:
    if not condition:
        raise ValueError(message)


def fields(obj: dict, **schema) -> None:
    require(isinstance(obj, dict), "expected a JSON object")
    for key, kind in schema.items():
        value = obj.get(key)
        require(type(value) is kind and (kind in (bool, int) or value), f"missing or invalid {key}")
        if kind is str:
            require(value.strip() and len(value.splitlines()) == 1 and value == value.strip(),
                    f"invalid whitespace in {key}")


def validate_sources(data: dict) -> None:
    fields(data, schema_version=int, metadata=dict, upstreams=dict, safety=dict, asns=list,
           prefixes=list, user_agents=list, robots_extra_tokens=list, referer_domains=list)
    meta = data["metadata"]
    fields(meta, project=str, license=str, arin_org_id=str, arin_org_name=str, arin_handle=str,
           last_verified_utc=str, snapshots=dict)
    require(data["schema_version"] == 1 and meta["project"] == "fuxkANT" and meta["license"] == LICENSE
            and meta["arin_org_id"] == "AP-2440" and meta["arin_org_name"] == "Anthropic, PBC"
            and meta["arin_handle"] == "ANTHR5-ARIN", "invalid project, license, schema or ARIN identity")
    fields(meta["snapshots"], bots_json=str, sail=str)
    for stamp in (meta["last_verified_utc"], *meta["snapshots"].values()):
        datetime.fromisoformat(stamp)
    feeds = data["upstreams"]
    fields(feeds, arin_rdap=dict, ripestat_announced_prefixes=dict, bots_json=dict, sail=dict)
    for name, fmt in (("arin_rdap", "rdap+json"), ("ripestat_announced_prefixes", "json"),
                      ("bots_json", "json"), ("sail", "toml")):
        feed = feeds[name]
        url = "url_template" if name == "ripestat_announced_prefixes" else "url"
        interval = "poll_interval_minutes" if name == "sail" else "poll_interval_hours"
        fields(feed, format=str, **{url: str, interval: int})
        require(feed["format"] == fmt and feed[url].startswith("https://") and urlsplit(feed[url]).hostname
                and feed[interval] > 0, f"invalid {name} upstream")
    ripe, sail = feeds["ripestat_announced_prefixes"], feeds["sail"]
    fields(ripe, min_peers_seeing=int)
    fields(sail, min_poll_interval_minutes=int)
    require("{asn}" in ripe["url_template"] and ripe["min_peers_seeing"] >= 10, "invalid RIPEstat filter")
    require(30 <= sail["min_poll_interval_minutes"] <= sail["poll_interval_minutes"], "unsafe SAIL interval")

    safety = data["safety"]
    fields(safety, min_ipv4_prefix_len=int, min_ipv6_prefix_len=int, protected_cidrs=list,
           retired_ips=list, excluded_non_anthropic_user_agents=list)
    require((safety["min_ipv4_prefix_len"], safety["min_ipv6_prefix_len"]) == (16, 32),
            "prefix floors must be /16 and /32")
    for key, baseline in (("protected_cidrs", CLOUDFLARE), ("retired_ips", RETIRED)):
        values = safety[key]
        require(baseline.issubset(values) and len(set(values)) == len(values), f"invalid {key}")
        for raw in values:
            net = parse_network(raw)
            require(str(net) == raw and (key != "retired_ips" or net.num_addresses == 1), f"invalid {key}: {raw}")
    excluded = safety["excluded_non_anthropic_user_agents"]
    for item in excluded:
        fields(item, token=str, operator=str, reason=str)
    require(EXCLUDED in {item["token"] for item in excluded}, f"missing {EXCLUDED} exclusion")

    for item in data["asns"]:
        fields(item, asn=int, as_name=str, status=str, announced=bool, notes=str)
        require(item["status"] == ("active" if item["announced"] else "reserved"), "invalid ASN status")
        if item["assigned_date"] is not None:
            date.fromisoformat(item["assigned_date"])
    require(sorted(item["asn"] for item in data["asns"]) == ASNS, "invalid AP-2440 ASN set")

    retired = [parse_network(ip) for ip in safety["retired_ips"]]
    for entry in data["prefixes"]:
        fields(entry, cidr=str, family=str, category=str, profiles=list, origin_asn=str, source=str, comment=str)
        net = parse_network(entry["cidr"])
        require(str(net) == entry["cidr"], f"non-canonical CIDR {entry['cidr']}")
        profiles = entry["profiles"]
        require(set(profiles).issubset(generate.PROFILES) and len(profiles) == len(set(profiles)),
                f"invalid profiles for {net}")
        require(not any(ip.version == net.version and ip.subnet_of(net) for ip in retired),
                f"{net} covers a retired IP")
    for profile in generate.PROFILES:
        _, v4, v6 = resolve_profile_entries(data, profile)
        require(v4 and v6, f"missing address family in {profile}")

    tokens = []
    for item in data["user_agents"]:
        fields(item, token=str, match_token=str, case_sensitive=bool, robots_txt=bool, role=str, sample=str)
        token = item["token"]
        tokens.append(token)
        if item["cloudflare_bot_id"] is not None:
            fields(item, cloudflare_bot_id=int)
        require(item["case_sensitive"] == (token == "Claude/") and item["robots_txt"] == (token in ROBOTS)
                and item["match_token"] == (token if item["case_sensitive"] else token.lower())
                and item["cloudflare_bot_id"] == BOT_IDS.get(token) and EXCLUDED.lower() not in item["sample"].lower(),
                f"invalid UA metadata for {token}")
    require(sorted(tokens) == sorted(ROBOTS | {"Claude/"}) and data["robots_extra_tokens"] == ["__usage_ai-training"],
            f"unexpected or missing UA tokens ({EXCLUDED} is excluded)")
    require(sorted(data["referer_domains"]) == ["anthropic.com", "claude.ai", "claude.com"], "invalid referer domains")


UA_POSITIVE = (
    "ClaudeBot/1.0", "Claude-SearchBot/1.0", "Claude-User/1.0", "Claude-Agent/1.0",
    "claude-code/2.1.84", "Claude-Code/2.1.84", "Claude/1.40609.0", "Claude-Web", "anthropic-ai", "CLAUDEBOT",
)
UA_NEGATIVE = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X) AppleWebKit/605.1.15 Version/18.0 Safari/605.1.15",
    "Googlebot/2.1 (+http://www.google.com/bot.html)", EXCLUDED, "Claude", "Claude Monet", "MyClaudeApp/1.0",
)
REF_POSITIVE = ("https://claude.ai/", "http://CLAUDE.COM", "https://console.anthropic.com:443/path")
REF_NEGATIVE = ("", "https://notclaude.ai/", "https://claude.com.example.org/", "https://x.test/anthropic.com")


def behavior(label, matches, positive, negative):
    for expected, samples in ((True, positive), (False, negative)):
        for sample in samples:
            require(bool(matches(sample)) == expected, f"{label} expected match={expected} for {sample!r}")


def code(text: str) -> str:
    return "\n".join(line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#"))


def balanced(text: str) -> None:
    stack = []
    for char in text:
        if char in "{(":
            stack.append(char)
        elif char in "})":
            require(stack and stack.pop() == ("{" if char == "}" else "("), "unbalanced delimiters")
    require(not stack, "unbalanced delimiters")


def capture(pattern: str, text: str, label: str) -> str:
    matches = re.findall(pattern, text, re.MULTILINE)
    require(len(matches) == 1, f"expected one {label}")
    return matches[0]


def parity(actual, expected, label):
    require(sorted(actual) == sorted(expected), f"{label} CIDRs differ from profile")


def validate_caddy(snippet, example, cidrs, samples):
    snippet, example = code(snippet), code(example)
    balanced(snippet)
    balanced(example)
    require(example.startswith("{\norder abort before handle\n}"), "missing global order abort before handle")
    require("\nimport /etc/caddy/snippets/block_anthropic.caddy\n" in example and "\nimport block_anthropic\n" in example,
            "invalid Caddy imports")
    for name in ("client_ip", "remote_ip", "ua", "referer"):
        matcher = "@anthropic_" + name
        body = capture(rf"^{matcher} \{{\n(.+)\n\}}$", snippet, matcher)
        require(snippet.splitlines().count("abort " + matcher) == 1, f"missing abort {matcher}")
        if name in ("client_ip", "remote_ip"):
            require(body.startswith(name + " "), f"wrong {name} directive")
            parity(body.split()[1:], cidrs, matcher)
        elif name == "ua":
            pattern = capture(r"^header_regexp anthropic_ua User-Agent (\S+)$", body, name)
            behavior(matcher, re.compile(pattern).search, samples, (*UA_NEGATIVE, "Claude/example"))
        else:
            pattern = capture(r"^header_regexp anthropic_ref Referer (\S+)$", body, name)
            behavior(matcher, re.compile(pattern).search, REF_POSITIVE, REF_NEGATIVE)


def validate_nginx(maps, snippet, cidrs, samples):
    maps, snippet = code(maps), code(snippet)
    balanced(maps)
    balanced(snippet)
    geo = capture(r"^geo \$anthropic_blocked_ip \{\ndefault\s+0;\n([^{}]+)\n\}$", maps, "geo block")
    parity([capture(r"^(\S+)\s+1;$", row, "geo entry") for row in geo.splitlines()], cidrs, "Nginx")
    for header, name, count in (("user_agent", "ua", 2), ("referer", "referer", 1)):
        block = capture(rf"^map \$http_{header} \$anthropic_blocked_{name} \{{\ndefault\s+0;\n([^{{}}]+)\n\}}$",
                        maps, f"{name} map")
        regexes = []
        for row in block.splitlines():
            pattern = capture(r"^'(~[^']+)'\s+1;$", row, f"single-quoted {name} regex")
            escape = r"\\b" if name == "ua" else r"\\."
            require(escape in pattern and "\\" not in pattern.replace("\\\\", ""), f"bad {name} map escaping")
            insensitive = pattern.startswith("~*")
            raw = pattern[2 if insensitive else 1:].replace("\\\\", "\\")
            regexes.append(re.compile(raw, re.I if insensitive else 0))
        require(len(regexes) == count, f"invalid {name} regex count")
        if name == "ua":
            behavior(name, lambda s: any(r.search(s) for r in regexes), samples, (*UA_NEGATIVE, "Claude/example"))
        else:
            behavior(name, regexes[0].search, REF_POSITIVE, REF_NEGATIVE)
    require('map "$anthropic_blocked_ip:$anthropic_blocked_ua:$anthropic_blocked_referer" $block_anthropic { '
            'default 1; "0:0:0" 0; }' in " ".join(maps.split()), "invalid Nginx verdict map")
    require(" ".join(snippet.split()) == "reset_timedout_connection on; if ($block_anthropic) { return 444; }",
            "invalid Nginx 444 handler")


def validate_nft(text, v4, v6):
    require(text.startswith("#!/usr/sbin/nft -f\n"), "nft shebang")
    for group in re.findall(r"elements = \{([^{}]+)\}", text):
        require(not re.search(r"\n[ \t]*\n", group), "blank line inside nft set")
    body = code(text)
    balanced(body)
    require(body.startswith("table inet block_anthropic\ndelete table inet block_anthropic\n"
                            "table inet block_anthropic {\n"), "non-atomic nft reload")
    for family, nets in (("ipv4", v4), ("ipv6", v6)):
        group = capture(rf"^set anthropic_{family} \{{\ntype {family}_addr\nflags interval\nauto-merge\n"
                        r"elements = \{\n([^{}]+)\n\}\n\}$", body, f"nft {family} set")
        require(not group.endswith(","), f"trailing comma in nft {family} set")
        parity([item.strip() for item in group.split(",")], nets, f"nft {family}")
    for hook in ("input", "forward"):
        require(f"chain {hook} {{\ntype filter hook {hook} priority -10; policy accept;\n"
                "ip saddr @anthropic_ipv4 counter drop\nip6 saddr @anthropic_ipv6 counter drop\n}" in body,
                f"invalid nft {hook} hook")


def validate_shell(ufw, iptables, v4, v6):
    for script in (ufw, iptables):
        require(script.startswith("#!/usr/bin/env bash\n") and code(script).startswith("set -euo pipefail\n"),
                "missing bash shebang or strict mode")
    ufw, iptables = code(ufw), code(iptables)
    parity(shlex.split(capture(r"^CIDRS=\(([^)]+)\)$", ufw, "UFW array")), v4 + v6, "UFW")
    for command in ("ufw prepend", "ufw route prepend"):
        require(f'\n{command} deny from "$cidr" to any ' in ufw, f"missing {command}")
    sets = capture(r"^apply_with_ipset\(\) \{\n([\s\S]+?)\n\}$", iptables, "ipset function")
    chains = capture(r"^apply_pure_chains\(\) \{\n([\s\S]+?)\n\}$", iptables, "chain function")
    require("if command -v ipset >/dev/null 2>&1; then\napply_with_ipset\nelse\napply_pure_chains\nfi" in iptables,
            "missing ipset fallback")
    for version, suffix, nets in (("4", "", v4), ("6", "6", v6)):
        array = f"IPV{version}_CIDRS"
        parity(shlex.split(capture(rf"^{array}=\(([^)]+)\)$", iptables, array)), nets, array)
        tool = f"ip{suffix}tables"
        chain = f'"$CHAIN_V{version}"'
        live, temp = f'"$SET_V{version}"', f'"${{SET_V{version}}}_tmp"'
        require(f'CHAIN_V{version}="ANTHROPIC_BLOCK{suffix}"' in iptables, "invalid fallback chain")
        for target in (live, temp):
            require(f'ipset create {target} hash:net family inet{suffix} ' in sets, f"invalid ipset {target}")
        require(f'ipset add {temp} "$cidr{suffix}"' in sets and f"ipset swap {temp} {live}" in sets,
                f"missing ipset population/swap for {live}")
        require(f'{tool} -A {chain} -s "$cidr{suffix}" -j DROP' in chains, f"invalid {chain} drop")
        for body, jump in ((sets, f"-m set --match-set {live} src -j DROP"), (chains, f"-j {chain}")):
            require(f'for cidr{suffix} in "${{{array}[@]}}"; do' in body
                    and f"for ch{suffix} in INPUT FORWARD; do" in body
                    and f'{tool} -I "$ch{suffix}" 1 {jump}' in body
                    and f"{tool} -I DOCKER-USER 1 {jump}" in body, f"invalid {tool} hooks")


def validate_cloudflare(rule: str, kind: str, cidrs, samples):
    if kind != "enterprise":
        require(len(rule) < 4096, f"{kind} must be under 4096 characters")
        require(not re.search(r"\bmatches\b", rule, re.I), f"{kind} forbids matches")
    balanced(rule)
    rule = rule.strip()
    require(rule.startswith("(") and rule.endswith(")"), "invalid Wirefilter expression")
    clauses = re.split(r"\s+or\s+", rule[1:-1].strip())
    if kind == "enterprise":
        ids = " ".join(map(str, sorted(BOT_IDS.values())))
        require(clauses.pop(0) == f"any(cf.bot_management.detection_ids[*] in {{{ids}}})", "invalid bot IDs")
    asns = " ".join(map(str, ASNS))
    require(len(clauses) >= 3 and clauses[0] == f"ip.src.asnum in {{{asns}}}", "invalid Wirefilter ASNs")
    if kind == "inline":
        addresses = capture(r"\Aip\.src in \{([^{}]+)\}\Z", clauses[1], "Wirefilter IP set")
        parity(addresses.split(), cidrs, "Wirefilter")
    else:
        require(clauses[1] == "ip.src in $anthropic_sources", "missing $anthropic_sources")
    if kind == "enterprise":
        require(len(clauses) == 3, "unexpected Enterprise clause")
        regex = capture(r'^http\.user_agent matches r"([^"]+)"$', clauses[2], "Enterprise raw regex")
        behavior(kind, re.compile(regex).search, samples, (*UA_NEGATIVE, "Claude/example"))
    else:
        tokens = []
        for clause in clauses[2:]:
            match = re.fullmatch(r'(lower\(http\.user_agent\)|http\.user_agent) contains "([A-Za-z/-]+)"', clause)
            require(match, f"invalid Wirefilter contains clause: {clause}")
            tokens.append((match[1].startswith("lower"), match[2]))
        behavior(kind, lambda s: any(t in (s.lower() if lower else s) for lower, t in tokens), samples, UA_NEGATIVE)


def validate_profile(profile, files, data):
    def rule(name):
        return files[f"rules/{profile}/{name}"]

    _, networks4, networks6 = resolve_profile_entries(data, profile)
    v4, v6 = list(map(str, networks4)), list(map(str, networks6))
    cidrs = v4 + v6
    samples = (*UA_POSITIVE, *(item["sample"] for item in data["user_agents"]))
    for name, expected in (("ipv4", v4), ("ipv6", v6), ("cidrs", cidrs), ("asns", [f"AS{n}" for n in ASNS]),
                           ("user-agents", [item["token"] for item in data["user_agents"]])):
        require(files[f"lists/{profile}/{name}.txt"].splitlines() == expected, f"invalid {name} list")

    validate_caddy(rule("caddy/block_anthropic.caddy"), rule("caddy/Caddyfile.example"), cidrs, samples)
    validate_nginx(rule("nginx/00-anthropic-block-maps.conf"), rule("nginx/block-anthropic.conf"), cidrs, samples)
    validate_nft(rule("nftables/anthropic.nft"), v4, v6)
    validate_shell(rule("ufw/block-anthropic-ufw.sh"), rule("iptables/block-anthropic-iptables.sh"), v4, v6)
    for kind in ("inline", "list", "enterprise"):
        validate_cloudflare(rule(f"cloudflare/waf-custom-rule-{kind}.txt"), kind, cidrs, samples)
    rows = list(csv.reader(rule("cloudflare/anthropic_sources.csv").splitlines(), strict=True))
    require(all(len(row) == 2 and row[1].strip() for row in rows), "CSV must contain two columns per row")
    parity([row[0] for row in rows], cidrs, "Cloudflare CSV")


def validate_docs(root: Path):
    license_text = (root / "LICENSE").read_text(encoding="utf-8")
    section = r"^2\. NO CLAUDE EXCLUSION.+?Anthropic, PBC.+?^3\. DISCLAIMER"
    require(f"SPDX-License-Identifier: {LICENSE}" in license_text and re.search(section, license_text, re.M | re.S),
            "missing license or Section 2")
    locales = "zh-CN zh-TW ja ko es fr de pt-BR ru ar hi".split()
    for locale in locales:
        path = root / f"docs/i18n/README.{locale}.md"
        require(path.is_file(), f"missing {path}")
    for name in ("AGENTS.md", "CONTRIBUTING.md", "README.md"):
        require((root / name).is_file(), f"missing {name}")
    for path in root.rglob("*.md"):
        markdown = re.sub(r"^ *(`{3,}|~{3,}).*?^ *\1 *$", "", path.read_text(encoding="utf-8"), flags=re.M | re.S)
        for link in re.findall(r"(?:\]\(\s*|^\s*\[[^\]]+\]:\s*)(<[^>]+>|[^\s)]+)", markdown, re.M):
            url = urlsplit(link.strip("<>"))
            if url.scheme or url.netloc or not url.path:
                continue
            target = (path.parent / unquote(url.path)).resolve()
            require(target.is_relative_to(root) and target.exists(), f"{path.relative_to(root)} broken link {link}")


def validate_repo(root: Path = REPO_ROOT) -> int:
    data = load_sources(root / "data/sources.json")
    validate_sources(data)
    expected = {path.relative_to(REPO_ROOT).as_posix(): content
                for path, content in generate.build_all_outputs(data).items()}
    actual = {}
    for directory in ("lists", "rules"):
        for path in (root / directory).rglob("*"):
            if path.is_file():
                require(path.relative_to(root).as_posix() in expected, f"unexpected generated artifact: {path}")
    for name in expected:
        content = (root / name).read_bytes().decode("utf-8")
        require("\r" not in content and content.endswith("\n"), f"{name} requires LF-only endings")
        require(EXCLUDED.lower() not in content.lower(), f"{EXCLUDED} found in {name}")
        actual[name] = content
    for path in root.rglob("*.sh"):
        require(b"\r" not in path.read_bytes(), f"{path} requires LF-only endings")
    for profile in generate.PROFILES:
        try:
            validate_profile(profile, actual, data)
        except (ValueError, re.error, csv.Error) as exc:
            raise ValueError(f"{profile}: {exc}") from exc
    robots = code(actual["rules/robots/robots.txt"]).splitlines()
    agents = sorted(f"User-agent: {token}" for token in ROBOTS | {"__usage_ai-training"})
    require(sorted(robots[:-1]) == agents and robots[-1:] == ["Disallow: /"], "invalid robots group")
    for name in expected:
        require(actual[name] == expected[name], f"generated artifact drift: {name}")
    validate_docs(root)
    return len(actual)


if __name__ == "__main__":
    try:
        count = validate_repo()
    except (OSError, ValueError, TypeError, KeyError, AttributeError, csv.Error, re.error) as exc:
        sys.exit(f"ERROR: {exc}")
    print(f"OK: sources, {count} generated artifacts, both profiles, license and documentation links validated.")
