"""Offline safety, generator, and generated rule regression tests."""

import contextlib
import io
import ipaddress
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import common
import generate
import validate


class SafetyTests(unittest.TestCase):
    def setUp(self):
        self.data = common.load_sources()

    def test_broad_and_special_networks(self):
        for raw in (
            "153.60.0.0/15", "2607:6bc0::/31", "10.1.0.0/16", "172.16.0.0/16", "192.168.1.0/24",
            "100.64.0.0/16", "127.0.0.1/32", "169.254.1.0/24", "192.0.2.0/24", "198.18.0.0/16",
            "224.0.0.1/32", "240.0.0.0/16", "::1/128", "fc00::/48", "fe80::/64", "ff00::/32",
            "2001:db8::/32", "64:ff9b::/96",
        ):
            with self.subTest(raw=raw), self.assertRaises(common.SafetyViolation):
                common.validate_network_safety(common.parse_network(raw), self.data["safety"])

    def test_protected_and_retired(self):
        for raw in ("104.16.0.0/16", "173.245.0.0/16", "2606:4700:1::/48", *validate.RETIRED):
            with self.subTest(raw=raw), self.assertRaisesRegex(common.SafetyViolation, "protected|retired"):
                common.validate_network_safety(common.parse_network(raw), self.data["safety"])

    def test_noncanonical_cidrs(self):
        for raw in ("", "153.61.0.1", "153.61.1.1/16", "2607:6bc0::1/32", "invalid/24"):
            with self.subTest(raw=raw), self.assertRaises(common.SafetyViolation):
                common.parse_network(raw)

    def test_duplicate_and_overlapping_prefixes(self):
        for profile in generate.PROFILES:
            for family in ("ipv4", "ipv6"):
                entry = next(e for e in self.data["prefixes"] if profile in e["profiles"]
                             and e["family"] == family and common.parse_network(e["cidr"]).num_addresses > 1)
                child = next(common.parse_network(entry["cidr"]).subnets())
                for raw in (entry["cidr"], str(child)):
                    altered = self.data["prefixes"] + [dict(entry, cidr=raw)]
                    with self.subTest(profile=profile, raw=raw), self.assertRaisesRegex(common.SafetyViolation, "overlapping"):
                        common.resolve_profile_entries(dict(self.data, prefixes=altered), profile)

    def test_schema_and_guardrails_cannot_be_weakened(self):
        for section, key, bad_value in (
            ("metadata", "arin_org_id", "OTHER"), ("safety", "min_ipv4_prefix_len", 15),
            ("safety", "min_ipv6_prefix_len", 31), ("safety", "protected_cidrs", ["104.16.0.0/13"]),
            ("safety", "retired_ips", ["34.162.46.92/32"]), ("asns", "asn", 13335),
            ("user_agents", "match_token", "Haiku-SearchBot"), ("user_agents", "robots_txt", "false"),
            ("prefixes", "cidr", "34.162.46.0/24"), ("prefixes", "cidr", "153.61.0.0/255.255.0.0"),
            ("prefixes", "family", "invalid"), ("prefixes", "profiles", ["unknown"]),
        ):
            record = self.data[section]
            if isinstance(record, list):
                record = record[0]
            with self.subTest(section=section, key=key), patch.dict(record, {key: bad_value}):
                with self.assertRaises(ValueError):
                    validate.validate_sources(self.data)


class GeneratorTests(unittest.TestCase):
    def test_deterministic_lf_outputs(self):
        data = common.load_sources()
        outputs = generate.build_all_outputs(data)
        self.assertEqual(len(outputs), 33)
        data["prefixes"].reverse()
        self.assertEqual(outputs, generate.build_all_outputs(data))
        for path, text in outputs.items():
            with self.subTest(path=path):
                self.assertNotIn("\r", text)
                self.assertEqual(path.read_bytes(), text.encode("utf-8"))

    def test_profile_counts(self):
        # Freeze the documented snapshot so scheduled changes to the live feeds can still open a PR.
        shared = """
            34.31.25.14/32 34.60.73.195/32 34.66.255.143/32 34.67.187.248/32 34.68.65.207/32
            34.70.177.231/32 34.71.122.171/32 34.152.124.140/32 34.153.21.190/32 34.162.27.34/32
            34.162.86.102/32 34.162.90.102/32 34.162.111.78/32 34.162.153.71/32 34.162.191.81/32
            34.162.230.222/32 34.162.244.71/32 34.171.207.92/32 34.186.252.4/32 136.79.143.251/32
            136.71.21.147/32 136.83.20.215/32 160.79.104.0/21 209.249.57.0/24 216.73.216.0/22
        """
        snapshot = {
            generate.PROFILES: shared,
            ("strict",): "153.61.0.0/16 2607:6bc0::/32",
            ("active-only",): "153.61.208.0/20 153.61.224.0/22 2607:6bc0::/48 2607:6bc0:11::/48 2607:6bc0:301::/48",
        }
        data = common.load_sources()
        data["prefixes"] = [
            dict(cidr=cidr, profiles=list(profiles), family="ipv6" if ":" in cidr else "ipv4",
                 category="fixture", comment="Snapshot")
            for profiles, raw in snapshot.items() for cidr in raw.split()
        ]
        outputs = generate.build_all_outputs(data)
        for profile, count, addresses, masks in (("strict", 26, 68886, [32]), ("active-only", 27, 8470, [48] * 3)):
            base = ROOT / "lists" / profile
            v4 = [ipaddress.IPv4Network(row) for row in outputs[base / "ipv4.txt"].splitlines()]
            v6 = [ipaddress.IPv6Network(row) for row in outputs[base / "ipv6.txt"].splitlines()]
            self.assertEqual((len(v4), sum(net.num_addresses for net in v4)), (count, addresses))
            self.assertEqual([net.prefixlen for net in v6], masks)

    def test_current_profile_coverage(self):
        data = common.load_sources()
        for profile in generate.PROFILES:
            for family in ("ipv4", "ipv6"):
                entries = [ipaddress.ip_network(p["cidr"]) for p in data["prefixes"]
                           if profile in p["profiles"] and p["family"] == family]
                rows = (ROOT / "lists" / profile / f"{family}.txt").read_text().splitlines()
                self.assertEqual(len(entries), len(rows))
                self.assertEqual(sum(net.num_addresses for net in entries),
                                 sum(ipaddress.ip_network(row).num_addresses for row in rows))

    def test_csv_quoting(self):
        self.assertEqual(generate.render_cloudflare_csv([
            dict(_net=ipaddress.ip_network("153.61.208.0/20"), cidr="153.61.208.0/20", comment='one, "two"'),
        ]), '153.61.208.0/20,"one, ""two"""\n')

    def test_check_detects_drift_without_repair(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(generate, "REPO_ROOT", Path(directory)):
            path = Path(directory) / "lists/strict/ipv4.txt"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(generate.main([]), 0)
            path.write_bytes(b"drift\r\n")
            with contextlib.redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(generate.main(["--check"]), 1)
            self.assertIn("lists/strict/ipv4.txt", errors.getvalue())
            self.assertEqual(path.read_bytes(), b"drift\r\n")


class ValidatorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        for name in ("data", "rules", "lists", "docs", "scripts", ".github"):
            shutil.copytree(ROOT / name, cls.root / name, ignore=shutil.ignore_patterns("__pycache__"))
        for name in ("LICENSE", "AGENTS.md", "README.md", "CONTRIBUTING.md"):
            shutil.copyfile(ROOT / name, cls.root / name)

    def test_repository(self):
        self.assertEqual(validate.validate_repo(), 33)

    def assertRejected(self, relative, old, new, error):
        path = self.root / relative
        before = path.read_bytes()
        self.assertIn(old.encode(), before)
        try:
            path.write_bytes(before.replace(old.encode(), new.encode(), 1))
            with self.assertRaisesRegex(ValueError, error):
                validate.validate_repo(self.root)
        finally:
            path.write_bytes(before)

    def test_cloudflare(self):
        for profile in generate.PROFILES:
            base = f"rules/{profile}/cloudflare"
            for kind in ("inline", "list"):
                relative = f"{base}/waf-custom-rule-{kind}.txt"
                length = len((self.root / relative).read_text(encoding="utf-8"))
                with self.subTest(profile=profile, kind=kind):
                    self.assertRejected(relative, " contains ", " matches ", "forbids matches")
                    self.assertRejected(relative, "(", "(" + " " * (4096 - length), "under 4096")
                    self.assertRejected(relative, "ip.src.asnum", "ip.geoip.asnum", "Wirefilter ASNs")
                    self.assertRejected(relative, '"Claude/"', '"Claude"', "expected match=False")
            self.assertRejected(f"{base}/waf-custom-rule-list.txt", "$anthropic_sources", "$typo", "anthropic_sources")
            self.assertRejected(f"{base}/waf-custom-rule-enterprise.txt", "33564303", "999", "bot IDs")
            self.assertRejected(f"{base}/waf-custom-rule-enterprise.txt", 'matches r"', 'matches "', "raw regex")
            self.assertRejected(f"{base}/anthropic_sources.csv", ",", ",oops,", "two columns")

    def test_caddy_and_nginx(self):
        for rule, old, new, error in (
            ("caddy/Caddyfile.example", "order abort before handle", "# order abort before handle", "global order"),
            ("caddy/block_anthropic.caddy", "\tabort @anthropic_ua", "\t# abort @anthropic_ua", "missing abort"),
            ("caddy/block_anthropic.caddy", "claudebot|", "unknown|", "expected match=True"),
            ("nginx/00-anthropic-block-maps.conf", r"\\b", r"\b", "escaping"),
            ("nginx/00-anthropic-block-maps.conf", r"\\.", r"\.", "escaping"),
            ("nginx/00-anthropic-block-maps.conf", r"anthropic\\.com", r"example\\.com", "expected match=True"),
            ("nginx/block-anthropic.conf", "return 444;", "return 403;", "444 handler"),
        ):
            with self.subTest(rule=rule, old=old):
                self.assertRejected("rules/strict/" + rule, old, new, error)

    def test_firewalls(self):
        for rule, old, new, error in (
            ("nftables/anthropic.nft", "\n        }", ",\n        }", "trailing comma"),
            ("nftables/anthropic.nft", "elements = {\n", "elements = {\n\n", "blank line"),
            ("nftables/anthropic.nft", "hook forward priority -10", "hook forward priority 10", "forward hook"),
            ("ufw/block-anthropic-ufw.sh", "ufw route prepend", "ufw route", "route prepend"),
            ("iptables/block-anthropic-iptables.sh", 'ipset swap "${SET_V4}_tmp"', 'ipset destroy "${SET_V4}_tmp"', "swap"),
            ("iptables/block-anthropic-iptables.sh", "ip6tables -I DOCKER-USER", "ip6tables -I INPUT", "hooks"),
        ):
            with self.subTest(rule=rule, old=old):
                self.assertRejected("rules/active-only/" + rule, old, new, error)

    def test_cidr_parity(self):
        for profile in generate.PROFILES:
            for family in ("ipv4", "ipv6"):
                raw = (self.root / f"lists/{profile}/{family}.txt").read_text().splitlines()[0]
                for rule in ("caddy/block_anthropic.caddy", "nginx/00-anthropic-block-maps.conf",
                             "nftables/anthropic.nft", "ufw/block-anthropic-ufw.sh",
                             "iptables/block-anthropic-iptables.sh", "cloudflare/anthropic_sources.csv",
                             "cloudflare/waf-custom-rule-inline.txt"):
                    with self.subTest(profile=profile, family=family, rule=rule):
                        self.assertRejected(f"rules/{profile}/{rule}", raw, "invalid/0", "CIDRs differ")

    def test_robots_lf_and_drift(self):
        robots = "rules/robots/robots.txt"
        self.assertRejected(robots, "ClaudeBot", "Haiku-SearchBot", "Haiku-SearchBot")
        self.assertRejected(robots, "Disallow: /", "Disallow: /partial", "robots group")
        self.assertRejected(robots, "\n", "\r\n", "LF-only")
        self.assertRejected(robots, "Generated", "Modified", "artifact drift")

    def test_docs_and_license(self):
        self.assertRejected("LICENSE", "2. NO CLAUDE", "2. REMOVED", "Section 2")
        self.assertRejected("README.md", "](LICENSE)", "](missing.txt)", "broken link")
        self.assertRejected("docs/i18n/README.zh-CN.md", "](../../README.md)", "](../../../README.md)", "broken link")
