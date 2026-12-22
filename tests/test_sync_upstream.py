"""Synthetic upstream responses. No network or checkout writes are required."""

import contextlib
import copy
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import common
import generate
import sync_upstream as sync
import validate

ARIN = {
    "autnums": [{"startAutnum": 399358}, {"startAutnum": 60808}],
    "networks": [
        {"cidr0_cidrs": [{"v4prefix": "153.61.0.0", "length": 16}, {"v6prefix": "2607:6bc0::", "length": 32}]},
        {"startAddress": "160.79.104.0", "endAddress": "160.79.111.255"},
    ],
}
RIPE = {"data": {"prefixes": [
    {"prefix": "209.249.57.0/24", "peers_seeing": 10},
    {"prefix": "34.162.27.34/32", "peers_seeing": 9},
]}}
BOTS = {
    "creationTime": "2026-12-19T23:26:35Z",
    "prefixes": [{"ipv4Prefix": "216.73.216.0/22"}, {"ipv4Prefix": "34.152.124.140"},
                 {"ipv6Prefix": "2607:6bc0::1"}],
}
SAIL = """
updated_at = 2026-11-14T02:20:00Z
[[agents]]
[agents.ips]
ipv4 = ["34.31.25.14", "34.152.124.140/32"]
ipv6_prefixes = ["2607:6bc0::2", "2607:6bc0:11::/48"]
"""


class ParserTests(unittest.TestCase):
    def test_arin_cidr0_and_address_range(self):
        asns, nets = sync.parse_arin_rdap(ARIN)
        self.assertEqual(asns, [60808, 399358])
        self.assertEqual(list(map(str, nets)), ["153.61.0.0/16", "2607:6bc0::/32", "160.79.104.0/21"])

    def test_arin_rejects_large_autnum_range(self):
        with self.assertRaises(common.SafetyViolation):
            sync.parse_arin_rdap({"autnums": [{"startAutnum": 1, "endAutnum": 1000}]})

    def test_ripestat_peer_threshold(self):
        self.assertEqual(list(map(str, sync.parse_ripestat_prefixes(RIPE))), ["209.249.57.0/24"])
        self.assertEqual(len(sync.parse_ripestat_prefixes(RIPE, min_peers_seeing=9)), 2)
        self.assertEqual(sync.parse_ripestat_prefixes(RIPE, min_peers_seeing=11), [])

    def test_ris_ignores_transiting_routes(self):
        response = {"data": {"prefixes": {
            "v4": {"originating": ["209.249.57.0/24"], "transiting": ["10.0.0.0/8"]},
            "v6": {"originating": ["2607:6bc0::/48"]},
        }}}
        self.assertEqual(list(map(str, sync.parse_ripestat_prefixes(response))),
                         ["209.249.57.0/24", "2607:6bc0::/48"])

    def test_bots_timestamp_and_bare_addresses(self):
        stamp, nets = sync.parse_bots_json(BOTS)
        self.assertEqual(stamp, BOTS["creationTime"])
        self.assertEqual(list(map(str, nets)), ["216.73.216.0/22", "34.152.124.140/32", "2607:6bc0::1/128"])

    def test_sail_nested_arrays_and_bare_addresses(self):
        stamp, nets = sync.parse_sail_toml(SAIL)
        self.assertEqual(stamp, "2026-11-14T02:20:00+00:00")
        self.assertEqual(list(map(str, nets)),
                         ["34.31.25.14/32", "34.152.124.140/32", "2607:6bc0::2/128", "2607:6bc0:11::/48"])


class MergeTests(unittest.TestCase):
    def setUp(self):
        self.data = common.load_sources()
        asns, arin = sync.parse_arin_rdap(ARIN)
        bots_stamp, bots = sync.parse_bots_json(BOTS)
        sail_stamp, sail = sync.parse_sail_toml(SAIL)
        self.feeds = dict(arin_asns=asns, arin_nets=arin, bgp_by_asn={60808: sync.parse_ripestat_prefixes(RIPE)},
                          bots_snapshot=bots_stamp, bots_nets=bots, sail_snapshot=sail_stamp, sail_nets=sail)

    def test_merge_preserves_narrow_subnets_and_deduplicates(self):
        before = copy.deepcopy(self.data)
        result = sync.merge_upstream_data(self.data, **self.feeds)
        self.assertEqual(self.data, before)
        validate.validate_sources(result)
        self.assertEqual(result["metadata"]["snapshots"]["bots_json"], BOTS["creationTime"])
        self.assertEqual(result["metadata"]["snapshots"]["sail"], self.feeds["sail_snapshot"])
        by_cidr = {p["cidr"]: p for p in result["prefixes"]}
        self.assertEqual(by_cidr["153.61.0.0/16"]["profiles"], ["strict"])
        self.assertEqual(by_cidr["153.61.208.0/20"]["profiles"], ["active-only"])
        self.assertIn("209.249.57.0/24", by_cidr)
        self.assertEqual(by_cidr["34.152.124.140/32"]["source"], "bots_json")
        self.assertNotIn("2607:6bc0::1/128", by_cidr)
        self.assertEqual(len(by_cidr), len(result["prefixes"]))

    def test_all_feeds_reject_unsafe_ranges(self):
        for key in ("arin_nets", "bots_nets", "sail_nets", "bgp_by_asn"):
            for raw in ("153.60.0.0/15", "2607:6bc0::/31", "10.0.1.0/24", "100.64.0.0/16",
                        "2001:db8::/48", "104.16.1.0/24", "2606:4700::/48"):
                with self.subTest(feed=key, cidr=raw), self.assertRaises(common.SafetyViolation):
                    nets = [common.parse_network(raw)]
                    value = {60808: nets} if key == "bgp_by_asn" else nets
                    sync.merge_upstream_data(self.data, **{**self.feeds, key: value})

    def test_retired_addresses_are_filtered_and_empty_sources_rejected(self):
        retired = list(map(common.parse_network, self.data["safety"]["retired_ips"]))
        self.feeds["bots_nets"].extend(retired)
        result = sync.merge_upstream_data(self.data, **self.feeds)
        self.assertTrue(set(self.data["safety"]["retired_ips"]).isdisjoint(p["cidr"] for p in result["prefixes"]))
        for key in ("arin_nets", "bots_nets"):
            for value in ([], retired):
                with self.subTest(feed=key, value=value), self.assertRaisesRegex(common.SafetyViolation, "empty"):
                    sync.merge_upstream_data(self.data, **{**self.feeds, key: value})

    def test_offline_sync_generate_and_check(self):
        feeds = self.data["upstreams"]
        responses = {
            feeds["arin_rdap"]["url"]: json.dumps(ARIN),
            feeds["bots_json"]["url"]: json.dumps(BOTS),
            feeds["sail"]["url"]: SAIL,
        }
        for item in self.data["asns"]:
            url = feeds["ripestat_announced_prefixes"]["url_template"].format(asn=item["asn"])
            responses[url] = json.dumps(RIPE if item["asn"] == 60808 else {"data": {"prefixes": []}})

        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()):
            root = Path(directory)
            path = root / "sources.json"
            path.write_bytes(common.DATA_PATH.read_bytes())
            with patch.object(sync, "fetch_text", side_effect=lambda url, timeout: responses[url]), \
                    patch.object(generate, "REPO_ROOT", root):
                self.assertEqual(sync.main(["--generate", "--sources", str(path)]), 0)
                data = common.load_sources(path)
                validate.validate_sources(data)
                self.assertEqual(generate.main(["--check", "--sources", str(path)]), 0)
                files = {p.relative_to(root).as_posix(): p.read_text(encoding="utf-8")
                         for p in generate.build_all_outputs(data)}
                for profile in generate.PROFILES:
                    validate.validate_profile(profile, files, data)
                self.assertEqual(len(files["lists/strict/ipv4.txt"].splitlines()), 6)
