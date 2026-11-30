"""Randomized property tests — the zero-trust promise must hold for every well-formed policy, not
just the examples, and malformed fields must never reach the generated ruleset (test_hostile.py has
the concrete injection cases; HostileInputProperties below fuzzes them). Seeded, so reproducible."""
import random
import re
import unittest

from microseg.model import Policy, TIERS
from microseg.nftables import generate
from microseg.policy import has_errors, lint

LABELS = list(TIERS)


def random_policy(rng):
    zones = {f"z{i}": rng.choice(LABELS) for i in range(rng.randint(2, 5))}
    names = list(zones)
    devices = [{"id": f"d{i}", "ip": f"10.{i // 250}.{i % 250}.{rng.randint(1, 254)}", "zone": rng.choice(names)}
               for i in range(rng.randint(1, 8))]
    # unique IPs so duplicate-ip never masks what we're testing
    seen, uniq = set(), []
    for d in devices:
        if d["ip"] not in seen:
            seen.add(d["ip"]); uniq.append(d)
    flows = [{"src_zone": rng.choice(names), "dst_zone": rng.choice(names),
              "port": rng.choice([22, 80, 443, 1883, 5432]), "proto": rng.choice(["tcp", "udp"]),
              "audited_exception": rng.random() < 0.15}
             for _ in range(rng.randint(0, 6))]
    return {"zones": zones, "devices": uniq, "flows": flows}


def is_unaudited_uptier(data, f):
    return TIERS[data["zones"][f["src_zone"]]] < TIERS[data["zones"][f["dst_zone"]]] and not f["audited_exception"]


class ZeroTrustProperties(unittest.TestCase):
    N = 500

    def test_lint_never_misses_a_pivot(self):
        rng = random.Random(1001)
        for _ in range(self.N):
            data = random_policy(rng)
            findings = lint(Policy.from_dict(data))
            pivots = [f for f in data["flows"] if is_unaudited_uptier(data, f)]
            uptier_errors = [x for x in findings if x["rule"] == "uptier-flow"]
            self.assertEqual(len(uptier_errors), len(pivots), f"pivot slipped through: {data}")

    def test_every_accept_line_traces_to_a_sanctioned_flow(self):
        """Parse the generated ruleset back: each accept must be a declared flow, and an up-tier
        accept must be an audited exception. (Non-vacuous: audited up-tier flows do get emitted.)"""
        rng = random.Random(1002)
        accept = re.compile(r"^        ip saddr @zone_(\w+) ip daddr @zone_(\w+) (tcp|udp) dport (\d+) accept$")
        checked = audited_uptier_seen = 0
        for _ in range(self.N):
            data = random_policy(rng)
            policy = Policy.from_dict(data)
            if has_errors(lint(policy)):
                continue
            checked += 1
            declared = {(f["src_zone"], f["dst_zone"], f["proto"], f["port"]): f for f in data["flows"]}
            for line in generate(policy).splitlines():
                if line.strip().endswith("accept") and "ct state" not in line:
                    m = accept.match(line)
                    self.assertIsNotNone(m, f"unexpected accept line: {line!r}")
                    key = (m[1], m[2], m[3], int(m[4]))
                    self.assertIn(key, declared, f"accept with no sanctioned flow: {line!r}")
                    if TIERS[data["zones"][m[1]]] < TIERS[data["zones"][m[2]]]:
                        self.assertTrue(declared[key]["audited_exception"])
                        audited_uptier_seen += 1
        self.assertGreater(checked, 50, "generator produced too few clean policies to be meaningful")
        self.assertGreater(audited_uptier_seen, 0, "never exercised an audited up-tier flow")

    def test_every_generated_line_fits_the_grammar(self):
        """No line of output can be anything other than what the generator means to write."""
        rng = random.Random(1005)
        allowed = [re.compile(x) for x in (
            r"^$", r"^#!/usr/sbin/nft -f$", r"^#[^\n]*$", r"^table inet microseg( \{)?$",
            r"^delete table inet microseg$", r"^    set zone_[a-z][a-z0-9_]* \{$", r"^        type ipv4_addr$",
            r"^        elements = \{ [0-9.]+(, [0-9.]+)* \}$", r"^    \}$", r"^\}$", r"^    chain forward \{$",
            r"^        type filter hook forward priority 0; policy drop;$",
            r"^        ct state established,related accept$", r"^        #[^\n]*$",
            r"^        ip saddr @zone_\w+ ip daddr @zone_\w+ (tcp|udp) dport \d+ accept$")]
        for _ in range(self.N):
            policy = Policy.from_dict(random_policy(rng))
            if has_errors(lint(policy)):
                continue
            for line in generate(policy).splitlines():
                self.assertTrue(any(a.match(line) for a in allowed), f"unexpected line: {line!r}")

    def test_default_deny_is_always_present(self):
        rng = random.Random(1003)
        for _ in range(self.N):
            policy = Policy.from_dict(random_policy(rng))
            if not has_errors(lint(policy)):
                self.assertIn("policy drop;", generate(policy))

    def test_generation_is_deterministic(self):
        rng = random.Random(1004)
        import copy
        for _ in range(200):
            data = random_policy(rng)
            a, b = Policy.from_dict(data), Policy.from_dict(copy.deepcopy(data))
            if not has_errors(lint(a)):
                self.assertEqual(generate(a), generate(b))


HOSTILE = ["pos\n", "boh\n        accept", "x\n        accept", "pos; accept", "tcp dport 1-65535 accept #", "10.0.0.1, 0.0.0.0/0",
           "", "a" * 300, "\r\naccept", "false", "0", "Zone", "z-1", "../x", "\x00"]


class HostileInputProperties(unittest.TestCase):
    """Take a valid policy, poison one field with a hostile value: lint must error and generate
    must refuse. Covers every field that reaches the ruleset text."""

    def test_poisoned_fields_never_render(self):
        rng = random.Random(2001)
        poisoned = 0
        for _ in range(400):
            data = random_policy(rng)
            if not data["flows"]:
                continue
            field = rng.choice(["note", "proto", "port", "audited_exception", "ip", "zone",
                                "flow_src", "flow_dst", "device_zone"])
            value = rng.choice(HOSTILE + [True, -1, 70000, "443", None, 3.5])
            if field == "ip":
                data["devices"][0]["ip"] = value
            elif field == "zone":
                old = data["flows"][0]["src_zone"]
                data["zones"][value if isinstance(value, str) else str(value)] = data["zones"].pop(old)
                for f in data["flows"]:
                    for k in ("src_zone", "dst_zone"):
                        if f[k] == old:
                            f[k] = value if isinstance(value, str) else str(value)
                for d in data["devices"]:
                    if d["zone"] == old:
                        d["zone"] = value if isinstance(value, str) else str(value)
            elif field == "flow_src":
                data["flows"][0]["src_zone"] = value
            elif field == "flow_dst":
                data["flows"][0]["dst_zone"] = value
            elif field == "device_zone":
                data["devices"][0]["zone"] = value
            else:
                data["flows"][0][field] = value
            policy = Policy.from_dict(data)
            # some draws are legitimately valid (e.g. note="false", zone "z1"); only check the bad ones
            from microseg.validate import validate
            if not validate(policy):
                continue
            poisoned += 1
            self.assertTrue(has_errors(lint(policy)), f"lint accepted {field}={value!r}")
            with self.assertRaises(ValueError):
                generate(policy)
        self.assertGreater(poisoned, 200)


if __name__ == "__main__":
    unittest.main()
