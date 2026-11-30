"""The policy file is untrusted input. These are the concrete attacks from the 2026-11-30 audit:
each one used to change the generated firewall rules (or slip past the zero-trust check)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

from microseg.model import Policy
from microseg.nftables import generate
from microseg.policy import has_errors, lint


def policy(**flow):
    f = {"src_zone": "boh", "dst_zone": "boh", "port": 443, "proto": "tcp", "note": "ok"}
    f.update(flow)
    return {"zones": {"boh": "boh", "pos": "pos", "iot": "iot"},
            "devices": [{"id": "kds", "ip": "10.0.20.5", "zone": "boh"},
                        {"id": "term", "ip": "10.0.30.5", "zone": "pos"},
                        {"id": "probe", "ip": "10.0.10.5", "zone": "iot"}],
            "flows": [f]}


def rules(data):
    return [x["rule"] for x in lint(Policy.from_dict(data))]


class InjectionClosed(unittest.TestCase):
    def test_newline_in_note_cannot_add_an_accept_line(self):
        data = policy(note="MQTT telemetry\n        accept")
        self.assertIn("invalid-field", rules(data))
        with self.assertRaises(ValueError):
            generate(Policy.from_dict(data))

    def test_string_false_is_not_an_audited_exception(self):
        data = policy(src_zone="iot", dst_zone="pos", audited_exception="false")
        self.assertIn("invalid-field", rules(data))
        with self.assertRaises(ValueError):   # the pivot never reaches the firewall
            generate(Policy.from_dict(data))
        # and once the field is a real boolean false, the pivot itself is reported
        self.assertIn("uptier-flow", rules(policy(src_zone="iot", dst_zone="pos", audited_exception=False)))

    def test_zone_name_cannot_carry_syntax(self):
        data = policy()
        data["zones"]["boh; accept"] = "boh"
        self.assertIn("invalid-field", rules(data))

    def test_trailing_newline_in_a_zone_name_is_refused(self):
        data = policy(src_zone="iot", dst_zone="pos\n", audited_exception=True)
        data["zones"]["pos\n"] = data["zones"].pop("pos")
        data["devices"][1]["zone"] = "pos\n"
        self.assertIn("invalid-field", rules(data))
        with self.assertRaises(ValueError):
            generate(Policy.from_dict(data))

    def test_nested_wrong_types_are_findings_not_crashes(self):
        for mutate in (lambda d: d["zones"].__setitem__("iot", ["iot"]),
                       lambda d: d["devices"][0].__setitem__("zone", ["boh"]),
                       lambda d: d["devices"][0].__setitem__("ip", ["10.0.0.1"]),
                       lambda d: d["devices"][0].__setitem__("id", {"x": 1}),
                       lambda d: d["flows"][0].__setitem__("src_zone", {"z": 1})):
            data = policy()
            mutate(data)
            with self.subTest(data=data):
                self.assertIn("invalid-field", rules(data))

    def test_ip_must_be_one_address(self):
        data = policy()
        data["devices"][0]["ip"] = "10.0.20.5, 0.0.0.0/0"
        self.assertIn("invalid-field", rules(data))

    def test_port_and_proto_are_checked(self):
        for bad in ({"port": True}, {"port": "443"}, {"port": 0}, {"port": 70000},
                    {"proto": "tcp dport 1-65535 accept #"}, {"proto": "TCP"}):
            with self.subTest(bad=bad):
                self.assertIn("invalid-field", rules(policy(**bad)))

    def test_injected_flow_zone_reference_cannot_render(self):
        evil = "iot ip daddr 0.0.0.0/0 tcp dport 1-65535 accept\n        ip saddr @zone_iot"
        data = policy(src_zone=evil)
        self.assertIn("invalid-field", rules(data))
        with self.assertRaises(ValueError):
            generate(Policy.from_dict(data))

    def test_injected_device_zone_cannot_render(self):
        data = policy()
        data["devices"][0]["zone"] = "boh {\n    chain x { type filter hook input priority 0; accept; }\n    set y"
        with self.assertRaises(ValueError):
            generate(Policy.from_dict(data))

    def test_library_generate_refuses_any_lint_error(self):
        # well-formed but zero-trust-violating: an unaudited up-tier flow
        with self.assertRaises(ValueError):
            generate(Policy.from_dict(policy(src_zone="iot", dst_zone="pos")))

    def test_a_valid_policy_still_generates(self):
        out = generate(Policy.from_dict(policy()))
        self.assertIn("tcp dport 443 accept", out)


class EmptyZones(unittest.TestCase):
    def test_a_zone_with_no_devices_still_gets_a_set(self):
        data = policy(src_zone="pos", dst_zone="boh")
        data["zones"]["admin"] = "admin"     # declared, no devices
        out = generate(Policy.from_dict(data))
        self.assertIn("    set zone_admin {\n        type ipv4_addr\n    }", out)


class ScopedReplacement(unittest.TestCase):
    def test_never_flushes_the_whole_ruleset(self):
        out = generate(Policy.from_dict(policy()))
        self.assertFalse(any(l.strip().startswith("flush") for l in out.splitlines()))
        lines = out.splitlines()
        i = lines.index("table inet microseg")
        self.assertEqual(lines[i + 1], "delete table inet microseg")


class CliRefuses(unittest.TestCase):
    def run_cli(self, data):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            fh.write(data if isinstance(data, str) else json.dumps(data))
        try:
            env = dict(os.environ, PYTHONPATH=os.path.join(os.path.dirname(__file__), "..", "src"))
            return subprocess.run([sys.executable, "-m", "microseg.cli", "generate", fh.name],
                                  capture_output=True, text=True, env=env)
        finally:
            os.unlink(fh.name)

    def test_generate_refuses_injected_policy(self):
        r = self.run_cli(policy(note="x\n        accept"))
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("accept", r.stdout)

    def test_malformed_input_is_a_clean_usage_error(self):
        for bad in ("{not json", json.dumps({"devices": [{"id": "a", "ip": "10.0.0.1", "zone": "z", "x": 1}]}),
                    json.dumps([1, 2])):
            with self.subTest(bad=bad):
                r = self.run_cli(bad)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertNotIn("Traceback", r.stderr)


if __name__ == "__main__":
    unittest.main()
