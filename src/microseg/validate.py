"""Field validation — the policy file is untrusted input.

Every value that ends up inside the generated nftables text is checked here first. Without this, a
note containing a newline could smuggle its own `accept` line into the ruleset, and a string
"false" for audited_exception would read as true. Pure function: returns findings, never raises.
"""
import ipaddress
import re

ZONE_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")  # always used with fullmatch
PROTOCOLS = ("tcp", "udp")
NOTE_MAX = 200


def _has_control(s):
    return any(ord(c) < 32 or ord(c) == 127 for c in s)


def validate(policy):
    """Return {rule, severity, message} findings for every malformed field (all errors)."""
    out = []

    def bad(msg):
        out.append({"rule": "invalid-field", "severity": "error", "message": msg})

    def zone_ok(z):
        # fullmatch, not match: with re.match, "$" also matches before a trailing newline, so
        # "pos\n" would pass and split the rendered line in two
        return isinstance(z, str) and bool(ZONE_NAME.fullmatch(z))

    for zone, label in policy.zones.items():
        if not isinstance(label, str):
            bad(f"zone {zone!r} has trust tier {label!r} — expected a string such as \"pos\"")

    for zone in policy.zones:
        if not zone_ok(zone):
            bad(f"zone name {zone!r} must be lowercase letters, digits or _ (max 32, starting with a letter) — it becomes an nftables set name")

    # Zones are also REFERENCED by devices and flows, and those references are rendered too
    # (`ip saddr @zone_<src>`). Check the reference itself, not just the declarations.
    for d in policy.devices:
        if not zone_ok(d.zone):
            bad(f"device {d.id!r} references zone {d.zone!r}, which is not a valid zone name")
    for fl in policy.flows:
        for z in (fl.src_zone, fl.dst_zone):
            if not zone_ok(z):
                bad(f"flow references zone {z!r}, which is not a valid zone name")

    for d in policy.devices:
        if not isinstance(d.id, str) or not d.id or _has_control(d.id):
            bad(f"device id {d.id!r} must be a non-empty string with no control characters")
        try:
            if not isinstance(d.ip, str):
                raise ValueError
            ipaddress.IPv4Address(d.ip)
        except ValueError:
            bad(f"device {d.id!r} has ip {d.ip!r} — expected a single IPv4 address")

    for fl in policy.flows:
        where = f"flow {fl.src_zone!r}->{fl.dst_zone!r}"
        if isinstance(fl.port, bool) or not isinstance(fl.port, int) or not 1 <= fl.port <= 65535:
            bad(f"{where} has port {fl.port!r} — expected an integer 1-65535")
        if fl.proto not in PROTOCOLS:
            bad(f"{where} has proto {fl.proto!r} — expected one of {PROTOCOLS}")
        if not isinstance(fl.audited_exception, bool):
            bad(f"{where} has audited_exception {fl.audited_exception!r} — must be true or false, "
                f"not a string (\"false\" would read as true)")
        if not isinstance(fl.note, str) or _has_control(fl.note) or len(fl.note) > NOTE_MAX:
            bad(f"{where} note must be a single-line string of at most {NOTE_MAX} characters")
    return out
