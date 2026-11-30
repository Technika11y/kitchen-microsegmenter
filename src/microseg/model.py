"""Data model for the kitchen micro-segmenter.

A Policy is a device inventory plus the flows that are *explicitly* sanctioned between
zones. Everything else is denied by construction (see nftables.generate).
"""
from dataclasses import dataclass

# Trust tiers: higher number = more sensitive. The zero-trust invariant is that a
# lower-tier zone must not be able to reach a higher-tier one without an audited exception.
TIERS = {"iot": 1, "boh": 2, "pos": 3, "admin": 4}


@dataclass(frozen=True)
class Device:
    id: str
    ip: str
    zone: str


@dataclass(frozen=True)
class Flow:
    src_zone: str
    dst_zone: str
    port: int
    proto: str = "tcp"
    note: str = ""
    audited_exception: bool = False


@dataclass
class Policy:
    zones: dict   # zone name -> trust-tier label (a key of TIERS)
    devices: list
    flows: list

    @staticmethod
    def from_dict(data):
        """Build a Policy from parsed JSON. Raises ValueError on a wrong shape (not a dict, a
        device or flow with missing or unknown keys) — the CLI turns that into exit 2."""
        if not isinstance(data, dict):
            raise ValueError("inventory must be a JSON object with zones, devices and flows")
        zones, devices, flows = data.get("zones", {}), data.get("devices", []), data.get("flows", [])
        if not isinstance(zones, dict) or not isinstance(devices, list) or not isinstance(flows, list):
            raise ValueError("zones must be an object; devices and flows must be lists")
        try:
            return Policy(
                zones=dict(zones),
                devices=[Device(**d) for d in devices],
                flows=[Flow(**f) for f in flows],
            )
        except TypeError as e:  # missing/unknown keys, or an entry that isn't an object
            raise ValueError(f"malformed device or flow entry: {e}") from None
