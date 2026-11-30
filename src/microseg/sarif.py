"""SARIF 2.1.0 output, so findings become GitHub code-scanning alerts instead of console text.

The inventory file is the artifact; policy findings describe the policy as a whole.
GitHub's alert view doesn't display SARIF logicalLocations, so when a finding names a specific item, that
name is also put at the front of the message. Each result carries a stable fingerprint, so two
different findings on the same file stay two alerts.
"""
import hashlib
import os
from urllib.parse import quote

_LEVEL = {"error": "error", "warn": "warning", "info": "note"}
TOOL = "kitchen-microsegmenter"
LOGICAL_KEY = None


def artifact_uri(target):
    """A repo-relative, percent-encoded URI. Never an absolute path: that would leak the local
    username into uploaded code-scanning data, and isn't a valid relative URI anyway. A file
    outside the working directory is reported by name only."""
    full = os.path.abspath(target)
    base = os.path.abspath(os.environ.get("GITHUB_WORKSPACE") or os.getcwd())
    rel = os.path.relpath(full, base)
    # outside the workspace, or the "workspace" is the filesystem root (rel would then be the
    # whole path minus a slash, username included): report the file name only
    if rel == os.pardir or rel.startswith(os.pardir + os.sep) or os.path.dirname(base) == base:
        rel = os.path.basename(full)
    return quote(rel.replace(os.sep, "/"), safe="/")


def _where(f):
    return str(f[LOGICAL_KEY]) if LOGICAL_KEY and f.get(LOGICAL_KEY) is not None else None


def _result(f, uri):
    where = _where(f)
    loc = {"physicalLocation": {"artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"}}}
    if where:
        loc["logicalLocations"] = [{"fullyQualifiedName": where}]
    fp = hashlib.sha256("\x1f".join([TOOL, f["rule"], where or "", f["message"]]).encode()).hexdigest()
    return {
        "ruleId": f["rule"],
        "level": _LEVEL.get(f["severity"], "note"),
        "message": {"text": f"[{where}] {f['message']}" if where else f["message"]},
        "locations": [loc],
        "partialFingerprints": {"technika11yFinding/v1": fp},
    }


def to_sarif(findings, target):
    ids = sorted({f["rule"] for f in findings})
    uri = artifact_uri(target)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": TOOL,
                "informationUri": f"https://github.com/technika11y/{TOOL}",
                "rules": [{"id": i, "shortDescription": {"text": i.replace("-", " ")}} for i in ids],
            }},
            "results": [_result(f, uri) for f in findings],
        }],
    }
