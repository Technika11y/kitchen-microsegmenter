# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0-alpha] — 2026-11-30

### Added
- `lint --sarif` (SARIF 2.1.0; `--sarif` with `generate` is a usage error).
  Results carry a stable fingerprint so separate findings stay separate alerts; file paths are
  written repo-relative (never an absolute path).
- Seeded property-based tests: every accept line traces to a declared flow, every output line fits
  the generator's grammar, no pivot slips past lint, default-deny always present, deterministic.

### Security
- **Rule injection closed.** The inventory is untrusted input, but its values were pasted into the
  nftables text unchecked: a `note` containing a newline could add its own `accept` line, and
  `"audited_exception": "false"` (a string) read as true and let an up-tier flow through. New
  `invalid-field` errors validate zone names, IPv4 addresses, ports, protocol, the
  `audited_exception` type and notes — including every zone a device or flow *references*, not just
  the declared ones. `generate` itself runs the full lint and refuses on any error, so a library
  caller can't skip it.
  Found in the 2026-11-30 two-agent audit.
- The generated ruleset no longer starts with `flush ruleset` (which wiped every table on the
  host); it replaces only `table inet microseg`, atomically.

### Fixed
- Malformed inventories (bad JSON, wrong shape, unknown keys) exit 2 with a message instead of a
  traceback. Nested wrong types (a list where a zone name belongs) are `invalid-field` errors, and
  lint stops there rather than reasoning about values it can't trust.
- A zone name with a trailing newline (`"pos\n"`) slipped past the name check (`re.match` lets `$`
  match before a final newline); names are now checked with `fullmatch`. Found in the re-audit.
- A flow to a declared zone with no devices referenced a set that was never defined, so `nft` would
  reject the file. Every declared zone now gets a set.

## [0.1.0-alpha]

### Added
- Initial pre-alpha release. The README status table is the authoritative list of what works,
  what is heuristic, and what is not built.
