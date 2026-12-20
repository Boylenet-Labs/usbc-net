# Changelog

All notable changes to **Boylenet USB-C Net** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Reproducible quick-start guide (`docs/QUICKSTART.md`), hardware compatibility summary (`docs/HARDWARE_COMPATIBILITY.md`, complementing `docs/HARDWARE_AND_CABLE_MATRIX.md`), automated verification script (`scripts/verify_benchmarks.py`), and `.github/workflows/benchmark-verify.yml`.
- Repository-local governance and metadata pack: `CITATION.cff`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, YAML GitHub issue forms (`.github/ISSUE_TEMPLATE/`), and `.github/PULL_REQUEST_TEMPLATE.md`.
- Initial public release (`b12ab0f`): host (`usb_dbc_net`) and target (`xhci-dbgnet`) Linux kernel drivers, CRC32C-protected v5 superframe framing with TSO, kernel patch series (`0001`, `0002`, `0004`, `0005`), native XDP forwarding/wormhole helpers, `systemd`/udev configs, eBPF ring profiler, micro-benchmarks, and lab receipts.
- CI pipeline running OPSEC hygiene `--selftest` + repo scan, `bash -n`, `ruff`, kernel patch sync/apply checks, C micro-benchmark build/selftest, and `pytest`.

### Changed

- Standardized Boylenet project names in `README.md` (PR #1, `bfcc548`).
- Added CI and GPL-2.0-only license badges and documentation navigation links in `README.md`.

[Unreleased]: https://github.com/mcboyle/boylenet-usbc-net/compare/main...HEAD
