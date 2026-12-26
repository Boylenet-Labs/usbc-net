#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure-stdlib ring-topology OSPF adjacency-loss & asymmetric USB-C link fault localizer.

Analyzes synthetic or exported OSPF + USB-C ring topology snapshots to:
  1. Pinpoint exact missing physical ring edges (``MISSING_RING_EDGE``),
     including which endpoint interface is absent from ``active_interfaces``.
  2. Detect asymmetric OSPF ``Full`` adjacencies (``ASYMMETRIC_ADJACENCY``)
     where host A reports host B ``Full`` while host B does not report host A
     ``Full`` (e.g., half-open OSPF state or one-way USB-C link wedge).
  3. Detect inactive mesh services (``MESH_SERVICE_INACTIVE``), OSPF ``Full``
     adjacencies reported on inactive interfaces
     (``INACTIVE_ADJACENCY_INTERFACE``), and unexpected per-host OSPF neighbor
     degree drops or surpluses (``UNEXPECTED_DEGREE_DROP``, ``DEGREE_SURPLUS``).
  4. Compute exact iterative BFS connected components over bidirectional
     ``Full`` OSPF edges to distinguish a single-link degradation (1 component,
     ring still connected as a chain) from a ring partition (>= 2 components,
     ``CRITICAL``, ``PARTITIONED``).
  5. Enforce the Golden Rule for ring maintenance: ``admissible_for_reboot`` is
     always ``False`` whenever ``status != "HEALTHY_FULL_RING"`` or any
     ``WARNING``/``CRITICAL`` finding exists.

This module is strictly advisory, read-only, and stdlib-only:
  - ``advisory_only = True``, ``live_host_writes = 0``
  - Zero hardware calls, zero network calls, zero subprocess invocations
  - Zero third-party runtime dependencies
  - Zero ``assert`` statements (behaves identically under ``python3 -B -O``)

Exit codes:
  0  HEALTHY_FULL_RING and admissible_for_reboot (or --self-test / --emit-example OK)
  1  Degraded/partitioned ring, reboot inadmissible, schema/I/O error, or self-test failure
  2  CLI usage error
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import os
import re
import stat
import sys
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Literal, NoReturn, TextIO, cast

SCHEMA_VERSION = 1
MAX_JSON_BYTES = 10 * 1024 * 1024
# Provable worst-case RingHealthReport.to_json() upper bound across any valid
# RingTopologySnapshot (MAX_NODES=256, MAX_EDGES=1024, MAX_NEIGHBORS_PER_HOST=128,
# MAX_ACTION_CHARS=1024 per finding detail/non_disruptive_action, indent=2):
#   - <= 1,024 declared edge findings * <= 2,517 B       =  2,577,408 B
#   - <= 32,640 undeclared pair findings * <= 2,390 B    = 78,009,600 B
#   - <= 768 per-host findings * <= 2,324 B              =  1,784,832 B
#   - <= 1 RING_PARTITIONED finding (256 hosts)          =     21,436 B
#   - <= 1,024 missing/asymmetric edge IDs + wrapper     =    138,558 B
#   Total template-independent upper bound               = 82,531,834 B (78.71 MiB)
#   128 MiB (134,217,728 B) strictly exceeds this bound while staying fail-closed.
MAX_REPORT_JSON_BYTES = 128 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_NODES = 256
MAX_EDGES = 1024
MAX_NEIGHBORS_PER_HOST = 128
MAX_ACTIVE_INTERFACES = 128
MAX_ACTION_CHARS = 1024
MAX_REPORT_FINDINGS = MAX_EDGES + MAX_NODES * MAX_NEIGHBORS_PER_HOST + MAX_NODES * 3 + 1

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2

LinkKind = Literal["usbc_sl", "usbc_dbc", "usb_eth_backbone"]
FindingCode = Literal[
    "MISSING_RING_EDGE",
    "ASYMMETRIC_ADJACENCY",
    "MESH_SERVICE_INACTIVE",
    "INACTIVE_ADJACENCY_INTERFACE",
    "UNEXPECTED_DEGREE_DROP",
    "RING_PARTITIONED",
    "DEGREE_SURPLUS",
]
Severity = Literal["INFO", "WARNING", "CRITICAL"]
RingStatus = Literal[
    "HEALTHY_FULL_RING",
    "DEGRADED_SINGLE_LINK",
    "DEGRADED_MULTI_LINK",
    "PARTITIONED",
]

VALID_LINK_KINDS: frozenset[str] = frozenset({"usbc_sl", "usbc_dbc", "usb_eth_backbone"})
POINT_TO_POINT_LINK_KINDS: frozenset[str] = frozenset({"usbc_sl", "usbc_dbc"})
VALID_FINDING_CODES: frozenset[str] = frozenset(
    {
        "MISSING_RING_EDGE",
        "ASYMMETRIC_ADJACENCY",
        "MESH_SERVICE_INACTIVE",
        "INACTIVE_ADJACENCY_INTERFACE",
        "UNEXPECTED_DEGREE_DROP",
        "RING_PARTITIONED",
        "DEGREE_SURPLUS",
    }
)
VALID_SEVERITIES: frozenset[str] = frozenset({"INFO", "WARNING", "CRITICAL"})
VALID_RING_STATUSES: frozenset[str] = frozenset(
    {
        "HEALTHY_FULL_RING",
        "DEGRADED_SINGLE_LINK",
        "DEGRADED_MULTI_LINK",
        "PARTITIONED",
    }
)

_HOST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
_EDGE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,126}$")
_IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,31}$")
_SNAPSHOT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,126}$")
_PARTITION_COMP_COUNT_RE = re.compile(r"\b(\d+)\s+connected\s+components\b")

_TOPOLOGY_KEYS = frozenset({"schema_version", "snapshot_id", "edges", "hosts"})
_EDGE_KEYS = frozenset({"edge_id", "host_a", "iface_a", "host_b", "iface_b", "link_kind", "directed"})
_EDGE_REQUIRED_KEYS = frozenset({"edge_id", "host_a", "iface_a", "host_b", "iface_b", "link_kind"})
_HOST_KEYS = frozenset(
    {
        "host_id",
        "router_id",
        "expected_full_neighbors",
        "observed_full_neighbors",
        "mesh_service_active",
        "active_interfaces",
    }
)
_FINDING_KEYS = frozenset({"code", "severity", "affected_hosts", "edge_id", "non_disruptive_action", "detail"})
_FINDING_REQUIRED_KEYS = frozenset({"code", "severity", "affected_hosts", "non_disruptive_action"})
_REPORT_KEYS = frozenset(
    {
        "schema_version",
        "status",
        "admissible_for_reboot",
        "advisory_only",
        "live_host_writes",
        "total_nodes",
        "healthy_nodes",
        "missing_edges",
        "asymmetric_edges",
        "connected_components",
        "findings",
    }
)
_REPORT_REQUIRED_KEYS = frozenset(
    {
        "status",
        "admissible_for_reboot",
        "total_nodes",
        "healthy_nodes",
        "missing_edges",
        "asymmetric_edges",
        "connected_components",
        "findings",
    }
)


class SnapshotSchemaError(ValueError):
    """Raised when an input snapshot or serialized report violates strict RFC 8259 schema rules."""


def _is_bool(value: object) -> bool:
    return isinstance(value, bool)


def _validate_identifier(value: object, ctx: str, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{ctx} must be a string")
    if not pattern.fullmatch(value):
        raise ValueError(f"{ctx} failed strict identifier validation: {value!r}")
    return value


def _is_disallowed_text_char(ch: str) -> bool:
    code = ord(ch)
    if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
        return True
    if code in (0x061C, 0x200E, 0x200F, 0x2028, 0x2029):
        return True
    if 0x202A <= code <= 0x202E or 0x2066 <= code <= 0x2069:
        return True
    if 0xD800 <= code <= 0xDFFF:
        return True
    return False


def _summarize_items(items: Sequence[str], *, max_items: int = 8) -> str:
    if len(items) <= max_items:
        return ", ".join(items)
    shown = ", ".join(items[:max_items])
    remaining = len(items) - max_items
    return f"{shown}, ... (+{remaining} more)"


def _truncate_detail(text: str, *, max_chars: int = MAX_ACTION_CHARS) -> str:
    if len(text) <= max_chars:
        return text
    suffix = "... [truncated]"
    if max_chars <= len(suffix):
        return text[:max_chars]
    return text[: max_chars - len(suffix)].rstrip() + suffix


def _format_component(comp: tuple[str, ...], *, max_hosts: int = 8) -> str:
    if len(comp) <= max_hosts:
        return "{" + ",".join(comp) + "}"
    shown = ",".join(comp[:max_hosts])
    return "{" + shown + f",...(+{len(comp) - max_hosts} more)" + "}"


def _sanitize_terminal_text(text: str, *, max_chars: int = MAX_ACTION_CHARS) -> str:
    parts: list[str] = []
    for ch in text:
        if _is_disallowed_text_char(ch):
            code = ord(ch)
            if code <= 0xFF:
                parts.append(f"\\x{code:02x}")
            else:
                parts.append(f"\\u{code:04x}")
        else:
            parts.append(ch)
    return _truncate_detail("".join(parts), max_chars=max_chars)


def _validate_printable_text(value: object, ctx: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{ctx} must be a string")
    if not allow_empty and not value.strip():
        raise ValueError(f"{ctx} must be a non-empty string")
    if len(value) > MAX_ACTION_CHARS:
        raise ValueError(f"{ctx} exceeds maximum length of {MAX_ACTION_CHARS} characters")
    if any(_is_disallowed_text_char(ch) for ch in value):
        raise ValueError(f"{ctx} must not contain control, bidi, separator, or surrogate characters")
    return value


def _validate_router_id(value: object, ctx: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{ctx} must be an IPv4 dotted-quad string")
    try:
        addr = ipaddress.IPv4Address(value)
    except ValueError as exc:
        raise ValueError(f"{ctx} must be a valid IPv4 router ID: {value!r}") from exc
    canonical = str(addr)
    if canonical != value or canonical == "0.0.0.0":
        raise ValueError(f"{ctx} must be a canonical non-zero IPv4 router ID: {value!r}")
    return canonical


def _validate_strict_bool(value: object, ctx: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{ctx} must be a boolean")
    return value


def _validate_strict_int(value: object, ctx: str, *, min_value: int, max_value: int) -> int:
    if _is_bool(value) or not isinstance(value, int):
        raise ValueError(f"{ctx} must be an integer (bool is rejected)")
    if value < min_value:
        raise ValueError(f"{ctx} must be >= {min_value}")
    if value > max_value:
        raise ValueError(f"{ctx} must be <= {max_value}")
    return value


def _validate_non_negative_finite_float(value: object, ctx: str) -> float:
    if _is_bool(value) or not isinstance(value, (int, float)):
        raise ValueError(f"{ctx} must be a finite non-negative number")
    try:
        fval = float(value)
    except OverflowError as exc:
        raise ValueError(f"{ctx} exceeds finite float range") from exc
    if not math.isfinite(fval):
        raise ValueError(f"{ctx} must be finite (NaN/Inf rejected)")
    if fval < 0.0:
        raise ValueError(f"{ctx} must be >= 0.0")
    return fval


def _reject_json_constant(token: str) -> NoReturn:
    raise SnapshotSchemaError(f"Non-RFC-8259 JSON constant rejected: {token!r}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise SnapshotSchemaError(f"Duplicate JSON object key rejected: {key!r}")
        obj[key] = value
    return obj


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise SnapshotSchemaError(f"JSON nesting depth exceeds maximum {max_depth}")
        elif ch in "}]":
            if depth > 0:
                depth -= 1


def _strict_json_loads(raw_json: object, *, max_bytes: int | None = None) -> object:
    if not isinstance(raw_json, str):
        raise SnapshotSchemaError("JSON input must be a string")
    limit = MAX_JSON_BYTES if max_bytes is None else max_bytes
    if len(raw_json) > limit:
        raise SnapshotSchemaError(f"JSON payload exceeds maximum size of {limit} bytes")
    try:
        raw_bytes = raw_json.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise SnapshotSchemaError("JSON input contains invalid Unicode surrogate code points") from exc
    if len(raw_bytes) > limit:
        raise SnapshotSchemaError(f"JSON payload exceeds maximum size of {limit} bytes")
    _check_json_depth(raw_json, MAX_JSON_DEPTH)
    try:
        return cast(
            object,
            json.loads(
                raw_json,
                parse_constant=_reject_json_constant,
                object_pairs_hook=_reject_duplicate_keys,
            ),
        )
    except SnapshotSchemaError:
        raise
    except json.JSONDecodeError as exc:
        raise SnapshotSchemaError(f"Invalid RFC 8259 JSON: {exc.msg} (line {exc.lineno}, col {exc.colno})") from exc
    except RecursionError as exc:
        raise SnapshotSchemaError("Invalid JSON: nesting depth exceeded") from exc
    except ValueError as exc:
        raise SnapshotSchemaError(f"Invalid JSON value: {exc}") from exc


def _require_dict(
    value: object,
    ctx: str,
    *,
    allowed_keys: frozenset[str],
    required_keys: frozenset[str],
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise SnapshotSchemaError(f"{ctx} must be a JSON object")
    keys = set(value.keys())
    unknown_sorted = sorted(keys - allowed_keys, key=lambda k: (str(k), type(k).__qualname__))
    if unknown_sorted:
        rendered = ", ".join(repr(k) for k in unknown_sorted)[:256]
        raise SnapshotSchemaError(f"{ctx} contains unknown field(s): {rendered}")
    missing = sorted(required_keys - keys)
    if missing:
        raise SnapshotSchemaError(f"{ctx} missing required field(s): {', '.join(missing)}")
    return value


def _require_list(value: object, ctx: str, *, max_len: int) -> list[Any]:
    if not isinstance(value, list):
        raise SnapshotSchemaError(f"{ctx} must be a JSON array")
    if len(value) > max_len:
        raise SnapshotSchemaError(f"{ctx} exceeds maximum length {max_len}")
    return value


@dataclass(frozen=True)
class RingEdgeSpec:
    """Directed or undirected physical USB-C or backbone link specification."""

    edge_id: str
    host_a: str
    iface_a: str
    host_b: str
    iface_b: str
    link_kind: LinkKind
    directed: bool = False

    def __post_init__(self) -> None:
        _validate_identifier(self.edge_id, "edge_id", _EDGE_ID_RE)
        _validate_identifier(self.host_a, "host_a", _HOST_ID_RE)
        _validate_identifier(self.iface_a, "iface_a", _IFACE_RE)
        _validate_identifier(self.host_b, "host_b", _HOST_ID_RE)
        _validate_identifier(self.iface_b, "iface_b", _IFACE_RE)
        if self.host_a == self.host_b:
            raise ValueError(f"Self-loop edge rejected: {self.edge_id!r} connects {self.host_a!r} to itself")
        if not isinstance(self.link_kind, str) or self.link_kind not in VALID_LINK_KINDS:
            valid = ", ".join(sorted(VALID_LINK_KINDS))
            raise ValueError(f"link_kind must be one of ({valid}); got {self.link_kind!r}")
        _validate_strict_bool(self.directed, "directed")

    def to_dict(self) -> dict[str, Any]:
        """Serialize edge specification into a JSON-compatible dictionary."""
        return {
            "edge_id": self.edge_id,
            "host_a": self.host_a,
            "iface_a": self.iface_a,
            "host_b": self.host_b,
            "iface_b": self.iface_b,
            "link_kind": self.link_kind,
            "directed": self.directed,
        }

    @classmethod
    def from_dict(cls, data: object, ctx: str = "edge") -> RingEdgeSpec:
        """Strictly parse a ``RingEdgeSpec`` from a decoded JSON object."""
        obj = _require_dict(data, ctx, allowed_keys=_EDGE_KEYS, required_keys=_EDGE_REQUIRED_KEYS)
        directed = obj.get("directed", False)
        try:
            return cls(
                edge_id=cast(str, obj["edge_id"]),
                host_a=cast(str, obj["host_a"]),
                iface_a=cast(str, obj["iface_a"]),
                host_b=cast(str, obj["host_b"]),
                iface_b=cast(str, obj["iface_b"]),
                link_kind=cast(LinkKind, obj["link_kind"]),
                directed=cast(bool, directed),
            )
        except ValueError as exc:
            raise SnapshotSchemaError(f"{ctx}: {exc}") from exc


@dataclass(frozen=True)
class HostOspfSnapshot:
    """Observed per-host OSPF Full neighbor and active interface snapshot."""

    host_id: str
    router_id: str
    expected_full_neighbors: int
    observed_full_neighbors: tuple[tuple[str, str, float], ...]
    mesh_service_active: bool
    active_interfaces: tuple[str, ...]

    def __post_init__(self) -> None:
        _validate_identifier(self.host_id, "host_id", _HOST_ID_RE)
        self_rid = _validate_router_id(self.router_id, "router_id")
        _validate_strict_int(
            self.expected_full_neighbors,
            "expected_full_neighbors",
            min_value=1,
            max_value=MAX_NEIGHBORS_PER_HOST,
        )
        _validate_strict_bool(self.mesh_service_active, "mesh_service_active")

        if not isinstance(self.observed_full_neighbors, tuple):
            raise ValueError("observed_full_neighbors must be a tuple of (neighbor_router_id, local_iface, uptime_s)")
        if len(self.observed_full_neighbors) > MAX_NEIGHBORS_PER_HOST:
            raise ValueError(f"observed_full_neighbors exceeds maximum length {MAX_NEIGHBORS_PER_HOST}")

        seen_neighbors: set[tuple[str, str]] = set()
        for idx, entry in enumerate(self.observed_full_neighbors):
            ctx = f"observed_full_neighbors[{idx}]"
            if not isinstance(entry, tuple) or len(entry) != 3:
                raise ValueError(f"{ctx} must be a 3-tuple (neighbor_router_id, local_iface, uptime_s)")
            peer_rid_raw, local_iface_raw, uptime_raw = entry
            peer_rid = _validate_router_id(peer_rid_raw, f"{ctx}.neighbor_router_id")
            if peer_rid == self_rid:
                raise ValueError(f"{ctx} cannot reference host's own router_id {self_rid!r}")
            local_iface = _validate_identifier(local_iface_raw, f"{ctx}.local_iface", _IFACE_RE)
            _validate_non_negative_finite_float(uptime_raw, f"{ctx}.uptime_s")
            key = (peer_rid, local_iface)
            if key in seen_neighbors:
                raise ValueError(
                    f"Duplicate observed Full neighbor ({peer_rid}, {local_iface}) on host {self.host_id!r}"
                )
            seen_neighbors.add(key)

        if not isinstance(self.active_interfaces, tuple):
            raise ValueError("active_interfaces must be a tuple of interface names")
        if len(self.active_interfaces) > MAX_ACTIVE_INTERFACES:
            raise ValueError(f"active_interfaces exceeds maximum length {MAX_ACTIVE_INTERFACES}")
        seen_ifaces: set[str] = set()
        for idx, iface in enumerate(self.active_interfaces):
            iface_name = _validate_identifier(iface, f"active_interfaces[{idx}]", _IFACE_RE)
            if iface_name in seen_ifaces:
                raise ValueError(f"Duplicate active interface {iface_name!r} on host {self.host_id!r}")
            seen_ifaces.add(iface_name)

    def to_dict(self) -> dict[str, Any]:
        """Serialize host OSPF snapshot into a JSON-compatible dictionary."""
        return {
            "host_id": self.host_id,
            "router_id": self.router_id,
            "expected_full_neighbors": self.expected_full_neighbors,
            "observed_full_neighbors": [
                [peer_rid, local_iface, float(uptime_s)]
                for peer_rid, local_iface, uptime_s in self.observed_full_neighbors
            ],
            "mesh_service_active": self.mesh_service_active,
            "active_interfaces": list(self.active_interfaces),
        }

    @classmethod
    def from_dict(cls, data: object, ctx: str = "host") -> HostOspfSnapshot:
        """Strictly parse a ``HostOspfSnapshot`` from a decoded JSON object."""
        obj = _require_dict(data, ctx, allowed_keys=_HOST_KEYS, required_keys=_HOST_KEYS)
        raw_obs = _require_list(
            obj["observed_full_neighbors"],
            f"{ctx}.observed_full_neighbors",
            max_len=MAX_NEIGHBORS_PER_HOST,
        )
        obs_tuples: list[tuple[str, str, float]] = []
        for idx, item in enumerate(raw_obs):
            item_ctx = f"{ctx}.observed_full_neighbors[{idx}]"
            if not isinstance(item, list) or len(item) != 3:
                raise SnapshotSchemaError(f"{item_ctx} must be a 3-element array [router_id, local_iface, uptime_s]")
            try:
                peer_rid = _validate_router_id(item[0], f"{item_ctx}[0]")
                local_iface = _validate_identifier(item[1], f"{item_ctx}[1]", _IFACE_RE)
                uptime_s = _validate_non_negative_finite_float(item[2], f"{item_ctx}[2]")
            except ValueError as exc:
                raise SnapshotSchemaError(str(exc)) from exc
            obs_tuples.append((peer_rid, local_iface, uptime_s))

        raw_ifaces = _require_list(
            obj["active_interfaces"],
            f"{ctx}.active_interfaces",
            max_len=MAX_ACTIVE_INTERFACES,
        )
        try:
            return cls(
                host_id=cast(str, obj["host_id"]),
                router_id=cast(str, obj["router_id"]),
                expected_full_neighbors=cast(int, obj["expected_full_neighbors"]),
                observed_full_neighbors=tuple(obs_tuples),
                mesh_service_active=cast(bool, obj["mesh_service_active"]),
                active_interfaces=tuple(cast(list[str], raw_ifaces)),
            )
        except ValueError as exc:
            raise SnapshotSchemaError(f"{ctx}: {exc}") from exc


@dataclass(frozen=True)
class RingTopologySnapshot:
    """Complete immutable ring topology and per-host OSPF snapshot bundle."""

    snapshot_id: str
    edges: tuple[RingEdgeSpec, ...]
    hosts: tuple[HostOspfSnapshot, ...]
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        version = _validate_strict_int(self.schema_version, "schema_version", min_value=1, max_value=100)
        if version != SCHEMA_VERSION:
            raise ValueError(f"Unsupported schema_version {version}; expected {SCHEMA_VERSION}")
        _validate_identifier(self.snapshot_id, "snapshot_id", _SNAPSHOT_ID_RE)

        if not isinstance(self.hosts, tuple):
            raise ValueError("hosts must be a tuple of HostOspfSnapshot")
        if len(self.hosts) < 2:
            raise ValueError("Ring topology requires at least 2 hosts")
        if len(self.hosts) > MAX_NODES:
            raise ValueError(f"hosts exceeds maximum length {MAX_NODES}")

        seen_host_ids: set[str] = set()
        seen_router_ids: set[str] = set()
        for idx, host in enumerate(self.hosts):
            if not isinstance(host, HostOspfSnapshot):
                raise ValueError(f"hosts[{idx}] must be a HostOspfSnapshot")
            if host.host_id in seen_host_ids:
                raise ValueError(f"Duplicate host_id rejected: {host.host_id!r}")
            if host.router_id in seen_router_ids:
                raise ValueError(f"Duplicate router_id rejected: {host.router_id!r}")
            seen_host_ids.add(host.host_id)
            seen_router_ids.add(host.router_id)

        if not isinstance(self.edges, tuple):
            raise ValueError("edges must be a tuple of RingEdgeSpec")
        if len(self.edges) < 1:
            raise ValueError("Ring topology requires at least 1 physical edge")
        if len(self.edges) > MAX_EDGES:
            raise ValueError(f"edges exceeds maximum length {MAX_EDGES}")

        seen_edge_ids: set[str] = set()
        seen_physical_pairs: set[frozenset[tuple[str, str]]] = set()
        seen_p2p_endpoints: set[tuple[str, str]] = set()

        for idx, edge in enumerate(self.edges):
            if not isinstance(edge, RingEdgeSpec):
                raise ValueError(f"edges[{idx}] must be a RingEdgeSpec")
            if edge.edge_id in seen_edge_ids:
                raise ValueError(f"Duplicate edge_id rejected: {edge.edge_id!r}")
            seen_edge_ids.add(edge.edge_id)

            if edge.host_a not in seen_host_ids:
                raise ValueError(f"Edge {edge.edge_id!r} references unknown host_a {edge.host_a!r}")
            if edge.host_b not in seen_host_ids:
                raise ValueError(f"Edge {edge.edge_id!r} references unknown host_b {edge.host_b!r}")

            ep_a = (edge.host_a, edge.iface_a)
            ep_b = (edge.host_b, edge.iface_b)
            unordered_pair = frozenset((ep_a, ep_b))

            if unordered_pair in seen_physical_pairs:
                raise ValueError(f"Duplicate physical link rejected on edge {edge.edge_id!r}")
            seen_physical_pairs.add(unordered_pair)

            if edge.link_kind in POINT_TO_POINT_LINK_KINDS:
                for ep in (ep_a, ep_b):
                    if ep in seen_p2p_endpoints:
                        raise ValueError(
                            f"Duplicate point-to-point USB-C interface binding {ep[0]}:{ep[1]} on edge {edge.edge_id!r}"
                        )
                    seen_p2p_endpoints.add(ep)

        for host in self.hosts:
            for peer_rid, local_iface, _uptime_s in host.observed_full_neighbors:
                if peer_rid not in seen_router_ids:
                    raise ValueError(
                        f"Host {host.host_id!r} observed unknown neighbor router_id {peer_rid!r} on {local_iface!r}"
                    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize topology snapshot into a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "snapshot_id": self.snapshot_id,
            "edges": [edge.to_dict() for edge in self.edges],
            "hosts": [host.to_dict() for host in self.hosts],
        }

    def to_json(self) -> str:
        """Serialize topology snapshot into strict RFC 8259 JSON."""
        return json.dumps(self.to_dict(), allow_nan=False, indent=2)

    @classmethod
    def from_dict(cls, data: object) -> RingTopologySnapshot:
        """Strictly parse a ``RingTopologySnapshot`` from a decoded JSON object."""
        obj = _require_dict(data, "snapshot", allowed_keys=_TOPOLOGY_KEYS, required_keys=_TOPOLOGY_KEYS)
        raw_edges = _require_list(obj["edges"], "snapshot.edges", max_len=MAX_EDGES)
        raw_hosts = _require_list(obj["hosts"], "snapshot.hosts", max_len=MAX_NODES)
        edges = tuple(RingEdgeSpec.from_dict(item, f"snapshot.edges[{i}]") for i, item in enumerate(raw_edges))
        hosts = tuple(HostOspfSnapshot.from_dict(item, f"snapshot.hosts[{i}]") for i, item in enumerate(raw_hosts))
        try:
            return cls(
                schema_version=cast(int, obj["schema_version"]),
                snapshot_id=cast(str, obj["snapshot_id"]),
                edges=edges,
                hosts=hosts,
            )
        except ValueError as exc:
            raise SnapshotSchemaError(f"snapshot: {exc}") from exc

    @classmethod
    def from_json(cls, raw_json: str) -> RingTopologySnapshot:
        """Strictly parse a ``RingTopologySnapshot`` from an RFC 8259 JSON string."""
        decoded = _strict_json_loads(raw_json, max_bytes=MAX_JSON_BYTES)
        return cls.from_dict(decoded)


@dataclass(frozen=True)
class RingFaultFinding:
    """Single advisory fault finding produced by the ring fault localizer."""

    code: FindingCode
    severity: Severity
    affected_hosts: tuple[str, ...]
    non_disruptive_action: str
    edge_id: str | None = None
    detail: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.code, str) or self.code not in VALID_FINDING_CODES:
            valid = ", ".join(sorted(VALID_FINDING_CODES))
            raise ValueError(f"code must be one of ({valid}); got {self.code!r}")
        if not isinstance(self.severity, str) or self.severity not in VALID_SEVERITIES:
            valid = ", ".join(sorted(VALID_SEVERITIES))
            raise ValueError(f"severity must be one of ({valid}); got {self.severity!r}")
        if not isinstance(self.affected_hosts, tuple) or len(self.affected_hosts) == 0:
            raise ValueError("affected_hosts must be a non-empty tuple of host IDs")
        if len(self.affected_hosts) > MAX_NODES:
            raise ValueError(f"affected_hosts exceeds maximum length {MAX_NODES}")
        seen_hosts: set[str] = set()
        for idx, host_id in enumerate(self.affected_hosts):
            hid = _validate_identifier(host_id, f"affected_hosts[{idx}]", _HOST_ID_RE)
            if hid in seen_hosts:
                raise ValueError(f"Duplicate host_id {hid!r} in affected_hosts")
            seen_hosts.add(hid)

        if self.edge_id is not None:
            _validate_identifier(self.edge_id, "edge_id", _EDGE_ID_RE)
        _validate_printable_text(self.non_disruptive_action, "non_disruptive_action", allow_empty=False)
        _validate_printable_text(self.detail, "detail", allow_empty=True)

        if self.code == "MISSING_RING_EDGE":
            if self.edge_id is None:
                raise ValueError("MISSING_RING_EDGE finding requires non-None edge_id")
            if len(self.affected_hosts) != 2:
                raise ValueError("MISSING_RING_EDGE finding requires exactly 2 affected_hosts")
            if self.severity == "INFO":
                raise ValueError("MISSING_RING_EDGE finding cannot have severity INFO")
        elif self.code == "ASYMMETRIC_ADJACENCY":
            if len(self.affected_hosts) != 2:
                raise ValueError("ASYMMETRIC_ADJACENCY finding requires exactly 2 affected_hosts")
            if self.severity == "INFO":
                raise ValueError("ASYMMETRIC_ADJACENCY finding cannot have severity INFO")
        elif self.code == "RING_PARTITIONED":
            if self.edge_id is not None:
                raise ValueError("RING_PARTITIONED finding must have edge_id=None")
            if self.severity != "CRITICAL":
                raise ValueError("RING_PARTITIONED finding must have severity CRITICAL")
            if len(self.affected_hosts) < 2:
                raise ValueError("RING_PARTITIONED finding requires at least 2 affected_hosts")
        elif self.code in (
            "MESH_SERVICE_INACTIVE",
            "UNEXPECTED_DEGREE_DROP",
            "INACTIVE_ADJACENCY_INTERFACE",
        ):
            if self.edge_id is not None:
                raise ValueError(f"{self.code} finding must have edge_id=None")
            if self.severity == "INFO":
                raise ValueError(f"{self.code} finding cannot have severity INFO")
        elif self.code == "DEGREE_SURPLUS":
            if self.edge_id is not None:
                raise ValueError("DEGREE_SURPLUS finding must have edge_id=None")

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into a JSON-compatible dictionary."""
        return {
            "code": self.code,
            "severity": self.severity,
            "affected_hosts": list(self.affected_hosts),
            "edge_id": self.edge_id,
            "non_disruptive_action": self.non_disruptive_action,
            "detail": self.detail,
        }

    @classmethod
    def from_dict(cls, data: object, ctx: str = "finding") -> RingFaultFinding:
        """Strictly parse a ``RingFaultFinding`` from a decoded JSON object."""
        obj = _require_dict(data, ctx, allowed_keys=_FINDING_KEYS, required_keys=_FINDING_REQUIRED_KEYS)
        raw_hosts = _require_list(obj["affected_hosts"], f"{ctx}.affected_hosts", max_len=MAX_NODES)
        edge_id = obj.get("edge_id")
        detail = obj.get("detail", "")
        try:
            return cls(
                code=cast(FindingCode, obj["code"]),
                severity=cast(Severity, obj["severity"]),
                affected_hosts=tuple(cast(list[str], raw_hosts)),
                edge_id=cast(str | None, edge_id),
                non_disruptive_action=cast(str, obj["non_disruptive_action"]),
                detail=cast(str, detail),
            )
        except ValueError as exc:
            raise SnapshotSchemaError(f"{ctx}: {exc}") from exc


@dataclass(frozen=True)
class RingHealthReport:
    """Immutable, anti-forgery advisory health report for a USB-C OSPF ring."""

    status: RingStatus
    admissible_for_reboot: bool
    total_nodes: int
    healthy_nodes: int
    missing_edges: tuple[str, ...]
    asymmetric_edges: tuple[str, ...]
    connected_components: int
    findings: tuple[RingFaultFinding, ...]
    advisory_only: Literal[True] = field(default=True, init=False)
    live_host_writes: Literal[0] = field(default=0, init=False)

    def __post_init__(self) -> None:
        if self.advisory_only is not True:
            raise ValueError("advisory_only must always be True")
        if _is_bool(self.live_host_writes) or self.live_host_writes != 0:
            raise ValueError("live_host_writes must always be 0")

        if not isinstance(self.status, str) or self.status not in VALID_RING_STATUSES:
            valid = ", ".join(sorted(VALID_RING_STATUSES))
            raise ValueError(f"status must be one of ({valid}); got {self.status!r}")
        _validate_strict_bool(self.admissible_for_reboot, "admissible_for_reboot")

        total = _validate_strict_int(self.total_nodes, "total_nodes", min_value=2, max_value=MAX_NODES)
        healthy = _validate_strict_int(self.healthy_nodes, "healthy_nodes", min_value=0, max_value=total)
        comps = _validate_strict_int(self.connected_components, "connected_components", min_value=1, max_value=total)

        if not isinstance(self.missing_edges, tuple):
            raise ValueError("missing_edges must be a tuple of edge IDs")
        if len(self.missing_edges) > MAX_EDGES:
            raise ValueError(f"missing_edges exceeds maximum length {MAX_EDGES}")
        missing_set: set[str] = set()
        for idx, edge_id in enumerate(self.missing_edges):
            eid = _validate_identifier(edge_id, f"missing_edges[{idx}]", _EDGE_ID_RE)
            if eid in missing_set:
                raise ValueError(f"Duplicate edge_id {eid!r} in missing_edges")
            missing_set.add(eid)

        if not isinstance(self.asymmetric_edges, tuple):
            raise ValueError("asymmetric_edges must be a tuple of edge IDs")
        if len(self.asymmetric_edges) > MAX_EDGES:
            raise ValueError(f"asymmetric_edges exceeds maximum length {MAX_EDGES}")
        asym_set: set[str] = set()
        for idx, edge_id in enumerate(self.asymmetric_edges):
            eid = _validate_identifier(edge_id, f"asymmetric_edges[{idx}]", _EDGE_ID_RE)
            if eid in asym_set:
                raise ValueError(f"Duplicate edge_id {eid!r} in asymmetric_edges")
            asym_set.add(eid)

        overlap = missing_set & asym_set
        if overlap:
            raise ValueError(f"Edges cannot be both missing and asymmetric: {', '.join(sorted(overlap))}")

        if not isinstance(self.findings, tuple):
            raise ValueError("findings must be a tuple of RingFaultFinding")
        if len(self.findings) > MAX_REPORT_FINDINGS:
            raise ValueError(f"findings exceeds maximum length {MAX_REPORT_FINDINGS}")
        missing_finding_edges: set[str] = set()
        asym_finding_edges: set[str] = set()
        undeclared_asym_count = 0
        partition_finding: RingFaultFinding | None = None
        has_warn_or_crit = False
        has_node_fault_finding = False
        fault_affected_hosts: set[str] = set()
        all_finding_hosts: set[str] = set()

        for idx, finding in enumerate(self.findings):
            if not isinstance(finding, RingFaultFinding):
                raise ValueError(f"findings[{idx}] must be a RingFaultFinding")
            all_finding_hosts.update(finding.affected_hosts)
            if finding.severity in ("WARNING", "CRITICAL"):
                has_warn_or_crit = True
            if finding.code == "MISSING_RING_EDGE" and finding.edge_id is not None:
                if finding.edge_id in missing_finding_edges:
                    raise ValueError(f"Duplicate MISSING_RING_EDGE finding for edge {finding.edge_id!r}")
                missing_finding_edges.add(finding.edge_id)
                fault_affected_hosts.update(finding.affected_hosts)
            elif finding.code == "ASYMMETRIC_ADJACENCY":
                fault_affected_hosts.update(finding.affected_hosts)
                if finding.edge_id is not None:
                    if finding.edge_id in asym_finding_edges:
                        raise ValueError(f"Duplicate ASYMMETRIC_ADJACENCY finding for edge {finding.edge_id!r}")
                    asym_finding_edges.add(finding.edge_id)
                else:
                    undeclared_asym_count += 1
                    has_node_fault_finding = True
            elif finding.code == "RING_PARTITIONED":
                if partition_finding is not None:
                    raise ValueError("Duplicate RING_PARTITIONED finding rejected")
                partition_finding = finding
            elif finding.code in (
                "MESH_SERVICE_INACTIVE",
                "UNEXPECTED_DEGREE_DROP",
                "INACTIVE_ADJACENCY_INTERFACE",
            ):
                has_node_fault_finding = True
                fault_affected_hosts.update(finding.affected_hosts)

        if len(all_finding_hosts) > total:
            raise ValueError(
                f"Findings reference {len(all_finding_hosts)} distinct hosts, exceeding total_nodes={total}"
            )
        if missing_finding_edges != missing_set:
            raise ValueError("missing_edges must match exact edge_id set of MISSING_RING_EDGE findings")
        if asym_finding_edges != asym_set:
            raise ValueError("asymmetric_edges must match exact edge_id set of declared ASYMMETRIC_ADJACENCY findings")

        if (missing_set or asym_set) and healthy > total - 2:
            raise ValueError("healthy_nodes must be <= total_nodes - 2 when any physical edge is missing or asymmetric")
        if fault_affected_hosts and healthy > total - len(fault_affected_hosts):
            raise ValueError(
                f"healthy_nodes ({healthy}) exceeds total_nodes - affected_fault_hosts ({total - len(fault_affected_hosts)})"
            )
        if has_node_fault_finding and healthy >= total:
            raise ValueError("healthy_nodes must be < total_nodes when node-level fault findings exist")

        if comps >= 2:
            if self.status != "PARTITIONED":
                raise ValueError("status must be PARTITIONED when connected_components >= 2")
            if partition_finding is None:
                raise ValueError("RING_PARTITIONED finding is required when connected_components >= 2")
            if len(partition_finding.affected_hosts) != total:
                raise ValueError(
                    f"RING_PARTITIONED finding must reference all {total} hosts; "
                    f"got {len(partition_finding.affected_hosts)}"
                )
            comp_match = _PARTITION_COMP_COUNT_RE.search(partition_finding.detail)
            if comp_match is not None and int(comp_match.group(1)) != comps:
                raise ValueError(
                    f"connected_components ({comps}) contradicts RING_PARTITIONED detail count ({comp_match.group(1)})"
                )
            if comps == total and not (missing_set or asym_set):
                raise ValueError(
                    "connected_components cannot equal total_nodes when no physical edges are missing or asymmetric"
                )
        else:
            if self.status == "PARTITIONED":
                raise ValueError("status cannot be PARTITIONED when connected_components == 1")
            if partition_finding is not None:
                raise ValueError("RING_PARTITIONED finding requires connected_components >= 2")

        total_link_faults = len(missing_set) + len(asym_set) + undeclared_asym_count
        unhealthy_nodes = total - healthy

        if self.status == "HEALTHY_FULL_RING":
            if missing_set or asym_set or has_warn_or_crit or unhealthy_nodes != 0 or comps != 1:
                raise ValueError("HEALTHY_FULL_RING is inconsistent with active faults or degraded nodes/edges")
        elif self.status == "DEGRADED_SINGLE_LINK":
            if total_link_faults > 1:
                raise ValueError("DEGRADED_SINGLE_LINK cannot be used when >= 2 links are degraded")
            if not has_warn_or_crit or unhealthy_nodes == 0:
                raise ValueError("DEGRADED_SINGLE_LINK requires at least one WARNING/CRITICAL fault and unhealthy node")
            if total_link_faults == 0 and unhealthy_nodes >= 2:
                raise ValueError("DEGRADED_SINGLE_LINK with 0 link faults cannot represent >= 2 unhealthy nodes")
        elif self.status == "DEGRADED_MULTI_LINK":
            if total_link_faults < 2 and unhealthy_nodes < 2:
                raise ValueError("DEGRADED_MULTI_LINK requires >= 2 degraded links or >= 2 unhealthy nodes")
            if not has_warn_or_crit or unhealthy_nodes == 0:
                raise ValueError("DEGRADED_MULTI_LINK requires WARNING/CRITICAL findings and unhealthy nodes")

        if self.status != "HEALTHY_FULL_RING" or has_warn_or_crit or missing_set or asym_set or comps != 1:
            if self.admissible_for_reboot:
                raise ValueError(
                    "Golden Rule violation: admissible_for_reboot must be False whenever status != HEALTHY_FULL_RING "
                    "or any WARNING/CRITICAL finding exists"
                )

    def to_dict(self) -> dict[str, Any]:
        """Serialize report into a strict RFC 8259 JSON-compatible dictionary."""
        return {
            "schema_version": SCHEMA_VERSION,
            "status": self.status,
            "admissible_for_reboot": self.admissible_for_reboot,
            "advisory_only": self.advisory_only,
            "live_host_writes": self.live_host_writes,
            "total_nodes": self.total_nodes,
            "healthy_nodes": self.healthy_nodes,
            "missing_edges": list(self.missing_edges),
            "asymmetric_edges": list(self.asymmetric_edges),
            "connected_components": self.connected_components,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self) -> str:
        """Serialize report into strict RFC 8259 JSON."""
        return json.dumps(self.to_dict(), allow_nan=False, indent=2)

    @classmethod
    def from_dict(cls, data: object) -> RingHealthReport:
        """Strictly parse a ``RingHealthReport`` from a decoded JSON object."""
        obj = _require_dict(data, "report", allowed_keys=_REPORT_KEYS, required_keys=_REPORT_REQUIRED_KEYS)

        if "schema_version" in obj:
            try:
                version = _validate_strict_int(
                    obj["schema_version"], "report.schema_version", min_value=1, max_value=100
                )
            except ValueError as exc:
                raise SnapshotSchemaError(str(exc)) from exc
            if version != SCHEMA_VERSION:
                raise SnapshotSchemaError(f"Unsupported report schema_version {version}; expected {SCHEMA_VERSION}")

        if "advisory_only" in obj:
            if obj["advisory_only"] is not True:
                raise SnapshotSchemaError("report.advisory_only must be boolean true")
        if "live_host_writes" in obj:
            writes = obj["live_host_writes"]
            if _is_bool(writes) or not isinstance(writes, int) or writes != 0:
                raise SnapshotSchemaError("report.live_host_writes must be integer 0")

        raw_missing = _require_list(obj["missing_edges"], "report.missing_edges", max_len=MAX_EDGES)
        raw_asym = _require_list(obj["asymmetric_edges"], "report.asymmetric_edges", max_len=MAX_EDGES)
        raw_findings = _require_list(obj["findings"], "report.findings", max_len=MAX_REPORT_FINDINGS)
        findings = tuple(
            RingFaultFinding.from_dict(item, f"report.findings[{i}]") for i, item in enumerate(raw_findings)
        )

        try:
            return cls(
                status=cast(RingStatus, obj["status"]),
                admissible_for_reboot=cast(bool, obj["admissible_for_reboot"]),
                total_nodes=cast(int, obj["total_nodes"]),
                healthy_nodes=cast(int, obj["healthy_nodes"]),
                missing_edges=tuple(cast(list[str], raw_missing)),
                asymmetric_edges=tuple(cast(list[str], raw_asym)),
                connected_components=cast(int, obj["connected_components"]),
                findings=findings,
            )
        except ValueError as exc:
            raise SnapshotSchemaError(f"report: {exc}") from exc

    @classmethod
    def from_json(cls, raw_json: str) -> RingHealthReport:
        """Strictly parse a ``RingHealthReport`` from an RFC 8259 JSON string."""
        decoded = _strict_json_loads(raw_json, max_bytes=MAX_REPORT_JSON_BYTES)
        return cls.from_dict(decoded)


def _compute_connected_components(
    host_ids_sorted: tuple[str, ...],
    live_adj: dict[str, set[str]],
) -> tuple[tuple[str, ...], ...]:
    """Compute exact connected components over bidirectional Full OSPF edges via iterative BFS."""
    visited: set[str] = set()
    components: list[tuple[str, ...]] = []
    for start in host_ids_sorted:
        if start in visited:
            continue
        comp: list[str] = []
        queue: deque[str] = deque([start])
        visited.add(start)
        while queue:
            curr = queue.popleft()
            comp.append(curr)
            for nxt in sorted(live_adj[curr]):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)
        components.append(tuple(sorted(comp)))
    return tuple(components)


def localize_ring_faults(snapshot: RingTopologySnapshot) -> RingHealthReport:
    """Analyze a validated ``RingTopologySnapshot`` and return an advisory ``RingHealthReport``."""
    if not isinstance(snapshot, RingTopologySnapshot):
        raise ValueError("snapshot must be a RingTopologySnapshot instance")

    hosts_by_id: dict[str, HostOspfSnapshot] = {h.host_id: h for h in snapshot.hosts}
    router_to_host_id: dict[str, str] = {h.router_id: h.host_id for h in snapshot.hosts}
    host_ids_sorted: tuple[str, ...] = tuple(sorted(hosts_by_id))

    observed_by_host: dict[str, dict[tuple[str, str], float]] = {
        h.host_id: {(peer_rid, iface): float(uptime_s) for peer_rid, iface, uptime_s in h.observed_full_neighbors}
        for h in snapshot.hosts
    }
    matched_obs_keys: dict[str, set[tuple[str, str]]] = {hid: set() for hid in host_ids_sorted}

    live_adj: dict[str, set[str]] = {hid: set() for hid in host_ids_sorted}
    unhealthy_hosts: set[str] = set()
    missing_edges: list[str] = []
    asymmetric_edges: list[str] = []
    findings: list[RingFaultFinding] = []
    missing_ifaces_by_host: dict[str, list[str]] = {hid: [] for hid in host_ids_sorted}

    # 1. Evaluate every declared physical ring/backbone edge deterministically.
    for edge in sorted(snapshot.edges, key=lambda e: e.edge_id):
        ha = hosts_by_id[edge.host_a]
        hb = hosts_by_id[edge.host_b]
        key_a = (hb.router_id, edge.iface_a)
        key_b = (ha.router_id, edge.iface_b)

        a_sees_b = key_a in observed_by_host[ha.host_id]
        b_sees_a = key_b in observed_by_host[hb.host_id]
        if a_sees_b:
            matched_obs_keys[ha.host_id].add(key_a)
        if b_sees_a:
            matched_obs_keys[hb.host_id].add(key_b)

        iface_a_active = edge.iface_a in ha.active_interfaces
        iface_b_active = edge.iface_b in hb.active_interfaces

        if a_sees_b and b_sees_a:
            live_adj[ha.host_id].add(hb.host_id)
            live_adj[hb.host_id].add(ha.host_id)
            continue

        unhealthy_hosts.add(ha.host_id)
        unhealthy_hosts.add(hb.host_id)
        affected_pair = tuple(sorted((ha.host_id, hb.host_id)))

        if a_sees_b != b_sees_a:
            asymmetric_edges.append(edge.edge_id)
            if a_sees_b:
                seeing_host, seeing_iface = ha.host_id, edge.iface_a
                blind_host, blind_iface, blind_active = hb.host_id, edge.iface_b, iface_b_active
            else:
                seeing_host, seeing_iface = hb.host_id, edge.iface_b
                blind_host, blind_iface, blind_active = ha.host_id, edge.iface_a, iface_a_active

            if not blind_active:
                missing_ifaces_by_host[blind_host].append(f"{blind_iface}->{seeing_host} ({edge.edge_id})")
                iface_note = f"{blind_host}:{blind_iface} is absent from active_interfaces"
            else:
                iface_note = f"{blind_host}:{blind_iface} is active but lacks Full adjacency"

            findings.append(
                RingFaultFinding(
                    code="ASYMMETRIC_ADJACENCY",
                    severity="CRITICAL",
                    affected_hosts=affected_pair,
                    edge_id=edge.edge_id,
                    detail=_truncate_detail(
                        f"Asymmetric OSPF Full adjacency on {edge.edge_id} ({edge.link_kind}): "
                        f"{seeing_host}:{seeing_iface} sees {blind_host} Full, "
                        f"but {blind_host}:{blind_iface} does not see {seeing_host} Full ({iface_note})."
                    ),
                    non_disruptive_action=_truncate_detail(
                        f"Inspect asymmetric {edge.link_kind} link {edge.edge_id} on {blind_host}:{blind_iface} "
                        f"and peer {seeing_host}:{seeing_iface} with read-only link/OSPF queries "
                        f"('ip -d link show', 'vtysh -c \"show ip ospf neighbor\"'); "
                        f"do not reboot any ring peer while asymmetry persists."
                    ),
                )
            )
        else:
            missing_edges.append(edge.edge_id)
            absent_notes: list[str] = []
            if not iface_a_active:
                absent_notes.append(f"{ha.host_id}:{edge.iface_a} absent")
                missing_ifaces_by_host[ha.host_id].append(f"{edge.iface_a}->{hb.host_id} ({edge.edge_id})")
            if not iface_b_active:
                absent_notes.append(f"{hb.host_id}:{edge.iface_b} absent")
                missing_ifaces_by_host[hb.host_id].append(f"{edge.iface_b}->{ha.host_id} ({edge.edge_id})")
            if absent_notes:
                status_note = "; ".join(absent_notes)
            else:
                status_note = f"both {ha.host_id}:{edge.iface_a} and {hb.host_id}:{edge.iface_b} active without Full"

            findings.append(
                RingFaultFinding(
                    code="MISSING_RING_EDGE",
                    severity="WARNING",
                    affected_hosts=affected_pair,
                    edge_id=edge.edge_id,
                    detail=_truncate_detail(
                        f"Missing bidirectional OSPF Full adjacency on {edge.edge_id} ({edge.link_kind}) "
                        f"between {ha.host_id}:{edge.iface_a} and {hb.host_id}:{edge.iface_b} ({status_note})."
                    ),
                    non_disruptive_action=_truncate_detail(
                        f"Inspect physical {edge.link_kind} link {edge.edge_id} between "
                        f"{ha.host_id}:{edge.iface_a} and {hb.host_id}:{edge.iface_b} using read-only "
                        f"interface, USB-C/xHCI, and OSPF diagnostics; hold all peer reboots until restored."
                    ),
                )
            )

    # 2. Check undeclared observed adjacencies for one-way asymmetry between known hosts.
    undeclared_by_pair: dict[tuple[str, str], dict[str, list[str]]] = {}
    for hid in host_ids_sorted:
        for peer_rid, local_iface in sorted(observed_by_host[hid]):
            if (peer_rid, local_iface) in matched_obs_keys[hid]:
                continue
            peer_hid = router_to_host_id[peer_rid]
            pair_key = (hid, peer_hid) if hid < peer_hid else (peer_hid, hid)
            bucket = undeclared_by_pair.setdefault(pair_key, {pair_key[0]: [], pair_key[1]: []})
            bucket[hid].append(local_iface)

    undeclared_asym_count = 0
    for (host_u, host_v), per_side in sorted(undeclared_by_pair.items()):
        u_ifaces = per_side[host_u]
        v_ifaces = per_side[host_v]
        if len(u_ifaces) != len(v_ifaces):
            undeclared_asym_count += 1
            unhealthy_hosts.add(host_u)
            unhealthy_hosts.add(host_v)
            u_summary = _summarize_items(u_ifaces or ["none"], max_items=8)
            v_summary = _summarize_items(v_ifaces or ["none"], max_items=8)
            findings.append(
                RingFaultFinding(
                    code="ASYMMETRIC_ADJACENCY",
                    severity="CRITICAL",
                    affected_hosts=(host_u, host_v),
                    edge_id=None,
                    detail=_truncate_detail(
                        f"Asymmetric undeclared OSPF Full adjacency between {host_u} "
                        f"(ifaces=[{u_summary}]) and {host_v} (ifaces=[{v_summary}])."
                    ),
                    non_disruptive_action=_truncate_detail(
                        f"Audit undeclared OSPF adjacencies between {host_u} and {host_v} with read-only "
                        f"OSPF neighbor queries and reconcile topology edge definitions; hold peer reboots."
                    ),
                )
            )

    # 3. Evaluate per-host mesh service health, inactive-interface contradictions, and OSPF Full degree.
    for hid in host_ids_sorted:
        host = hosts_by_id[hid]
        if not host.mesh_service_active:
            unhealthy_hosts.add(hid)
            findings.append(
                RingFaultFinding(
                    code="MESH_SERVICE_INACTIVE",
                    severity="CRITICAL",
                    affected_hosts=(hid,),
                    edge_id=None,
                    detail=_truncate_detail(f"Host {hid} ({host.router_id}) reports mesh_service_active=False."),
                    non_disruptive_action=_truncate_detail(
                        f"Inspect mesh daemon unit status and recent logs on {hid} via read-only "
                        f"'systemctl status' and 'journalctl'; defer all peer reboots until active."
                    ),
                )
            )

        active_iface_set = set(host.active_interfaces)
        inactive_obs: list[str] = []
        for peer_rid, local_iface, _uptime_s in sorted(host.observed_full_neighbors):
            if local_iface not in active_iface_set:
                peer_hid = router_to_host_id[peer_rid]
                inactive_obs.append(f"{local_iface}->{peer_hid} ({peer_rid})")
        if inactive_obs:
            unhealthy_hosts.add(hid)
            obs_summary = _summarize_items(inactive_obs, max_items=8)
            findings.append(
                RingFaultFinding(
                    code="INACTIVE_ADJACENCY_INTERFACE",
                    severity="WARNING",
                    affected_hosts=(hid,),
                    edge_id=None,
                    detail=_truncate_detail(
                        f"Host {hid} ({host.router_id}) reports OSPF Full adjacency on inactive "
                        f"interface(s) absent from active_interfaces: {obs_summary}."
                    ),
                    non_disruptive_action=_truncate_detail(
                        f"Verify link carrier state and OSPF dead-timer convergence on {hid} via "
                        f"read-only 'ip -d link show' and 'vtysh -c \"show ip ospf neighbor\"'; "
                        f"do not reboot any ring peer until interface and OSPF state agree."
                    ),
                )
            )

        observed_count = len(host.observed_full_neighbors)
        if observed_count < host.expected_full_neighbors:
            unhealthy_hosts.add(hid)
            missing_hint = ""
            if missing_ifaces_by_host[hid]:
                missing_hint = f"; absent interface(s): {_summarize_items(missing_ifaces_by_host[hid], max_items=8)}"
            findings.append(
                RingFaultFinding(
                    code="UNEXPECTED_DEGREE_DROP",
                    severity="WARNING",
                    affected_hosts=(hid,),
                    edge_id=None,
                    detail=_truncate_detail(
                        f"Host {hid} ({host.router_id}) observed OSPF_FULL={observed_count} < "
                        f"expected {host.expected_full_neighbors}{missing_hint}."
                    ),
                    non_disruptive_action=_truncate_detail(
                        f"Verify missing OSPF Full adjacency on {hid} with read-only neighbor and link "
                        f"checks; do not reboot any ring peer while neighbor degree is degraded."
                    ),
                )
            )
        elif observed_count > host.expected_full_neighbors:
            findings.append(
                RingFaultFinding(
                    code="DEGREE_SURPLUS",
                    severity="INFO",
                    affected_hosts=(hid,),
                    edge_id=None,
                    detail=_truncate_detail(
                        f"Host {hid} ({host.router_id}) observed OSPF_FULL={observed_count} > "
                        f"expected {host.expected_full_neighbors}."
                    ),
                    non_disruptive_action=_truncate_detail(
                        f"Audit extra OSPF Full adjacency on {hid} via read-only 'show ip ospf neighbor' "
                        f"and update expected_full_neighbors if an additional link was intentionally added."
                    ),
                )
            )

    # 4. Exact BFS connected components over bidirectional Full OSPF edges.
    components = _compute_connected_components(host_ids_sorted, live_adj)
    component_count = len(components)
    if component_count >= 2:
        comp_summaries = [_format_component(comp, max_hosts=8) for comp in components]
        comp_desc = _summarize_items(comp_summaries, max_items=8)
        findings.append(
            RingFaultFinding(
                code="RING_PARTITIONED",
                severity="CRITICAL",
                affected_hosts=host_ids_sorted,
                edge_id=None,
                detail=_truncate_detail(
                    f"Ring partitioned into {component_count} connected components over bidirectional "
                    f"Full OSPF edges: {comp_desc}."
                ),
                non_disruptive_action=_truncate_detail(
                    "Halt all maintenance and peer reboots immediately; inspect isolated USB-C ring "
                    "segments using read-only OSPF/interface diagnostics to restore ring connectivity."
                ),
            )
        )

    total_nodes = len(host_ids_sorted)
    healthy_nodes = total_nodes - len(unhealthy_hosts)
    total_link_faults = len(missing_edges) + len(asymmetric_edges) + undeclared_asym_count
    has_warn_or_crit = any(f.severity in ("WARNING", "CRITICAL") for f in findings)

    status: RingStatus
    if component_count >= 2:
        status = "PARTITIONED"
    elif total_link_faults >= 2:
        status = "DEGRADED_MULTI_LINK"
    elif total_link_faults == 1:
        status = "DEGRADED_SINGLE_LINK"
    elif has_warn_or_crit or healthy_nodes < total_nodes:
        status = "DEGRADED_MULTI_LINK" if (total_nodes - healthy_nodes) >= 2 else "DEGRADED_SINGLE_LINK"
    else:
        status = "HEALTHY_FULL_RING"

    admissible_for_reboot = (status == "HEALTHY_FULL_RING") and (not has_warn_or_crit)

    return RingHealthReport(
        status=status,
        admissible_for_reboot=admissible_for_reboot,
        total_nodes=total_nodes,
        healthy_nodes=healthy_nodes,
        missing_edges=tuple(missing_edges),
        asymmetric_edges=tuple(asymmetric_edges),
        connected_components=component_count,
        findings=tuple(findings),
    )


def localize_from_json(raw_json: str) -> RingHealthReport:
    """Strictly parse a topology snapshot RFC 8259 JSON string and localize ring faults."""
    return localize_ring_faults(RingTopologySnapshot.from_json(raw_json))


def load_snapshot_file(path: Path) -> RingTopologySnapshot:
    """Read and strictly parse a topology snapshot JSON file with bounded size."""
    try:
        st = path.stat()
    except OSError as exc:
        raise SnapshotSchemaError(f"Could not stat snapshot file: {exc.strerror or exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise SnapshotSchemaError("Snapshot path must be a regular file")
    if st.st_size > MAX_JSON_BYTES:
        raise SnapshotSchemaError(f"Snapshot file exceeds maximum size of {MAX_JSON_BYTES} bytes")

    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError as exc:
        raise SnapshotSchemaError(f"Could not open snapshot file: {exc.strerror or exc}") from exc

    fh: BinaryIO | None = None
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise SnapshotSchemaError("Snapshot path must be a regular file")
        if fst.st_size > MAX_JSON_BYTES:
            raise SnapshotSchemaError(f"Snapshot file exceeds maximum size of {MAX_JSON_BYTES} bytes")
        fh = os.fdopen(fd, "rb")
        fd = -1
        raw = fh.read(MAX_JSON_BYTES + 1)
    except SnapshotSchemaError:
        raise
    except OSError as exc:
        raise SnapshotSchemaError(f"Could not read snapshot file: {exc.strerror or exc}") from exc
    finally:
        if fh is not None:
            fh.close()
        elif fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    if len(raw) > MAX_JSON_BYTES:
        raise SnapshotSchemaError(f"Snapshot file exceeds maximum size of {MAX_JSON_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SnapshotSchemaError("Snapshot file is not valid UTF-8") from exc
    return RingTopologySnapshot.from_json(text)


def build_synthetic_8node_snapshot(
    scenario: Literal["healthy", "single_link_loss", "asymmetric", "partitioned"] = "healthy",
) -> RingTopologySnapshot:
    """Build a sanitized synthetic 8-node ring+chord snapshot using RFC 5737 router IDs.

    Nodes are named ``node-a``..``node-h`` with RFC 5737 ``198.51.100.1``..``198.51.100.8``
    router IDs. Each node has 3 declared links (``sl0``/``sl1`` USB-C ring + ``usb0``
    cross-ring backbone chord), except the ``partitioned`` scenario which models an
    8-node pure ring with 2 broken edges splitting the ring into 2 components.
    """
    names = ("node-a", "node-b", "node-c", "node-d", "node-e", "node-f", "node-g", "node-h")
    router_ids = {name: f"198.51.100.{idx + 1}" for idx, name in enumerate(names)}

    edges: list[RingEdgeSpec] = []
    for idx in range(8):
        ha = names[idx]
        hb = names[(idx + 1) % 8]
        kind: LinkKind = "usbc_dbc" if idx >= 6 else "usbc_sl"
        edges.append(
            RingEdgeSpec(
                edge_id=f"ring-{ha[-1]}-{hb[-1]}",
                host_a=ha,
                iface_a="sl0",
                host_b=hb,
                iface_b="sl1",
                link_kind=kind,
                directed=False,
            )
        )

    include_chords = scenario != "partitioned"
    if include_chords:
        for idx in range(4):
            ha = names[idx]
            hb = names[idx + 4]
            edges.append(
                RingEdgeSpec(
                    edge_id=f"chord-{ha[-1]}-{hb[-1]}",
                    host_a=ha,
                    iface_a="usb0",
                    host_b=hb,
                    iface_b="usb0",
                    link_kind="usb_eth_backbone",
                    directed=False,
                )
            )

    expected_deg = 3 if include_chords else 2
    obs: dict[str, list[tuple[str, str, float]]] = {n: [] for n in names}
    ifaces: dict[str, list[str]] = {n: (["sl0", "sl1", "usb0"] if include_chords else ["sl0", "sl1"]) for n in names}

    for edge in edges:
        drop_a = False
        drop_b = False
        if scenario == "single_link_loss" and edge.edge_id == "ring-a-b":
            drop_a = True
            drop_b = True
        elif scenario == "asymmetric" and edge.edge_id == "ring-a-b":
            # 7/8 nodes have OSPF_FULL=3; node-b has OSPF_FULL=2 with sl1 absent.
            drop_b = True
        elif scenario == "partitioned" and edge.edge_id in ("ring-b-c", "ring-f-g"):
            drop_a = True
            drop_b = True

        if not drop_a:
            obs[edge.host_a].append((router_ids[edge.host_b], edge.iface_a, 3600.0))
        if not drop_b:
            obs[edge.host_b].append((router_ids[edge.host_a], edge.iface_b, 3600.0))

    if scenario in ("single_link_loss", "asymmetric"):
        ifaces["node-b"] = [i for i in ifaces["node-b"] if i != "sl1"]
    elif scenario == "partitioned":
        ifaces["node-b"] = [i for i in ifaces["node-b"] if i != "sl0"]
        ifaces["node-f"] = [i for i in ifaces["node-f"] if i != "sl0"]

    hosts = tuple(
        HostOspfSnapshot(
            host_id=name,
            router_id=router_ids[name],
            expected_full_neighbors=expected_deg,
            observed_full_neighbors=tuple(obs[name]),
            mesh_service_active=True,
            active_interfaces=tuple(ifaces[name]),
        )
        for name in names
    )
    return RingTopologySnapshot(
        snapshot_id=f"synthetic-8node-{scenario.replace('_', '-')}",
        edges=tuple(edges),
        hosts=hosts,
    )


def _check_cond(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def run_self_test() -> int:
    """Run built-in positive and negative controls without using assert."""
    # 1. Healthy 8-node ring
    rep_ok = localize_ring_faults(build_synthetic_8node_snapshot("healthy"))
    _check_cond(rep_ok.status == "HEALTHY_FULL_RING", f"expected HEALTHY_FULL_RING, got {rep_ok.status}")
    _check_cond(rep_ok.admissible_for_reboot is True, "healthy ring should be admissible_for_reboot")
    _check_cond(rep_ok.advisory_only is True, "advisory_only must be True")
    _check_cond(rep_ok.live_host_writes == 0, "live_host_writes must be 0")
    _check_cond(rep_ok.connected_components == 1, "healthy ring must have 1 connected component")
    _check_cond(rep_ok.findings == (), f"expected no findings, got {rep_ok.findings}")
    _check_cond(RingHealthReport.from_json(rep_ok.to_json()) == rep_ok, "report JSON round-trip mismatch")

    # 2. Asymmetric 7/8 OSPF_FULL=3, 1/8 OSPF_FULL=2 (node-b sl1 absent)
    rep_asym = localize_ring_faults(build_synthetic_8node_snapshot("asymmetric"))
    _check_cond(rep_asym.status == "DEGRADED_SINGLE_LINK", f"expected DEGRADED_SINGLE_LINK, got {rep_asym.status}")
    _check_cond(rep_asym.admissible_for_reboot is False, "asymmetric ring must block reboot")
    _check_cond(rep_asym.asymmetric_edges == ("ring-a-b",), f"expected ring-a-b, got {rep_asym.asymmetric_edges}")
    _check_cond(rep_asym.connected_components == 1, "single asymmetric link must still have 1 component")

    # 3. Symmetric single link loss
    rep_single = localize_ring_faults(build_synthetic_8node_snapshot("single_link_loss"))
    _check_cond(rep_single.status == "DEGRADED_SINGLE_LINK", f"expected DEGRADED_SINGLE_LINK, got {rep_single.status}")
    _check_cond(rep_single.admissible_for_reboot is False, "single missing link must block reboot")
    _check_cond(rep_single.missing_edges == ("ring-a-b",), f"expected ring-a-b, got {rep_single.missing_edges}")
    _check_cond(rep_single.connected_components == 1, "single missing link must still have 1 component")

    # 4. Two-edge ring partition
    rep_part = localize_ring_faults(build_synthetic_8node_snapshot("partitioned"))
    _check_cond(rep_part.status == "PARTITIONED", f"expected PARTITIONED, got {rep_part.status}")
    _check_cond(rep_part.admissible_for_reboot is False, "partitioned ring must block reboot")
    _check_cond(rep_part.connected_components == 2, f"expected 2 components, got {rep_part.connected_components}")
    _check_cond(
        any(f.code == "RING_PARTITIONED" and f.severity == "CRITICAL" for f in rep_part.findings),
        "partitioned ring must emit CRITICAL RING_PARTITIONED",
    )

    # 5. Observed Full neighbor on inactive interface -> fail closed
    base_healthy = build_synthetic_8node_snapshot("healthy")
    stale_host = HostOspfSnapshot(
        host_id=base_healthy.hosts[0].host_id,
        router_id=base_healthy.hosts[0].router_id,
        expected_full_neighbors=base_healthy.hosts[0].expected_full_neighbors,
        observed_full_neighbors=base_healthy.hosts[0].observed_full_neighbors,
        mesh_service_active=True,
        active_interfaces=tuple(i for i in base_healthy.hosts[0].active_interfaces if i != "sl0"),
    )
    stale_snap = RingTopologySnapshot(
        snapshot_id="synthetic-8node-inactive-iface",
        edges=base_healthy.edges,
        hosts=(stale_host, *base_healthy.hosts[1:]),
    )
    rep_stale = localize_ring_faults(stale_snap)
    _check_cond(
        rep_stale.status != "HEALTHY_FULL_RING",
        f"inactive adjacency interface must not be healthy, got {rep_stale.status}",
    )
    _check_cond(rep_stale.admissible_for_reboot is False, "inactive adjacency interface must block reboot")
    _check_cond(
        any(f.code == "INACTIVE_ADJACENCY_INTERFACE" and f.severity == "WARNING" for f in rep_stale.findings),
        "inactive adjacency interface must emit WARNING INACTIVE_ADJACENCY_INTERFACE",
    )

    if not _safe_write_line(sys.stdout, "SELF_TEST_PASS checks=5"):
        return EXIT_FAIL
    return EXIT_OK


def _format_text_report(report: RingHealthReport) -> str:
    lines = [
        f"STATUS: {report.status} admissible_for_reboot={report.admissible_for_reboot} "
        f"advisory_only={report.advisory_only} live_host_writes={report.live_host_writes} "
        f"nodes={report.healthy_nodes}/{report.total_nodes} "
        f"components={report.connected_components} "
        f"missing_edges={len(report.missing_edges)} asymmetric_edges={len(report.asymmetric_edges)}"
    ]
    for finding in report.findings:
        edge_part = f" edge={finding.edge_id}" if finding.edge_id is not None else ""
        hosts_part = ",".join(finding.affected_hosts)
        lines.append(
            f"  [{finding.severity}] {finding.code} hosts=[{hosts_part}]{edge_part}: "
            f"{finding.detail or finding.non_disruptive_action}"
        )
        lines.append(f"    action (advisory): {finding.non_disruptive_action}")
    return "\n".join(lines)


class _SanitizingArgumentParser(argparse.ArgumentParser):
    """ArgumentParser subclass that sanitizes usage/error output and guards closed/broken stdio."""

    def _format_sanitized_block(self, text: str) -> str:
        safe_prog = _sanitize_terminal_text(self.prog)
        normalized = text.replace(self.prog, safe_prog) if self.prog else text
        return "\n".join(_sanitize_terminal_text(line) for line in normalized.splitlines())

    def print_help(self, file: Any = None) -> None:
        target = sys.stdout if file is None else file
        if target is None:
            sys.exit(EXIT_FAIL)
        rendered = self._format_sanitized_block(self.format_help()) + "\n"
        try:
            target.write(rendered)
            flush = getattr(target, "flush", None)
            if callable(flush):
                flush()
        except (OSError, ValueError):
            if target is sys.stdout or target is sys.stderr:
                _silence_failed_stdio(target)
            sys.exit(EXIT_FAIL)

    def error(self, message: str) -> NoReturn:
        usage = self._format_sanitized_block(self.format_usage())
        if usage:
            _safe_write_line(sys.stderr, usage)
        safe_prog = _sanitize_terminal_text(self.prog)
        safe_msg = _sanitize_terminal_text(message)
        _safe_write_line(sys.stderr, f"{safe_prog}: error: {safe_msg}")
        sys.exit(EXIT_USAGE)


def _build_parser() -> _SanitizingArgumentParser:
    parser = _SanitizingArgumentParser(
        description=(
            "Advisory, pure-stdlib OSPF ring adjacency-loss & asymmetric USB-C link fault localizer "
            "(zero hardware/network calls)."
        )
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--snapshot", help="Path to topology snapshot JSON file, or '-' to read stdin.")
    mode.add_argument("--self-test", action="store_true", help="Run built-in positive and negative controls.")
    mode.add_argument("--emit-example", action="store_true", help="Print a sanitized 8-node ring snapshot JSON.")

    parser.add_argument("--json", action="store_true", help="Emit structured RFC 8259 JSON report.")
    parser.add_argument(
        "--example-scenario",
        choices=("healthy", "single_link_loss", "asymmetric", "partitioned"),
        default="healthy",
        help="Scenario for --emit-example (default: healthy).",
    )
    return parser


def _silence_failed_stdio(stream: TextIO | None) -> None:
    """Redirect a failed real stdio stream fd to os.devnull so shutdown flush avoids exit 120."""
    if stream is None:
        return
    if stream is not sys.__stdout__ and stream is not sys.__stderr__:
        return
    try:
        stream.flush()
    except (OSError, ValueError):
        try:
            fd = stream.fileno()
            devnull_fd = os.open(os.devnull, os.O_WRONLY)
            try:
                os.dup2(devnull_fd, fd)
            finally:
                os.close(devnull_fd)
        except (OSError, ValueError, AttributeError):
            pass


def _safe_write_line(stream: TextIO | None, text: str) -> bool:
    """Write a line and flush immediately; fail closed without exit-120 or None-stream errors."""
    if stream is None:
        return False
    try:
        stream.write(text + "\n")
        stream.flush()
    except (OSError, ValueError):
        _silence_failed_stdio(stream)
        return False
    return True


def _finalize_cli_exit(exit_code: int) -> int:
    """Flush stdio before process exit so broken pipes or /dev/full exit with EXIT_FAIL, not 120."""
    final_code = exit_code
    for stream in (sys.stdout, sys.stderr):
        if stream is None:
            continue
        try:
            stream.flush()
        except (OSError, ValueError):
            _silence_failed_stdio(stream)
            final_code = EXIT_FAIL
    return final_code


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except (OSError, ValueError):
        _silence_failed_stdio(sys.stdout)
        _silence_failed_stdio(sys.stderr)
        return EXIT_FAIL

    if args.self_test:
        try:
            return run_self_test()
        except Exception as exc:
            _safe_write_line(sys.stderr, f"SELF_TEST_FAIL: {_sanitize_terminal_text(str(exc))}")
            return EXIT_FAIL

    if args.emit_example:
        example = build_synthetic_8node_snapshot(args.example_scenario)
        if not _safe_write_line(sys.stdout, example.to_json()):
            _safe_write_line(sys.stderr, "ERROR io_error: failed to write example snapshot to stdout")
            return EXIT_FAIL
        return EXIT_OK

    try:
        if args.snapshot == "-":
            stdin_buf = getattr(sys.stdin, "buffer", None)
            if stdin_buf is None:
                raise SnapshotSchemaError("Stdin binary buffer is unavailable")
            raw = stdin_buf.read(MAX_JSON_BYTES + 1)
            if not isinstance(raw, (bytes, bytearray)):
                raise SnapshotSchemaError("Stdin buffer did not return bytes")
            if len(raw) > MAX_JSON_BYTES:
                raise SnapshotSchemaError(f"Stdin snapshot exceeds maximum size of {MAX_JSON_BYTES} bytes")
            snapshot = RingTopologySnapshot.from_json(bytes(raw).decode("utf-8"))
        else:
            snapshot = load_snapshot_file(Path(args.snapshot))
        report = localize_ring_faults(snapshot)
    except (SnapshotSchemaError, UnicodeDecodeError, ValueError, OSError) as exc:
        safe_err = _sanitize_terminal_text(str(exc))
        if args.json:
            _safe_write_line(
                sys.stdout,
                json.dumps(
                    {
                        "status": "ERROR",
                        "admissible_for_reboot": False,
                        "advisory_only": True,
                        "live_host_writes": 0,
                        "error": safe_err,
                    },
                    allow_nan=False,
                    indent=2,
                ),
            )
        else:
            _safe_write_line(sys.stderr, f"ERROR schema_error: {safe_err}")
        return EXIT_FAIL

    output = report.to_json() if args.json else _format_text_report(report)
    if not _safe_write_line(sys.stdout, output):
        _safe_write_line(sys.stderr, "ERROR io_error: failed to write report to stdout")
        return EXIT_FAIL

    if report.status != "HEALTHY_FULL_RING" or not report.admissible_for_reboot:
        return EXIT_FAIL
    return EXIT_OK


if __name__ == "__main__":
    try:
        _exit_code = main()
    except SystemExit as _sys_exc:
        _raw_code = _sys_exc.code if isinstance(_sys_exc.code, int) else EXIT_FAIL
        raise SystemExit(_finalize_cli_exit(_raw_code)) from None
    raise SystemExit(_finalize_cli_exit(_exit_code))
