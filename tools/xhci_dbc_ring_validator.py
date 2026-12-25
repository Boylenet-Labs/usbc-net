#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Standalone USB-C xhci_dbc ring stall (EAGAIN) & VBUS PowerShare validator.

Validates synthetic directed ring link-state snapshots for:
  1. Structural unidirectional ring topology (simple single cycle, no disjoint
     sub-rings, self-loops, duplicate directed edges, or unknown endpoints).
  2. Live unidirectional hop reachability (strong connectivity across healthy
     links, exact directed hop diameter, optional expected ring order and
     max_hops bound).
  3. xhci_dbc / ttyDBC0 stall and ring-exhaustion signatures (EAGAIN streaks,
     EAGAIN error rate, zero-progress wedges, -EBUSY TRB exhaustion, USB link
     speed downgrades, and non-UP link states).
  4. VBUS PowerShare continuity across software resets (enabled flag, voltage
     window, zero unexpected drops/resets, external hub presence, and VBUS
     retention during reboot events).
  5. Safe peer-pause sequencing before reboot and recovery timing bounds (both
     the rebooting node and its downstream peer must pause mesh and ring-healer
     services before reboot_started_ms and stay paused until link_recovered_ms;
     enforces reboot duration, link recovery, total downtime, resume deadline,
     and non-overlapping reboot bounds).

This tool is strictly read-only and stdlib-only: it never reads host sysfs or
device nodes, never spawns subprocesses, and never uses ``assert`` for runtime
or self-test checks (behaving identically under ``python3 -O``).

Use only generic node labels such as ``node-01``..``node-08``.

Exit codes:
  0  PASS (no ERROR findings; also no WARNING findings when --fail-on-warn)
  1  FAIL (validation errors, warnings under --fail-on-warn, schema/I/O error,
     or self-test failure)
  2  CLI usage error
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from collections import deque
from dataclasses import dataclass
from enum import Enum
from fractions import Fraction
from pathlib import Path
from typing import Any, Literal, NoReturn

SCHEMA_VERSION = 1
MAX_SNAPSHOT_BYTES = 10 * 1024 * 1024
MAX_NODES = 256
MAX_LINKS = 512
MAX_REBOOT_EVENTS = 256
MAX_LISTED_UNREACHABLE_PAIRS = 64

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2

_NODE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
_LINK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,126}$")
_EVENT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,126}$")
_SNAPSHOT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,126}$")
_DEVICE_PATH_RE = re.compile(r"^(?:/dev/ttyDBC[0-9]{1,3}|dbc[0-9]{1,3})$")

_TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "snapshot_id",
        "snapshot_timestamp_ms",
        "expected_ring_order",
        "nodes",
        "links",
        "reboot_events",
    }
)
_NODE_KEYS = frozenset(
    {
        "node_id",
        "mesh_service_state",
        "ring_healer_timer_state",
        "vbus_powershare_enabled",
        "vbus_voltage_mv",
        "vbus_drop_count",
        "vbus_drop_duration_ms",
        "hub_present",
        "hub_reset_count",
    }
)
_LINK_KEYS = frozenset(
    {
        "link_id",
        "src_node",
        "dst_node",
        "device_path",
        "link_state",
        "speed_mbps",
        "eagain_count",
        "eagain_window_sec",
        "eagain_streak_ms",
        "tx_bytes_delta",
        "rx_bytes_delta",
        "ebusy_count",
        "last_progress_age_ms",
    }
)
_PAUSE_KEYS = frozenset(
    {
        "mesh_service_paused",
        "ring_healer_timer_paused",
        "paused_at_ms",
        "resumed_at_ms",
    }
)
_REBOOT_EVENT_KEYS = frozenset(
    {
        "event_id",
        "node",
        "downstream_peer",
        "phase",
        "target_pause",
        "downstream_peer_pause",
        "upstream_peer_pause",
        "reboot_started_ms",
        "reboot_completed_ms",
        "link_recovered_ms",
        "vbus_retained_during_reboot",
        "eagain_count_during_reboot",
    }
)


class SnapshotSchemaError(ValueError):
    """Raised when a snapshot JSON document violates strict schema rules."""


class Severity(str, Enum):
    """Diagnostic finding severity."""

    ERROR = "ERROR"
    WARNING = "WARNING"


class LinkState(str, Enum):
    """Observed operational state of a unidirectional USB-C DbC link."""

    UP = "UP"
    DOWN = "DOWN"
    DEGRADED = "DEGRADED"
    STALLED = "STALLED"
    REENUMERATING = "REENUMERATING"
    UNKNOWN = "UNKNOWN"


class ServiceState(str, Enum):
    """Observed state of mesh or ring-healer service on a ring node."""

    ACTIVE = "ACTIVE"
    PAUSED = "PAUSED"
    INACTIVE = "INACTIVE"
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"


class RebootPhase(str, Enum):
    """Lifecycle phase of a reboot event in a snapshot."""

    PLANNED = "planned"
    COMPLETED = "completed"


@dataclass(frozen=True)
class ValidationThresholds:
    """Configurable bounds for stall, VBUS, hop, pause, and recovery checks."""

    min_speed_mbps: int = 10_000
    min_stall_eagain_count: int = 20
    max_eagain_streak_ms: float = 250.0
    max_eagain_rate_per_sec: float = 5.0
    max_no_progress_ms: float = 1_500.0
    max_ebusy_count: int = 0
    min_vbus_mv: int = 4_750
    max_vbus_mv: int = 5_500
    max_vbus_drops: int = 0
    max_vbus_drop_ms: float = 0.0
    max_hub_resets: int = 0
    min_pause_lead_ms: float = 0.0
    max_reboot_duration_ms: float = 120_000.0
    max_link_recovery_ms: float = 30_000.0
    max_total_downtime_ms: float = 150_000.0
    min_recovery_settle_ms: float = 0.0
    max_post_recovery_resume_ms: float = 15_000.0
    max_reboot_eagain_count: int = 0
    max_hops: int | None = None
    require_simple_ring: bool = True
    require_upstream_pause: bool = False
    allow_concurrent_reboots: bool = False
    expect_services_active: bool = True

    def __post_init__(self) -> None:
        if _is_bool(self.min_speed_mbps) or self.min_speed_mbps < 0:
            raise ValueError("min_speed_mbps must be a non-negative integer")
        if _is_bool(self.min_stall_eagain_count) or self.min_stall_eagain_count < 1:
            raise ValueError("min_stall_eagain_count must be >= 1")
        if (
            _is_bool(self.min_vbus_mv)
            or _is_bool(self.max_vbus_mv)
            or self.min_vbus_mv < 0
            or self.max_vbus_mv <= self.min_vbus_mv
        ):
            raise ValueError("VBUS voltage window requires 0 <= min_vbus_mv < max_vbus_mv")
        if (
            _is_bool(self.max_vbus_drops)
            or _is_bool(self.max_hub_resets)
            or _is_bool(self.max_ebusy_count)
            or self.max_vbus_drops < 0
            or self.max_hub_resets < 0
            or self.max_ebusy_count < 0
        ):
            raise ValueError("drop, reset, and ebusy thresholds must be non-negative")
        if _is_bool(self.max_reboot_eagain_count) or self.max_reboot_eagain_count < 0:
            raise ValueError("max_reboot_eagain_count must be non-negative")
        if self.max_hops is not None and (_is_bool(self.max_hops) or self.max_hops < 1):
            raise ValueError("max_hops must be None or a positive integer")
        for field_name, value in (
            ("max_eagain_streak_ms", self.max_eagain_streak_ms),
            ("max_eagain_rate_per_sec", self.max_eagain_rate_per_sec),
            ("max_no_progress_ms", self.max_no_progress_ms),
            ("max_vbus_drop_ms", self.max_vbus_drop_ms),
            ("min_pause_lead_ms", self.min_pause_lead_ms),
            ("max_reboot_duration_ms", self.max_reboot_duration_ms),
            ("max_link_recovery_ms", self.max_link_recovery_ms),
            ("max_total_downtime_ms", self.max_total_downtime_ms),
            ("min_recovery_settle_ms", self.min_recovery_settle_ms),
            ("max_post_recovery_resume_ms", self.max_post_recovery_resume_ms),
        ):
            if _is_bool(value) or not isinstance(value, (int, float)):
                raise ValueError(f"{field_name} must be a finite non-negative number")
            try:
                fval = float(value)
            except OverflowError as exc:
                raise ValueError(f"{field_name} exceeds finite float range") from exc
            if not math.isfinite(fval) or fval < 0.0:
                raise ValueError(f"{field_name} must be a finite non-negative number")
        if self.min_recovery_settle_ms > self.max_post_recovery_resume_ms:
            raise ValueError("min_recovery_settle_ms cannot exceed max_post_recovery_resume_ms")


@dataclass(frozen=True)
class NodeSnapshot:
    """Node-level service and VBUS PowerShare state."""

    node_id: str
    mesh_service_state: ServiceState
    ring_healer_timer_state: ServiceState
    vbus_powershare_enabled: bool | None
    vbus_voltage_mv: int | None
    vbus_drop_count: int
    vbus_drop_duration_ms: float
    hub_present: bool | None
    hub_reset_count: int


@dataclass(frozen=True)
class LinkSnapshot:
    """Directed USB-C xhci_dbc link telemetry (src_node drives VBUS -> dst_node)."""

    link_id: str
    src_node: str
    dst_node: str
    device_path: str
    link_state: LinkState
    speed_mbps: int
    eagain_count: int
    eagain_window_sec: float
    eagain_streak_ms: float
    tx_bytes_delta: int
    rx_bytes_delta: int
    ebusy_count: int
    last_progress_age_ms: float


@dataclass(frozen=True)
class ServicePauseRecord:
    """Service pause/resume state recorded for one node around a reboot."""

    mesh_service_paused: bool | None
    ring_healer_timer_paused: bool | None
    paused_at_ms: float | None
    resumed_at_ms: float | None


@dataclass(frozen=True)
class RebootEvent:
    """Planned or completed node reboot event with peer-pause and timing data."""

    event_id: str
    node: str
    downstream_peer: str
    phase: RebootPhase
    target_pause: ServicePauseRecord
    downstream_peer_pause: ServicePauseRecord
    upstream_peer_pause: ServicePauseRecord | None
    reboot_started_ms: float
    reboot_completed_ms: float | None
    link_recovered_ms: float | None
    vbus_retained_during_reboot: bool | None
    eagain_count_during_reboot: int


@dataclass(frozen=True)
class RingSnapshot:
    """Validated immutable snapshot representing a unidirectional USB-C ring."""

    schema_version: int
    snapshot_id: str
    snapshot_timestamp_ms: float | None
    expected_ring_order: tuple[str, ...] | None
    nodes: tuple[NodeSnapshot, ...]
    links: tuple[LinkSnapshot, ...]
    reboot_events: tuple[RebootEvent, ...]


@dataclass(frozen=True)
class Finding:
    """Single validation diagnostic entry."""

    code: str
    severity: Severity
    category: str
    subject: str
    message: str

    def to_dict(self) -> dict[str, str]:
        """Serialize finding into a JSON-compatible dictionary."""
        return {
            "code": self.code,
            "severity": self.severity.value,
            "category": self.category,
            "subject": self.subject,
            "message": self.message,
        }


@dataclass(frozen=True)
class ValidationReport:
    """Complete deterministic validation report."""

    verdict: Literal["PASS", "FAIL"]
    schema_version: int
    snapshot_id: str
    node_count: int
    link_count: int
    healthy_link_count: int
    reboot_event_count: int
    is_simple_directed_ring: bool
    strongly_connected: bool
    max_observed_hops: int | None
    unreachable_pair_count: int
    unreachable_pairs: tuple[tuple[str, str], ...]
    error_count: int
    warning_count: int
    findings: tuple[Finding, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize report into a JSON-compatible dictionary."""
        return {
            "verdict": self.verdict,
            "schema_version": self.schema_version,
            "snapshot_id": self.snapshot_id,
            "node_count": self.node_count,
            "link_count": self.link_count,
            "healthy_link_count": self.healthy_link_count,
            "reboot_event_count": self.reboot_event_count,
            "is_simple_directed_ring": self.is_simple_directed_ring,
            "strongly_connected": self.strongly_connected,
            "max_observed_hops": self.max_observed_hops,
            "unreachable_pair_count": self.unreachable_pair_count,
            "unreachable_pairs": [[src, dst] for src, dst in self.unreachable_pairs],
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "findings": [f.to_dict() for f in self.findings],
        }


def _is_bool(value: object) -> bool:
    return isinstance(value, bool)


def _reject_json_constant(token: str) -> NoReturn:
    raise SnapshotSchemaError(f"Non-RFC-8259 JSON constant rejected: {token!r}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise SnapshotSchemaError(f"Duplicate JSON object key: {key!r}")
        obj[key] = value
    return obj


def _require_dict(
    value: object, ctx: str, *, allowed_keys: frozenset[str], required_keys: frozenset[str]
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise SnapshotSchemaError(f"{ctx} must be a JSON object")
    keys = set(value.keys())
    unknown = sorted(keys - allowed_keys)
    if unknown:
        raise SnapshotSchemaError(f"{ctx} contains unknown field(s): {', '.join(unknown)}")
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


def _require_str(value: object, ctx: str, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str):
        raise SnapshotSchemaError(f"{ctx} must be a string")
    if not pattern.fullmatch(value):
        raise SnapshotSchemaError(f"{ctx} failed identifier format check")
    return value


def _require_bool(value: object, ctx: str) -> bool:
    if not isinstance(value, bool):
        raise SnapshotSchemaError(f"{ctx} must be a boolean")
    return value


def _optional_bool(value: object, ctx: str) -> bool | None:
    if value is None:
        return None
    return _require_bool(value, ctx)


def _require_int(value: object, ctx: str, *, min_value: int = 0, max_value: int | None = None) -> int:
    if _is_bool(value) or not isinstance(value, int):
        raise SnapshotSchemaError(f"{ctx} must be an integer")
    if value < min_value:
        raise SnapshotSchemaError(f"{ctx} must be >= {min_value}")
    if max_value is not None and value > max_value:
        raise SnapshotSchemaError(f"{ctx} must be <= {max_value}")
    return value


def _optional_int(value: object, ctx: str, *, min_value: int = 0, max_value: int | None = None) -> int | None:
    if value is None:
        return None
    return _require_int(value, ctx, min_value=min_value, max_value=max_value)


def _require_finite_float(
    value: object,
    ctx: str,
    *,
    min_value: float = 0.0,
    strict_gt_min: bool = False,
) -> float:
    if _is_bool(value) or not isinstance(value, (int, float)):
        raise SnapshotSchemaError(f"{ctx} must be a finite number")
    try:
        num = float(value)
    except OverflowError as exc:
        raise SnapshotSchemaError(f"{ctx} exceeds finite float range") from exc
    if not math.isfinite(num):
        raise SnapshotSchemaError(f"{ctx} must be finite")
    if strict_gt_min:
        if num <= min_value:
            raise SnapshotSchemaError(f"{ctx} must be > {min_value}")
    elif num < min_value:
        raise SnapshotSchemaError(f"{ctx} must be >= {min_value}")
    return num


def _optional_finite_float(value: object, ctx: str, *, min_value: float = 0.0) -> float | None:
    if value is None:
        return None
    return _require_finite_float(value, ctx, min_value=min_value)


def _require_enum(value: object, ctx: str, enum_cls: type[LinkState] | type[ServiceState] | type[RebootPhase]) -> Any:
    if not isinstance(value, str):
        raise SnapshotSchemaError(f"{ctx} must be a string")
    try:
        return enum_cls(value)
    except ValueError as exc:
        valid = ", ".join(member.value for member in enum_cls)
        raise SnapshotSchemaError(f"{ctx} must be one of: {valid}") from exc


def _parse_node(raw: object, idx: int) -> NodeSnapshot:
    ctx = f"nodes[{idx}]"
    obj = _require_dict(
        raw,
        ctx,
        allowed_keys=_NODE_KEYS,
        required_keys=frozenset(
            {
                "node_id",
                "mesh_service_state",
                "ring_healer_timer_state",
                "vbus_powershare_enabled",
                "vbus_voltage_mv",
                "vbus_drop_count",
                "vbus_drop_duration_ms",
                "hub_present",
                "hub_reset_count",
            }
        ),
    )
    return NodeSnapshot(
        node_id=_require_str(obj["node_id"], f"{ctx}.node_id", _NODE_ID_RE),
        mesh_service_state=_require_enum(obj["mesh_service_state"], f"{ctx}.mesh_service_state", ServiceState),
        ring_healer_timer_state=_require_enum(
            obj["ring_healer_timer_state"], f"{ctx}.ring_healer_timer_state", ServiceState
        ),
        vbus_powershare_enabled=_optional_bool(obj["vbus_powershare_enabled"], f"{ctx}.vbus_powershare_enabled"),
        vbus_voltage_mv=_optional_int(obj["vbus_voltage_mv"], f"{ctx}.vbus_voltage_mv", min_value=0, max_value=25_000),
        vbus_drop_count=_require_int(obj["vbus_drop_count"], f"{ctx}.vbus_drop_count", min_value=0),
        vbus_drop_duration_ms=_require_finite_float(
            obj["vbus_drop_duration_ms"], f"{ctx}.vbus_drop_duration_ms", min_value=0.0
        ),
        hub_present=_optional_bool(obj["hub_present"], f"{ctx}.hub_present"),
        hub_reset_count=_require_int(obj["hub_reset_count"], f"{ctx}.hub_reset_count", min_value=0),
    )


def _parse_link(raw: object, idx: int) -> LinkSnapshot:
    ctx = f"links[{idx}]"
    obj = _require_dict(
        raw,
        ctx,
        allowed_keys=_LINK_KEYS,
        required_keys=_LINK_KEYS,
    )
    return LinkSnapshot(
        link_id=_require_str(obj["link_id"], f"{ctx}.link_id", _LINK_ID_RE),
        src_node=_require_str(obj["src_node"], f"{ctx}.src_node", _NODE_ID_RE),
        dst_node=_require_str(obj["dst_node"], f"{ctx}.dst_node", _NODE_ID_RE),
        device_path=_require_str(obj["device_path"], f"{ctx}.device_path", _DEVICE_PATH_RE),
        link_state=_require_enum(obj["link_state"], f"{ctx}.link_state", LinkState),
        speed_mbps=_require_int(obj["speed_mbps"], f"{ctx}.speed_mbps", min_value=0, max_value=120_000),
        eagain_count=_require_int(obj["eagain_count"], f"{ctx}.eagain_count", min_value=0),
        eagain_window_sec=_require_finite_float(
            obj["eagain_window_sec"], f"{ctx}.eagain_window_sec", min_value=0.0, strict_gt_min=True
        ),
        eagain_streak_ms=_require_finite_float(obj["eagain_streak_ms"], f"{ctx}.eagain_streak_ms", min_value=0.0),
        tx_bytes_delta=_require_int(obj["tx_bytes_delta"], f"{ctx}.tx_bytes_delta", min_value=0),
        rx_bytes_delta=_require_int(obj["rx_bytes_delta"], f"{ctx}.rx_bytes_delta", min_value=0),
        ebusy_count=_require_int(obj["ebusy_count"], f"{ctx}.ebusy_count", min_value=0),
        last_progress_age_ms=_require_finite_float(
            obj["last_progress_age_ms"], f"{ctx}.last_progress_age_ms", min_value=0.0
        ),
    )


def _parse_pause_record(raw: object, ctx: str) -> ServicePauseRecord:
    obj = _require_dict(raw, ctx, allowed_keys=_PAUSE_KEYS, required_keys=_PAUSE_KEYS)
    return ServicePauseRecord(
        mesh_service_paused=_optional_bool(obj["mesh_service_paused"], f"{ctx}.mesh_service_paused"),
        ring_healer_timer_paused=_optional_bool(obj["ring_healer_timer_paused"], f"{ctx}.ring_healer_timer_paused"),
        paused_at_ms=_optional_finite_float(obj["paused_at_ms"], f"{ctx}.paused_at_ms", min_value=0.0),
        resumed_at_ms=_optional_finite_float(obj["resumed_at_ms"], f"{ctx}.resumed_at_ms", min_value=0.0),
    )


def _parse_reboot_event(raw: object, idx: int) -> RebootEvent:
    ctx = f"reboot_events[{idx}]"
    required = _REBOOT_EVENT_KEYS - {"upstream_peer_pause"}
    obj = _require_dict(raw, ctx, allowed_keys=_REBOOT_EVENT_KEYS, required_keys=required)
    upstream_raw = obj.get("upstream_peer_pause")
    upstream_pause = None if upstream_raw is None else _parse_pause_record(upstream_raw, f"{ctx}.upstream_peer_pause")
    return RebootEvent(
        event_id=_require_str(obj["event_id"], f"{ctx}.event_id", _EVENT_ID_RE),
        node=_require_str(obj["node"], f"{ctx}.node", _NODE_ID_RE),
        downstream_peer=_require_str(obj["downstream_peer"], f"{ctx}.downstream_peer", _NODE_ID_RE),
        phase=_require_enum(obj["phase"], f"{ctx}.phase", RebootPhase),
        target_pause=_parse_pause_record(obj["target_pause"], f"{ctx}.target_pause"),
        downstream_peer_pause=_parse_pause_record(obj["downstream_peer_pause"], f"{ctx}.downstream_peer_pause"),
        upstream_peer_pause=upstream_pause,
        reboot_started_ms=_require_finite_float(obj["reboot_started_ms"], f"{ctx}.reboot_started_ms", min_value=0.0),
        reboot_completed_ms=_optional_finite_float(
            obj["reboot_completed_ms"], f"{ctx}.reboot_completed_ms", min_value=0.0
        ),
        link_recovered_ms=_optional_finite_float(obj["link_recovered_ms"], f"{ctx}.link_recovered_ms", min_value=0.0),
        vbus_retained_during_reboot=_optional_bool(
            obj["vbus_retained_during_reboot"], f"{ctx}.vbus_retained_during_reboot"
        ),
        eagain_count_during_reboot=_require_int(
            obj["eagain_count_during_reboot"], f"{ctx}.eagain_count_during_reboot", min_value=0
        ),
    )


def parse_snapshot_dict(data: object) -> RingSnapshot:
    """Strictly parse and type-check a decoded snapshot JSON object."""
    required_top = frozenset({"schema_version", "snapshot_id", "nodes", "links", "reboot_events"})
    obj = _require_dict(data, "snapshot", allowed_keys=_TOP_LEVEL_KEYS, required_keys=required_top)

    version = _require_int(obj["schema_version"], "snapshot.schema_version", min_value=1, max_value=100)
    if version != SCHEMA_VERSION:
        raise SnapshotSchemaError(f"Unsupported schema_version {version}; expected {SCHEMA_VERSION}")

    snapshot_id = _require_str(obj["snapshot_id"], "snapshot.snapshot_id", _SNAPSHOT_ID_RE)
    snapshot_ts = _optional_finite_float(obj.get("snapshot_timestamp_ms"), "snapshot.snapshot_timestamp_ms")

    raw_order = obj.get("expected_ring_order")
    expected_order: tuple[str, ...] | None = None
    if raw_order is not None:
        order_items = _require_list(raw_order, "snapshot.expected_ring_order", max_len=MAX_NODES)
        parsed_order = tuple(
            _require_str(item, f"snapshot.expected_ring_order[{i}]", _NODE_ID_RE) for i, item in enumerate(order_items)
        )
        if len(set(parsed_order)) != len(parsed_order):
            raise SnapshotSchemaError("snapshot.expected_ring_order contains duplicate node IDs")
        expected_order = parsed_order

    raw_nodes = _require_list(obj["nodes"], "snapshot.nodes", max_len=MAX_NODES)
    nodes = tuple(_parse_node(item, i) for i, item in enumerate(raw_nodes))
    seen_nodes: set[str] = set()
    for node in nodes:
        if node.node_id in seen_nodes:
            raise SnapshotSchemaError(f"Duplicate node_id {node.node_id!r}")
        seen_nodes.add(node.node_id)

    raw_links = _require_list(obj["links"], "snapshot.links", max_len=MAX_LINKS)
    links = tuple(_parse_link(item, i) for i, item in enumerate(raw_links))
    seen_links: set[str] = set()
    for link in links:
        if link.link_id in seen_links:
            raise SnapshotSchemaError(f"Duplicate link_id {link.link_id!r}")
        seen_links.add(link.link_id)

    raw_events = _require_list(obj["reboot_events"], "snapshot.reboot_events", max_len=MAX_REBOOT_EVENTS)
    events = tuple(_parse_reboot_event(item, i) for i, item in enumerate(raw_events))
    seen_events: set[str] = set()
    for event in events:
        if event.event_id in seen_events:
            raise SnapshotSchemaError(f"Duplicate event_id {event.event_id!r}")
        seen_events.add(event.event_id)

    return RingSnapshot(
        schema_version=version,
        snapshot_id=snapshot_id,
        snapshot_timestamp_ms=snapshot_ts,
        expected_ring_order=expected_order,
        nodes=nodes,
        links=links,
        reboot_events=events,
    )


def load_snapshot_text(text: str) -> RingSnapshot:
    """Strictly parse an RFC 8259 JSON string into a ``RingSnapshot``."""
    raw_bytes = text.encode("utf-8")
    if len(raw_bytes) > MAX_SNAPSHOT_BYTES:
        raise SnapshotSchemaError(f"Snapshot exceeds maximum size of {MAX_SNAPSHOT_BYTES} bytes")
    try:
        decoded: object = json.loads(
            text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except SnapshotSchemaError:
        raise
    except json.JSONDecodeError as exc:
        raise SnapshotSchemaError(f"Invalid JSON: {exc.msg} (line {exc.lineno}, col {exc.colno})") from exc
    except RecursionError as exc:
        raise SnapshotSchemaError("Invalid JSON: nesting depth exceeded") from exc
    except ValueError as exc:
        raise SnapshotSchemaError(f"Invalid JSON value: {exc}") from exc
    return parse_snapshot_dict(decoded)


def load_snapshot_file(path: Path) -> RingSnapshot:
    """Read and strictly parse a snapshot JSON file with bounded size."""
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise SnapshotSchemaError(f"Could not stat snapshot file: {exc.strerror or exc}") from exc
    if size > MAX_SNAPSHOT_BYTES:
        raise SnapshotSchemaError(f"Snapshot file exceeds maximum size of {MAX_SNAPSHOT_BYTES} bytes")
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise SnapshotSchemaError(f"Could not read snapshot file: {exc.strerror or exc}") from exc
    if len(raw) > MAX_SNAPSHOT_BYTES:
        raise SnapshotSchemaError(f"Snapshot file exceeds maximum size of {MAX_SNAPSHOT_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SnapshotSchemaError("Snapshot file is not valid UTF-8") from exc
    return load_snapshot_text(text)


def _add(
    findings: list[Finding],
    code: str,
    severity: Severity,
    category: str,
    subject: str,
    message: str,
) -> None:
    findings.append(Finding(code=code, severity=severity, category=category, subject=subject, message=message))


def _check_node_vbus(node: NodeSnapshot, thresholds: ValidationThresholds, findings: list[Finding]) -> bool:
    """Validate VBUS PowerShare continuity on one node; return True if rail is live for hop reachability."""
    rail_live = True
    nid = node.node_id

    if node.vbus_powershare_enabled is None:
        _add(
            findings,
            "VBUS_POWERSHARE_UNKNOWN",
            Severity.ERROR,
            "vbus_powershare",
            nid,
            "VBUS PowerShare state is unknown (fail-closed).",
        )
    elif not node.vbus_powershare_enabled:
        _add(
            findings,
            "VBUS_POWERSHARE_DISABLED",
            Severity.ERROR,
            "vbus_powershare",
            nid,
            "VBUS PowerShare is disabled; software reboot can drop 5 V hub power.",
        )

    if node.vbus_voltage_mv is None:
        _add(
            findings,
            "VBUS_VOLTAGE_UNKNOWN",
            Severity.ERROR,
            "vbus_powershare",
            nid,
            "VBUS rail voltage reading is missing (fail-closed).",
        )
        rail_live = False
    elif node.vbus_voltage_mv < thresholds.min_vbus_mv:
        _add(
            findings,
            "VBUS_UNDERVOLTAGE",
            Severity.ERROR,
            "vbus_powershare",
            nid,
            f"VBUS voltage {node.vbus_voltage_mv} mV is below minimum {thresholds.min_vbus_mv} mV.",
        )
        rail_live = False
    elif node.vbus_voltage_mv > thresholds.max_vbus_mv:
        _add(
            findings,
            "VBUS_OVERVOLTAGE",
            Severity.ERROR,
            "vbus_powershare",
            nid,
            f"VBUS voltage {node.vbus_voltage_mv} mV exceeds maximum {thresholds.max_vbus_mv} mV.",
        )
        rail_live = False

    if node.vbus_drop_count == 0 and node.vbus_drop_duration_ms > 0.0:
        _add(
            findings,
            "VBUS_TELEMETRY_INCONSISTENT",
            Severity.ERROR,
            "vbus_powershare",
            nid,
            f"Contradictory VBUS telemetry: drop_count=0 but drop_duration_ms={node.vbus_drop_duration_ms:.1f}.",
        )
        rail_live = False
    if node.vbus_drop_count > thresholds.max_vbus_drops:
        _add(
            findings,
            "VBUS_CONTINUITY_DROP",
            Severity.ERROR,
            "vbus_powershare",
            nid,
            f"Observed {node.vbus_drop_count} VBUS drop(s) (limit {thresholds.max_vbus_drops}).",
        )
        rail_live = False
    if node.vbus_drop_duration_ms > thresholds.max_vbus_drop_ms:
        _add(
            findings,
            "VBUS_DROP_DURATION_EXCEEDED",
            Severity.ERROR,
            "vbus_powershare",
            nid,
            f"VBUS drop duration {node.vbus_drop_duration_ms:.1f} ms exceeds {thresholds.max_vbus_drop_ms:.1f} ms.",
        )
        rail_live = False

    if node.hub_present is None:
        _add(
            findings,
            "HUB_PRESENCE_UNKNOWN",
            Severity.ERROR,
            "vbus_powershare",
            nid,
            "External USB hub presence is unknown (fail-closed).",
        )
        rail_live = False
    elif not node.hub_present:
        _add(
            findings,
            "HUB_ABSENT",
            Severity.ERROR,
            "vbus_powershare",
            nid,
            "External USB hub is absent across the downstream link.",
        )
        rail_live = False

    if node.hub_reset_count > thresholds.max_hub_resets:
        _add(
            findings,
            "HUB_UNEXPECTED_RESET",
            Severity.ERROR,
            "vbus_powershare",
            nid,
            f"Observed {node.hub_reset_count} hub reset(s) (limit {thresholds.max_hub_resets}).",
        )

    return rail_live


def _compute_eagain_rate(eagain_count: int, eagain_window_sec: float) -> float:
    """Compute EAGAIN/s safely even when eagain_count exceeds finite float range."""
    try:
        return eagain_count / eagain_window_sec
    except OverflowError:
        try:
            return float(Fraction(eagain_count) / Fraction(eagain_window_sec))
        except OverflowError:
            return math.inf


def _check_link_health(
    link: LinkSnapshot,
    src_node: NodeSnapshot | None,
    thresholds: ValidationThresholds,
    findings: list[Finding],
) -> bool:
    """Validate xhci_dbc link state, speed, EAGAIN stall, and -EBUSY signals."""
    healthy = True
    lid = link.link_id

    if link.link_state is not LinkState.UP:
        code = "EAGAIN_STALL" if link.link_state is LinkState.STALLED else "LINK_NOT_UP"
        _add(
            findings,
            code,
            Severity.ERROR,
            "eagain_stall",
            lid,
            f"Link {link.src_node}->{link.dst_node} ({link.device_path}) state is {link.link_state.value}.",
        )
        healthy = False

    if link.speed_mbps < thresholds.min_speed_mbps:
        _add(
            findings,
            "LINK_SPEED_BELOW_MIN",
            Severity.ERROR,
            "eagain_stall",
            lid,
            f"Link speed {link.speed_mbps} Mbps is below minimum {thresholds.min_speed_mbps} Mbps.",
        )
        healthy = False

    if src_node is not None and src_node.vbus_voltage_mv == 0 and link.link_state is LinkState.UP:
        _add(
            findings,
            "VBUS_LINK_STATE_CONTRADICTION",
            Severity.ERROR,
            "vbus_powershare",
            lid,
            f"Link reports UP while upstream {src_node.node_id} reports VBUS 0 mV.",
        )
        healthy = False

    if link.ebusy_count > thresholds.max_ebusy_count:
        _add(
            findings,
            "EBUSY_RING_EXHAUSTION",
            Severity.ERROR,
            "eagain_stall",
            lid,
            f"Observed {link.ebusy_count} -EBUSY ring exhaustion error(s) (limit {thresholds.max_ebusy_count}).",
        )
        healthy = False

    rate = _compute_eagain_rate(link.eagain_count, link.eagain_window_sec)
    streak_exceeded = link.eagain_streak_ms > thresholds.max_eagain_streak_ms
    stalled_no_tx = (
        link.eagain_count >= thresholds.min_stall_eagain_count
        and link.tx_bytes_delta == 0
        and link.last_progress_age_ms > thresholds.max_no_progress_ms
    )
    if streak_exceeded or stalled_no_tx:
        _add(
            findings,
            "EAGAIN_STALL",
            Severity.ERROR,
            "eagain_stall",
            lid,
            (
                f"xhci_dbc EAGAIN stall on {link.device_path}: count={link.eagain_count}, "
                f"streak={link.eagain_streak_ms:.1f} ms, tx_delta={link.tx_bytes_delta}, "
                f"last_progress_age={link.last_progress_age_ms:.1f} ms."
            ),
        )
        healthy = False

    if rate > thresholds.max_eagain_rate_per_sec:
        rate_str = f"{rate:.2f}/s" if math.isfinite(rate) else "inf/s"
        _add(
            findings,
            "EAGAIN_RATE_EXCEEDED",
            Severity.ERROR,
            "eagain_stall",
            lid,
            (
                f"EAGAIN rate {rate_str} ({link.eagain_count} in {link.eagain_window_sec:.2f}s) "
                f"exceeds limit {thresholds.max_eagain_rate_per_sec:.2f}/s."
            ),
        )
        healthy = False

    if (
        link.link_state is LinkState.UP
        and link.tx_bytes_delta == 0
        and link.rx_bytes_delta == 0
        and link.last_progress_age_ms > thresholds.max_no_progress_ms
    ):
        _add(
            findings,
            "LINK_NO_PROGRESS",
            Severity.ERROR,
            "eagain_stall",
            lid,
            (
                f"Link reports UP with zero TX/RX progress for {link.last_progress_age_ms:.1f} ms "
                f"(limit {thresholds.max_no_progress_ms:.1f} ms)."
            ),
        )
        healthy = False

    return healthy


def _bfs_distances(start: str, adjacency: dict[str, list[str]]) -> dict[str, int]:
    dist: dict[str, int] = {start: 0}
    queue: deque[str] = deque([start])
    while queue:
        cur = queue.popleft()
        cur_d = dist[cur]
        for nxt in adjacency.get(cur, ()):
            if nxt not in dist:
                dist[nxt] = cur_d + 1
                queue.append(nxt)
    return dist


def _check_structural_topology(
    snapshot: RingSnapshot,
    node_ids: set[str],
    thresholds: ValidationThresholds,
    findings: list[Finding],
) -> tuple[bool, dict[str, list[str]], dict[str, list[str]]]:
    """Validate structural directed ring edges and return (is_simple_ring, out_adj, in_adj)."""
    out_adj: dict[str, list[str]] = {nid: [] for nid in node_ids}
    in_adj: dict[str, list[str]] = {nid: [] for nid in node_ids}
    seen_edges: set[tuple[str, str]] = set()
    structural_ok = True

    if len(node_ids) == 0:
        _add(findings, "EMPTY_TOPOLOGY", Severity.ERROR, "topology", "ring", "Snapshot contains zero nodes.")
        return False, out_adj, in_adj
    if len(node_ids) < 2:
        _add(
            findings,
            "RING_TOO_SMALL",
            Severity.ERROR,
            "topology",
            "ring",
            f"Unidirectional ring requires at least 2 nodes, got {len(node_ids)}.",
        )
        structural_ok = False

    for link in snapshot.links:
        if link.src_node not in node_ids:
            _add(
                findings,
                "UNKNOWN_ENDPOINT",
                Severity.ERROR,
                "topology",
                link.link_id,
                f"Link source node {link.src_node!r} is not declared in nodes[].",
            )
            structural_ok = False
            continue
        if link.dst_node not in node_ids:
            _add(
                findings,
                "UNKNOWN_ENDPOINT",
                Severity.ERROR,
                "topology",
                link.link_id,
                f"Link destination node {link.dst_node!r} is not declared in nodes[].",
            )
            structural_ok = False
            continue
        if link.src_node == link.dst_node:
            _add(
                findings,
                "SELF_LOOP_EDGE",
                Severity.ERROR,
                "topology",
                link.link_id,
                f"Link {link.link_id} forms an invalid self-loop on {link.src_node}.",
            )
            structural_ok = False
            continue
        edge = (link.src_node, link.dst_node)
        if edge in seen_edges:
            _add(
                findings,
                "DUPLICATE_EDGE",
                Severity.ERROR,
                "topology",
                link.link_id,
                f"Duplicate directed edge {link.src_node}->{link.dst_node}.",
            )
            structural_ok = False
            continue
        seen_edges.add(edge)
        out_adj[link.src_node].append(link.dst_node)
        in_adj[link.dst_node].append(link.src_node)

    is_simple_ring = structural_ok and len(node_ids) >= 2
    degree_bad = False
    for nid in sorted(node_ids):
        out_deg = len(out_adj[nid])
        in_deg = len(in_adj[nid])
        if out_deg != 1 or in_deg != 1:
            is_simple_ring = False
            degree_bad = True
            if thresholds.require_simple_ring:
                _add(
                    findings,
                    "INVALID_RING_DEGREE",
                    Severity.ERROR,
                    "topology",
                    nid,
                    f"Node {nid} has in_degree={in_deg}, out_degree={out_deg}; simple directed ring requires 1/1.",
                )

    if is_simple_ring:
        start = sorted(node_ids)[0]
        visited: set[str] = set()
        cur = start
        while cur not in visited:
            visited.add(cur)
            cur = out_adj[cur][0]
        if len(visited) != len(node_ids) or cur != start:
            is_simple_ring = False
            if thresholds.require_simple_ring:
                _add(
                    findings,
                    "DISJOINT_SUBRINGS",
                    Severity.ERROR,
                    "topology",
                    "ring",
                    f"Topology splits into multiple disjoint cycles ({len(visited)} of {len(node_ids)} nodes in cycle).",
                )
    elif thresholds.require_simple_ring and not degree_bad and len(node_ids) >= 2:
        _add(
            findings,
            "NOT_A_SIMPLE_RING",
            Severity.ERROR,
            "topology",
            "ring",
            "Declared links do not form a single simple directed ring.",
        )

    if snapshot.expected_ring_order is not None:
        order = snapshot.expected_ring_order
        if set(order) != node_ids:
            _add(
                findings,
                "EXPECTED_ORDER_MISMATCH",
                Severity.ERROR,
                "topology",
                "expected_ring_order",
                "expected_ring_order node set does not match nodes[].",
            )
        elif len(order) >= 2:
            expected_edges = {(order[i], order[(i + 1) % len(order)]) for i in range(len(order))}
            missing_edges = sorted(expected_edges - seen_edges)
            extra_edges = sorted(seen_edges - expected_edges)
            for src, dst in missing_edges:
                _add(
                    findings,
                    "MISSING_EXPECTED_EDGE",
                    Severity.ERROR,
                    "topology",
                    f"{src}->{dst}",
                    f"Expected directed ring edge {src}->{dst} is missing.",
                )
            for src, dst in extra_edges:
                _add(
                    findings,
                    "UNEXPECTED_EDGE",
                    Severity.ERROR,
                    "topology",
                    f"{src}->{dst}",
                    f"Directed edge {src}->{dst} is not in expected_ring_order.",
                )

    return is_simple_ring, out_adj, in_adj


def _check_reachability(
    node_ids: list[str],
    healthy_adj: dict[str, list[str]],
    thresholds: ValidationThresholds,
    findings: list[Finding],
) -> tuple[bool, int | None, int, tuple[tuple[str, str], ...]]:
    """Verify unidirectional hop reachability across healthy links."""
    if len(node_ids) < 2:
        return False, None, 0, ()

    unreachable: list[tuple[str, str]] = []
    max_hops_seen = 0
    saw_any_hop = False

    for src in node_ids:
        dist = _bfs_distances(src, healthy_adj)
        for dst in node_ids:
            if src == dst:
                continue
            hops = dist.get(dst)
            if hops is None:
                unreachable.append((src, dst))
            else:
                saw_any_hop = True
                if hops > max_hops_seen:
                    max_hops_seen = hops

    strongly_connected = len(unreachable) == 0
    if not strongly_connected:
        sample = ", ".join(f"{s}->{d}" for s, d in unreachable[:6])
        suffix = f" (+{len(unreachable) - 6} more)" if len(unreachable) > 6 else ""
        _add(
            findings,
            "UNIDIRECTIONAL_HOP_UNREACHABLE",
            Severity.ERROR,
            "reachability",
            "ring",
            f"{len(unreachable)} directed node pair(s) unreachable over healthy links: {sample}{suffix}.",
        )

    max_observed: int | None = max_hops_seen if saw_any_hop else None
    if thresholds.max_hops is not None and max_observed is not None and max_observed > thresholds.max_hops:
        _add(
            findings,
            "HOP_BOUND_EXCEEDED",
            Severity.ERROR,
            "reachability",
            "ring",
            f"Maximum directed hop count {max_observed} exceeds max_hops={thresholds.max_hops}.",
        )

    return (
        strongly_connected,
        max_observed,
        len(unreachable),
        tuple(unreachable[:MAX_LISTED_UNREACHABLE_PAIRS]),
    )


def _check_pause_record(
    *,
    event: RebootEvent,
    role: str,
    peer_id: str,
    pause: ServicePauseRecord,
    thresholds: ValidationThresholds,
    findings: list[Finding],
) -> None:
    subject = f"{event.event_id}:{role}:{peer_id}"
    prefix = "TARGET" if role == "target" else ("PEER" if role == "downstream_peer" else "UPSTREAM_PEER")

    if pause.mesh_service_paused is None:
        _add(
            findings,
            f"UNKNOWN_{prefix}_MESH_PAUSE",
            Severity.ERROR,
            "peer_pause",
            subject,
            f"mesh_service pause state is unknown for {role} {peer_id} (fail-closed).",
        )
    elif not pause.mesh_service_paused:
        _add(
            findings,
            f"MISSING_{prefix}_MESH_PAUSE",
            Severity.ERROR,
            "peer_pause",
            subject,
            f"mesh_service was not paused on {role} {peer_id} before reboot of {event.node}.",
        )

    if pause.ring_healer_timer_paused is None:
        _add(
            findings,
            f"UNKNOWN_{prefix}_HEALER_PAUSE",
            Severity.ERROR,
            "peer_pause",
            subject,
            f"ring_healer_timer pause state is unknown for {role} {peer_id} (fail-closed).",
        )
    elif not pause.ring_healer_timer_paused:
        _add(
            findings,
            f"MISSING_{prefix}_HEALER_PAUSE",
            Severity.ERROR,
            "peer_pause",
            subject,
            f"ring_healer_timer was not paused on {role} {peer_id} before reboot of {event.node}.",
        )

    if pause.paused_at_ms is None:
        _add(
            findings,
            "MISSING_PAUSE_TIMESTAMP",
            Severity.ERROR,
            "recovery_timing",
            subject,
            f"Missing paused_at_ms for {role} {peer_id}; cannot prove pause preceded reboot.",
        )
    else:
        lead_ms = event.reboot_started_ms - pause.paused_at_ms
        if lead_ms < 0.0:
            _add(
                findings,
                "PAUSE_AFTER_REBOOT_START",
                Severity.ERROR,
                "peer_pause",
                subject,
                (
                    f"{role} {peer_id} paused at {pause.paused_at_ms:.1f} ms, which is "
                    f"{-lead_ms:.1f} ms AFTER reboot started ({event.reboot_started_ms:.1f} ms)."
                ),
            )
        elif lead_ms < thresholds.min_pause_lead_ms:
            _add(
                findings,
                "PAUSE_LEAD_TOO_SHORT",
                Severity.ERROR,
                "recovery_timing",
                subject,
                (
                    f"{role} {peer_id} pause lead {lead_ms:.1f} ms is shorter than "
                    f"min_pause_lead_ms={thresholds.min_pause_lead_ms:.1f} ms."
                ),
            )

    if event.phase is RebootPhase.COMPLETED:
        if pause.resumed_at_ms is None:
            _add(
                findings,
                "MISSING_RESUME_TIMESTAMP",
                Severity.ERROR,
                "recovery_timing",
                subject,
                f"Missing resumed_at_ms for {role} {peer_id} on completed reboot event.",
            )
        elif event.link_recovered_ms is not None:
            delta_ms = pause.resumed_at_ms - event.link_recovered_ms
            if delta_ms < 0.0:
                _add(
                    findings,
                    "PREMATURE_RESUME_BEFORE_RECOVERY",
                    Severity.ERROR,
                    "peer_pause",
                    subject,
                    (
                        f"{role} {peer_id} resumed at {pause.resumed_at_ms:.1f} ms, which is "
                        f"{-delta_ms:.1f} ms BEFORE link recovery ({event.link_recovered_ms:.1f} ms)."
                    ),
                )
            else:
                if delta_ms < thresholds.min_recovery_settle_ms:
                    _add(
                        findings,
                        "RESUME_SETTLE_TOO_SHORT",
                        Severity.ERROR,
                        "recovery_timing",
                        subject,
                        (
                            f"{role} {peer_id} resumed {delta_ms:.1f} ms after recovery "
                            f"(min settle {thresholds.min_recovery_settle_ms:.1f} ms)."
                        ),
                    )
                if delta_ms > thresholds.max_post_recovery_resume_ms:
                    _add(
                        findings,
                        "RESUME_TIMING_EXCEEDED",
                        Severity.ERROR,
                        "recovery_timing",
                        subject,
                        (
                            f"{role} {peer_id} resumed {delta_ms:.1f} ms after recovery "
                            f"(limit {thresholds.max_post_recovery_resume_ms:.1f} ms)."
                        ),
                    )
    elif pause.resumed_at_ms is not None:
        _add(
            findings,
            "UNEXPECTED_PLANNED_RESUME_TS",
            Severity.ERROR,
            "recovery_timing",
            subject,
            f"Planned reboot event cannot set resumed_at_ms ({pause.resumed_at_ms:.1f}) for {role} {peer_id}.",
        )

    if pause.paused_at_ms is not None and pause.resumed_at_ms is not None and pause.resumed_at_ms < pause.paused_at_ms:
        _add(
            findings,
            "NON_MONOTONIC_TIMELINE",
            Severity.ERROR,
            "recovery_timing",
            subject,
            f"{role} {peer_id} resumed_at_ms ({pause.resumed_at_ms:.1f}) precedes paused_at_ms ({pause.paused_at_ms:.1f}).",
        )


def _check_service_states(
    nodes: dict[str, NodeSnapshot],
    planned_paused_nodes: set[str],
    thresholds: ValidationThresholds,
    findings: list[Finding],
) -> None:
    for nid in sorted(nodes):
        node = nodes[nid]
        if nid in planned_paused_nodes:
            if node.mesh_service_state is not ServiceState.PAUSED:
                _add(
                    findings,
                    "PLANNED_NODE_NOT_PAUSED",
                    Severity.ERROR,
                    "peer_pause",
                    nid,
                    f"Node {nid} is in a planned reboot scope but mesh_service_state is {node.mesh_service_state.value}.",
                )
            if node.ring_healer_timer_state is not ServiceState.PAUSED:
                _add(
                    findings,
                    "PLANNED_NODE_NOT_PAUSED",
                    Severity.ERROR,
                    "peer_pause",
                    nid,
                    f"Node {nid} is in a planned reboot scope but ring_healer_timer_state is {node.ring_healer_timer_state.value}.",
                )
        elif thresholds.expect_services_active:
            if node.mesh_service_state is not ServiceState.ACTIVE:
                _add(
                    findings,
                    "SERVICE_NOT_ACTIVE",
                    Severity.ERROR,
                    "service_state",
                    nid,
                    f"mesh_service_state is {node.mesh_service_state.value} (expected ACTIVE).",
                )
            if node.ring_healer_timer_state is not ServiceState.ACTIVE:
                _add(
                    findings,
                    "SERVICE_NOT_ACTIVE",
                    Severity.ERROR,
                    "service_state",
                    nid,
                    f"ring_healer_timer_state is {node.ring_healer_timer_state.value} (expected ACTIVE).",
                )


@dataclass(frozen=True)
class _RebootEventWindow:
    event_id: str
    node: str
    downstream_peer: str
    scope: frozenset[str]
    reboot_started_ms: float
    end_ms: float
    node_pauses: dict[str, tuple[tuple[str, ServicePauseRecord], ...]]


def _check_reboot_events(
    snapshot: RingSnapshot,
    nodes_by_id: dict[str, NodeSnapshot],
    out_adj: dict[str, list[str]],
    in_adj: dict[str, list[str]],
    thresholds: ValidationThresholds,
    findings: list[Finding],
) -> set[str]:
    """Validate reboot peer-pause sequencing, VBUS retention, timing, and overlaps."""
    planned_paused_nodes: set[str] = set()
    intervals: list[tuple[str, str, frozenset[str], float, float]] = []
    event_windows: list[_RebootEventWindow] = []

    for event in snapshot.reboot_events:
        eid = event.event_id
        if event.node not in nodes_by_id:
            _add(
                findings,
                "UNKNOWN_REBOOT_NODE",
                Severity.ERROR,
                "peer_pause",
                eid,
                f"Reboot node {event.node!r} is not declared in nodes[].",
            )
        if event.downstream_peer not in nodes_by_id:
            _add(
                findings,
                "UNKNOWN_REBOOT_NODE",
                Severity.ERROR,
                "peer_pause",
                eid,
                f"Downstream peer {event.downstream_peer!r} is not declared in nodes[].",
            )
        if event.node == event.downstream_peer:
            _add(
                findings,
                "SELF_PEER_REFERENCE",
                Severity.ERROR,
                "peer_pause",
                eid,
                f"Reboot event {eid} lists {event.node} as its own downstream peer.",
            )
        elif event.node in out_adj and event.downstream_peer not in out_adj[event.node]:
            actual = ", ".join(sorted(out_adj[event.node])) or "none"
            _add(
                findings,
                "DOWNSTREAM_PEER_MISMATCH",
                Severity.ERROR,
                "peer_pause",
                eid,
                (
                    f"Event declares downstream_peer={event.downstream_peer}, but topology "
                    f"out-neighbors of {event.node} are: {actual}."
                ),
            )

        if snapshot.snapshot_timestamp_ms is not None:
            ts_limit = snapshot.snapshot_timestamp_ms
            ts_checks: list[tuple[str, float | None]] = [
                ("reboot_started_ms", event.reboot_started_ms),
                ("reboot_completed_ms", event.reboot_completed_ms),
                ("link_recovered_ms", event.link_recovered_ms),
                ("target.paused_at_ms", event.target_pause.paused_at_ms),
                ("target.resumed_at_ms", event.target_pause.resumed_at_ms),
                ("peer.paused_at_ms", event.downstream_peer_pause.paused_at_ms),
                ("peer.resumed_at_ms", event.downstream_peer_pause.resumed_at_ms),
            ]
            if event.upstream_peer_pause is not None:
                ts_checks.append(("upstream_peer.paused_at_ms", event.upstream_peer_pause.paused_at_ms))
                ts_checks.append(("upstream_peer.resumed_at_ms", event.upstream_peer_pause.resumed_at_ms))
            for label, ts_val in ts_checks:
                if ts_val is not None and ts_val > ts_limit:
                    _add(
                        findings,
                        "TIMESTAMP_IN_FUTURE",
                        Severity.ERROR,
                        "recovery_timing",
                        f"{eid}:{label}",
                        f"{label}={ts_val:.1f} ms exceeds snapshot_timestamp_ms={ts_limit:.1f} ms.",
                    )

        _check_pause_record(
            event=event,
            role="target",
            peer_id=event.node,
            pause=event.target_pause,
            thresholds=thresholds,
            findings=findings,
        )
        _check_pause_record(
            event=event,
            role="downstream_peer",
            peer_id=event.downstream_peer,
            pause=event.downstream_peer_pause,
            thresholds=thresholds,
            findings=findings,
        )

        upstream_peers = in_adj.get(event.node, [])
        if thresholds.require_upstream_pause:
            if event.upstream_peer_pause is None:
                _add(
                    findings,
                    "MISSING_UPSTREAM_PEER_PAUSE_RECORD",
                    Severity.ERROR,
                    "peer_pause",
                    eid,
                    f"Upstream peer pause record is required for reboot of {event.node}.",
                )
            else:
                upstream_label = upstream_peers[0] if len(upstream_peers) == 1 else "upstream"
                _check_pause_record(
                    event=event,
                    role="upstream_peer",
                    peer_id=upstream_label,
                    pause=event.upstream_peer_pause,
                    thresholds=thresholds,
                    findings=findings,
                )
        elif event.upstream_peer_pause is not None:
            upstream_label = upstream_peers[0] if len(upstream_peers) == 1 else "upstream"
            _check_pause_record(
                event=event,
                role="upstream_peer",
                peer_id=upstream_label,
                pause=event.upstream_peer_pause,
                thresholds=thresholds,
                findings=findings,
            )

        scope: set[str] = {event.node, event.downstream_peer}
        if thresholds.require_upstream_pause or event.upstream_peer_pause is not None:
            scope.update(upstream_peers)
        event_scope = frozenset(scope)

        node_pauses_mut: dict[str, list[tuple[str, ServicePauseRecord]]] = {}
        node_pauses_mut.setdefault(event.node, []).append(("target", event.target_pause))
        node_pauses_mut.setdefault(event.downstream_peer, []).append(("downstream_peer", event.downstream_peer_pause))
        if event.upstream_peer_pause is not None:
            for up_node in sorted(upstream_peers):
                node_pauses_mut.setdefault(up_node, []).append(("upstream_peer", event.upstream_peer_pause))
        node_pauses = {nid: tuple(recs) for nid, recs in node_pauses_mut.items()}

        if event.phase is RebootPhase.PLANNED:
            event_end_ms = math.inf
        elif event.link_recovered_ms is None or event.link_recovered_ms < event.reboot_started_ms:
            event_end_ms = math.inf
        else:
            event_end_ms = event.link_recovered_ms
        event_windows.append(
            _RebootEventWindow(
                event_id=eid,
                node=event.node,
                downstream_peer=event.downstream_peer,
                scope=event_scope,
                reboot_started_ms=event.reboot_started_ms,
                end_ms=event_end_ms,
                node_pauses=node_pauses,
            )
        )

        if event.phase is RebootPhase.PLANNED:
            planned_paused_nodes.update(event_scope)
            intervals.append((eid, event.node, event_scope, event.reboot_started_ms, math.inf))
            if event.reboot_completed_ms is not None:
                _add(
                    findings,
                    "UNEXPECTED_PLANNED_COMPLETION_TS",
                    Severity.ERROR,
                    "recovery_timing",
                    eid,
                    f"Planned reboot event {eid} cannot set reboot_completed_ms ({event.reboot_completed_ms:.1f}).",
                )
                if event.reboot_completed_ms < event.reboot_started_ms:
                    _add(
                        findings,
                        "NON_MONOTONIC_TIMELINE",
                        Severity.ERROR,
                        "recovery_timing",
                        eid,
                        f"reboot_completed_ms ({event.reboot_completed_ms:.1f}) precedes reboot_started_ms ({event.reboot_started_ms:.1f}).",
                    )
            if event.link_recovered_ms is not None:
                _add(
                    findings,
                    "UNEXPECTED_PLANNED_RECOVERY_TS",
                    Severity.ERROR,
                    "recovery_timing",
                    eid,
                    f"Planned reboot event {eid} cannot set link_recovered_ms ({event.link_recovered_ms:.1f}).",
                )
                if event.reboot_completed_ms is not None and event.link_recovered_ms < event.reboot_completed_ms:
                    _add(
                        findings,
                        "NON_MONOTONIC_TIMELINE",
                        Severity.ERROR,
                        "recovery_timing",
                        eid,
                        f"link_recovered_ms ({event.link_recovered_ms:.1f}) precedes reboot_completed_ms ({event.reboot_completed_ms:.1f}).",
                    )
                if event.link_recovered_ms < event.reboot_started_ms:
                    _add(
                        findings,
                        "NON_MONOTONIC_TIMELINE",
                        Severity.ERROR,
                        "recovery_timing",
                        eid,
                        f"link_recovered_ms ({event.link_recovered_ms:.1f}) precedes reboot_started_ms ({event.reboot_started_ms:.1f}).",
                    )
            if event.vbus_retained_during_reboot is False:
                _add(
                    findings,
                    "VBUS_DROPPED_DURING_REBOOT",
                    Severity.ERROR,
                    "vbus_powershare",
                    eid,
                    f"Planned reboot event {eid} already reports VBUS continuity loss.",
                )
        else:
            if event.reboot_completed_ms is None:
                _add(
                    findings,
                    "MISSING_REBOOT_COMPLETED_TS",
                    Severity.ERROR,
                    "recovery_timing",
                    eid,
                    "Completed reboot event is missing reboot_completed_ms.",
                )
            if event.link_recovered_ms is None:
                _add(
                    findings,
                    "MISSING_LINK_RECOVERED_TS",
                    Severity.ERROR,
                    "recovery_timing",
                    eid,
                    "Completed reboot event is missing link_recovered_ms.",
                )
                intervals.append((eid, event.node, event_scope, event.reboot_started_ms, math.inf))

            if event.reboot_completed_ms is not None:
                reboot_dur = event.reboot_completed_ms - event.reboot_started_ms
                if reboot_dur < 0.0:
                    _add(
                        findings,
                        "NON_MONOTONIC_TIMELINE",
                        Severity.ERROR,
                        "recovery_timing",
                        eid,
                        f"reboot_completed_ms ({event.reboot_completed_ms:.1f}) precedes reboot_started_ms ({event.reboot_started_ms:.1f}).",
                    )
                elif reboot_dur > thresholds.max_reboot_duration_ms:
                    _add(
                        findings,
                        "REBOOT_DURATION_EXCEEDED",
                        Severity.ERROR,
                        "recovery_timing",
                        eid,
                        f"Reboot duration {reboot_dur:.1f} ms exceeds limit {thresholds.max_reboot_duration_ms:.1f} ms.",
                    )

            if event.reboot_completed_ms is not None and event.link_recovered_ms is not None:
                rec_dur = event.link_recovered_ms - event.reboot_completed_ms
                if rec_dur < 0.0:
                    _add(
                        findings,
                        "NON_MONOTONIC_TIMELINE",
                        Severity.ERROR,
                        "recovery_timing",
                        eid,
                        f"link_recovered_ms ({event.link_recovered_ms:.1f}) precedes reboot_completed_ms ({event.reboot_completed_ms:.1f}).",
                    )
                elif rec_dur > thresholds.max_link_recovery_ms:
                    _add(
                        findings,
                        "LINK_RECOVERY_TIMEOUT",
                        Severity.ERROR,
                        "recovery_timing",
                        eid,
                        f"Link recovery time {rec_dur:.1f} ms exceeds limit {thresholds.max_link_recovery_ms:.1f} ms.",
                    )

            if event.link_recovered_ms is not None:
                total_down = event.link_recovered_ms - event.reboot_started_ms
                if total_down < 0.0:
                    _add(
                        findings,
                        "NON_MONOTONIC_TIMELINE",
                        Severity.ERROR,
                        "recovery_timing",
                        eid,
                        f"link_recovered_ms ({event.link_recovered_ms:.1f}) precedes reboot_started_ms ({event.reboot_started_ms:.1f}).",
                    )
                else:
                    if total_down > thresholds.max_total_downtime_ms:
                        _add(
                            findings,
                            "TOTAL_DOWNTIME_EXCEEDED",
                            Severity.ERROR,
                            "recovery_timing",
                            eid,
                            f"Total downtime {total_down:.1f} ms exceeds limit {thresholds.max_total_downtime_ms:.1f} ms.",
                        )
                    intervals.append((eid, event.node, event_scope, event.reboot_started_ms, event.link_recovered_ms))

            if event.vbus_retained_during_reboot is None:
                _add(
                    findings,
                    "VBUS_REBOOT_STATE_UNKNOWN",
                    Severity.ERROR,
                    "vbus_powershare",
                    eid,
                    "vbus_retained_during_reboot is missing on completed reboot event (fail-closed).",
                )
            elif not event.vbus_retained_during_reboot:
                _add(
                    findings,
                    "VBUS_DROPPED_DURING_REBOOT",
                    Severity.ERROR,
                    "vbus_powershare",
                    eid,
                    f"VBUS 5 V continuity was lost during reboot of {event.node}.",
                )

        if event.eagain_count_during_reboot > thresholds.max_reboot_eagain_count:
            _add(
                findings,
                "REBOOT_EAGAIN_BURST",
                Severity.ERROR,
                "eagain_stall",
                eid,
                (
                    f"Observed {event.eagain_count_during_reboot} EAGAIN error(s) during reboot "
                    f"of {event.node} (limit {thresholds.max_reboot_eagain_count})."
                ),
            )

    for i in range(len(intervals)):
        eid_a, node_a, scope_a, start_a, end_a = intervals[i]
        for j in range(i + 1, len(intervals)):
            eid_b, node_b, scope_b, start_b, end_b = intervals[j]
            if start_a < end_b and start_b < end_a:
                shared = sorted(scope_a & scope_b)
                if shared:
                    _add(
                        findings,
                        "OVERLAPPING_ADJACENT_REBOOT",
                        Severity.ERROR,
                        "recovery_timing",
                        f"{eid_a}+{eid_b}",
                        (
                            f"Overlapping reboots on adjacent/shared nodes {node_a} and {node_b} "
                            f"(shared scope: {', '.join(shared)})."
                        ),
                    )
                elif not thresholds.allow_concurrent_reboots:
                    _add(
                        findings,
                        "OVERLAPPING_RING_REBOOT",
                        Severity.ERROR,
                        "recovery_timing",
                        f"{eid_a}+{eid_b}",
                        f"Concurrent reboots on {node_a} and {node_b} break ring reachability.",
                    )

    for i, ev_a in enumerate(event_windows):
        for j, ev_b in enumerate(event_windows):
            if i == j or ev_a.scope.isdisjoint(ev_b.scope):
                continue
            b_end_label = "+inf" if math.isinf(ev_b.end_ms) else f"{ev_b.end_ms:.1f} ms"
            for shared_node in sorted(ev_a.scope & ev_b.scope):
                a_pauses = ev_a.node_pauses.get(shared_node, ())
                if not a_pauses:
                    continue
                b_pauses = ev_b.node_pauses.get(shared_node, ())
                b_paused_times = [bp.paused_at_ms for _, bp in b_pauses if bp.paused_at_ms is not None]
                earliest_b_pause = min(b_paused_times) if b_paused_times else None

                for a_role, a_pause in a_pauses:
                    if a_pause.resumed_at_ms is None:
                        continue
                    a_resumed = a_pause.resumed_at_ms

                    paused_window_conflict = earliest_b_pause is not None and earliest_b_pause < a_resumed < ev_b.end_ms
                    reboot_window_conflict = (ev_b.reboot_started_ms < a_resumed < ev_b.end_ms) or (
                        a_resumed == ev_b.reboot_started_ms
                        and ev_b.reboot_started_ms < ev_b.end_ms
                        and (earliest_b_pause is None or earliest_b_pause != ev_b.reboot_started_ms)
                    )
                    if not (paused_window_conflict or reboot_window_conflict):
                        continue

                    if paused_window_conflict and earliest_b_pause is not None:
                        window_desc = (
                            f"{ev_b.event_id} pause/reboot window "
                            f"({earliest_b_pause:.1f} ms .. {b_end_label}, "
                            f"reboot_started_ms={ev_b.reboot_started_ms:.1f} ms)"
                        )
                    else:
                        window_desc = (
                            f"{ev_b.event_id} target reboot window [{ev_b.reboot_started_ms:.1f} ms .. {b_end_label})"
                        )
                    _add(
                        findings,
                        "PEER_RESUMED_DURING_OVERLAPPING_REBOOT",
                        Severity.ERROR,
                        "peer_pause",
                        f"{ev_a.event_id}+{ev_b.event_id}:{shared_node}",
                        (
                            f"Event {ev_a.event_id} ({a_role} {shared_node}) resumed services at "
                            f"{a_resumed:.1f} ms during {window_desc} for reboot of {ev_b.node}."
                        ),
                    )

    return planned_paused_nodes


def validate_snapshot(
    snapshot: RingSnapshot,
    thresholds: ValidationThresholds | None = None,
) -> ValidationReport:
    """Validate a parsed ``RingSnapshot`` and return a deterministic report."""
    cfg = ValidationThresholds() if thresholds is None else thresholds
    findings: list[Finding] = []

    nodes_by_id = {node.node_id: node for node in snapshot.nodes}
    node_ids_sorted = sorted(nodes_by_id)

    is_simple_ring, out_adj, in_adj = _check_structural_topology(snapshot, set(nodes_by_id), cfg, findings)

    node_vbus_ok: dict[str, bool] = {}
    for nid in node_ids_sorted:
        node_vbus_ok[nid] = _check_node_vbus(nodes_by_id[nid], cfg, findings)

    healthy_adj: dict[str, list[str]] = {nid: [] for nid in node_ids_sorted}
    healthy_link_count = 0
    seen_healthy_edges: set[tuple[str, str]] = set()
    for link in snapshot.links:
        src_node = nodes_by_id.get(link.src_node)
        link_ok = _check_link_health(link, src_node, cfg, findings)
        src_vbus_ok = node_vbus_ok.get(link.src_node, False)
        if (
            link_ok
            and src_vbus_ok
            and link.src_node in nodes_by_id
            and link.dst_node in nodes_by_id
            and link.src_node != link.dst_node
        ):
            edge = (link.src_node, link.dst_node)
            if edge not in seen_healthy_edges:
                seen_healthy_edges.add(edge)
                healthy_adj[link.src_node].append(link.dst_node)
            healthy_link_count += 1

    strongly_connected, max_observed_hops, unreachable_count, unreachable_pairs = _check_reachability(
        node_ids_sorted, healthy_adj, cfg, findings
    )

    planned_paused_nodes = _check_reboot_events(snapshot, nodes_by_id, out_adj, in_adj, cfg, findings)

    _check_service_states(nodes_by_id, planned_paused_nodes, cfg, findings)

    error_count = sum(1 for f in findings if f.severity is Severity.ERROR)
    warning_count = sum(1 for f in findings if f.severity is Severity.WARNING)
    verdict: Literal["PASS", "FAIL"] = "PASS" if error_count == 0 else "FAIL"

    return ValidationReport(
        verdict=verdict,
        schema_version=snapshot.schema_version,
        snapshot_id=snapshot.snapshot_id,
        node_count=len(snapshot.nodes),
        link_count=len(snapshot.links),
        healthy_link_count=healthy_link_count,
        reboot_event_count=len(snapshot.reboot_events),
        is_simple_directed_ring=is_simple_ring,
        strongly_connected=strongly_connected,
        max_observed_hops=max_observed_hops,
        unreachable_pair_count=unreachable_count,
        unreachable_pairs=unreachable_pairs,
        error_count=error_count,
        warning_count=warning_count,
        findings=tuple(findings),
    )


def build_example_snapshot_dict(node_count: int = 8) -> dict[str, Any]:
    """Build a canonical passing synthetic ring snapshot using node-01..node-NN."""
    if _is_bool(node_count) or node_count < 2 or node_count > MAX_NODES:
        raise ValueError(f"node_count must be an integer in 2..{MAX_NODES}")
    order = [f"node-{i:02d}" for i in range(1, node_count + 1)]
    nodes: list[dict[str, Any]] = [
        {
            "node_id": nid,
            "mesh_service_state": "ACTIVE",
            "ring_healer_timer_state": "ACTIVE",
            "vbus_powershare_enabled": True,
            "vbus_voltage_mv": 5020,
            "vbus_drop_count": 0,
            "vbus_drop_duration_ms": 0.0,
            "hub_present": True,
            "hub_reset_count": 0,
        }
        for nid in order
    ]
    links: list[dict[str, Any]] = [
        {
            "link_id": f"link-{src}-to-{dst}",
            "src_node": src,
            "dst_node": dst,
            "device_path": "/dev/ttyDBC0",
            "link_state": "UP",
            "speed_mbps": 10000,
            "eagain_count": 0,
            "eagain_window_sec": 60.0,
            "eagain_streak_ms": 0.0,
            "tx_bytes_delta": 1_048_576,
            "rx_bytes_delta": 1_048_576,
            "ebusy_count": 0,
            "last_progress_age_ms": 12.5,
        }
        for src, dst in ((order[i], order[(i + 1) % node_count]) for i in range(node_count))
    ]
    reboot_events: list[dict[str, Any]] = [
        {
            "event_id": "reboot-01",
            "node": order[1],
            "downstream_peer": order[2 % node_count],
            "phase": "completed",
            "target_pause": {
                "mesh_service_paused": True,
                "ring_healer_timer_paused": True,
                "paused_at_ms": 10_000.0,
                "resumed_at_ms": 58_000.0,
            },
            "downstream_peer_pause": {
                "mesh_service_paused": True,
                "ring_healer_timer_paused": True,
                "paused_at_ms": 10_500.0,
                "resumed_at_ms": 58_200.0,
            },
            "reboot_started_ms": 12_000.0,
            "reboot_completed_ms": 48_000.0,
            "link_recovered_ms": 55_000.0,
            "vbus_retained_during_reboot": True,
            "eagain_count_during_reboot": 0,
        }
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "snapshot_id": f"synthetic-ring-{node_count:02d}",
        "snapshot_timestamp_ms": 60_000.0,
        "expected_ring_order": order,
        "nodes": nodes,
        "links": links,
        "reboot_events": reboot_events,
    }


def _check_cond(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def run_self_test() -> int:
    """Run built-in positive and negative controls without using assert."""
    base = build_example_snapshot_dict(8)
    ok_report = validate_snapshot(parse_snapshot_dict(base))
    _check_cond(ok_report.verdict == "PASS", f"positive control failed: {ok_report.findings}")
    _check_cond(ok_report.is_simple_directed_ring, "positive control ring flag false")
    _check_cond(ok_report.strongly_connected, "positive control reachability false")
    _check_cond(ok_report.max_observed_hops == 7, f"expected 7 hops, got {ok_report.max_observed_hops}")

    # Negative control 1: missing downstream peer pause before reboot
    neg_pause = json.loads(json.dumps(base))
    neg_pause["reboot_events"][0]["downstream_peer_pause"]["ring_healer_timer_paused"] = False
    r_pause = validate_snapshot(parse_snapshot_dict(neg_pause))
    _check_cond(
        any(f.code == "MISSING_PEER_HEALER_PAUSE" for f in r_pause.findings),
        "negative control 1 failed to detect missing peer healer pause",
    )

    # Negative control 2: EAGAIN stall breaks unidirectional reachability
    neg_stall = json.loads(json.dumps(base))
    neg_stall["links"][3]["eagain_count"] = 120
    neg_stall["links"][3]["eagain_streak_ms"] = 900.0
    neg_stall["links"][3]["tx_bytes_delta"] = 0
    neg_stall["links"][3]["last_progress_age_ms"] = 4_000.0
    r_stall = validate_snapshot(parse_snapshot_dict(neg_stall))
    stall_codes = {f.code for f in r_stall.findings}
    _check_cond("EAGAIN_STALL" in stall_codes, "negative control 2 missed EAGAIN_STALL")
    _check_cond(
        "UNIDIRECTIONAL_HOP_UNREACHABLE" in stall_codes,
        "negative control 2 missed UNIDIRECTIONAL_HOP_UNREACHABLE",
    )

    # Negative control 3: VBUS PowerShare drop during reboot
    neg_vbus = json.loads(json.dumps(base))
    neg_vbus["nodes"][1]["vbus_powershare_enabled"] = False
    neg_vbus["nodes"][1]["vbus_drop_count"] = 1
    neg_vbus["nodes"][1]["vbus_drop_duration_ms"] = 450.0
    neg_vbus["reboot_events"][0]["vbus_retained_during_reboot"] = False
    r_vbus = validate_snapshot(parse_snapshot_dict(neg_vbus))
    vbus_codes = {f.code for f in r_vbus.findings}
    _check_cond("VBUS_POWERSHARE_DISABLED" in vbus_codes, "negative control 3 missed VBUS_POWERSHARE_DISABLED")
    _check_cond("VBUS_DROPPED_DURING_REBOOT" in vbus_codes, "negative control 3 missed VBUS_DROPPED_DURING_REBOOT")

    # Negative control 4: recovery timing bound exceeded
    neg_time = json.loads(json.dumps(base))
    neg_time["reboot_events"][0]["link_recovered_ms"] = 95_000.0
    neg_time["reboot_events"][0]["target_pause"]["resumed_at_ms"] = 96_000.0
    neg_time["reboot_events"][0]["downstream_peer_pause"]["resumed_at_ms"] = 96_000.0
    neg_time["snapshot_timestamp_ms"] = 100_000.0
    r_time = validate_snapshot(parse_snapshot_dict(neg_time))
    _check_cond(
        any(f.code == "LINK_RECOVERY_TIMEOUT" for f in r_time.findings),
        "negative control 4 missed LINK_RECOVERY_TIMEOUT",
    )

    print("SELF_TEST_PASS checks=5")
    return EXIT_OK


def _format_text_report(report: ValidationReport) -> str:
    lines = [
        f"VERDICT: {report.verdict} snapshot={report.snapshot_id} "
        f"nodes={report.node_count} links={report.healthy_link_count}/{report.link_count} "
        f"ring={report.is_simple_directed_ring} reachable={report.strongly_connected} "
        f"max_hops={report.max_observed_hops} errors={report.error_count} warnings={report.warning_count}"
    ]
    for finding in report.findings:
        lines.append(
            f"  [{finding.severity.value}] {finding.category}/{finding.code} ({finding.subject}): {finding.message}"
        )
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate synthetic USB-C xhci_dbc ring stall (EAGAIN) & VBUS PowerShare snapshots."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--snapshot", help="Path to snapshot JSON file, or '-' to read stdin.")
    mode.add_argument("--self-test", action="store_true", help="Run built-in positive and negative controls.")
    mode.add_argument("--emit-example", action="store_true", help="Print a canonical passing 8-node snapshot JSON.")

    parser.add_argument("--json", action="store_true", help="Emit structured JSON report.")
    parser.add_argument("--fail-on-warn", action="store_true", help="Exit 1 if any WARNING finding is emitted.")
    parser.add_argument("--min-speed-mbps", type=int, default=10_000, help="Minimum expected USB link speed in Mbps.")
    parser.add_argument("--max-eagain-streak-ms", type=float, default=250.0, help="Maximum continuous EAGAIN streak.")
    parser.add_argument("--max-eagain-rate", type=float, default=5.0, help="Maximum EAGAIN errors per second.")
    parser.add_argument(
        "--max-no-progress-ms", type=float, default=1_500.0, help="Maximum stalled time without progress."
    )
    parser.add_argument(
        "--max-link-recovery-ms", type=float, default=30_000.0, help="Maximum link recovery delay after reboot."
    )
    parser.add_argument(
        "--max-total-downtime-ms", type=float, default=150_000.0, help="Maximum reboot start to link recovery."
    )
    parser.add_argument("--max-hops", type=int, default=None, help="Maximum allowed directed hop count.")
    parser.add_argument("--max-reboot-eagain", type=int, default=0, help="Maximum EAGAIN errors allowed during reboot.")
    parser.add_argument("--strict-upstream-pause", action="store_true", help="Also require upstream peer pause record.")
    parser.add_argument(
        "--allow-concurrent-reboots", action="store_true", help="Allow non-adjacent concurrent reboots."
    )
    parser.add_argument(
        "--allow-non-ring-topology", action="store_true", help="Do not require strict 1/1 ring degrees."
    )
    parser.add_argument("--example-nodes", type=int, default=8, help="Node count for --emit-example (2..256).")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        try:
            return run_self_test()
        except Exception as exc:
            print(f"SELF_TEST_FAIL: {exc}", file=sys.stderr)
            return EXIT_FAIL

    if args.emit_example:
        try:
            example = build_example_snapshot_dict(args.example_nodes)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return EXIT_USAGE
        print(json.dumps(example, indent=2))
        return EXIT_OK

    try:
        thresholds = ValidationThresholds(
            min_speed_mbps=args.min_speed_mbps,
            max_eagain_streak_ms=args.max_eagain_streak_ms,
            max_eagain_rate_per_sec=args.max_eagain_rate,
            max_no_progress_ms=args.max_no_progress_ms,
            max_link_recovery_ms=args.max_link_recovery_ms,
            max_total_downtime_ms=args.max_total_downtime_ms,
            max_hops=args.max_hops,
            max_reboot_eagain_count=args.max_reboot_eagain,
            require_simple_ring=not args.allow_non_ring_topology,
            require_upstream_pause=args.strict_upstream_pause,
            allow_concurrent_reboots=args.allow_concurrent_reboots,
        )
    except ValueError as exc:
        print(f"ERROR: invalid threshold: {exc}", file=sys.stderr)
        return EXIT_USAGE

    try:
        if args.snapshot == "-":
            raw = sys.stdin.buffer.read(MAX_SNAPSHOT_BYTES + 1)
            if len(raw) > MAX_SNAPSHOT_BYTES:
                raise SnapshotSchemaError(f"Stdin snapshot exceeds maximum size of {MAX_SNAPSHOT_BYTES} bytes")
            snapshot = load_snapshot_text(raw.decode("utf-8"))
        else:
            snapshot = load_snapshot_file(Path(args.snapshot))
    except (SnapshotSchemaError, UnicodeDecodeError, RecursionError) as exc:
        if args.json:
            print(json.dumps({"verdict": "FAIL", "error": str(exc)}, indent=2))
        else:
            print(f"VERDICT: FAIL schema_error: {exc}", file=sys.stderr)
        return EXIT_FAIL

    report = validate_snapshot(snapshot, thresholds)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(_format_text_report(report))

    if report.verdict == "FAIL":
        return EXIT_FAIL
    if args.fail_on_warn and report.warning_count > 0:
        return EXIT_FAIL
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
