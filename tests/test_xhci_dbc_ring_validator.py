# SPDX-License-Identifier: GPL-2.0-only
"""Unit and adversarial tests for tools/xhci_dbc_ring_validator.py."""

from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any, cast

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
VALIDATOR_PATH = REPO_ROOT / "tools" / "xhci_dbc_ring_validator.py"


def _load_validator() -> ModuleType:
    spec = importlib.util.spec_from_file_location("xhci_dbc_ring_validator", VALIDATOR_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


V = _load_validator()


def _base(node_count: int = 8) -> dict[str, Any]:
    return cast(dict[str, Any], V.build_example_snapshot_dict(node_count))


def _codes(report: Any) -> set[str]:
    return {f.code for f in report.findings}


def _validate(data: dict[str, Any], thresholds: Any = None) -> Any:
    return V.validate_snapshot(V.parse_snapshot_dict(data), thresholds)


# ---------------------------------------------------------------------------
# Positive controls & exact boundaries
# ---------------------------------------------------------------------------


def test_canonical_eight_node_ring_passes() -> None:
    snap = _base(8)
    before = copy.deepcopy(snap)
    report = _validate(snap)
    assert snap == before  # validator must not mutate input
    assert report.verdict == "PASS"
    assert report.node_count == 8
    assert report.link_count == 8
    assert report.healthy_link_count == 8
    assert report.reboot_event_count == 1
    assert report.is_simple_directed_ring is True
    assert report.strongly_connected is True
    assert report.max_observed_hops == 7
    assert report.unreachable_pair_count == 0
    assert report.unreachable_pairs == ()
    assert report.error_count == 0
    assert report.warning_count == 0
    assert report.findings == ()

    encoded = json.dumps(report.to_dict())
    parsed = json.loads(encoded)
    assert parsed["verdict"] == "PASS"
    assert parsed["findings"] == []


def test_two_node_minimum_ring_and_dbc_device_name() -> None:
    snap = _base(2)
    snap["links"][0]["device_path"] = "dbc0"
    snap["links"][1]["device_path"] = "/dev/ttyDBC12"
    report = _validate(snap)
    assert report.verdict == "PASS"
    assert report.max_observed_hops == 1
    assert report.is_simple_directed_ring is True
    assert report.strongly_connected is True


def test_transient_low_rate_eagain_does_not_false_positive() -> None:
    snap = _base(8)
    link = snap["links"][2]
    link["eagain_count"] = 5
    link["eagain_window_sec"] = 60.0
    link["eagain_streak_ms"] = 20.0
    link["tx_bytes_delta"] = 65_536
    link["last_progress_age_ms"] = 10.0
    report = _validate(snap)
    assert report.verdict == "PASS"
    assert report.findings == ()


def test_exact_passing_boundaries() -> None:
    snap = _base(8)
    link = snap["links"][0]
    link["speed_mbps"] = 10_000
    link["eagain_count"] = 300
    link["eagain_window_sec"] = 60.0  # rate == 5.0/s exact boundary
    link["eagain_streak_ms"] = 250.0  # exact boundary
    link["last_progress_age_ms"] = 1_500.0  # exact boundary
    link["tx_bytes_delta"] = 0  # progress age not > 1500.0 -> still passes
    snap["nodes"][0]["vbus_voltage_mv"] = 4_750
    snap["nodes"][1]["vbus_voltage_mv"] = 5_500

    ev = snap["reboot_events"][0]
    ev["target_pause"]["paused_at_ms"] = ev["reboot_started_ms"]
    ev["downstream_peer_pause"]["paused_at_ms"] = ev["reboot_started_ms"]
    ev["target_pause"]["resumed_at_ms"] = ev["link_recovered_ms"]
    ev["downstream_peer_pause"]["resumed_at_ms"] = ev["link_recovered_ms"]

    # Back-to-back sequential reboots sharing node-03 at exact boundary must pass.
    ev2 = copy.deepcopy(ev)
    ev2["event_id"] = "reboot-02"
    ev2["node"] = "node-03"
    ev2["downstream_peer"] = "node-04"
    ev2["reboot_started_ms"] = 55_000.0  # == ev["link_recovered_ms"]
    ev2["reboot_completed_ms"] = 57_000.0
    ev2["link_recovered_ms"] = 59_000.0
    ev2["target_pause"]["paused_at_ms"] = 55_000.0  # >= ev["downstream_peer_pause"]["resumed_at_ms"]
    ev2["target_pause"]["resumed_at_ms"] = 59_500.0
    ev2["downstream_peer_pause"]["paused_at_ms"] = 55_000.0
    ev2["downstream_peer_pause"]["resumed_at_ms"] = 59_500.0
    snap["reboot_events"].append(ev2)

    report = _validate(snap)
    assert report.verdict == "PASS", report.findings


def test_planned_reboot_with_strict_upstream_pause_passes() -> None:
    snap = _base(4)
    snap["snapshot_timestamp_ms"] = 12_000.0
    # node-02 reboots; upstream=node-01, downstream=node-03
    for idx in (0, 1, 2):
        snap["nodes"][idx]["mesh_service_state"] = "PAUSED"
        snap["nodes"][idx]["ring_healer_timer_state"] = "PAUSED"
    snap["reboot_events"] = [
        {
            "event_id": "plan-01",
            "node": "node-02",
            "downstream_peer": "node-03",
            "phase": "planned",
            "target_pause": {
                "mesh_service_paused": True,
                "ring_healer_timer_paused": True,
                "paused_at_ms": 10_000.0,
                "resumed_at_ms": None,
            },
            "downstream_peer_pause": {
                "mesh_service_paused": True,
                "ring_healer_timer_paused": True,
                "paused_at_ms": 10_100.0,
                "resumed_at_ms": None,
            },
            "upstream_peer_pause": {
                "mesh_service_paused": True,
                "ring_healer_timer_paused": True,
                "paused_at_ms": 10_200.0,
                "resumed_at_ms": None,
            },
            "reboot_started_ms": 11_000.0,
            "reboot_completed_ms": None,
            "link_recovered_ms": None,
            "vbus_retained_during_reboot": None,
            "eagain_count_during_reboot": 0,
        }
    ]
    report = _validate(snap, V.ValidationThresholds(require_upstream_pause=True))
    assert report.verdict == "PASS", report.findings


def test_steady_state_without_reboot_events_passes() -> None:
    snap = _base(6)
    snap["reboot_events"] = []
    report = _validate(snap)
    assert report.verdict == "PASS"
    assert report.max_observed_hops == 5


# ---------------------------------------------------------------------------
# Peer-pause sequencing before reboot
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("section", "field", "value", "expected_code"),
    [
        ("target_pause", "mesh_service_paused", False, "MISSING_TARGET_MESH_PAUSE"),
        ("target_pause", "ring_healer_timer_paused", False, "MISSING_TARGET_HEALER_PAUSE"),
        ("downstream_peer_pause", "mesh_service_paused", False, "MISSING_PEER_MESH_PAUSE"),
        ("downstream_peer_pause", "ring_healer_timer_paused", False, "MISSING_PEER_HEALER_PAUSE"),
        ("target_pause", "mesh_service_paused", None, "UNKNOWN_TARGET_MESH_PAUSE"),
        ("target_pause", "ring_healer_timer_paused", None, "UNKNOWN_TARGET_HEALER_PAUSE"),
        ("downstream_peer_pause", "mesh_service_paused", None, "UNKNOWN_PEER_MESH_PAUSE"),
        ("downstream_peer_pause", "ring_healer_timer_paused", None, "UNKNOWN_PEER_HEALER_PAUSE"),
        ("downstream_peer_pause", "paused_at_ms", 12_500.0, "PAUSE_AFTER_REBOOT_START"),
        ("target_pause", "paused_at_ms", None, "MISSING_PAUSE_TIMESTAMP"),
        ("downstream_peer_pause", "resumed_at_ms", 54_999.0, "PREMATURE_RESUME_BEFORE_RECOVERY"),
        ("target_pause", "resumed_at_ms", None, "MISSING_RESUME_TIMESTAMP"),
    ],
)
def test_peer_pause_violations_detected(
    section: str,
    field: str,
    value: Any,
    expected_code: str,
) -> None:
    snap = _base(8)
    snap["reboot_events"][0][section][field] = value
    report = _validate(snap)
    assert report.verdict == "FAIL"
    assert expected_code in _codes(report)


def test_pause_lead_and_resume_settle_and_max_resume() -> None:
    snap = _base(8)
    ev = snap["reboot_events"][0]
    ev["target_pause"]["paused_at_ms"] = 11_900.0  # 100 ms lead
    ev["downstream_peer_pause"]["resumed_at_ms"] = 55_050.0  # 50 ms settle
    ev["target_pause"]["resumed_at_ms"] = 75_000.0  # 20_000 ms after recovery
    snap["snapshot_timestamp_ms"] = 80_000.0
    thresholds = V.ValidationThresholds(
        min_pause_lead_ms=500.0,
        min_recovery_settle_ms=200.0,
        max_post_recovery_resume_ms=15_000.0,
    )
    codes = _codes(_validate(snap, thresholds))
    assert "PAUSE_LEAD_TOO_SHORT" in codes
    assert "RESUME_SETTLE_TOO_SHORT" in codes
    assert "RESUME_TIMING_EXCEEDED" in codes


def test_downstream_peer_mismatch_self_and_unknown() -> None:
    snap = _base(8)
    ev = snap["reboot_events"][0]
    ev["downstream_peer"] = "node-05"  # actual is node-03
    assert "DOWNSTREAM_PEER_MISMATCH" in _codes(_validate(snap))

    snap2 = _base(8)
    snap2["reboot_events"][0]["downstream_peer"] = "node-02"
    assert "SELF_PEER_REFERENCE" in _codes(_validate(snap2))

    snap3 = _base(8)
    snap3["reboot_events"][0]["downstream_peer"] = "node-99"
    assert "UNKNOWN_REBOOT_NODE" in _codes(_validate(snap3))


def test_upstream_pause_required_and_invalid_optional_upstream() -> None:
    snap = _base(4)
    report = _validate(snap, V.ValidationThresholds(require_upstream_pause=True))
    assert "MISSING_UPSTREAM_PEER_PAUSE_RECORD" in _codes(report)

    snap2 = _base(4)
    snap2["reboot_events"][0]["upstream_peer_pause"] = {
        "mesh_service_paused": False,
        "ring_healer_timer_paused": True,
        "paused_at_ms": 10_000.0,
        "resumed_at_ms": 65_000.0,  # also in future (> 60_000)
    }
    codes = _codes(_validate(snap2))
    assert "MISSING_UPSTREAM_PEER_MESH_PAUSE" in codes
    assert "TIMESTAMP_IN_FUTURE" in codes


def test_planned_node_not_paused_and_completed_left_paused() -> None:
    snap = _base(4)
    snap["reboot_events"][0]["phase"] = "planned"
    snap["reboot_events"][0]["reboot_completed_ms"] = None
    snap["reboot_events"][0]["link_recovered_ms"] = None
    snap["reboot_events"][0]["vbus_retained_during_reboot"] = None
    snap["reboot_events"][0]["target_pause"]["resumed_at_ms"] = None
    snap["reboot_events"][0]["downstream_peer_pause"]["resumed_at_ms"] = None
    assert "PLANNED_NODE_NOT_PAUSED" in _codes(_validate(snap))

    snap2 = _base(4)
    snap2["nodes"][1]["ring_healer_timer_state"] = "PAUSED"
    assert "SERVICE_NOT_ACTIVE" in _codes(_validate(snap2))


# ---------------------------------------------------------------------------
# EAGAIN stall, -EBUSY exhaustion, link states & speed downgrades
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("state", "expected_code"),
    [
        ("STALLED", "EAGAIN_STALL"),
        ("DOWN", "LINK_NOT_UP"),
        ("DEGRADED", "LINK_NOT_UP"),
        ("REENUMERATING", "LINK_NOT_UP"),
        ("UNKNOWN", "LINK_NOT_UP"),
    ],
)
def test_non_up_link_states_fail_and_break_reachability(state: str, expected_code: str) -> None:
    snap = _base(8)
    snap["links"][0]["link_state"] = state
    report = _validate(snap)
    assert report.verdict == "FAIL"
    assert expected_code in _codes(report)
    assert "UNIDIRECTIONAL_HOP_UNREACHABLE" in _codes(report)
    # Removing 1 edge from an 8-node directed cycle disconnects exactly 8*7/2 = 28 pairs.
    assert report.unreachable_pair_count == 28


def test_eagain_streak_rate_silent_wedge_ebusy_and_speed() -> None:
    snap = _base(8)
    link0 = snap["links"][0]
    link0["eagain_streak_ms"] = 250.1
    link0["eagain_count"] = 301
    link0["eagain_window_sec"] = 60.0
    link0["ebusy_count"] = 1
    link0["speed_mbps"] = 480

    link1 = snap["links"][1]
    link1["tx_bytes_delta"] = 0
    link1["rx_bytes_delta"] = 0
    link1["last_progress_age_ms"] = 1_500.1

    link2 = snap["links"][2]
    link2["speed_mbps"] = 5_000

    snap["reboot_events"][0]["eagain_count_during_reboot"] = 1

    report = _validate(snap)
    codes = _codes(report)
    assert "EAGAIN_STALL" in codes
    assert "EAGAIN_RATE_EXCEEDED" in codes
    assert "EBUSY_RING_EXHAUSTION" in codes
    assert "LINK_NO_PROGRESS" in codes
    assert "LINK_SPEED_BELOW_MIN" in codes
    assert "REBOOT_EAGAIN_BURST" in codes
    assert report.healthy_link_count == 5


def test_eagain_no_tx_stall_triggers_without_long_streak() -> None:
    snap = _base(4)
    link = snap["links"][0]
    link["eagain_count"] = 20
    link["eagain_window_sec"] = 60.0  # rate 0.33/s < 5.0/s
    link["eagain_streak_ms"] = 10.0  # short streak
    link["tx_bytes_delta"] = 0
    link["rx_bytes_delta"] = 512  # keeps LINK_NO_PROGRESS quiet
    link["last_progress_age_ms"] = 1_600.0
    codes = _codes(_validate(snap))
    assert "EAGAIN_STALL" in codes
    assert "LINK_NO_PROGRESS" not in codes
    assert "EAGAIN_RATE_EXCEEDED" not in codes


# ---------------------------------------------------------------------------
# VBUS PowerShare continuity
# ---------------------------------------------------------------------------


def test_vbus_powershare_disabled_fails_without_false_disconnect() -> None:
    snap = _base(8)
    snap["nodes"][3]["vbus_powershare_enabled"] = False
    report = _validate(snap)
    assert report.verdict == "FAIL"
    assert "VBUS_POWERSHARE_DISABLED" in _codes(report)
    assert report.strongly_connected is True  # rail is still live at 5020 mV


@pytest.mark.parametrize(
    ("mut_fn", "expected_code", "breaks_reachability"),
    [
        (lambda n: n.__setitem__("vbus_powershare_enabled", None), "VBUS_POWERSHARE_UNKNOWN", False),
        (lambda n: n.__setitem__("vbus_voltage_mv", None), "VBUS_VOLTAGE_UNKNOWN", True),
        (lambda n: n.__setitem__("vbus_voltage_mv", 4_749), "VBUS_UNDERVOLTAGE", True),
        (lambda n: n.__setitem__("vbus_voltage_mv", 5_501), "VBUS_OVERVOLTAGE", True),
        (lambda n: n.__setitem__("vbus_voltage_mv", 0), "VBUS_LINK_STATE_CONTRADICTION", True),
        (lambda n: n.__setitem__("vbus_drop_count", 1), "VBUS_CONTINUITY_DROP", True),
        (lambda n: n.__setitem__("vbus_drop_duration_ms", 12.0), "VBUS_TELEMETRY_INCONSISTENT", True),
        (lambda n: n.__setitem__("hub_present", False), "HUB_ABSENT", True),
        (lambda n: n.__setitem__("hub_present", None), "HUB_PRESENCE_UNKNOWN", True),
        (lambda n: n.__setitem__("hub_reset_count", 1), "HUB_UNEXPECTED_RESET", False),
    ],
)
def test_vbus_node_checks(mut_fn: Any, expected_code: str, breaks_reachability: bool) -> None:
    snap = _base(4)
    mut_fn(snap["nodes"][0])
    report = _validate(snap)
    assert report.verdict == "FAIL"
    assert expected_code in _codes(report)
    assert report.strongly_connected is (not breaks_reachability)


def test_vbus_drop_duration_and_reboot_retention() -> None:
    snap = _base(4)
    snap["nodes"][0]["vbus_drop_count"] = 1
    snap["nodes"][0]["vbus_drop_duration_ms"] = 250.0
    snap["reboot_events"][0]["vbus_retained_during_reboot"] = False
    codes = _codes(_validate(snap))
    assert "VBUS_CONTINUITY_DROP" in codes
    assert "VBUS_DROP_DURATION_EXCEEDED" in codes
    assert "VBUS_DROPPED_DURING_REBOOT" in codes

    snap2 = _base(4)
    snap2["reboot_events"][0]["vbus_retained_during_reboot"] = None
    assert "VBUS_REBOOT_STATE_UNKNOWN" in _codes(_validate(snap2))


# ---------------------------------------------------------------------------
# Topology & unidirectional hop reachability (adversarial graphs)
# ---------------------------------------------------------------------------


def test_disjoint_subrings_caught_despite_valid_degrees() -> None:
    snap = _base(8)
    snap["expected_ring_order"] = None
    # Replace 8-cycle with two disjoint 4-cycles: (1->2->3->4->1) and (5->6->7->8->5)
    # Every single node still has in_degree=1 and out_degree=1!
    edges = [
        ("node-01", "node-02"),
        ("node-02", "node-03"),
        ("node-03", "node-04"),
        ("node-04", "node-01"),
        ("node-05", "node-06"),
        ("node-06", "node-07"),
        ("node-07", "node-08"),
        ("node-08", "node-05"),
    ]
    for link, (src, dst) in zip(snap["links"], edges):
        link["src_node"] = src
        link["dst_node"] = dst
    report = _validate(snap)
    assert report.verdict == "FAIL"
    assert report.is_simple_directed_ring is False
    assert report.strongly_connected is False
    assert "DISJOINT_SUBRINGS" in _codes(report)
    assert "UNIDIRECTIONAL_HOP_UNREACHABLE" in _codes(report)
    assert report.unreachable_pair_count == 32  # 4*4 + 4*4


def test_self_loop_duplicate_edge_unknown_endpoint_and_order_mismatch() -> None:
    snap = _base(4)
    snap["links"][0]["dst_node"] = "node-01"  # self-loop
    snap["links"][1]["src_node"] = "node-02"
    snap["links"][1]["dst_node"] = "node-03"
    extra = copy.deepcopy(snap["links"][1])
    extra["link_id"] = "link-dup"
    snap["links"].append(extra)
    unknown = copy.deepcopy(snap["links"][1])
    unknown["link_id"] = "link-unk"
    unknown["dst_node"] = "node-ghost"
    snap["links"].append(unknown)
    snap["expected_ring_order"] = ["node-01", "node-03", "node-02", "node-04"]

    codes = _codes(_validate(snap))
    assert "SELF_LOOP_EDGE" in codes
    assert "DUPLICATE_EDGE" in codes
    assert "UNKNOWN_ENDPOINT" in codes
    assert "INVALID_RING_DEGREE" in codes
    assert "MISSING_EXPECTED_EDGE" in codes
    assert "UNEXPECTED_EDGE" in codes


def test_hop_bound_and_non_ring_chord_mode() -> None:
    snap = _base(8)
    assert "HOP_BOUND_EXCEEDED" in _codes(_validate(snap, V.ValidationThresholds(max_hops=6)))

    # Add a shortcut chord node-01 -> node-05 and relax simple-ring requirement.
    snap["expected_ring_order"] = None
    chord = copy.deepcopy(snap["links"][0])
    chord["link_id"] = "link-chord"
    chord["src_node"] = "node-01"
    chord["dst_node"] = "node-05"
    snap["links"].append(chord)
    assert "INVALID_RING_DEGREE" in _codes(_validate(snap))
    report = _validate(snap, V.ValidationThresholds(require_simple_ring=False, max_hops=7))
    assert report.verdict == "PASS"
    assert report.is_simple_directed_ring is False
    assert report.strongly_connected is True


def test_empty_and_single_node_topologies() -> None:
    empty = _base(2)
    empty["nodes"] = []
    empty["links"] = []
    empty["reboot_events"] = []
    empty["expected_ring_order"] = None
    assert "EMPTY_TOPOLOGY" in _codes(_validate(empty))

    one = _base(2)
    one["nodes"] = [one["nodes"][0]]
    one["links"] = []
    one["reboot_events"] = []
    one["expected_ring_order"] = ["node-01"]
    assert "RING_TOO_SMALL" in _codes(_validate(one))


def test_expected_ring_order_node_set_mismatch() -> None:
    snap = _base(4)
    snap["expected_ring_order"] = ["node-01", "node-02", "node-03"]
    assert "EXPECTED_ORDER_MISMATCH" in _codes(_validate(snap))


# ---------------------------------------------------------------------------
# Recovery timing bounds & overlapping reboots
# ---------------------------------------------------------------------------


def test_recovery_timing_bounds_and_non_monotonic() -> None:
    snap = _base(4)
    snap["snapshot_timestamp_ms"] = 250_000.0
    ev = snap["reboot_events"][0]
    ev["reboot_started_ms"] = 10_000.0
    ev["reboot_completed_ms"] = 150_000.0  # 140s > 120s
    ev["link_recovered_ms"] = 190_000.0  # 40s > 30s; total 180s > 150s
    ev["target_pause"]["paused_at_ms"] = 9_000.0
    ev["target_pause"]["resumed_at_ms"] = 191_000.0
    ev["downstream_peer_pause"]["paused_at_ms"] = 9_000.0
    ev["downstream_peer_pause"]["resumed_at_ms"] = 191_000.0
    codes = _codes(_validate(snap))
    assert "REBOOT_DURATION_EXCEEDED" in codes
    assert "LINK_RECOVERY_TIMEOUT" in codes
    assert "TOTAL_DOWNTIME_EXCEEDED" in codes

    snap2 = _base(4)
    ev2 = snap2["reboot_events"][0]
    ev2["reboot_completed_ms"] = 11_000.0  # before start 12_000
    ev2["link_recovered_ms"] = 10_500.0  # before completed 11_000
    ev2["target_pause"]["resumed_at_ms"] = 9_000.0  # before paused 10_000
    assert "NON_MONOTONIC_TIMELINE" in _codes(_validate(snap2))

    snap3 = _base(4)
    snap3["reboot_events"][0]["reboot_completed_ms"] = None
    snap3["reboot_events"][0]["link_recovered_ms"] = None
    codes3 = _codes(_validate(snap3))
    assert "MISSING_REBOOT_COMPLETED_TS" in codes3
    assert "MISSING_LINK_RECOVERED_TS" in codes3


def test_overlapping_reboots_adjacent_and_non_adjacent() -> None:
    snap = _base(8)
    ev1 = snap["reboot_events"][0]  # node-02 -> node-03 [12000, 55000]
    ev_adj = copy.deepcopy(ev1)
    ev_adj["event_id"] = "reboot-adj"
    ev_adj["node"] = "node-03"
    ev_adj["downstream_peer"] = "node-04"
    ev_adj["reboot_started_ms"] = 54_999.0
    ev_adj["reboot_completed_ms"] = 56_000.0
    ev_adj["link_recovered_ms"] = 57_000.0
    ev_adj["target_pause"]["paused_at_ms"] = 54_000.0
    ev_adj["target_pause"]["resumed_at_ms"] = 57_500.0
    ev_adj["downstream_peer_pause"]["paused_at_ms"] = 54_000.0
    ev_adj["downstream_peer_pause"]["resumed_at_ms"] = 57_500.0
    snap["reboot_events"].append(ev_adj)

    # Even allowing non-adjacent concurrency must STILL reject adjacent overlap.
    codes_adj = _codes(_validate(snap, V.ValidationThresholds(allow_concurrent_reboots=True)))
    assert "OVERLAPPING_ADJACENT_REBOOT" in codes_adj

    snap2 = _base(8)
    ev_far = copy.deepcopy(snap2["reboot_events"][0])
    ev_far["event_id"] = "reboot-far"
    ev_far["node"] = "node-06"
    ev_far["downstream_peer"] = "node-07"
    snap2["reboot_events"].append(ev_far)
    assert "OVERLAPPING_RING_REBOOT" in _codes(_validate(snap2))
    assert _validate(snap2, V.ValidationThresholds(allow_concurrent_reboots=True)).verdict == "PASS"


# ---------------------------------------------------------------------------
# Strict JSON parser, adversarial fuzzing, and CLI
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_json",
    [
        '{"schema_version": 1, "snapshot_id": "a", "nodes": [], "links": [], "reboot_events": [], "snapshot_id": "b"}',
        '{"schema_version": 1, "snapshot_id": "a", "snapshot_timestamp_ms": NaN, "nodes": [], "links": [], "reboot_events": []}',
        '{"schema_version": 1, "snapshot_id": "a", "snapshot_timestamp_ms": Infinity, "nodes": [], "links": [], "reboot_events": []}',
        '{"schema_version": true, "snapshot_id": "a", "nodes": [], "links": [], "reboot_events": []}',
        '{"schema_version": 2, "snapshot_id": "a", "nodes": [], "links": [], "reboot_events": []}',
        '{"schema_version": 1, "snapshot_id": "a", "extra_typo": 1, "nodes": [], "links": [], "reboot_events": []}',
        '{"schema_version": 1, "snapshot_id": "bad\\nid", "nodes": [], "links": [], "reboot_events": []}',
        "[]",
        "{broken",
    ],
)
def test_strict_json_parser_rejects_malformed_inputs(bad_json: str) -> None:
    with pytest.raises(V.SnapshotSchemaError):
        V.load_snapshot_text(bad_json)


def test_schema_rejects_booleans_negatives_duplicates_and_bad_paths() -> None:
    mutations: list[Any] = [
        lambda s: s["nodes"][0].__setitem__("vbus_voltage_mv", True),
        lambda s: s["nodes"][0].__setitem__("vbus_powershre_enabled", True),
        lambda s: s["nodes"][0].__setitem__("vbus_drop_count", -1),
        lambda s: s["links"][0].__setitem__("eagain_count", False),
        lambda s: s["links"][0].__setitem__("eagain_window_sec", 0.0),
        lambda s: s["links"][0].__setitem__("device_path", "/dev/../etc/passwd"),
        lambda s: s["links"][0].__setitem__("device_path", "/dev/ttyS0"),
        lambda s: s["nodes"][0].__setitem__("node_id", "node-01\x1b[31m"),
        lambda s: s["reboot_events"][0].__setitem__("reboot_started_ms", True),
        lambda s: s["nodes"].append(copy.deepcopy(s["nodes"][0])),
        lambda s: s["links"].append(copy.deepcopy(s["links"][0])),
        lambda s: s["reboot_events"].append(copy.deepcopy(s["reboot_events"][0])),
        lambda s: s.__setitem__("expected_ring_order", ["node-01", "node-01"]),
    ]
    for mutate in mutations:
        snap = _base(4)
        mutate(snap)
        with pytest.raises(V.SnapshotSchemaError):
            V.parse_snapshot_dict(snap)


def test_invalid_thresholds_rejected() -> None:
    for kwargs in (
        {"min_vbus_mv": 5_500, "max_vbus_mv": 5_500},
        {"min_vbus_mv": True},
        {"max_eagain_streak_ms": float("nan")},
        {"max_link_recovery_ms": -1.0},
        {"max_hops": 0},
        {"max_hops": True},
        {"min_recovery_settle_ms": 20_000.0, "max_post_recovery_resume_ms": 10_000.0},
    ):
        with pytest.raises(ValueError):
            V.ValidationThresholds(**kwargs)


def test_load_snapshot_file_rejects_bad_utf8_and_missing(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(V.SnapshotSchemaError):
        V.load_snapshot_file(bad)

    with pytest.raises(V.SnapshotSchemaError):
        V.load_snapshot_file(tmp_path / "missing.json")


def test_multi_fault_single_pass_reports_all_domains() -> None:
    snap = _base(8)
    snap["reboot_events"][0]["downstream_peer_pause"]["mesh_service_paused"] = False
    snap["links"][5]["eagain_streak_ms"] = 800.0
    snap["nodes"][4]["vbus_powershare_enabled"] = False
    snap["reboot_events"][0]["link_recovered_ms"] = 99_000.0
    snap["reboot_events"][0]["target_pause"]["resumed_at_ms"] = 99_500.0
    snap["reboot_events"][0]["downstream_peer_pause"]["resumed_at_ms"] = 99_500.0
    snap["snapshot_timestamp_ms"] = 100_000.0

    codes = _codes(_validate(snap))
    assert "MISSING_PEER_MESH_PAUSE" in codes
    assert "EAGAIN_STALL" in codes
    assert "VBUS_POWERSHARE_DISABLED" in codes
    assert "LINK_RECOVERY_TIMEOUT" in codes
    assert "UNIDIRECTIONAL_HOP_UNREACHABLE" in codes


def test_cli_selftest_emit_stdin_json_and_errors(tmp_path: Path) -> None:
    # Self-test must succeed identically under python3 and python3 -O.
    for cmd in (
        [sys.executable, str(VALIDATOR_PATH), "--self-test"],
        [sys.executable, "-O", str(VALIDATOR_PATH), "--self-test"],
    ):
        r = subprocess.run(cmd, capture_output=True, text=True, check=False)
        assert r.returncode == 0, r.stdout + r.stderr
        assert "SELF_TEST_PASS" in r.stdout

    # Pipe --emit-example into --snapshot - --json
    emitted = subprocess.run(
        [sys.executable, str(VALIDATOR_PATH), "--emit-example"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert emitted.returncode == 0, emitted.stderr
    r_stdin = subprocess.run(
        [sys.executable, str(VALIDATOR_PATH), "--snapshot", "-", "--json"],
        input=emitted.stdout,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_stdin.returncode == 0, r_stdin.stdout + r_stdin.stderr
    payload = json.loads(r_stdin.stdout)
    assert payload["verdict"] == "PASS"
    assert payload["node_count"] == 8

    # Text output on failing file
    bad_snap = _base(4)
    bad_snap["reboot_events"][0]["downstream_peer_pause"]["ring_healer_timer_paused"] = False
    snap_path = tmp_path / "fail.json"
    snap_path.write_text(json.dumps(bad_snap), encoding="utf-8")
    r_fail = subprocess.run(
        [sys.executable, str(VALIDATOR_PATH), "--snapshot", str(snap_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_fail.returncode == 1
    assert "VERDICT: FAIL" in r_fail.stdout
    assert "MISSING_PEER_HEALER_PAUSE" in r_fail.stdout

    # Invalid threshold returns EXIT_USAGE (2); malformed schema returns EXIT_FAIL (1).
    r_usage = subprocess.run(
        [sys.executable, str(VALIDATOR_PATH), "--snapshot", str(snap_path), "--max-hops", "0"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_usage.returncode == 2

    r_schema = subprocess.run(
        [sys.executable, str(VALIDATOR_PATH), "--snapshot", "-", "--json"],
        input="{bad",
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_schema.returncode == 1
    assert json.loads(r_schema.stdout)["verdict"] == "FAIL"

    r_bad_example = subprocess.run(
        [sys.executable, str(VALIDATOR_PATH), "--emit-example", "--example-nodes", "1"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_bad_example.returncode == 2


# ---------------------------------------------------------------------------
# Regression tests for planned-phase overlap/timing/upstream & huge integers
# ---------------------------------------------------------------------------


def _planned_event(
    event_id: str = "plan-01",
    node: str = "node-02",
    downstream_peer: str = "node-03",
    paused_at_ms: float = 10_000.0,
    reboot_started_ms: float = 11_000.0,
    upstream_peer_pause: dict[str, Any] | None = None,
) -> dict[str, Any]:
    event: dict[str, Any] = {
        "event_id": event_id,
        "node": node,
        "downstream_peer": downstream_peer,
        "phase": "planned",
        "target_pause": {
            "mesh_service_paused": True,
            "ring_healer_timer_paused": True,
            "paused_at_ms": paused_at_ms,
            "resumed_at_ms": None,
        },
        "downstream_peer_pause": {
            "mesh_service_paused": True,
            "ring_healer_timer_paused": True,
            "paused_at_ms": paused_at_ms,
            "resumed_at_ms": None,
        },
        "reboot_started_ms": reboot_started_ms,
        "reboot_completed_ms": None,
        "link_recovered_ms": None,
        "vbus_retained_during_reboot": None,
        "eagain_count_during_reboot": 0,
    }
    if upstream_peer_pause is not None:
        event["upstream_peer_pause"] = upstream_peer_pause
    return event


def test_planned_overlapping_reboots_adjacent_and_non_adjacent_caught() -> None:
    # Adjacent simultaneous planned reboots (node-02->node-03 and node-03->node-04)
    snap = _base(8)
    snap["snapshot_timestamp_ms"] = 12_000.0
    for idx in (1, 2, 3):
        snap["nodes"][idx]["mesh_service_state"] = "PAUSED"
        snap["nodes"][idx]["ring_healer_timer_state"] = "PAUSED"
    snap["reboot_events"] = [
        _planned_event("plan-01", "node-02", "node-03", paused_at_ms=10_000.0, reboot_started_ms=11_000.0),
        _planned_event("plan-02", "node-03", "node-04", paused_at_ms=10_000.0, reboot_started_ms=11_000.0),
    ]
    assert "OVERLAPPING_ADJACENT_REBOOT" in _codes(_validate(snap))
    assert "OVERLAPPING_ADJACENT_REBOOT" in _codes(
        _validate(snap, V.ValidationThresholds(allow_concurrent_reboots=True))
    )

    # All ring nodes planned at once must fail with overlap findings.
    snap_all = _base(4)
    snap_all["snapshot_timestamp_ms"] = 12_000.0
    for node in snap_all["nodes"]:
        node["mesh_service_state"] = "PAUSED"
        node["ring_healer_timer_state"] = "PAUSED"
    snap_all["reboot_events"] = [
        _planned_event(f"plan-{i + 1:02d}", f"node-{i + 1:02d}", f"node-{(i + 1) % 4 + 1:02d}") for i in range(4)
    ]
    assert "OVERLAPPING_ADJACENT_REBOOT" in _codes(_validate(snap_all))

    # Non-adjacent planned reboots fail by default and pass when concurrent reboots are allowed.
    snap_far = _base(8)
    snap_far["snapshot_timestamp_ms"] = 12_000.0
    for idx in (1, 2, 5, 6):
        snap_far["nodes"][idx]["mesh_service_state"] = "PAUSED"
        snap_far["nodes"][idx]["ring_healer_timer_state"] = "PAUSED"
    snap_far["reboot_events"] = [
        _planned_event("plan-a", "node-02", "node-03"),
        _planned_event("plan-b", "node-06", "node-07"),
    ]
    assert "OVERLAPPING_RING_REBOOT" in _codes(_validate(snap_far))
    assert _validate(snap_far, V.ValidationThresholds(allow_concurrent_reboots=True)).verdict == "PASS"


def test_planned_overlapping_completed_reboot_caught_and_sequential_passes() -> None:
    # Planned reboot on node-02 at 20_000 ms overlaps completed [12_000, 55_000] on node-02.
    snap = _base(8)
    for idx in (1, 2):
        snap["nodes"][idx]["mesh_service_state"] = "PAUSED"
        snap["nodes"][idx]["ring_healer_timer_state"] = "PAUSED"
    snap["reboot_events"].append(
        _planned_event("plan-overlap", "node-02", "node-03", paused_at_ms=19_000.0, reboot_started_ms=20_000.0)
    )
    assert "OVERLAPPING_ADJACENT_REBOOT" in _codes(_validate(snap))
    assert "OVERLAPPING_ADJACENT_REBOOT" in _codes(
        _validate(snap, V.ValidationThresholds(allow_concurrent_reboots=True))
    )

    # Planned reboot starting at/after completed link_recovered_ms (55_000 ms) is sequential and passes.
    snap_seq = _base(8)
    for idx in (3, 4):
        snap_seq["nodes"][idx]["mesh_service_state"] = "PAUSED"
        snap_seq["nodes"][idx]["ring_healer_timer_state"] = "PAUSED"
    snap_seq["reboot_events"].append(
        _planned_event("plan-seq", "node-04", "node-05", paused_at_ms=54_500.0, reboot_started_ms=55_000.0)
    )
    report_seq = _validate(snap_seq)
    assert report_seq.verdict == "PASS", report_seq.findings


def test_concurrent_reboots_sharing_upstream_peer_rejected() -> None:
    # node-02 has upstream node-01; node-08 has downstream node-01.
    snap = _base(8)
    ev1 = copy.deepcopy(snap["reboot_events"][0])
    ev1["upstream_peer_pause"] = {
        "mesh_service_paused": True,
        "ring_healer_timer_paused": True,
        "paused_at_ms": 10_000.0,
        "resumed_at_ms": 58_000.0,
    }
    ev2 = copy.deepcopy(ev1)
    ev2["event_id"] = "reboot-02"
    ev2["node"] = "node-08"
    ev2["downstream_peer"] = "node-01"
    snap["reboot_events"] = [ev1, ev2]

    strict_concurrent = V.ValidationThresholds(require_upstream_pause=True, allow_concurrent_reboots=True)
    assert "OVERLAPPING_ADJACENT_REBOOT" in _codes(_validate(snap, strict_concurrent))

    # Even with require_upstream_pause=False, explicitly supplied upstream_peer_pause shares node-01.
    assert "OVERLAPPING_ADJACENT_REBOOT" in _codes(
        _validate(snap, V.ValidationThresholds(allow_concurrent_reboots=True))
    )

    # Disjoint 3-node scopes (node-02: {1,2,3} and node-06: {5,6,7}) pass under strict_concurrent.
    snap_disjoint = _base(8)
    ev_a = copy.deepcopy(ev1)
    ev_b = copy.deepcopy(ev1)
    ev_b["event_id"] = "reboot-06"
    ev_b["node"] = "node-06"
    ev_b["downstream_peer"] = "node-07"
    snap_disjoint["reboot_events"] = [ev_a, ev_b]
    report_ok = _validate(snap_disjoint, strict_concurrent)
    assert report_ok.verdict == "PASS", report_ok.findings


def test_planned_eagain_burst_and_populated_or_non_monotonic_timestamps_rejected() -> None:
    # Exact review repro: planned event with eagain=999, resumed<paused, completed<started.
    snap = _base(8)
    snap["snapshot_timestamp_ms"] = 12_000.0
    for idx in (1, 2):
        snap["nodes"][idx]["mesh_service_state"] = "PAUSED"
        snap["nodes"][idx]["ring_healer_timer_state"] = "PAUSED"
    ev = _planned_event("plan-bad", "node-02", "node-03", paused_at_ms=10_000.0, reboot_started_ms=11_000.0)
    ev["eagain_count_during_reboot"] = 999
    ev["target_pause"]["resumed_at_ms"] = 5_000.0
    ev["reboot_completed_ms"] = 1_000.0
    snap["reboot_events"] = [ev]

    report = _validate(snap)
    codes = _codes(report)
    assert report.verdict == "FAIL"
    assert "REBOOT_EAGAIN_BURST" in codes
    assert "UNEXPECTED_PLANNED_RESUME_TS" in codes
    assert "UNEXPECTED_PLANNED_COMPLETION_TS" in codes
    assert "NON_MONOTONIC_TIMELINE" in codes

    # Even monotonic completion/recovery/resume timestamps are invalid on a planned event.
    snap2 = _base(8)
    snap2["snapshot_timestamp_ms"] = 20_000.0
    for idx in (1, 2):
        snap2["nodes"][idx]["mesh_service_state"] = "PAUSED"
        snap2["nodes"][idx]["ring_healer_timer_state"] = "PAUSED"
    ev2 = _planned_event("plan-mono", "node-02", "node-03", paused_at_ms=10_000.0, reboot_started_ms=11_000.0)
    ev2["reboot_completed_ms"] = 12_000.0
    ev2["link_recovered_ms"] = 13_000.0
    ev2["downstream_peer_pause"]["resumed_at_ms"] = 14_000.0
    snap2["reboot_events"] = [ev2]

    codes2 = _codes(_validate(snap2))
    assert "UNEXPECTED_PLANNED_COMPLETION_TS" in codes2
    assert "UNEXPECTED_PLANNED_RECOVERY_TS" in codes2
    assert "UNEXPECTED_PLANNED_RESUME_TS" in codes2
    assert "NON_MONOTONIC_TIMELINE" not in codes2

    # Non-monotonic link_recovered_ms on a planned event also emits NON_MONOTONIC_TIMELINE.
    snap3 = copy.deepcopy(snap2)
    snap3["reboot_events"][0]["link_recovered_ms"] = 10_500.0
    codes3 = _codes(_validate(snap3))
    assert "UNEXPECTED_PLANNED_RECOVERY_TS" in codes3
    assert "NON_MONOTONIC_TIMELINE" in codes3


def test_optional_upstream_peer_pause_in_planned_phase_consistent() -> None:
    # Default thresholds (require_upstream_pause=False): supplying upstream_peer_pause with node-01 PAUSED passes.
    snap = _base(4)
    snap["snapshot_timestamp_ms"] = 12_000.0
    for idx in (0, 1, 2):
        snap["nodes"][idx]["mesh_service_state"] = "PAUSED"
        snap["nodes"][idx]["ring_healer_timer_state"] = "PAUSED"
    snap["reboot_events"] = [
        _planned_event(
            "plan-opt-up",
            "node-02",
            "node-03",
            paused_at_ms=10_000.0,
            reboot_started_ms=11_000.0,
            upstream_peer_pause={
                "mesh_service_paused": True,
                "ring_healer_timer_paused": True,
                "paused_at_ms": 10_200.0,
                "resumed_at_ms": None,
            },
        )
    ]
    report_ok = _validate(snap)
    assert report_ok.verdict == "PASS", report_ok.findings

    # Contradicting upstream_peer_pause (node-01 still ACTIVE) must fail with PLANNED_NODE_NOT_PAUSED.
    snap_bad = copy.deepcopy(snap)
    snap_bad["nodes"][0]["mesh_service_state"] = "ACTIVE"
    snap_bad["nodes"][0]["ring_healer_timer_state"] = "ACTIVE"
    report_bad = _validate(snap_bad)
    assert report_bad.verdict == "FAIL"
    assert "PLANNED_NODE_NOT_PAUSED" in _codes(report_bad)
    assert any(f.subject == "node-01" and f.code == "PLANNED_NODE_NOT_PAUSED" for f in report_bad.findings)


def test_huge_json_integers_do_not_crash_overflow_error() -> None:
    # Huge float-field integer (snapshot_timestamp_ms = 10**400) -> SnapshotSchemaError & clean CLI JSON FAIL.
    snap_ts = _base(4)
    snap_ts["snapshot_timestamp_ms"] = 10**400
    with pytest.raises(V.SnapshotSchemaError):
        V.parse_snapshot_dict(snap_ts)

    r_ts = subprocess.run(
        [sys.executable, str(VALIDATOR_PATH), "--snapshot", "-", "--json"],
        input=json.dumps(snap_ts),
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_ts.returncode == 1
    assert r_ts.stderr == ""
    payload_ts = json.loads(r_ts.stdout)
    assert payload_ts["verdict"] == "FAIL"
    assert "error" in payload_ts

    # >4300-digit RFC 8259 JSON integer -> SnapshotSchemaError & clean CLI JSON FAIL.
    huge_digits_json = (
        '{"schema_version": 1, "snapshot_id": "huge", "snapshot_timestamp_ms": '
        + ("9" * 5000)
        + ', "nodes": [], "links": [], "reboot_events": []}'
    )
    with pytest.raises(V.SnapshotSchemaError):
        V.load_snapshot_text(huge_digits_json)

    # Huge eagain_count (10**400) -> clean EAGAIN_RATE_EXCEEDED report, zero OverflowError crash.
    snap_ea = _base(4)
    snap_ea["links"][0]["eagain_count"] = 10**400
    report_ea = _validate(snap_ea)
    assert report_ea.verdict == "FAIL"
    assert "EAGAIN_RATE_EXCEEDED" in _codes(report_ea)

    r_ea = subprocess.run(
        [sys.executable, str(VALIDATOR_PATH), "--snapshot", "-", "--json"],
        input=json.dumps(snap_ea),
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_ea.returncode == 1
    assert r_ea.stderr == ""
    payload_ea = json.loads(r_ea.stdout)
    assert payload_ea["verdict"] == "FAIL"
    assert any(f["code"] == "EAGAIN_RATE_EXCEEDED" for f in payload_ea["findings"])

    # Exact ratio handling when eagain_count overflows float but true ratio is finite.
    snap_exact_ok = _base(4)
    snap_exact_ok["links"][0]["eagain_count"] = 2 * 10**308
    snap_exact_ok["links"][0]["eagain_window_sec"] = 1e308
    assert _validate(snap_exact_ok).verdict == "PASS"

    snap_exact_fail = _base(4)
    snap_exact_fail["links"][0]["eagain_count"] = 6 * 10**308
    snap_exact_fail["links"][0]["eagain_window_sec"] = 1e308
    assert "EAGAIN_RATE_EXCEEDED" in _codes(_validate(snap_exact_fail))

    # Huge int threshold -> ValueError (not OverflowError).
    with pytest.raises(ValueError):
        V.ValidationThresholds(max_eagain_streak_ms=10**400)


# ---------------------------------------------------------------------------
# Regression tests for cross-event resume-during-reboot & deeply nested JSON
# ---------------------------------------------------------------------------


def _completed_event(
    event_id: str,
    node: str,
    downstream_peer: str,
    *,
    paused_at_ms: float | None,
    reboot_started_ms: float,
    reboot_completed_ms: float | None,
    link_recovered_ms: float | None,
    resumed_at_ms: float | None,
) -> dict[str, Any]:
    return {
        "event_id": event_id,
        "node": node,
        "downstream_peer": downstream_peer,
        "phase": "completed",
        "target_pause": {
            "mesh_service_paused": True,
            "ring_healer_timer_paused": True,
            "paused_at_ms": paused_at_ms,
            "resumed_at_ms": resumed_at_ms,
        },
        "downstream_peer_pause": {
            "mesh_service_paused": True,
            "ring_healer_timer_paused": True,
            "paused_at_ms": paused_at_ms,
            "resumed_at_ms": resumed_at_ms,
        },
        "reboot_started_ms": reboot_started_ms,
        "reboot_completed_ms": reboot_completed_ms,
        "link_recovered_ms": link_recovered_ms,
        "vbus_retained_during_reboot": True,
        "eagain_count_during_reboot": 0,
    }


def test_rolling_reboot_p1_target_resumed_during_upstream_events_reboot_rejected() -> None:
    # Exact P1 review repro:
    # A: node-02 -> node-03 paused 10000, reboot 12000/48000/55000, resumed 60000
    # B: node-01 -> node-02 paused 54000, reboot 56000/70000/75000, resumed 76000
    # A un-pauses node-02 (B's downstream peer) at 60000 during B's reboot.
    ev_a = _completed_event(
        "ev-a",
        "node-02",
        "node-03",
        paused_at_ms=10_000.0,
        reboot_started_ms=12_000.0,
        reboot_completed_ms=48_000.0,
        link_recovered_ms=55_000.0,
        resumed_at_ms=60_000.0,
    )
    ev_b = _completed_event(
        "ev-b",
        "node-01",
        "node-02",
        paused_at_ms=54_000.0,
        reboot_started_ms=56_000.0,
        reboot_completed_ms=70_000.0,
        link_recovered_ms=75_000.0,
        resumed_at_ms=76_000.0,
    )
    for events in ([ev_a, ev_b], [ev_b, ev_a]):
        snap = _base(8)
        snap["snapshot_timestamp_ms"] = 100_000.0
        snap["reboot_events"] = copy.deepcopy(events)

        report = _validate(snap)
        assert report.verdict == "FAIL"
        assert "PEER_RESUMED_DURING_OVERLAPPING_REBOOT" in _codes(report)
        assert any(
            f.code == "PEER_RESUMED_DURING_OVERLAPPING_REBOOT" and f.subject == "ev-a+ev-b:node-02"
            for f in report.findings
        )

        # allow_concurrent_reboots must never permit resuming a shared node during another reboot.
        report_conc = _validate(snap, V.ValidationThresholds(allow_concurrent_reboots=True))
        assert report_conc.verdict == "FAIL"
        assert "PEER_RESUMED_DURING_OVERLAPPING_REBOOT" in _codes(report_conc)


def test_rolling_reboot_p2_peer_resumed_during_downstream_events_reboot_rejected() -> None:
    # Exact P2 review repro:
    # A: node-02 -> node-03 paused 10000, reboot 12000/48000/55000, resumed 60000
    # B: node-03 -> node-04 paused 54000, reboot 56000/70000/75000, resumed 76000
    # A un-pauses node-03 (B's rebooting target) at 60000 while node-03 is rebooting.
    ev_a = _completed_event(
        "ev-a",
        "node-02",
        "node-03",
        paused_at_ms=10_000.0,
        reboot_started_ms=12_000.0,
        reboot_completed_ms=48_000.0,
        link_recovered_ms=55_000.0,
        resumed_at_ms=60_000.0,
    )
    ev_b = _completed_event(
        "ev-b",
        "node-03",
        "node-04",
        paused_at_ms=54_000.0,
        reboot_started_ms=56_000.0,
        reboot_completed_ms=70_000.0,
        link_recovered_ms=75_000.0,
        resumed_at_ms=76_000.0,
    )
    for events in ([ev_a, ev_b], [ev_b, ev_a]):
        snap = _base(8)
        snap["snapshot_timestamp_ms"] = 100_000.0
        snap["reboot_events"] = copy.deepcopy(events)

        report = _validate(snap)
        assert report.verdict == "FAIL"
        assert "PEER_RESUMED_DURING_OVERLAPPING_REBOOT" in _codes(report)
        assert any(
            f.code == "PEER_RESUMED_DURING_OVERLAPPING_REBOOT" and f.subject == "ev-a+ev-b:node-03"
            for f in report.findings
        )

        report_conc = _validate(snap, V.ValidationThresholds(allow_concurrent_reboots=True))
        assert report_conc.verdict == "FAIL"
        assert "PEER_RESUMED_DURING_OVERLAPPING_REBOOT" in _codes(report_conc)


def test_rolling_reboot_resume_overlap_edges_planned_unrecovered_and_safe_handoff() -> None:
    # 1. Resume strictly between B.paused_at_ms (54000) and B.reboot_started_ms (56000) is caught.
    snap_pre = _base(8)
    snap_pre["snapshot_timestamp_ms"] = 100_000.0
    snap_pre["reboot_events"] = [
        _completed_event(
            "ev-a",
            "node-02",
            "node-03",
            paused_at_ms=10_000.0,
            reboot_started_ms=12_000.0,
            reboot_completed_ms=48_000.0,
            link_recovered_ms=55_000.0,
            resumed_at_ms=55_000.0,
        ),
        _completed_event(
            "ev-b",
            "node-03",
            "node-04",
            paused_at_ms=54_000.0,
            reboot_started_ms=56_000.0,
            reboot_completed_ms=70_000.0,
            link_recovered_ms=75_000.0,
            resumed_at_ms=76_000.0,
        ),
    ]
    assert "PEER_RESUMED_DURING_OVERLAPPING_REBOOT" in _codes(_validate(snap_pre))

    # 2. Planned B (+inf end) sharing node-03 catches A resuming at 60000 after B paused at 54000.
    snap_plan = _base(8)
    snap_plan["snapshot_timestamp_ms"] = 100_000.0
    for idx in (2, 3):
        snap_plan["nodes"][idx]["mesh_service_state"] = "PAUSED"
        snap_plan["nodes"][idx]["ring_healer_timer_state"] = "PAUSED"
    snap_plan["reboot_events"] = [
        _completed_event(
            "ev-a",
            "node-02",
            "node-03",
            paused_at_ms=10_000.0,
            reboot_started_ms=12_000.0,
            reboot_completed_ms=48_000.0,
            link_recovered_ms=55_000.0,
            resumed_at_ms=60_000.0,
        ),
        _planned_event("plan-b", "node-03", "node-04", paused_at_ms=54_000.0, reboot_started_ms=56_000.0),
    ]
    assert "PEER_RESUMED_DURING_OVERLAPPING_REBOOT" in _codes(_validate(snap_plan))

    # 3. Unrecovered completed B (link_recovered_ms=None -> +inf end) catches A resuming at 60000.
    snap_unrec = _base(8)
    snap_unrec["snapshot_timestamp_ms"] = 100_000.0
    snap_unrec["reboot_events"] = [
        _completed_event(
            "ev-a",
            "node-02",
            "node-03",
            paused_at_ms=10_000.0,
            reboot_started_ms=12_000.0,
            reboot_completed_ms=48_000.0,
            link_recovered_ms=55_000.0,
            resumed_at_ms=60_000.0,
        ),
        _completed_event(
            "ev-b-unrec",
            "node-01",
            "node-02",
            paused_at_ms=54_000.0,
            reboot_started_ms=56_000.0,
            reboot_completed_ms=70_000.0,
            link_recovered_ms=None,
            resumed_at_ms=76_000.0,
        ),
    ]
    codes_unrec = _codes(_validate(snap_unrec))
    assert "MISSING_LINK_RECOVERED_TS" in codes_unrec
    assert "PEER_RESUMED_DURING_OVERLAPPING_REBOOT" in codes_unrec

    # 4. Missing or late B paused_at_ms still catches A resuming inside B's target reboot window [56000, 75000).
    for b_node, b_peer, b_paused, a_resumed in (
        ("node-01", "node-02", None, 56_000.0),
        ("node-01", "node-02", 62_000.0, 60_000.0),
        ("node-03", "node-04", None, 56_000.0),
        ("node-03", "node-04", 62_000.0, 60_000.0),
    ):
        snap_rw = _base(8)
        snap_rw["snapshot_timestamp_ms"] = 100_000.0
        snap_rw["reboot_events"] = [
            _completed_event(
                "ev-a",
                "node-02",
                "node-03",
                paused_at_ms=10_000.0,
                reboot_started_ms=12_000.0,
                reboot_completed_ms=48_000.0,
                link_recovered_ms=55_000.0,
                resumed_at_ms=a_resumed,
            ),
            _completed_event(
                "ev-b",
                b_node,
                b_peer,
                paused_at_ms=b_paused,
                reboot_started_ms=56_000.0,
                reboot_completed_ms=70_000.0,
                link_recovered_ms=75_000.0,
                resumed_at_ms=76_000.0,
            ),
        ]
        assert "PEER_RESUMED_DURING_OVERLAPPING_REBOOT" in _codes(_validate(snap_rw))

    # 5. Safe sequential rolling reboot (B pauses at/after A resumed) passes cleanly.
    snap_ok = _base(8)
    snap_ok["snapshot_timestamp_ms"] = 100_000.0
    snap_ok["reboot_events"] = [
        _completed_event(
            "ev-a",
            "node-02",
            "node-03",
            paused_at_ms=10_000.0,
            reboot_started_ms=12_000.0,
            reboot_completed_ms=48_000.0,
            link_recovered_ms=55_000.0,
            resumed_at_ms=60_000.0,
        ),
        _completed_event(
            "ev-b",
            "node-01",
            "node-02",
            paused_at_ms=60_000.0,
            reboot_started_ms=61_000.0,
            reboot_completed_ms=70_000.0,
            link_recovered_ms=75_000.0,
            resumed_at_ms=76_000.0,
        ),
    ]
    report_ok = _validate(snap_ok)
    assert report_ok.verdict == "PASS", report_ok.findings
    assert report_ok.findings == ()


def test_hostile_deeply_nested_json_handled_cleanly(monkeypatch: pytest.MonkeyPatch) -> None:
    deep_arrays = "[" * 100_000
    deep_objects = '{"a":' * 100_000 + "1" + "}" * 100_000

    with pytest.raises(V.SnapshotSchemaError):
        V.load_snapshot_text(deep_arrays)
    with pytest.raises(V.SnapshotSchemaError):
        V.load_snapshot_text(deep_objects)

    r_json = subprocess.run(
        [sys.executable, str(VALIDATOR_PATH), "--snapshot", "-", "--json"],
        input=deep_arrays,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_json.returncode == V.EXIT_FAIL
    assert r_json.stderr == ""
    payload = json.loads(r_json.stdout)
    assert payload["verdict"] == "FAIL"
    assert "error" in payload
    assert "Traceback" not in payload["error"]

    r_text = subprocess.run(
        [sys.executable, str(VALIDATOR_PATH), "--snapshot", "-"],
        input=deep_arrays,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_text.returncode == V.EXIT_FAIL
    assert "VERDICT: FAIL schema_error:" in r_text.stderr
    assert "Traceback" not in r_text.stderr

    # Explicitly prove RecursionError conversion regardless of platform C-stack size.
    def _boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RecursionError("synthetic nesting overflow")

    monkeypatch.setattr(V.json, "loads", _boom)
    with pytest.raises(V.SnapshotSchemaError, match="nesting depth exceeded"):
        V.load_snapshot_text("{}")
