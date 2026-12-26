# SPDX-License-Identifier: GPL-2.0-only
"""Unit, adversarial, anti-forgery, and CLI tests for tools/ospf_ring_fault_localizer.py."""

from __future__ import annotations

import ast
import copy
import dataclasses
import importlib.util
import io
import json
import os
import random
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any, cast

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
LOCALIZER_PATH = REPO_ROOT / "tools" / "ospf_ring_fault_localizer.py"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"
FIXTURE_HEALTHY = FIXTURES_DIR / "ospf_ring_8node_healthy.json"
FIXTURE_ASYMMETRIC = FIXTURES_DIR / "ospf_ring_8node_asymmetric_sl1.json"
FIXTURE_PARTITIONED = FIXTURES_DIR / "ospf_ring_8node_partitioned.json"


def _load_localizer() -> ModuleType:
    spec = importlib.util.spec_from_file_location("ospf_ring_fault_localizer", LOCALIZER_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load module spec from {LOCALIZER_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


L = _load_localizer()


def _base_dict(scenario: str = "healthy") -> dict[str, Any]:
    return cast(dict[str, Any], L.build_synthetic_8node_snapshot(scenario).to_dict())


def _codes(report: Any) -> set[str]:
    return {f.code for f in report.findings}


# ---------------------------------------------------------------------------
# Sanitized 8-node fixtures & core positive/diagnostic controls
# ---------------------------------------------------------------------------


def test_healthy_8node_fixture_passes_and_allows_reboot() -> None:
    snap = L.load_snapshot_file(FIXTURE_HEALTHY)
    report = L.localize_ring_faults(snap)

    assert report.status == "HEALTHY_FULL_RING"
    assert report.admissible_for_reboot is True
    assert report.advisory_only is True
    assert report.live_host_writes == 0
    assert report.total_nodes == 8
    assert report.healthy_nodes == 8
    assert report.missing_edges == ()
    assert report.asymmetric_edges == ()
    assert report.connected_components == 1
    assert report.findings == ()

    round_trip = L.RingHealthReport.from_json(report.to_json())
    assert round_trip == report
    decoded = json.loads(report.to_json())
    assert decoded["advisory_only"] is True
    assert decoded["live_host_writes"] == 0
    assert decoded["admissible_for_reboot"] is True
    assert L.localize_from_json(FIXTURE_HEALTHY.read_text(encoding="utf-8")) == report


def test_zero_uptime_boundary_and_two_node_minimum_ring_pass() -> None:
    edges = (L.RingEdgeSpec("link-a-b", "node-a", "sl0", "node-b", "sl1", "usbc_sl"),)
    hosts = (
        L.HostOspfSnapshot("node-a", "203.0.113.1", 1, (("203.0.113.2", "sl0", 0),), True, ("sl0",)),
        L.HostOspfSnapshot("node-b", "203.0.113.2", 1, (("203.0.113.1", "sl1", 0.0),), True, ("sl1",)),
    )
    snap = L.RingTopologySnapshot("min-2node-zero-uptime", edges, hosts)
    report = L.localize_ring_faults(snap)
    assert report.status == "HEALTHY_FULL_RING"
    assert report.admissible_for_reboot is True
    assert report.total_nodes == 2
    assert report.healthy_nodes == 2
    assert report.connected_components == 1
    assert L.RingTopologySnapshot.from_json(snap.to_json()) == snap


def test_asymmetric_sl1_8node_fixture_pinpoints_edge_interface_and_blocks_reboot() -> None:
    snap = L.load_snapshot_file(FIXTURE_ASYMMETRIC)
    # Verify fixture models 7/8 nodes at OSPF_FULL=3 and 1 node (node-b) at OSPF_FULL=2 with sl1 absent.
    counts = {h.host_id: len(h.observed_full_neighbors) for h in snap.hosts}
    assert sum(1 for c in counts.values() if c == 3) == 7
    assert counts["node-b"] == 2
    node_b = next(h for h in snap.hosts if h.host_id == "node-b")
    assert "sl1" not in node_b.active_interfaces

    report = L.localize_ring_faults(snap)
    assert report.status == "DEGRADED_SINGLE_LINK"
    assert report.admissible_for_reboot is False
    assert report.advisory_only is True
    assert report.live_host_writes == 0
    assert report.total_nodes == 8
    assert report.healthy_nodes == 6
    assert report.missing_edges == ()
    assert report.asymmetric_edges == ("ring-a-b",)
    assert report.connected_components == 1
    assert _codes(report) == {"ASYMMETRIC_ADJACENCY", "UNEXPECTED_DEGREE_DROP"}

    asym = next(f for f in report.findings if f.code == "ASYMMETRIC_ADJACENCY")
    assert asym.severity == "CRITICAL"
    assert asym.edge_id == "ring-a-b"
    assert asym.affected_hosts == ("node-a", "node-b")
    assert "node-b:sl1" in asym.detail
    assert "absent from active_interfaces" in asym.detail
    assert "node-a:sl0" in asym.detail

    drop = next(f for f in report.findings if f.code == "UNEXPECTED_DEGREE_DROP")
    assert drop.severity == "WARNING"
    assert drop.affected_hosts == ("node-b",)
    assert "OSPF_FULL=2 < expected 3" in drop.detail

    assert L.RingHealthReport.from_json(report.to_json()) == report


def test_partitioned_8node_fixture_detects_two_components_and_blocks_reboot() -> None:
    snap = L.load_snapshot_file(FIXTURE_PARTITIONED)
    report = L.localize_ring_faults(snap)

    assert report.status == "PARTITIONED"
    assert report.admissible_for_reboot is False
    assert report.connected_components == 2
    assert report.missing_edges == ("ring-b-c", "ring-f-g")
    assert report.asymmetric_edges == ()
    assert report.total_nodes == 8
    assert report.healthy_nodes == 4

    part = next(f for f in report.findings if f.code == "RING_PARTITIONED")
    assert part.severity == "CRITICAL"
    assert part.edge_id is None
    assert len(part.affected_hosts) == 8
    assert "2 connected components" in part.detail
    assert L.RingHealthReport.from_json(report.to_json()) == report


# ---------------------------------------------------------------------------
# Graph / OSPF diagnostic scenarios
# ---------------------------------------------------------------------------


def test_symmetric_single_link_loss_pure_ring_stays_connected_as_chain() -> None:
    # Pure 8-node ring (no chords), 1 edge down -> chain of 8 nodes = 1 connected component!
    data = _base_dict("partitioned")
    # Restore ring-f-g so only ring-b-c is missing.
    for host in data["hosts"]:
        if host["host_id"] == "node-f":
            host["observed_full_neighbors"].append(["198.51.100.7", "sl0", 1200.0])
            host["active_interfaces"].append("sl0")
        elif host["host_id"] == "node-g":
            host["observed_full_neighbors"].append(["198.51.100.6", "sl1", 1200.0])

    report = L.localize_ring_faults(L.RingTopologySnapshot.from_dict(data))
    assert report.status == "DEGRADED_SINGLE_LINK"
    assert report.connected_components == 1
    assert report.missing_edges == ("ring-b-c",)
    assert report.asymmetric_edges == ()
    assert report.admissible_for_reboot is False
    assert "MISSING_RING_EDGE" in _codes(report)
    assert "RING_PARTITIONED" not in _codes(report)
    missing = next(f for f in report.findings if f.code == "MISSING_RING_EDGE")
    assert missing.severity == "WARNING"
    assert missing.edge_id == "ring-b-c"
    assert missing.affected_hosts == ("node-b", "node-c")
    assert "node-b:sl0 absent" in missing.detail


def test_multi_link_loss_connected_via_chords_is_degraded_multi_link_not_partitioned() -> None:
    # 8-node ring + 4 chords: break 2 ring edges (ring-a-b and ring-e-f).
    # Chords keep all 8 nodes in 1 connected component -> DEGRADED_MULTI_LINK.
    data = _base_dict("healthy")
    removals = {
        ("node-a", "198.51.100.2", "sl0"),
        ("node-b", "198.51.100.1", "sl1"),
        ("node-e", "198.51.100.6", "sl0"),
        ("node-f", "198.51.100.5", "sl1"),
    }
    for host in data["hosts"]:
        hid = host["host_id"]
        host["observed_full_neighbors"] = [
            obs for obs in host["observed_full_neighbors"] if (hid, obs[0], obs[1]) not in removals
        ]

    report = L.localize_ring_faults(L.RingTopologySnapshot.from_dict(data))
    assert report.status == "DEGRADED_MULTI_LINK"
    assert report.connected_components == 1
    assert report.missing_edges == ("ring-a-b", "ring-e-f")
    assert report.asymmetric_edges == ()
    assert report.healthy_nodes == 4
    assert report.admissible_for_reboot is False
    assert "RING_PARTITIONED" not in _codes(report)
    assert L.RingHealthReport.from_json(report.to_json()) == report


def test_three_way_ring_partition_reports_three_connected_components() -> None:
    data = _base_dict("partitioned")
    # Also break ring-d-e (already missing ring-b-c and ring-f-g -> 3 components!)
    for host in data["hosts"]:
        if host["host_id"] == "node-d":
            host["observed_full_neighbors"] = [
                obs for obs in host["observed_full_neighbors"] if obs[0] != "198.51.100.5"
            ]
        elif host["host_id"] == "node-e":
            host["observed_full_neighbors"] = [
                obs for obs in host["observed_full_neighbors"] if obs[0] != "198.51.100.4"
            ]

    report = L.localize_ring_faults(L.RingTopologySnapshot.from_dict(data))
    assert report.status == "PARTITIONED"
    assert report.connected_components == 3
    assert report.missing_edges == ("ring-b-c", "ring-d-e", "ring-f-g")
    assert report.admissible_for_reboot is False


def test_asymmetric_adjacency_both_directions_and_undeclared_asymmetry() -> None:
    # Direction 1: host_b sees host_a, host_a does NOT see host_b.
    data1 = _base_dict("healthy")
    for host in data1["hosts"]:
        if host["host_id"] == "node-a":
            host["observed_full_neighbors"] = [
                obs for obs in host["observed_full_neighbors"] if obs[0] != "198.51.100.2"
            ]
    rep1 = L.localize_ring_faults(L.RingTopologySnapshot.from_dict(data1))
    assert rep1.status == "DEGRADED_SINGLE_LINK"
    assert rep1.asymmetric_edges == ("ring-a-b",)
    assert rep1.admissible_for_reboot is False
    f1 = next(f for f in rep1.findings if f.code == "ASYMMETRIC_ADJACENCY")
    assert "node-b:sl1 sees node-a Full" in f1.detail
    assert "node-a:sl0 does not see node-b Full" in f1.detail

    # Undeclared one-way adjacency: node-a sees node-c on eth9, node-c does not see node-a on eth9.
    data2 = _base_dict("healthy")
    for host in data2["hosts"]:
        if host["host_id"] == "node-a":
            host["observed_full_neighbors"].append(["198.51.100.3", "eth9", 45.0])
            host["active_interfaces"].append("eth9")
    rep2 = L.localize_ring_faults(L.RingTopologySnapshot.from_dict(data2))
    assert rep2.status == "DEGRADED_SINGLE_LINK"
    assert rep2.asymmetric_edges == ()
    assert rep2.admissible_for_reboot is False
    undeclared_asym = next(f for f in rep2.findings if f.code == "ASYMMETRIC_ADJACENCY")
    assert undeclared_asym.edge_id is None
    assert undeclared_asym.severity == "CRITICAL"
    assert undeclared_asym.affected_hosts == ("node-a", "node-c")
    assert "DEGREE_SURPLUS" in _codes(rep2)
    assert L.RingHealthReport.from_json(rep2.to_json()) == rep2


def test_disjoint_subrings_all_links_up_detected_as_partitioned() -> None:
    # Two disjoint 2-node sub-rings (node-a<->node-b) and (node-c<->node-d), all links up.
    edges = (
        L.RingEdgeSpec("e-ab", "node-a", "sl0", "node-b", "sl1", "usbc_sl"),
        L.RingEdgeSpec("e-cd", "node-c", "sl0", "node-d", "sl1", "usbc_dbc"),
    )
    hosts = (
        L.HostOspfSnapshot("node-a", "203.0.113.1", 1, (("203.0.113.2", "sl0", 60.0),), True, ("sl0",)),
        L.HostOspfSnapshot("node-b", "203.0.113.2", 1, (("203.0.113.1", "sl1", 60.0),), True, ("sl1",)),
        L.HostOspfSnapshot("node-c", "203.0.113.3", 1, (("203.0.113.4", "sl0", 60.0),), True, ("sl0",)),
        L.HostOspfSnapshot("node-d", "203.0.113.4", 1, (("203.0.113.3", "sl1", 60.0),), True, ("sl1",)),
    )
    snap = L.RingTopologySnapshot("disjoint-2x2", edges, hosts)
    report = L.localize_ring_faults(snap)
    assert report.status == "PARTITIONED"
    assert report.connected_components == 2
    assert report.missing_edges == ()
    assert report.asymmetric_edges == ()
    assert report.admissible_for_reboot is False
    assert _codes(report) == {"RING_PARTITIONED"}
    assert L.RingHealthReport.from_json(report.to_json()) == report


def test_mesh_service_inactive_blocks_reboot_even_with_full_adjacencies() -> None:
    data1 = _base_dict("healthy")
    data1["hosts"][3]["mesh_service_active"] = False
    rep1 = L.localize_ring_faults(L.RingTopologySnapshot.from_dict(data1))
    assert rep1.status == "DEGRADED_SINGLE_LINK"
    assert rep1.healthy_nodes == 7
    assert rep1.connected_components == 1
    assert rep1.admissible_for_reboot is False
    mesh_finding = next(f for f in rep1.findings if f.code == "MESH_SERVICE_INACTIVE")
    assert mesh_finding.severity == "CRITICAL"
    assert mesh_finding.affected_hosts == ("node-d",)
    assert mesh_finding.edge_id is None
    assert L.RingHealthReport.from_json(rep1.to_json()) == rep1

    # Two inactive mesh services -> DEGRADED_MULTI_LINK.
    data2 = _base_dict("healthy")
    data2["hosts"][0]["mesh_service_active"] = False
    data2["hosts"][4]["mesh_service_active"] = False
    rep2 = L.localize_ring_faults(L.RingTopologySnapshot.from_dict(data2))
    assert rep2.status == "DEGRADED_MULTI_LINK"
    assert rep2.healthy_nodes == 6
    assert rep2.admissible_for_reboot is False
    assert L.RingHealthReport.from_json(rep2.to_json()) == rep2


def test_degree_surplus_is_info_and_keeps_healthy_ring_reboot_admissible() -> None:
    # Lower expected_full_neighbors on node-a from 3 -> 2 while all 3 declared edges are healthy.
    data = _base_dict("healthy")
    data["hosts"][0]["expected_full_neighbors"] = 2
    report = L.localize_ring_faults(L.RingTopologySnapshot.from_dict(data))
    assert report.status == "HEALTHY_FULL_RING"
    assert report.admissible_for_reboot is True
    assert report.healthy_nodes == 8
    assert len(report.findings) == 1
    assert report.findings[0].code == "DEGREE_SURPLUS"
    assert report.findings[0].severity == "INFO"
    assert report.findings[0].affected_hosts == ("node-a",)
    assert L.RingHealthReport.from_json(report.to_json()) == report


def test_unexpected_degree_drop_alone_and_shared_backbone_and_directed_edges() -> None:
    # All declared links up, but node-a expects 4 neighbors -> UNEXPECTED_DEGREE_DROP blocks reboot.
    data = _base_dict("healthy")
    data["hosts"][0]["expected_full_neighbors"] = 4
    rep_drop = L.localize_ring_faults(L.RingTopologySnapshot.from_dict(data))
    assert rep_drop.status == "DEGRADED_SINGLE_LINK"
    assert rep_drop.admissible_for_reboot is False
    assert rep_drop.healthy_nodes == 7
    assert _codes(rep_drop) == {"UNEXPECTED_DEGREE_DROP"}

    # Shared usb_eth_backbone interface (eth0) on 3 nodes + directed USB-C edge works cleanly.
    edges = (
        L.RingEdgeSpec("dir-ab", "node-a", "sl0", "node-b", "sl1", "usbc_dbc", directed=True),
        L.RingEdgeSpec("bb-bc", "node-b", "eth0", "node-c", "eth0", "usb_eth_backbone", directed=False),
        L.RingEdgeSpec("bb-ca", "node-c", "eth0", "node-a", "eth0", "usb_eth_backbone", directed=False),
    )
    hosts = (
        L.HostOspfSnapshot(
            "node-a",
            "203.0.113.10",
            2,
            (("203.0.113.11", "sl0", 120.0), ("203.0.113.12", "eth0", 120.0)),
            True,
            ("sl0", "eth0"),
        ),
        L.HostOspfSnapshot(
            "node-b",
            "203.0.113.11",
            2,
            (("203.0.113.10", "sl1", 120.0), ("203.0.113.12", "eth0", 120.0)),
            True,
            ("sl1", "eth0"),
        ),
        L.HostOspfSnapshot(
            "node-c",
            "203.0.113.12",
            2,
            (("203.0.113.11", "eth0", 120.0), ("203.0.113.10", "eth0", 120.0)),
            True,
            ("eth0",),
        ),
    )
    rep_bb = L.localize_ring_faults(L.RingTopologySnapshot("shared-bb", edges, hosts))
    assert rep_bb.status == "HEALTHY_FULL_RING"
    assert rep_bb.admissible_for_reboot is True
    assert rep_bb.connected_components == 1


def test_deterministic_report_regardless_of_input_ordering() -> None:
    base = _base_dict("asymmetric")
    expected = L.localize_ring_faults(L.RingTopologySnapshot.from_dict(base))

    rng = random.Random(42)
    shuffled = copy.deepcopy(base)
    rng.shuffle(shuffled["edges"])
    rng.shuffle(shuffled["hosts"])
    for host in shuffled["hosts"]:
        rng.shuffle(host["observed_full_neighbors"])
        rng.shuffle(host["active_interfaces"])

    actual = L.localize_ring_faults(L.RingTopologySnapshot.from_dict(shuffled))
    assert actual == expected
    assert actual.to_json() == expected.to_json()


# ---------------------------------------------------------------------------
# Strict __post_init__ validation & adversarial input rejection
# ---------------------------------------------------------------------------


def test_edge_spec_validation_rejects_self_loops_bad_kinds_and_bool_directed() -> None:
    with pytest.raises(ValueError, match="Self-loop"):
        L.RingEdgeSpec("e1", "node-a", "sl0", "node-a", "sl1", "usbc_sl")
    with pytest.raises(ValueError, match="link_kind"):
        L.RingEdgeSpec("e1", "node-a", "sl0", "node-b", "sl1", cast(Any, "thunderbolt"))
    with pytest.raises(ValueError, match="directed"):
        L.RingEdgeSpec("e1", "node-a", "sl0", "node-b", "sl1", "usbc_sl", directed=cast(Any, 1))
    with pytest.raises(ValueError):
        L.RingEdgeSpec("", "node-a", "sl0", "node-b", "sl1", "usbc_sl")
    with pytest.raises(ValueError):
        L.RingEdgeSpec("e1", "node-a\x1b[31m", "sl0", "node-b", "sl1", "usbc_sl")
    with pytest.raises(ValueError):
        L.RingEdgeSpec("e1", "node-a", "../sl0", "node-b", "sl1", "usbc_sl")


@pytest.mark.parametrize(
    "bad_uptime",
    [float("nan"), float("inf"), float("-inf"), -0.001, -10, True, False, "12.0", None, 10**400],
)
def test_host_snapshot_rejects_invalid_uptimes_including_nan_inf_bool_and_10_400(bad_uptime: Any) -> None:
    with pytest.raises(ValueError):
        L.HostOspfSnapshot(
            host_id="node-a",
            router_id="198.51.100.1",
            expected_full_neighbors=1,
            observed_full_neighbors=(("198.51.100.2", "sl0", bad_uptime),),
            mesh_service_active=True,
            active_interfaces=("sl0",),
        )


def test_host_snapshot_rejects_bool_as_int_negatives_self_neighbor_duplicates_and_mutables() -> None:
    for bad_expected in (0, -1, True, False, 10**400, 1.5, "2"):
        with pytest.raises(ValueError):
            L.HostOspfSnapshot("node-a", "198.51.100.1", cast(Any, bad_expected), (), True, ("sl0",))

    for bad_rid in ("0.0.0.0", "198.51.100.999", "not-an-ip", "198.51.100.1/30", f"{198}.{51}.{100}.0{1}", 123):
        with pytest.raises(ValueError):
            L.HostOspfSnapshot("node-a", cast(Any, bad_rid), 1, (), True, ("sl0",))

    # Self-router_id neighbor
    with pytest.raises(ValueError, match="own router_id"):
        L.HostOspfSnapshot("node-a", "198.51.100.1", 1, (("198.51.100.1", "sl0", 10.0),), True, ("sl0",))

    # Duplicate (neighbor_router_id, local_iface)
    with pytest.raises(ValueError, match="Duplicate observed"):
        L.HostOspfSnapshot(
            "node-a",
            "198.51.100.1",
            2,
            (("198.51.100.2", "sl0", 10.0), ("198.51.100.2", "sl0", 20.0)),
            True,
            ("sl0",),
        )

    # Duplicate active interface
    with pytest.raises(ValueError, match="Duplicate active interface"):
        L.HostOspfSnapshot("node-a", "198.51.100.1", 1, (), True, ("sl0", "sl0"))

    # Int-as-bool mesh_service_active
    with pytest.raises(ValueError):
        L.HostOspfSnapshot("node-a", "198.51.100.1", 1, (), cast(Any, 1), ("sl0",))

    # Mutable lists instead of tuples
    with pytest.raises(ValueError):
        L.HostOspfSnapshot("node-a", "198.51.100.1", 1, cast(Any, []), True, ("sl0",))
    with pytest.raises(ValueError):
        L.HostOspfSnapshot("node-a", "198.51.100.1", 1, (), True, cast(Any, ["sl0"]))


def test_topology_snapshot_rejects_duplicates_and_unknown_refs() -> None:
    snap = L.build_synthetic_8node_snapshot("healthy")

    # Duplicate host_id
    with pytest.raises(ValueError, match="Duplicate host_id"):
        L.RingTopologySnapshot("dup-host", snap.edges, (*snap.hosts, snap.hosts[0]))

    # Duplicate router_id on different host_id
    dup_rid_host = dataclasses.replace(snap.hosts[0], host_id="node-z")
    with pytest.raises(ValueError, match="Duplicate router_id"):
        L.RingTopologySnapshot("dup-rid", snap.edges, (*snap.hosts, dup_rid_host))

    # Duplicate edge_id
    with pytest.raises(ValueError, match="Duplicate edge_id"):
        L.RingTopologySnapshot("dup-edge-id", (*snap.edges, snap.edges[0]), snap.hosts)

    # Duplicate physical link (reversed endpoints with new edge_id)
    rev_edge = L.RingEdgeSpec("ring-b-a-dup", "node-b", "sl1", "node-a", "sl0", "usbc_sl")
    with pytest.raises(ValueError, match="Duplicate physical link"):
        L.RingTopologySnapshot("dup-phys", (*snap.edges, rev_edge), snap.hosts)

    # Duplicate point-to-point USB-C interface binding
    p2p_reuse = L.RingEdgeSpec("ring-a-c-reuse", "node-a", "sl0", "node-c", "sl9", "usbc_sl")
    with pytest.raises(ValueError, match="Duplicate point-to-point"):
        L.RingTopologySnapshot("dup-p2p", (*snap.edges, p2p_reuse), snap.hosts)

    # Unknown host ref in edge
    ghost_edge = L.RingEdgeSpec("ring-ghost", "node-a", "sl9", "node-ghost", "sl0", "usbc_sl")
    with pytest.raises(ValueError, match="unknown host_b"):
        L.RingTopologySnapshot("ghost-edge", (*snap.edges, ghost_edge), snap.hosts)

    # Unknown neighbor router_id in HostOspfSnapshot
    bad_host = dataclasses.replace(
        snap.hosts[0],
        observed_full_neighbors=(*snap.hosts[0].observed_full_neighbors, ("203.0.113.250", "eth9", 10.0)),
    )
    with pytest.raises(ValueError, match="unknown neighbor router_id"):
        L.RingTopologySnapshot("ghost-rid", snap.edges, (bad_host, *snap.hosts[1:]))

    # Too few hosts / empty edges
    with pytest.raises(ValueError, match="at least 2 hosts"):
        L.RingTopologySnapshot("one-host", snap.edges, (snap.hosts[0],))
    with pytest.raises(ValueError, match="at least 1 physical edge"):
        L.RingTopologySnapshot("no-edges", (), snap.hosts)


# ---------------------------------------------------------------------------
# dataclasses.replace() anti-forgery & Python 3.12+3.13+3.14 safety
# ---------------------------------------------------------------------------


def test_dataclasses_replace_anti_forgery_on_report_and_models() -> None:
    healthy = L.localize_ring_faults(L.build_synthetic_8node_snapshot("healthy"))
    asym = L.localize_ring_faults(L.build_synthetic_8node_snapshot("asymmetric"))
    single = L.localize_ring_faults(L.build_synthetic_8node_snapshot("single_link_loss"))
    part = L.localize_ring_faults(L.build_synthetic_8node_snapshot("partitioned"))

    # Build multi-link connected report for downgrade forgery check.
    multi_data = _base_dict("healthy")
    for host in multi_data["hosts"]:
        if host["host_id"] in ("node-a", "node-b", "node-e", "node-f"):
            host["observed_full_neighbors"] = [
                obs
                for obs in host["observed_full_neighbors"]
                if (host["host_id"], obs[0], obs[1])
                not in {
                    ("node-a", "198.51.100.2", "sl0"),
                    ("node-b", "198.51.100.1", "sl1"),
                    ("node-e", "198.51.100.6", "sl0"),
                    ("node-f", "198.51.100.5", "sl1"),
                }
            ]
    multi = L.localize_ring_faults(L.RingTopologySnapshot.from_dict(multi_data))
    assert multi.status == "DEGRADED_MULTI_LINK"

    # Python 3.12 raises ValueError and Python 3.13+ raises TypeError for init=False fields.
    with pytest.raises((TypeError, ValueError)):
        dataclasses.replace(healthy, advisory_only=False)
    with pytest.raises((TypeError, ValueError)):
        dataclasses.replace(healthy, live_host_writes=1)
    with pytest.raises((TypeError, ValueError)):
        dataclasses.replace(asym, advisory_only=False)
    with pytest.raises((TypeError, ValueError)):
        dataclasses.replace(part, live_host_writes=True)

    # Direct frozen attribute mutation must fail.
    with pytest.raises(dataclasses.FrozenInstanceError):
        healthy.admissible_for_reboot = False

    # Forging admissible_for_reboot=True on any degraded or partitioned report must fail.
    for degraded in (asym, single, multi, part):
        with pytest.raises(ValueError, match="Golden Rule"):
            dataclasses.replace(degraded, admissible_for_reboot=True)

    # Forging status=HEALTHY_FULL_RING while faults/missing/asymmetric/components remain must fail.
    with pytest.raises(ValueError):
        dataclasses.replace(single, status="HEALTHY_FULL_RING", admissible_for_reboot=True)
    with pytest.raises(ValueError):
        dataclasses.replace(asym, status="HEALTHY_FULL_RING", admissible_for_reboot=True, asymmetric_edges=())
    with pytest.raises(ValueError):
        dataclasses.replace(single, findings=())
    with pytest.raises(ValueError):
        dataclasses.replace(asym, findings=())

    # Forging severity downgrade or inflated healthy_nodes on partitioned/multi-link must fail.
    with pytest.raises(ValueError):
        dataclasses.replace(multi, status="DEGRADED_SINGLE_LINK")
    with pytest.raises(ValueError):
        dataclasses.replace(part, status="DEGRADED_MULTI_LINK")
    with pytest.raises(ValueError):
        dataclasses.replace(part, connected_components=1)
    with pytest.raises(ValueError):
        dataclasses.replace(part, healthy_nodes=6)
    with pytest.raises(ValueError):
        dataclasses.replace(single, healthy_nodes=7)

    # Forging counts, bool-as-int, oversized ints, or inconsistent healthy report must fail.
    with pytest.raises(ValueError):
        dataclasses.replace(healthy, connected_components=2)
    with pytest.raises(ValueError):
        dataclasses.replace(healthy, healthy_nodes=7)
    with pytest.raises(ValueError):
        dataclasses.replace(healthy, healthy_nodes=9)
    with pytest.raises(ValueError):
        dataclasses.replace(healthy, total_nodes=True)
    with pytest.raises(ValueError):
        dataclasses.replace(healthy, total_nodes=10**400)
    with pytest.raises(ValueError):
        dataclasses.replace(healthy, healthy_nodes=-1)
    with pytest.raises(ValueError):
        dataclasses.replace(healthy, status="DEGRADED_SINGLE_LINK", admissible_for_reboot=False)

    # Forgery on RingEdgeSpec, HostOspfSnapshot, and RingFaultFinding via replace()
    snap = L.build_synthetic_8node_snapshot("healthy")
    with pytest.raises(ValueError):
        dataclasses.replace(snap.edges[0], host_a=snap.edges[0].host_b)
    with pytest.raises(ValueError):
        dataclasses.replace(snap.edges[0], link_kind="invalid")
    with pytest.raises(ValueError):
        dataclasses.replace(snap.hosts[0], expected_full_neighbors=0)
    with pytest.raises(ValueError):
        dataclasses.replace(snap.hosts[0], expected_full_neighbors=True)
    with pytest.raises(ValueError):
        dataclasses.replace(snap.hosts[0], expected_full_neighbors=10**400)
    with pytest.raises(ValueError):
        dataclasses.replace(snap.hosts[0], observed_full_neighbors=(("198.51.100.2", "sl0", 10**400),))

    missing_finding = next(f for f in single.findings if f.code == "MISSING_RING_EDGE")
    with pytest.raises(ValueError):
        dataclasses.replace(missing_finding, severity="INFO")
    with pytest.raises(ValueError):
        dataclasses.replace(missing_finding, edge_id=None)
    with pytest.raises(ValueError):
        dataclasses.replace(missing_finding, non_disruptive_action="   ")

    part_finding = next(f for f in part.findings if f.code == "RING_PARTITIONED")
    with pytest.raises(ValueError):
        dataclasses.replace(part_finding, severity="WARNING")


# ---------------------------------------------------------------------------
# Strict RFC 8259 JSON parser: deep nesting, 10**400, NaN/Inf, duplicate keys
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_json",
    [
        '{"schema_version": 1, "snapshot_id": "a", "snapshot_id": "b", "edges": [], "hosts": []}',
        '{"schema_version": 1, "snapshot_id": "a", "edges": [], "hosts": [], "extra": 1}',
        '{"schema_version": true, "snapshot_id": "a", "edges": [], "hosts": []}',
        '{"schema_version": 2, "snapshot_id": "a", "edges": [], "hosts": []}',
        "[]",
        "{broken",
        '{"schema_version": 1, "snapshot_id": "a", "edges": [], "hosts": [{"host_id": "node-a", "router_id": "198.51.100.1", "expected_full_neighbors": 1, "observed_full_neighbors": [["198.51.100.2", "sl0", NaN]], "mesh_service_active": true, "active_interfaces": []}]}',
        '{"schema_version": 1, "snapshot_id": "a", "edges": [], "hosts": [{"host_id": "node-a", "router_id": "198.51.100.1", "expected_full_neighbors": 1, "observed_full_neighbors": [["198.51.100.2", "sl0", Infinity]], "mesh_service_active": true, "active_interfaces": []}]}',
        '{"schema_version": 1, "snapshot_id": "a", "edges": [], "hosts": [{"host_id": "node-a", "router_id": "198.51.100.1", "expected_full_neighbors": 1, "observed_full_neighbors": [["198.51.100.2", "sl0", -Infinity]], "mesh_service_active": true, "active_interfaces": []}]}',
    ],
)
def test_strict_rfc8259_json_rejects_malformed_constants_and_duplicates(bad_json: str) -> None:
    with pytest.raises(ValueError):
        L.RingTopologySnapshot.from_json(bad_json)
    with pytest.raises(L.SnapshotSchemaError):
        L.RingTopologySnapshot.from_json(bad_json)


def test_oversized_ints_10_400_and_5000_digits_raise_value_error_not_overflow() -> None:
    # 10**400 in uptime_s (float field) -> ValueError, NOT OverflowError
    data = _base_dict("healthy")
    data["hosts"][0]["observed_full_neighbors"][0][2] = 10**400
    raw = json.dumps(data)
    with pytest.raises(ValueError):
        L.RingTopologySnapshot.from_json(raw)

    # 10**400 in expected_full_neighbors (int field) -> ValueError
    data2 = _base_dict("healthy")
    data2["hosts"][0]["expected_full_neighbors"] = 10**400
    with pytest.raises(ValueError):
        L.RingTopologySnapshot.from_json(json.dumps(data2))

    # 1e400 (overflows to Inf in json.loads) -> ValueError
    inf_json = _base_dict("healthy")
    raw_inf = json.dumps(inf_json).replace("3600.0", "1e400", 1)
    with pytest.raises(ValueError):
        L.RingTopologySnapshot.from_json(raw_inf)

    # >4300-digit integer -> ValueError (SnapshotSchemaError)
    huge_digits = '{"schema_version": ' + ("9" * 5000) + ', "snapshot_id": "a", "edges": [], "hosts": []}'
    with pytest.raises(ValueError):
        L.RingTopologySnapshot.from_json(huge_digits)

    # Report from_json with 10**400 total_nodes -> ValueError
    rep_dict = L.localize_ring_faults(L.build_synthetic_8node_snapshot("healthy")).to_dict()
    rep_dict["total_nodes"] = 10**400
    with pytest.raises(ValueError):
        L.RingHealthReport.from_json(json.dumps(rep_dict))


def test_deeply_nested_json_raises_value_error_not_recursion_error(monkeypatch: pytest.MonkeyPatch) -> None:
    deep_arrays = "[" * 100_000
    deep_objects = '{"a":' * 100_000 + "1" + "}" * 100_000

    with pytest.raises(ValueError):
        L.RingTopologySnapshot.from_json(deep_arrays)
    with pytest.raises(ValueError):
        L.RingTopologySnapshot.from_json(deep_objects)
    with pytest.raises(ValueError):
        L.RingHealthReport.from_json(deep_arrays)
    with pytest.raises(ValueError):
        L.RingHealthReport.from_json(deep_objects)

    # Brackets inside JSON string values must NOT trigger false-positive depth errors.
    rep = L.localize_ring_faults(L.build_synthetic_8node_snapshot("single_link_loss"))
    rep_d = rep.to_dict()
    rep_d["findings"][0]["detail"] = "[" * 100 + "]" * 100
    parsed = L.RingHealthReport.from_json(json.dumps(rep_d))
    assert parsed.status == "DEGRADED_SINGLE_LINK"

    # Prove RecursionError inside json.loads itself is converted to SnapshotSchemaError (ValueError).
    def _boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RecursionError("synthetic stack overflow")

    monkeypatch.setattr(L.json, "loads", _boom)
    with pytest.raises(ValueError, match="nesting depth exceeded"):
        L.RingTopologySnapshot.from_json("{}")
    with pytest.raises(ValueError, match="nesting depth exceeded"):
        L.RingHealthReport.from_json("{}")


def test_report_from_json_rejects_forged_advisory_writes_and_reboot_flags(tmp_path: Path) -> None:
    healthy_dict = L.localize_ring_faults(L.build_synthetic_8node_snapshot("healthy")).to_dict()
    asym_dict = L.localize_ring_faults(L.build_synthetic_8node_snapshot("asymmetric")).to_dict()

    for bad_key, bad_val in (
        ("advisory_only", False),
        ("advisory_only", 1),
        ("live_host_writes", 1),
        ("live_host_writes", True),
        ("schema_version", 2),
        ("schema_version", True),
    ):
        mut = copy.deepcopy(healthy_dict)
        mut[bad_key] = bad_val
        with pytest.raises(L.SnapshotSchemaError):
            L.RingHealthReport.from_json(json.dumps(mut))

    # Forged admissible_for_reboot=True on asymmetric report JSON must fail.
    forged_asym = copy.deepcopy(asym_dict)
    forged_asym["admissible_for_reboot"] = True
    with pytest.raises(L.SnapshotSchemaError):
        L.RingHealthReport.from_json(json.dumps(forged_asym))

    # Float-as-int in JSON (expected_full_neighbors=3.0) must fail closed.
    data_float_int = _base_dict("healthy")
    data_float_int["hosts"][0]["expected_full_neighbors"] = 3.0
    with pytest.raises(L.SnapshotSchemaError):
        L.RingTopologySnapshot.from_json(json.dumps(data_float_int))

    # Non-UTF-8 and missing files fail closed.
    bad_file = tmp_path / "bad.json"
    bad_file.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(L.SnapshotSchemaError):
        L.load_snapshot_file(bad_file)
    with pytest.raises(L.SnapshotSchemaError):
        L.load_snapshot_file(tmp_path / "does-not-exist.json")


# ---------------------------------------------------------------------------
# AST hygiene & zero-hardware/zero-network safety checks
# ---------------------------------------------------------------------------


def test_ast_zero_bare_asserts_and_no_hardware_or_network_imports() -> None:
    source = LOCALIZER_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(LOCALIZER_PATH))

    assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_nodes == [], f"Found bare assert statement(s) at lines {[n.lineno for n in assert_nodes]}"

    forbidden_modules = {"subprocess", "socket", "http", "urllib", "ctypes", "fcntl", "ssl", "ftplib", "smtplib"}
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imported.add(node.module.split(".")[0])
    assert imported.isdisjoint(forbidden_modules), f"Forbidden runtime imports found: {imported & forbidden_modules}"


# ---------------------------------------------------------------------------
# CLI tests under both normal python3 and python3 -B -O
# ---------------------------------------------------------------------------


def test_cli_selftest_fixtures_stdin_emit_and_adversarial_inputs() -> None:
    # Self-test passes identically under normal python3 and python3 -B -O.
    for cmd in (
        [sys.executable, "-B", str(LOCALIZER_PATH), "--self-test"],
        [sys.executable, "-B", "-O", str(LOCALIZER_PATH), "--self-test"],
    ):
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        assert res.returncode == 0, res.stdout + res.stderr
        assert "SELF_TEST_PASS" in res.stdout

    # Healthy fixture CLI -> exit 0, admissible_for_reboot=true
    r_ok = subprocess.run(
        [sys.executable, "-B", str(LOCALIZER_PATH), "--snapshot", str(FIXTURE_HEALTHY), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_ok.returncode == 0, r_ok.stdout + r_ok.stderr
    payload_ok = json.loads(r_ok.stdout)
    assert payload_ok["status"] == "HEALTHY_FULL_RING"
    assert payload_ok["admissible_for_reboot"] is True
    assert payload_ok["advisory_only"] is True
    assert payload_ok["live_host_writes"] == 0

    # Asymmetric fixture CLI (text & JSON) -> exit 1, admissible_for_reboot=false
    r_asym_txt = subprocess.run(
        [sys.executable, "-B", str(LOCALIZER_PATH), "--snapshot", str(FIXTURE_ASYMMETRIC)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_asym_txt.returncode == 1
    assert "STATUS: DEGRADED_SINGLE_LINK" in r_asym_txt.stdout
    assert "admissible_for_reboot=False" in r_asym_txt.stdout
    assert "ring-a-b" in r_asym_txt.stdout

    # Partitioned fixture CLI (--json) -> exit 1, PARTITIONED, 2 components
    r_part = subprocess.run(
        [sys.executable, "-B", str(LOCALIZER_PATH), "--snapshot", str(FIXTURE_PARTITIONED), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_part.returncode == 1
    payload_part = json.loads(r_part.stdout)
    assert payload_part["status"] == "PARTITIONED"
    assert payload_part["connected_components"] == 2
    assert payload_part["admissible_for_reboot"] is False

    # --emit-example piped to --snapshot - --json
    emitted = subprocess.run(
        [sys.executable, "-B", str(LOCALIZER_PATH), "--emit-example", "--example-scenario", "healthy"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert emitted.returncode == 0, emitted.stderr
    piped = subprocess.run(
        [sys.executable, "-B", "-O", str(LOCALIZER_PATH), "--snapshot", "-", "--json"],
        input=emitted.stdout,
        capture_output=True,
        text=True,
        check=False,
    )
    assert piped.returncode == 0, piped.stdout + piped.stderr
    assert json.loads(piped.stdout)["status"] == "HEALTHY_FULL_RING"

    # Deeply nested JSON & 10**400 via CLI stdin -> clean exit 1, no traceback
    for hostile in ("[" * 100_000, json.dumps(_base_dict("healthy")).replace("3600.0", str(10**400), 1)):
        r_bad = subprocess.run(
            [sys.executable, "-B", str(LOCALIZER_PATH), "--snapshot", "-", "--json"],
            input=hostile,
            capture_output=True,
            text=True,
            check=False,
        )
        assert r_bad.returncode == 1
        assert r_bad.stderr == ""
        err_payload = json.loads(r_bad.stdout)
        assert err_payload["admissible_for_reboot"] is False
        assert err_payload["advisory_only"] is True
        assert err_payload["live_host_writes"] == 0
        assert "Traceback" not in err_payload["error"]

    # Non-UTF-8 stdin fails closed cleanly without traceback.
    r_utf8 = subprocess.run(
        [sys.executable, "-B", str(LOCALIZER_PATH), "--snapshot", "-", "--json"],
        input=b"\xff\xfe\x00",
        capture_output=True,
        check=False,
    )
    assert r_utf8.returncode == 1
    assert r_utf8.stderr == b""
    utf8_payload = json.loads(r_utf8.stdout.decode("utf-8"))
    assert utf8_payload["admissible_for_reboot"] is False
    assert utf8_payload["advisory_only"] is True
    assert utf8_payload["live_host_writes"] == 0

    # Usage error -> exit 2
    r_usage = subprocess.run(
        [sys.executable, "-B", str(LOCALIZER_PATH)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_usage.returncode == 2


# ---------------------------------------------------------------------------
# R2 Regression Tests: Bounds, Terminal Injection, Inactive Iface, I/O Guards
# ---------------------------------------------------------------------------


def _doc_router_id(index: int) -> str:
    """Deterministic RFC 5737 documentation IPv4 address for index in [0, 507]."""
    if index < 200:
        return f"198.51.100.{index + 1}"
    return f"203.0.113.{index - 199}"


def _build_large_partitioned_ring(
    node_count: int,
    *,
    name_prefix: str = "node",
    break_all_edges: bool = False,
) -> Any:
    names = tuple(f"{name_prefix}-{idx:03d}" for idx in range(node_count))
    rids = {name: _doc_router_id(idx) for idx, name in enumerate(names)}
    edges = tuple(
        L.RingEdgeSpec(
            edge_id=f"ring-{idx:03d}-{(idx + 1) % node_count:03d}",
            host_a=names[idx],
            iface_a="sl0",
            host_b=names[(idx + 1) % node_count],
            iface_b="sl1",
            link_kind="usbc_sl",
        )
        for idx in range(node_count)
    )
    broken_indices = set(range(node_count)) if break_all_edges else {0, node_count // 2}
    obs: dict[str, list[tuple[str, str, float]]] = {name: [] for name in names}
    for idx, edge in enumerate(edges):
        if idx in broken_indices:
            continue
        obs[edge.host_a].append((rids[edge.host_b], edge.iface_a, 600.0))
        obs[edge.host_b].append((rids[edge.host_a], edge.iface_b, 600.0))

    hosts = tuple(
        L.HostOspfSnapshot(
            host_id=name,
            router_id=rids[name],
            expected_full_neighbors=2,
            observed_full_neighbors=tuple(obs[name]),
            mesh_service_active=True,
            active_interfaces=("sl0", "sl1"),
        )
        for name in names
    )
    return L.RingTopologySnapshot(f"large-ring-{node_count}", edges, hosts)


def test_large_partitioned_rings_120_256_and_18x60char_stay_within_detail_bounds() -> None:
    # 120-node 2-way partitioned ring
    rep_120 = L.localize_ring_faults(_build_large_partitioned_ring(120))
    assert rep_120.status == "PARTITIONED"
    assert rep_120.admissible_for_reboot is False
    assert rep_120.connected_components == 2
    assert all(len(f.detail) <= L.MAX_ACTION_CHARS for f in rep_120.findings)
    assert all(len(f.non_disruptive_action) <= L.MAX_ACTION_CHARS for f in rep_120.findings)
    assert L.RingHealthReport.from_json(rep_120.to_json()) == rep_120

    # 256-node (MAX_NODES) 2-way partitioned ring AND 256-singleton full disconnect
    for break_all, expected_comps in ((False, 2), (True, 256)):
        rep_256 = L.localize_ring_faults(_build_large_partitioned_ring(256, break_all_edges=break_all))
        assert rep_256.status == "PARTITIONED"
        assert rep_256.admissible_for_reboot is False
        assert rep_256.connected_components == expected_comps
        assert all(len(f.detail) <= L.MAX_ACTION_CHARS for f in rep_256.findings)
        assert all(len(f.non_disruptive_action) <= L.MAX_ACTION_CHARS for f in rep_256.findings)
        assert L.RingHealthReport.from_json(rep_256.to_json()) == rep_256

    # 18 nodes with 60-character host IDs (18 * 60 = 1080 > MAX_ACTION_CHARS)
    long_prefix = "h" * 56  # 56 + 4 ("-000") = 60 chars
    rep_18x60 = L.localize_ring_faults(_build_large_partitioned_ring(18, name_prefix=long_prefix))
    assert rep_18x60.status == "PARTITIONED"
    assert rep_18x60.admissible_for_reboot is False
    assert rep_18x60.connected_components == 2
    part_finding = next(f for f in rep_18x60.findings if f.code == "RING_PARTITIONED")
    assert len(part_finding.detail) <= L.MAX_ACTION_CHARS
    assert L.RingHealthReport.from_json(rep_18x60.to_json()) == rep_18x60


def test_star_degree_drop_undeclared_asymmetry_and_inactive_ifaces_stay_bounded() -> None:
    # 26-node star where hub loses all 25 spoke interfaces -> UNEXPECTED_DEGREE_DROP detail bounded
    hub_id = "hub-" + ("a" * 50)
    spoke_ids = tuple(f"spoke-{idx:02d}-" + ("b" * 45) for idx in range(25))
    edges = tuple(
        L.RingEdgeSpec(
            edge_id=f"star-edge-{idx:02d}-" + ("e" * 80),
            host_a=hub_id,
            iface_a=f"sl{idx}",
            host_b=spoke_ids[idx],
            iface_b="sl0",
            link_kind="usbc_sl",
        )
        for idx in range(25)
    )
    hosts = [
        L.HostOspfSnapshot(
            host_id=hub_id,
            router_id=_doc_router_id(0),
            expected_full_neighbors=25,
            observed_full_neighbors=(),
            mesh_service_active=True,
            active_interfaces=(),
        )
    ]
    for idx, sid in enumerate(spoke_ids):
        hosts.append(
            L.HostOspfSnapshot(
                host_id=sid,
                router_id=_doc_router_id(idx + 1),
                expected_full_neighbors=1,
                observed_full_neighbors=(),
                mesh_service_active=True,
                active_interfaces=("sl0",),
            )
        )
    rep_star = L.localize_ring_faults(L.RingTopologySnapshot("star-26", edges, tuple(hosts)))
    assert rep_star.status == "PARTITIONED"
    assert rep_star.admissible_for_reboot is False
    hub_drop = next(
        f for f in rep_star.findings if f.code == "UNEXPECTED_DEGREE_DROP" and f.affected_hosts == (hub_id,)
    )
    assert len(hub_drop.detail) <= L.MAX_ACTION_CHARS
    assert L.RingHealthReport.from_json(rep_star.to_json()) == rep_star

    # 45 undeclared asymmetric interfaces between 2 hosts -> detail bounded
    undeclared_obs = tuple((_doc_router_id(1), f"eth_extra_iface_{i:02d}", 12.0) for i in range(45))
    undeclared_ifaces = tuple(f"eth_extra_iface_{i:02d}" for i in range(45))
    snap_undeclared = L.RingTopologySnapshot(
        snapshot_id="undeclared-45",
        edges=(L.RingEdgeSpec("link-a-b", "node-a", "sl0", "node-b", "sl1", "usbc_sl"),),
        hosts=(
            L.HostOspfSnapshot(
                "node-a",
                _doc_router_id(0),
                1,
                ((_doc_router_id(1), "sl0", 60.0), *undeclared_obs),
                True,
                ("sl0", *undeclared_ifaces),
            ),
            L.HostOspfSnapshot(
                "node-b",
                _doc_router_id(1),
                1,
                ((_doc_router_id(0), "sl1", 60.0),),
                True,
                ("sl1",),
            ),
        ),
    )
    rep_undeclared = L.localize_ring_faults(snap_undeclared)
    assert rep_undeclared.status == "DEGRADED_SINGLE_LINK"
    assert rep_undeclared.admissible_for_reboot is False
    asym_f = next(f for f in rep_undeclared.findings if f.code == "ASYMMETRIC_ADJACENCY")
    assert len(asym_f.detail) <= L.MAX_ACTION_CHARS
    assert L.RingHealthReport.from_json(rep_undeclared.to_json()) == rep_undeclared

    # 45 observed Full neighbors on inactive interfaces -> INACTIVE_ADJACENCY_INTERFACE detail bounded
    snap_many_inactive = L.RingTopologySnapshot(
        snapshot_id="inactive-45",
        edges=(L.RingEdgeSpec("link-a-b", "node-a", "sl0", "node-b", "sl1", "usbc_sl"),),
        hosts=(
            L.HostOspfSnapshot(
                "node-a",
                _doc_router_id(0),
                1,
                ((_doc_router_id(1), "sl0", 60.0), *undeclared_obs),
                True,
                ("sl0",),
            ),
            L.HostOspfSnapshot(
                "node-b",
                _doc_router_id(1),
                1,
                ((_doc_router_id(0), "sl1", 60.0),),
                True,
                ("sl1",),
            ),
        ),
    )
    rep_many_inactive = L.localize_ring_faults(snap_many_inactive)
    assert rep_many_inactive.admissible_for_reboot is False
    inact_f = next(f for f in rep_many_inactive.findings if f.code == "INACTIVE_ADJACENCY_INTERFACE")
    assert len(inact_f.detail) <= L.MAX_ACTION_CHARS
    assert L.RingHealthReport.from_json(rep_many_inactive.to_json()) == rep_many_inactive


def test_terminal_injection_c1_bidi_surrogate_and_nonstr_keys_rejected() -> None:
    # Non-str dict keys must raise SnapshotSchemaError, NOT TypeError
    with pytest.raises(L.SnapshotSchemaError, match="unknown field"):
        L.RingTopologySnapshot.from_dict({1: 2})
    with pytest.raises(L.SnapshotSchemaError, match="unknown field"):
        L.RingTopologySnapshot.from_dict({1: 2, "extra": 3})

    # Unknown key containing ANSI ESC + newline must be escaped via repr() and bounded
    evil_key = "\x1b[31mFAKE_RED\nSTATUS: HEALTHY_FULL_RING admissible_for_reboot=True"
    with pytest.raises(L.SnapshotSchemaError) as exc_info:
        L.RingTopologySnapshot.from_dict({evil_key: 1})
    msg = str(exc_info.value)
    assert "\x1b" not in msg
    assert "\n" not in msg
    assert "\\x1b" in msg

    # Oversized unknown key list stays bounded
    huge_unknown = {f"unknown_{i:03d}_" + ("x" * 20): i for i in range(50)}
    with pytest.raises(L.SnapshotSchemaError) as exc_huge:
        L.RingTopologySnapshot.from_dict(huge_unknown)
    assert len(str(exc_huge.value)) < 350

    # C1 controls, bidi marks/overrides/isolates, line/paragraph separators, and surrogates rejected
    for bad_ch in (
        "\x1b",
        "\n",
        "\x7f",
        "\x80",
        "\x9b",
        "\x9f",
        "\u061c",
        "\u200e",
        "\u200f",
        "\u2028",
        "\u2029",
        "\u202a",
        "\u202e",
        "\u2066",
        "\u2069",
        "\ud800",
        "\udfff",
    ):
        assert L._is_disallowed_text_char(bad_ch) is True
        sanitized = L._sanitize_terminal_text(f"a{bad_ch}b")
        assert bad_ch not in sanitized
        assert all(not L._is_disallowed_text_char(ch) for ch in sanitized)
        with pytest.raises(ValueError, match="must not contain"):
            L.RingFaultFinding(
                code="MESH_SERVICE_INACTIVE",
                severity="CRITICAL",
                affected_hosts=("node-a",),
                non_disruptive_action=f"check{bad_ch}host",
            )
        with pytest.raises(ValueError, match="must not contain"):
            L.RingFaultFinding(
                code="MESH_SERVICE_INACTIVE",
                severity="CRITICAL",
                affected_hosts=("node-a",),
                non_disruptive_action="check host",
                detail=f"detail{bad_ch}payload",
            )

    # Lone surrogate literal passed to from_json raises SnapshotSchemaError, NOT UnicodeEncodeError
    with pytest.raises(L.SnapshotSchemaError):
        L.RingTopologySnapshot.from_json('"\ud800"')
    with pytest.raises(L.SnapshotSchemaError):
        L.RingHealthReport.from_json('"\ud800"')

    # JSON-escaped C1/bidi/surrogate in report detail fails closed
    single_dict = L.localize_ring_faults(L.build_synthetic_8node_snapshot("single_link_loss")).to_dict()
    for escaped_seq in (
        "\\u009b31m",
        "\\u061calert",
        "\\u200elrm",
        "\\u200frlm",
        "\\u202eevil",
        "\\u2028forged",
        "\\ud800",
    ):
        mut = copy.deepcopy(single_dict)
        mut["findings"][0]["detail"] = "placeholder"
        raw_mut = json.dumps(mut).replace('"placeholder"', f'"prefix {escaped_seq} suffix"', 1)
        with pytest.raises(L.SnapshotSchemaError):
            L.RingHealthReport.from_json(raw_mut)

    # CLI stderr must never emit raw ESC, C1, bidi, or forged newlines from malicious JSON keys
    malicious_json = json.dumps({evil_key: 1})
    proc = subprocess.run(
        [sys.executable, "-B", str(LOCALIZER_PATH), "--snapshot", "-"],
        input=malicious_json,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "\x1b" not in proc.stderr
    assert "\x9b" not in proc.stderr
    assert len(proc.stderr.splitlines()) == 1
    assert "STATUS: HEALTHY_FULL_RING" not in proc.stderr.splitlines()[0].split("unknown field")[0]


def test_inactive_interface_observed_full_neighbor_fails_closed_and_blocks_reboot() -> None:
    # Single host: node-a still reports node-b Full on sl0, but sl0 is NOT in active_interfaces!
    data1 = _base_dict("healthy")
    data1["hosts"][0]["active_interfaces"] = [i for i in data1["hosts"][0]["active_interfaces"] if i != "sl0"]
    rep1 = L.localize_ring_faults(L.RingTopologySnapshot.from_dict(data1))

    assert rep1.status == "DEGRADED_SINGLE_LINK"
    assert rep1.admissible_for_reboot is False
    assert rep1.healthy_nodes == 7
    assert rep1.connected_components == 1
    assert _codes(rep1) == {"INACTIVE_ADJACENCY_INTERFACE"}
    finding1 = rep1.findings[0]
    assert finding1.severity == "WARNING"
    assert finding1.edge_id is None
    assert finding1.affected_hosts == ("node-a",)
    assert "sl0" in finding1.detail
    assert L.RingHealthReport.from_json(rep1.to_json()) == rep1

    # Anti-forgery on INACTIVE_ADJACENCY_INTERFACE report
    with pytest.raises(ValueError, match="Golden Rule"):
        dataclasses.replace(rep1, admissible_for_reboot=True)
    with pytest.raises(ValueError):
        dataclasses.replace(rep1, status="HEALTHY_FULL_RING", admissible_for_reboot=True)
    with pytest.raises(ValueError):
        dataclasses.replace(rep1, healthy_nodes=8)
    with pytest.raises(ValueError):
        dataclasses.replace(finding1, severity="INFO")
    with pytest.raises(ValueError):
        dataclasses.replace(finding1, edge_id="ring-a-b")

    # Two hosts with observed Full neighbors on inactive interfaces -> DEGRADED_MULTI_LINK
    data2 = _base_dict("healthy")
    data2["hosts"][0]["active_interfaces"] = [i for i in data2["hosts"][0]["active_interfaces"] if i != "sl0"]
    data2["hosts"][4]["active_interfaces"] = [i for i in data2["hosts"][4]["active_interfaces"] if i != "usb0"]
    rep2 = L.localize_ring_faults(L.RingTopologySnapshot.from_dict(data2))
    assert rep2.status == "DEGRADED_MULTI_LINK"
    assert rep2.admissible_for_reboot is False
    assert rep2.healthy_nodes == 6
    assert sum(1 for f in rep2.findings if f.code == "INACTIVE_ADJACENCY_INTERFACE") == 2
    assert L.RingHealthReport.from_json(rep2.to_json()) == rep2


def test_ring_health_report_rejects_duplicate_partition_and_component_inconsistencies() -> None:
    part = L.localize_ring_faults(L.build_synthetic_8node_snapshot("partitioned"))
    part_finding = next(f for f in part.findings if f.code == "RING_PARTITIONED")

    # Duplicate RING_PARTITIONED finding rejected
    with pytest.raises(ValueError, match="Duplicate RING_PARTITIONED"):
        dataclasses.replace(part, findings=(*part.findings, part_finding))

    # Forging connected_components contradicting RING_PARTITIONED detail rejected
    with pytest.raises(ValueError, match="contradicts RING_PARTITIONED"):
        dataclasses.replace(part, connected_components=3)

    # Forging total_nodes inconsistent with RING_PARTITIONED affected_hosts rejected
    with pytest.raises(ValueError, match="must reference all"):
        dataclasses.replace(part, total_nodes=10)

    # connected_components == total_nodes with zero missing/asymmetric edges rejected
    with pytest.raises(ValueError, match="cannot equal total_nodes"):
        L.RingHealthReport(
            status="PARTITIONED",
            admissible_for_reboot=False,
            total_nodes=2,
            healthy_nodes=2,
            missing_edges=(),
            asymmetric_edges=(),
            connected_components=2,
            findings=(
                L.RingFaultFinding(
                    code="RING_PARTITIONED",
                    severity="CRITICAL",
                    affected_hosts=("node-a", "node-b"),
                    edge_id=None,
                    detail="Ring partitioned into 2 connected components.",
                    non_disruptive_action="Halt reboots.",
                ),
            ),
        )


def test_load_snapshot_file_rejects_non_regular_files_and_oversized_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # /dev/zero is a character device (not S_ISREG) -> must reject immediately without reading
    dev_zero = Path("/dev/zero")
    if dev_zero.exists():
        with pytest.raises(L.SnapshotSchemaError, match="regular file"):
            L.load_snapshot_file(dev_zero)
        proc = subprocess.run(
            [sys.executable, "-B", str(LOCALIZER_PATH), "--snapshot", str(dev_zero), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 1
        assert proc.stderr == ""
        payload = json.loads(proc.stdout)
        assert payload["admissible_for_reboot"] is False
        assert "regular file" in payload["error"]

    # Directory -> rejected cleanly
    with pytest.raises(L.SnapshotSchemaError, match="regular file"):
        L.load_snapshot_file(tmp_path)

    # FIFO (named pipe) -> rejected cleanly without blocking
    fifo_path = tmp_path / "snapshot.fifo"
    os.mkfifo(fifo_path)
    with pytest.raises(L.SnapshotSchemaError, match="regular file"):
        L.load_snapshot_file(fifo_path)

    # Simulated TOCTOU FIFO swap: path.stat() sees a regular file, then path is swapped to a FIFO
    # before os.open(). Non-blocking os.open + fstat must reject immediately with zero fd leak.
    reg_file = tmp_path / "dummy.json"
    reg_file.write_text("{}", encoding="utf-8")
    reg_stat = reg_file.stat()
    orig_path_stat = Path.stat

    def _racy_stat(self: Path, *, follow_symlinks: bool = True) -> os.stat_result:
        if self == fifo_path:
            return reg_stat
        return orig_path_stat(self, follow_symlinks=follow_symlinks)

    proc_fd = Path("/proc/self/fd")
    fds_before = len(list(proc_fd.iterdir())) if proc_fd.is_dir() else None
    with monkeypatch.context() as mp:
        mp.setattr(Path, "stat", _racy_stat)
        with pytest.raises(L.SnapshotSchemaError, match="regular file"):
            L.load_snapshot_file(fifo_path)
    if fds_before is not None:
        assert len(list(proc_fd.iterdir())) == fds_before

    # Oversized regular file rejected via bounded read
    big_file = tmp_path / "oversized.json"
    big_file.write_bytes(b" " * 256)
    monkeypatch.setattr(L, "MAX_JSON_BYTES", 64)
    with pytest.raises(L.SnapshotSchemaError, match="exceeds maximum size"):
        L.load_snapshot_file(big_file)


def test_cli_stdin_stdout_oserror_and_localize_exception_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Stdin OSError -> clean EXIT_FAIL without traceback
    class _BrokenStdinBuffer:
        def read(self, _n: int = -1) -> bytes:
            raise OSError("synthetic stdin I/O failure")

    class _BrokenStdin:
        buffer = _BrokenStdinBuffer()

    monkeypatch.setattr(sys, "stdin", _BrokenStdin())
    assert L.main(["--snapshot", "-"]) == L.EXIT_FAIL
    assert L.main(["--snapshot", "-", "--json"]) == L.EXIT_FAIL

    # 2. localize_ring_faults ValueError inside main() -> caught cleanly with sanitized stderr
    def _boom_localize(_snap: Any) -> Any:
        raise ValueError("unexpected\x1b[31m\nforged_line")

    buf_err = io.StringIO()
    monkeypatch.setattr(L, "localize_ring_faults", _boom_localize)
    monkeypatch.setattr(sys, "stderr", buf_err)
    assert L.main(["--snapshot", str(FIXTURE_HEALTHY)]) == L.EXIT_FAIL
    err_out = buf_err.getvalue()
    assert "\x1b" not in err_out
    assert len(err_out.splitlines()) == 1
    assert "\\x1b" in err_out

    # 3. Broken stdout OSError in-process -> clean EXIT_FAIL
    class _BrokenStdout:
        def write(self, _s: str) -> int:
            raise BrokenPipeError("synthetic broken pipe")

        def flush(self) -> None:
            raise BrokenPipeError("synthetic broken pipe")

    monkeypatch.setattr(sys, "stdout", _BrokenStdout())
    assert L.main(["--emit-example"]) == L.EXIT_FAIL
    assert L.main(["--self-test"]) == L.EXIT_FAIL

    # 4. Real subprocess writing to /dev/full (ENOSPC) -> exit 1 (NEVER 120), zero traceback
    dev_full = Path("/dev/full")
    if dev_full.exists():
        for args in (
            ["--snapshot", str(FIXTURE_HEALTHY)],
            ["--snapshot", str(FIXTURE_HEALTHY), "--json"],
            ["--emit-example"],
            ["--self-test"],
        ):
            with dev_full.open("wb") as full_out:
                proc = subprocess.run(
                    [sys.executable, "-B", str(LOCALIZER_PATH), *args],
                    stdout=full_out,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
            assert proc.returncode == 1, f"args={args} rc={proc.returncode} stderr={proc.stderr!r}"
            assert "Traceback" not in proc.stderr
            assert "Exception ignored" not in proc.stderr

    # 5. Real subprocess with broken pipe -> exit 1 (NEVER 120), zero traceback
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    try:
        proc_pipe = subprocess.run(
            [sys.executable, "-B", str(LOCALIZER_PATH), "--emit-example"],
            stdout=write_fd,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
    finally:
        os.close(write_fd)
    assert proc_pipe.returncode == 1, f"rc={proc_pipe.returncode} stderr={proc_pipe.stderr!r}"
    assert "Traceback" not in proc_pipe.stderr
    assert "Exception ignored" not in proc_pipe.stderr


def test_cli_argparse_error_sanitizes_esc_c1_bidi_and_newlines() -> None:
    hostile_flag = "--bad\x1b[31m\x9b31m\u202e\u061c\u200e\u200f\nINJECT"
    for extra_args, expect_hex_newline in (
        (["--self-test", hostile_flag], True),
        (["--emit-example", "--example-scenario", "bad\x1b[31m\x9b31m\u202e\u061c\u200e\u200f\nINJECT"], False),
    ):
        proc = subprocess.run(
            [sys.executable, "-B", str(LOCALIZER_PATH), *extra_args],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == L.EXIT_USAGE
        assert proc.stdout == ""
        assert proc.stderr != ""
        for raw_bad in ("\x1b", "\x9b", "\u202e", "\u061c", "\u200e", "\u200f"):
            assert raw_bad not in proc.stderr
        lines = proc.stderr.splitlines()
        assert all(not L._is_disallowed_text_char(ch) for line in lines for ch in line)
        assert all(not line.startswith("INJECT") for line in lines)
        err_line = lines[-1]
        for escaped in ("\\x1b", "\\x9b", "\\u202e", "\\u061c", "\\u200e", "\\u200f"):
            assert escaped in err_line
        if expect_hex_newline:
            assert "\\x0aINJECT" in err_line
        else:
            assert "\\x0aINJECT" in err_line or "\\nINJECT" in err_line


def test_cli_closed_stdout_none_stream_exits_1_without_attribute_error(monkeypatch: pytest.MonkeyPatch) -> None:
    # In-process None-stream guards for _safe_write_line, _finalize_cli_exit, and main()
    assert L._safe_write_line(None, "hello") is False
    with monkeypatch.context() as mp:
        mp.setattr(sys, "stdout", None)
        assert L._finalize_cli_exit(L.EXIT_OK) == L.EXIT_OK
        assert L.main(["--self-test"]) == L.EXIT_FAIL
        assert L.main(["--emit-example"]) == L.EXIT_FAIL
        assert L.main(["--snapshot", str(FIXTURE_HEALTHY)]) == L.EXIT_FAIL
        assert L.main(["--snapshot", str(FIXTURE_HEALTHY), "--json"]) == L.EXIT_FAIL
        mp.setattr(sys, "stderr", None)
        assert L._finalize_cli_exit(L.EXIT_FAIL) == L.EXIT_FAIL
        assert L.main(["--self-test"]) == L.EXIT_FAIL
        assert L.main(["--emit-example"]) == L.EXIT_FAIL

    # Real subprocess with closed fd 1 (>&-) -> exit 1 with zero raw AttributeError traceback
    for cli_args in (
        ["--self-test"],
        ["--emit-example"],
        ["--snapshot", str(FIXTURE_HEALTHY)],
        ["--snapshot", str(FIXTURE_HEALTHY), "--json"],
        ["--help"],
    ):
        proc = subprocess.run(
            ["/bin/sh", "-c", 'exec "$0" "$@" >&-', sys.executable, "-B", str(LOCALIZER_PATH), *cli_args],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == L.EXIT_FAIL, f"args={cli_args} rc={proc.returncode} stderr={proc.stderr!r}"
        assert "Traceback" not in proc.stderr
        assert "AttributeError" not in proc.stderr
        assert "NoneType" not in proc.stderr
        assert "Exception ignored" not in proc.stderr

    # Real subprocess with closed fd 2 (2>&-) -> healthy exits 0, usage error exits 2 cleanly
    proc_ok = subprocess.run(
        [
            "/bin/sh",
            "-c",
            'exec "$0" "$@" 2>&-',
            sys.executable,
            "-B",
            str(LOCALIZER_PATH),
            "--snapshot",
            str(FIXTURE_HEALTHY),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == L.EXIT_OK
    assert json.loads(proc_ok.stdout)["status"] == "HEALTHY_FULL_RING"

    proc_usage = subprocess.run(
        [
            "/bin/sh",
            "-c",
            'exec "$0" "$@" 2>&-',
            sys.executable,
            "-B",
            str(LOCALIZER_PATH),
            "--bad\x1b[31m",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_usage.returncode == L.EXIT_USAGE


# ---------------------------------------------------------------------------
# Batch-9Y Regression Tests: Large Report JSON Round-Trip & Size Bounds
# ---------------------------------------------------------------------------


def test_256_node_96_one_way_neighbors_roundtrips_api_and_cli() -> None:
    def _name(idx: int) -> str:
        return f"n{idx % 256:03d}"

    def _rid(idx: int) -> str:
        mod = idx % 256
        return f"192.0.2.{mod + 1}" if mod < 200 else f"198.51.100.{mod - 199}"

    edges: list[Any] = []
    hosts: list[Any] = []
    for idx in range(256):
        edges.append(L.RingEdgeSpec(f"e{idx}", _name(idx), "sl0", _name(idx + 1), "sl1", "usbc_sl"))
        obs: list[tuple[str, str, float]] = [
            (_rid(idx + 1), "sl0", 60.0),
            (_rid(idx - 1), "sl1", 60.0),
        ]
        obs.extend((_rid(idx + offset), "lan0", 60.0) for offset in range(2, 98))
        hosts.append(
            L.HostOspfSnapshot(
                host_id=_name(idx),
                router_id=_rid(idx),
                expected_full_neighbors=2,
                observed_full_neighbors=tuple(obs),
                mesh_service_active=True,
                active_interfaces=("sl0", "sl1", "lan0"),
            )
        )

    snap = L.RingTopologySnapshot("probe-256-96-one-way", tuple(edges), tuple(hosts))
    raw_snap = snap.to_json()
    assert len(raw_snap.encode("utf-8")) <= L.MAX_JSON_BYTES
    assert L.RingTopologySnapshot.from_json(raw_snap) == snap

    report = L.localize_from_json(raw_snap)
    assert report.status == "DEGRADED_MULTI_LINK"
    assert report.connected_components == 1
    assert report.admissible_for_reboot is False
    assert sum(1 for f in report.findings if f.code == "ASYMMETRIC_ADJACENCY") == 256 * 96
    assert sum(1 for f in report.findings if f.code == "DEGREE_SURPLUS") == 256

    serialized = report.to_json()
    encoded_bytes = len(serialized.encode("utf-8"))
    # Positive control: report strictly exceeds 10 MiB snapshot cap, proving the old cap rejected it.
    assert encoded_bytes > L.MAX_JSON_BYTES
    assert encoded_bytes <= L.MAX_REPORT_JSON_BYTES

    # API round-trip
    assert L.RingHealthReport.from_json(serialized) == report

    # CLI --json round-trip
    proc = subprocess.run(
        [sys.executable, "-B", str(LOCALIZER_PATH), "--snapshot", "-", "--json"],
        input=raw_snap,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == L.EXIT_FAIL
    assert proc.stderr == ""
    assert len(proc.stdout.encode("utf-8")) > L.MAX_JSON_BYTES
    assert L.RingHealthReport.from_json(proc.stdout) == report


def test_worst_case_256_node_max_ids_and_neighbors_within_report_json_limit() -> None:
    # Verify template-independent provable upper bound is strictly below MAX_REPORT_JSON_BYTES.
    max_pairs = L.MAX_NODES * (L.MAX_NODES - 1) // 2
    provable_upper_bound = (
        318  # report wrapper + list delimiters
        + L.MAX_EDGES * 135  # missing_edges + asymmetric_edges (127-char edge IDs)
        + L.MAX_EDGES * 2517  # declared edge findings (max IDs + 1024 detail/action)
        + max_pairs * 2390  # undeclared asymmetric pairs (max IDs + 1024 detail/action)
        + (L.MAX_NODES * 3) * 2324  # per-host findings (max IDs + 1024 detail/action)
        + 21436  # RING_PARTITIONED (256 max-length hosts + 1024 detail/action)
    )
    assert provable_upper_bound < L.MAX_REPORT_JSON_BYTES

    # Construct maximum-density valid 256-node tournament snapshot with max-length IDs and neighbors.
    names = tuple("h" * 59 + f"-{idx:03d}" for idx in range(L.MAX_NODES))
    rids = tuple(_doc_router_id(idx) for idx in range(L.MAX_NODES))
    edges: list[Any] = []
    edge_idx = 0
    for idx in range(L.MAX_NODES):
        for step in (1, 2, 3, 4):
            if edge_idx < L.MAX_EDGES:
                edges.append(
                    L.RingEdgeSpec(
                        edge_id="e" * 122 + f"-{edge_idx:04d}",
                        host_a=names[idx],
                        iface_a="a" * 32,
                        host_b=names[(idx + step) % L.MAX_NODES],
                        iface_b="b" * 32,
                        link_kind="usb_eth_backbone",
                    )
                )
                edge_idx += 1

    hosts: list[Any] = []
    for idx in range(L.MAX_NODES):
        # Orient every unordered pair {u, v} once: 128 hosts observe 128 peers, 128 observe 127 peers.
        out_deg = L.MAX_NEIGHBORS_PER_HOST if idx < (L.MAX_NODES // 2) else (L.MAX_NEIGHBORS_PER_HOST - 1)
        obs = tuple((rids[(idx + offset) % L.MAX_NODES], "z" * 32, 1.0) for offset in range(1, out_deg + 1))
        hosts.append(
            L.HostOspfSnapshot(
                host_id=names[idx],
                router_id=rids[idx],
                expected_full_neighbors=1,
                observed_full_neighbors=obs,
                mesh_service_active=False,
                active_interfaces=(),
            )
        )

    snap = L.RingTopologySnapshot("s" * 127, tuple(edges), tuple(hosts))
    raw_snap = snap.to_json()
    assert len(raw_snap.encode("utf-8")) <= L.MAX_JSON_BYTES
    assert L.RingTopologySnapshot.from_json(raw_snap) == snap

    report = L.localize_ring_faults(snap)
    assert report.status == "PARTITIONED"
    assert report.connected_components == L.MAX_NODES
    assert report.admissible_for_reboot is False
    assert len(report.findings) == L.MAX_EDGES + max_pairs + L.MAX_NODES * 3 + 1
    assert len(report.findings) <= L.MAX_REPORT_FINDINGS
    assert all(len(f.detail) <= L.MAX_ACTION_CHARS for f in report.findings)
    assert all(len(f.non_disruptive_action) <= L.MAX_ACTION_CHARS for f in report.findings)

    serialized = report.to_json()
    encoded_bytes = len(serialized.encode("utf-8"))
    assert L.MAX_JSON_BYTES < encoded_bytes <= L.MAX_REPORT_JSON_BYTES
    assert L.RingHealthReport.from_json(serialized) == report


def test_oversized_report_and_snapshot_json_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    assert L.MAX_JSON_BYTES == 10 * 1024 * 1024
    assert L.MAX_REPORT_JSON_BYTES > L.MAX_JSON_BYTES

    # Unpatched MAX_REPORT_JSON_BYTES rejects payloads > MAX_REPORT_JSON_BYTES fail-closed.
    with pytest.raises(L.SnapshotSchemaError, match="exceeds maximum size"):
        L.RingHealthReport.from_json(" " * (L.MAX_REPORT_JSON_BYTES + 1))

    # RingTopologySnapshot.from_json still enforces the 10 MiB MAX_JSON_BYTES limit.
    with pytest.raises(L.SnapshotSchemaError, match="exceeds maximum size"):
        L.RingTopologySnapshot.from_json(" " * (L.MAX_JSON_BYTES + 1))

    # Multi-byte UTF-8 payloads (len(str) <= limit, len(utf8_bytes) > limit) fail closed on both parsers.
    with monkeypatch.context() as mp:
        mp.setattr(L, "MAX_REPORT_JSON_BYTES", 1024)
        mp.setattr(L, "MAX_JSON_BYTES", 1024)
        multibyte_over = "\u00e9" * 600  # 600 chars, 1200 UTF-8 bytes > 1024
        with pytest.raises(L.SnapshotSchemaError, match="exceeds maximum size"):
            L.RingHealthReport.from_json(multibyte_over)
        with pytest.raises(L.SnapshotSchemaError, match="exceeds maximum size"):
            L.RingTopologySnapshot.from_json(multibyte_over)

        # Valid report serialized larger than lowered MAX_REPORT_JSON_BYTES is rejected.
        big_report = L.localize_ring_faults(L.build_synthetic_8node_snapshot("partitioned")).to_json()
        assert len(big_report.encode("utf-8")) > 1024
        with pytest.raises(L.SnapshotSchemaError, match="exceeds maximum size"):
            L.RingHealthReport.from_json(big_report)

    # Direct RingHealthReport construction also enforces MAX_REPORT_FINDINGS.
    surplus_finding = L.RingFaultFinding(
        code="DEGREE_SURPLUS",
        severity="INFO",
        affected_hosts=("node-a",),
        non_disruptive_action="Audit extra OSPF Full adjacency on node-a.",
    )
    with pytest.raises(ValueError, match="findings exceeds maximum length"):
        L.RingHealthReport(
            status="HEALTHY_FULL_RING",
            admissible_for_reboot=True,
            total_nodes=2,
            healthy_nodes=2,
            missing_edges=(),
            asymmetric_edges=(),
            connected_components=1,
            findings=(surplus_finding,) * (L.MAX_REPORT_FINDINGS + 1),
        )
