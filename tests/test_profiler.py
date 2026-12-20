# SPDX-License-Identifier: GPL-2.0-only
"""RED -> GREEN unit tests for tools/usbc-profiler.py."""

from __future__ import annotations

import importlib.util
import json
import stat
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "tools" / "usbc-profiler.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("bd_boylenet6_profiler", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


prof = _load_module()


SAMPLE_INTERRUPTS_BEFORE = """\
            CPU0       CPU1       CPU2       CPU3       CPU4       CPU5       CPU6
 125:          0          0          0          0          0    2839976      10371 IR-PCI-MSI-0000:80:14.0    0-edge      xhci_hcd
 130:         12          3          0          0          0        100          0 IR-PCI-MSI-0000:00:1f.6    0-edge      enp128s31f6
"""

SAMPLE_INTERRUPTS_AFTER = """\
            CPU0       CPU1       CPU2       CPU3       CPU4       CPU5       CPU6
 125:          0          0          0          0          0    2919976      10371 IR-PCI-MSI-0000:80:14.0    0-edge      xhci_hcd
 130:         20          3          0          0          0        100          0 IR-PCI-MSI-0000:00:1f.6    0-edge      enp128s31f6
"""

SAMPLE_SOFTIRQS_BEFORE = """\
                    CPU0       CPU1       CPU2       CPU3       CPU4       CPU5       CPU6
          HI:         10          2          0          0          0      70000       7000
      NET_TX:      20000      30000      10000       5000     100000     300000      30000
      NET_RX:      60000      90000     250000     100000     200000    1600000     100000
     TASKLET:      20000      20000      40000       3000     140000    2500000      12000
"""

SAMPLE_SOFTIRQS_AFTER = """\
                    CPU0       CPU1       CPU2       CPU3       CPU4       CPU5       CPU6
          HI:         10          2          0          0          0      70008       7000
      NET_TX:      20000      30000      10000       5000     100000     316000      30000
      NET_RX:      60000      90000     250000     100000     200000    1680000     100000
     TASKLET:      20000      20000      40000       3000     140000    2580000      12000
"""

SAMPLE_ETHTOOL_HOST_BEFORE = """\
NIC statistics:
     xdp_pass: 0
     xdp_drop: 0
     xdp_redirect: 0
     xdp_xmit: 0
     xdp_xmit_err: 0
     rx_short_trunc_drops: 0
     rx_v4_flag_drops: 0
     rx_v4_len_mismatch: 0
     wire_mode: 2
     rx_superframes: 100000
     rx_subframes: 120000
     tx_superframes: 200000
     tx_subframes: 600000
     rx_page_pool_recycles: 50000
     rx_superframe_errors: 0
     rx_v5_crc_err: 0
     rx_v5_seq_gaps: 10
     rx_v5_short_trunc_drops: 0
     v5_crc_mode: 0
     rx_v5_crc_mode_drops: 0
     rx_page_pool_slow_allocs: 1000
     rx_page_pool_ring_full: 0
     tx_spsc_handoffs: 0
     tx_sg_superframes: 0
"""

SAMPLE_ETHTOOL_HOST_AFTER = """\
NIC statistics:
     xdp_pass: 0
     xdp_drop: 0
     xdp_redirect: 0
     xdp_xmit: 0
     xdp_xmit_err: 0
     rx_short_trunc_drops: 0
     rx_v4_flag_drops: 0
     rx_v4_len_mismatch: 0
     wire_mode: 2
     rx_superframes: 180000
     rx_subframes: 280000
     tx_superframes: 280000
     tx_subframes: 920000
     rx_page_pool_recycles: 129000
     rx_superframe_errors: 0
     rx_v5_crc_err: 0
     rx_v5_seq_gaps: 14
     rx_v5_short_trunc_drops: 0
     v5_crc_mode: 0
     rx_v5_crc_mode_drops: 0
     rx_page_pool_slow_allocs: 2000
     rx_page_pool_ring_full: 0
     tx_spsc_handoffs: 0
     tx_sg_superframes: 0
"""

SAMPLE_ETHTOOL_TARGET_BEFORE = """\
NIC statistics:
     tx_evt_intermediate: 0
     tx_evt_stale: 0
     tx_evt_unmatched: 0
     tx_ring_full_stops: 0
     wire_mode: 2
     xdp_pass: 0
     xdp_drop: 0
     xdp_redirect: 0
     xdp_xmit: 0
     xdp_xmit_err: 0
     tx_evt_short_residual: 0
     rx_v4_flag_drops: 0
     rx_superframes: 1000
     rx_subframes: 2000
     tx_superframes: 1500
     tx_subframes: 3000
     rx_page_pool_recycles: 1000
     rx_superframe_errors: 0
     rx_v5_crc_err: 0
     rx_v5_seq_gaps: 0
     rx_v5_short_trunc_drops: 0
     v5_crc_mode: 0
     rx_v5_crc_mode_drops: 0
     tx_td_bounce_pkts: 500
     tx_td_align_copies: 0
     tx_td_unaligned: 0
"""

SAMPLE_ETHTOOL_TARGET_AFTER = """\
NIC statistics:
     tx_evt_intermediate: 0
     tx_evt_stale: 0
     tx_evt_unmatched: 0
     tx_ring_full_stops: 12
     wire_mode: 2
     xdp_pass: 0
     xdp_drop: 0
     xdp_redirect: 0
     xdp_xmit: 0
     xdp_xmit_err: 0
     tx_evt_short_residual: 1
     rx_v4_flag_drops: 0
     rx_superframes: 9000
     rx_subframes: 26000
     tx_superframes: 9500
     tx_subframes: 19000
     rx_page_pool_recycles: 9000
     rx_superframe_errors: 0
     rx_v5_crc_err: 0
     rx_v5_seq_gaps: 0
     rx_v5_short_trunc_drops: 0
     v5_crc_mode: 0
     rx_v5_crc_mode_drops: 0
     tx_td_bounce_pkts: 8500
     tx_td_align_copies: 2
     tx_td_unaligned: 0
"""

SAMPLE_NET_DEV = """\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
   lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0
  sl1: 4000000000 320000 0 0 0 0 0 0 4400000000 360000 0 0 0 0 0 0
"""

SAMPLE_MPSTAT = """\
Linux 7.0.0-48-boylenet-dbcnet (node-f) \t12/19/2026 \t_x86_64_\t(14 CPU)

12:10:01 AM  CPU    %usr   %nice    %sys %iowait    %irq   %soft  %steal  %guest  %gnice   %idle
12:10:02 AM    5    1.00    0.00    8.50    0.00    4.20   22.10    0.00    0.00    0.00   64.20
12:10:03 AM    5    0.50    0.00    9.00    0.00    4.80   25.70    0.00    0.00    0.00   60.00
Average:       5    0.75    0.00    8.75    0.00    4.50   23.90    0.00    0.00    0.00   62.10
"""

SAMPLE_PERF_REPORT = """\
# Total Lost Samples: 0
#
# Samples: 2400  of event 'cpu_core/cycles/P'
# Event count (approx.): 1800000000
#
# Overhead  Command          Shared Object             Symbol
# ........  ...............  ........................  ........................................
#
    19.42%  swapper          [kernel.kallsyms]         [k] crc32c_x86_3way
    12.10%  iperf3           [kernel.kallsyms]         [k] kernel_init_pages
     8.75%  swapper          [usb_dbc_net]             [k] usb_dbc_v5_rx_xfer
     6.10%  iperf3           [kernel.kallsyms]         [k] _copy_from_iter
     4.80%  swapper          [kernel.kallsyms]         [k] xhci_handle_event
     3.40%  swapper          [kernel.kallsyms]         [k] _raw_spin_lock_irqsave
     2.15%  iperf3           iperf3                    [.] Nread
     1.90%  swapper          [kernel.kallsyms]         [k] intel_idle
"""

SAMPLE_PERF_STAT = """\
 Performance counter stats for 'CPU(s) 5':

    14,000,000,000      cpu_core/cycles/
    21,000,000,000      cpu_core/instructions/           #    1.50  insn per cycle
       350,000,000      cpu_core/cache-references/
        14,000,000      cpu_core/cache-misses/           #    4.00 % of all cache refs
     3,200,000,000      cpu_core/branch-instructions/
        48,000,000      cpu_core/branch-misses/          #    1.50 % of all branches
            12,500      context-switches
               420      cpu-migrations
            80,000      irq:irq_handler_entry
           160,000      softirq:softirq_entry

       7.000123456 seconds time elapsed
"""


def test_script_executable():
    mode = SCRIPT_PATH.stat().st_mode
    assert mode & stat.S_IXUSR


def test_interrupts_parse_and_delta():
    before = prof.parse_proc_interrupts(SAMPLE_INTERRUPTS_BEFORE, irq_pattern="xhci_hcd")
    after = prof.parse_proc_interrupts(SAMPLE_INTERRUPTS_AFTER, irq_pattern="xhci_hcd")
    assert "125" in before
    assert "130" not in before
    assert before["125"]["per_cpu"][5] == 2839976

    delta = prof.delta_interrupts(before, after, duration_s=8.0, target_cpu=5)
    assert delta["status"] == "OK"
    assert delta["total_delta"] == 80000
    assert delta["irq_per_s"] == pytest.approx(10000.0)
    assert delta["cpu_delta"] == 80000
    assert delta["cpu_irq_per_s"] == pytest.approx(10000.0)
    assert delta["cpu_share_pct"] == pytest.approx(100.0)
    assert delta["primary_irq"] == "125"


def test_interrupts_counter_reset_detected():
    before = prof.parse_proc_interrupts(SAMPLE_INTERRUPTS_AFTER, irq_pattern="xhci_hcd")
    after = prof.parse_proc_interrupts(SAMPLE_INTERRUPTS_BEFORE, irq_pattern="xhci_hcd")
    delta = prof.delta_interrupts(before, after, duration_s=8.0, target_cpu=5)
    assert delta["reset_detected"] is True
    assert delta["irq_per_s"] is None


def test_softirqs_parse_and_delta():
    before = prof.parse_proc_softirqs(SAMPLE_SOFTIRQS_BEFORE)
    after = prof.parse_proc_softirqs(SAMPLE_SOFTIRQS_AFTER)
    delta = prof.delta_softirqs(before, after, duration_s=8.0, target_cpu=5)
    assert delta["NET_RX"]["cpu_delta"] == 80000
    assert delta["NET_RX"]["cpu_per_s"] == pytest.approx(10000.0)
    assert delta["NET_TX"]["cpu_delta"] == 16000
    assert delta["NET_TX"]["cpu_per_s"] == pytest.approx(2000.0)
    assert delta["TASKLET"]["cpu_delta"] == 80000
    assert delta["HI"]["cpu_delta"] == 8


def test_ethtool_stats_host_and_target_deltas():
    hb = prof.parse_ethtool_stats(SAMPLE_ETHTOOL_HOST_BEFORE)
    ha = prof.parse_ethtool_stats(SAMPLE_ETHTOOL_HOST_AFTER)
    assert hb["wire_mode"] == 2
    assert prof.detect_driver_family(hb) == "usb_dbc_net"

    hd = prof.delta_ethtool_stats(
        hb,
        ha,
        duration_s=8.0,
        tx_bytes_delta=4_400_000_000,
        rx_bytes_delta=2_000_000_000,
    )
    assert hd["driver_family"] == "usb_dbc_net"
    assert hd["tx_superframes_delta"] == 80000
    assert hd["tx_subframes_delta"] == 320000
    assert hd["avg_tx_pkts_per_sf"] == pytest.approx(4.0)
    assert hd["avg_tx_bytes_per_sf"] == pytest.approx(55000.0)
    assert hd["avg_rx_pkts_per_sf"] == pytest.approx(2.0)
    assert hd["avg_rx_bytes_per_sf"] == pytest.approx(25000.0)
    assert hd["rx_page_pool_slow_allocs_delta"] == 1000
    assert hd["rx_page_pool_recycles_delta"] == 79000
    assert hd["v5_crc_err_delta"] == 0
    assert hd["v5_seq_gaps_delta"] == 4
    assert hd["tx_urb_starved"] == 0
    assert hd["rx_resubmit_delta"] == 80000

    tb = prof.parse_ethtool_stats(SAMPLE_ETHTOOL_TARGET_BEFORE)
    ta = prof.parse_ethtool_stats(SAMPLE_ETHTOOL_TARGET_AFTER)
    assert prof.detect_driver_family(tb) == "xhci_dbc_net"
    td = prof.delta_ethtool_stats(tb, ta, duration_s=8.0)
    assert td["tx_urb_starved"] == 12
    assert td["tx_evt_short_residual_delta"] == 1
    assert td["tx_td_bounce_pkts_delta"] == 8000
    assert td["tx_td_align_copies_delta"] == 2
    assert td["resets"] == []


def test_ethtool_reset_flagged():
    hb = prof.parse_ethtool_stats(SAMPLE_ETHTOOL_HOST_AFTER)
    ha = prof.parse_ethtool_stats(SAMPLE_ETHTOOL_HOST_BEFORE)
    hd = prof.delta_ethtool_stats(hb, ha, duration_s=8.0)
    assert hd["counter_reset"] is True
    assert "tx_superframes" in hd["resets"]
    assert hd["avg_tx_pkts_per_sf"] is None
    assert hd["rx_resubmit_delta"] is None


def test_perf_report_two_column_children_vs_self():
    rep_txt = (
        "# Total Lost Samples: 0\n"
        "# Samples: 2K of event 'cpu_core/cycles/P'\n"
        "# Children      Self  Command  Shared Object      Symbol\n"
        "    25.00%    19.00%  swapper  [kernel.kallsyms]  [k] crc32c_x86_3way\n"
        "    10.50%     4.25%  swapper  [kernel.kallsyms]  [k] xhci_irq\n"
    )
    parsed = prof.parse_perf_report(rep_txt)
    assert parsed["samples"] == 2000
    assert parsed["symbols"][0]["children_pct"] == pytest.approx(25.00)
    assert parsed["symbols"][0]["overhead_pct"] == pytest.approx(19.00)
    assert parsed["symbols"][1]["children_pct"] == pytest.approx(10.50)
    assert parsed["symbols"][1]["overhead_pct"] == pytest.approx(4.25)
    assert parsed["category_totals"]["crc32c"] == pytest.approx(19.00)
    assert parsed["category_totals"]["xhci_hcd"] == pytest.approx(4.25)


def test_net_dev_and_mpstat_and_perf_stat():
    nd = prof.parse_proc_net_dev(SAMPLE_NET_DEV, "sl1")
    assert nd == {
        "rx_bytes": 4_000_000_000,
        "rx_packets": 320_000,
        "rx_errs": 0,
        "rx_drop": 0,
        "tx_bytes": 4_400_000_000,
        "tx_packets": 360_000,
        "tx_errs": 0,
        "tx_drop": 0,
    }

    mp = prof.parse_mpstat(SAMPLE_MPSTAT)
    assert 5 in mp["average"]
    assert mp["average"][5]["irq"] == pytest.approx(4.50)
    assert mp["average"][5]["soft"] == pytest.approx(23.90)
    assert mp["average"][5]["sys"] == pytest.approx(8.75)
    assert mp["average"][5]["idle"] == pytest.approx(62.10)
    assert len(mp["samples"][5]) == 2

    ps = prof.parse_perf_stat(SAMPLE_PERF_STAT)
    assert ps["cycles"] == 14_000_000_000
    assert ps["instructions"] == 21_000_000_000
    assert ps["ipc"] == pytest.approx(1.5)
    assert ps["cache_misses"] == 14_000_000
    assert ps["cache_miss_pct"] == pytest.approx(4.0)
    assert ps["irq_entries"] == 80_000
    assert ps["softirq_entries"] == 160_000
    assert ps["elapsed_s"] == pytest.approx(7.000123456)


def test_perf_report_symbol_extractor():
    parsed = prof.parse_perf_report(SAMPLE_PERF_REPORT, limit=5)
    assert parsed["samples"] == 2400
    assert parsed["lost_samples"] == 0
    assert parsed["event"] == "cpu_core/cycles/P"
    syms = parsed["symbols"]
    assert len(syms) == 5
    assert syms[0]["symbol"] == "crc32c_x86_3way"
    assert syms[0]["overhead_pct"] == pytest.approx(19.42)
    assert syms[0]["category"] == "crc32c"
    assert syms[1]["category"] == "page_pool_alloc"
    assert syms[2]["category"] == "usb_dbc_net"
    assert syms[3]["category"] == "skb_copy"
    assert syms[4]["category"] == "xhci_hcd"
    assert parsed["category_totals"]["crc32c"] == pytest.approx(19.42)


def test_derived_metrics_cycles_per_packet():
    derived = prof.compute_derived_metrics(
        duration_s=8.0,
        tx_bytes_delta=4_400_000_000,
        rx_bytes_delta=100_000_000,
        tx_packets_delta=360_000,
        rx_packets_delta=40_000,
        ethtool_delta={
            "tx_superframes_delta": 80_000,
            "rx_superframes_delta": 10_000,
            "avg_tx_pkts_per_sf": 4.5,
            "avg_tx_bytes_per_sf": 55_000.0,
        },
        mpstat_cpu5={"irq": 4.5, "soft": 23.9, "sys": 8.75, "idle": 62.1},
        perf_stat={"cycles": 14_000_000_000, "instructions": 21_000_000_000, "elapsed_s": 8.0},
        perf_report={"category_totals": {"crc32c": 19.42}},
    )
    assert derived["tx_gbps"] == pytest.approx(4.4)
    assert derived["rx_gbps"] == pytest.approx(0.1)
    assert derived["total_gbps"] == pytest.approx(4.5)
    assert derived["urbs_per_s"] == pytest.approx(11250.0)
    assert derived["bytes_per_urb"] == pytest.approx(55_000.0)
    assert derived["cpu_cycles_per_packet"] == pytest.approx(35_000.0)
    assert derived["cycles_source"] == "measured_pmu"
    assert derived["pcore5_headroom_pct"] == pytest.approx(62.1)
    assert derived["pcore5_irq_soft_pct"] == pytest.approx(28.4)
    assert derived["crc32c_overhead_pct"] == pytest.approx(19.42)


@pytest.mark.parametrize(
    ("name", "ethtool_delta", "mpstat_cpu5", "perf_cat", "tx_gbps", "expected"),
    [
        (
            "hub_turnaround",
            {
                "v5_crc_err_delta": 0,
                "tx_urb_starved": 0,
                "rx_page_pool_ring_full_delta": 0,
                "rx_page_pool_slow_allocs_delta": 0,
                "rx_superframes_delta": 80_000,
                "tx_evt_short_residual_delta": 0,
            },
            {"irq": 4.0, "soft": 18.0, "sys": 8.0, "idle": 69.0},
            {"crc32c": 8.0},
            4.4,
            "HUB_TURNAROUND_BOUND",
        ),
        (
            "pcore_softirq",
            {
                "v5_crc_err_delta": 0,
                "tx_urb_starved": 0,
                "rx_page_pool_ring_full_delta": 0,
                "rx_page_pool_slow_allocs_delta": 0,
                "rx_superframes_delta": 80_000,
                "tx_evt_short_residual_delta": 0,
            },
            {"irq": 12.0, "soft": 58.0, "sys": 20.0, "idle": 8.0},
            {"crc32c": 6.0},
            4.8,
            "PCORE_SOFTIRQ_BOUND",
        ),
        (
            "urb_ring_starved",
            {
                "v5_crc_err_delta": 0,
                "tx_urb_starved": 25,
                "rx_page_pool_ring_full_delta": 0,
                "rx_page_pool_slow_allocs_delta": 0,
                "rx_superframes_delta": 80_000,
                "tx_evt_short_residual_delta": 0,
            },
            {"irq": 4.0, "soft": 20.0, "sys": 10.0, "idle": 65.0},
            {"crc32c": 4.0},
            3.2,
            "URB_RING_STARVED",
        ),
        (
            "crc_bound_errors",
            {
                "v5_crc_err_delta": 7,
                "tx_urb_starved": 0,
                "rx_page_pool_ring_full_delta": 0,
                "rx_page_pool_slow_allocs_delta": 0,
                "rx_superframes_delta": 80_000,
                "tx_evt_short_residual_delta": 0,
            },
            {"irq": 5.0, "soft": 20.0, "sys": 10.0, "idle": 64.0},
            {"crc32c": 10.0},
            3.8,
            "CRC_BOUND",
        ),
        (
            "crc_bound_compute",
            {
                "v5_crc_err_delta": 0,
                "tx_urb_starved": 0,
                "rx_page_pool_ring_full_delta": 0,
                "rx_page_pool_slow_allocs_delta": 0,
                "rx_superframes_delta": 80_000,
                "tx_evt_short_residual_delta": 0,
            },
            {"irq": 5.0, "soft": 40.0, "sys": 30.0, "idle": 20.0},
            {"crc32c": 26.5},
            4.2,
            "CRC_BOUND",
        ),
    ],
)
def test_bottleneck_classifier_all_four_regimes(
    name, ethtool_delta, mpstat_cpu5, perf_cat, tx_gbps, expected
):
    result = prof.classify_bottleneck(
        ethtool_delta=ethtool_delta,
        mpstat_cpu5=mpstat_cpu5,
        perf_category_totals=perf_cat,
        total_gbps=tx_gbps,
        via_hub=True,
        b_max_burst=0,
    )
    assert result["regime"] == expected, name
    assert result["reasons"]


def test_bottleneck_classifier_unknown_on_missing_data():
    result = prof.classify_bottleneck(
        ethtool_delta={},
        mpstat_cpu5=None,
        perf_category_totals={},
        total_gbps=None,
    )
    assert result["regime"] == "UNKNOWN"
    assert result["status"] == "COULD_NOT_LOOK"


@pytest.mark.parametrize(
    ("kwargs", "expect_reset"),
    [
        (
            {
                "ethtool_delta": {"counter_reset": True, "resets": ["tx_superframes"]},
                "mpstat_cpu5": {"irq": 4.0, "soft": 10.0, "sys": 4.0, "idle": 82.0},
                "perf_category_totals": {},
                "total_gbps": 2.2,
            },
            True,
        ),
        (
            {
                "ethtool_delta": {"v5_crc_err_delta": 0, "tx_urb_starved": 0},
                "mpstat_cpu5": None,
                "perf_category_totals": {},
                "total_gbps": 2.2,
            },
            False,
        ),
        (
            {
                "ethtool_delta": {"v5_crc_err_delta": 0, "tx_urb_starved": 0},
                "mpstat_cpu5": {"irq": 0.0, "soft": 0.0, "sys": 0.0, "idle": 100.0},
                "perf_category_totals": {},
                "total_gbps": 0.0,
            },
            False,
        ),
        (
            {
                "ethtool_delta": {"v5_crc_err_delta": 0, "tx_urb_starved": 0},
                "mpstat_cpu5": {"irq": 0.0, "soft": 0.0, "sys": 0.0, "idle": 100.0},
                "perf_category_totals": {},
                "total_gbps": None,
            },
            False,
        ),
    ],
)
def test_bottleneck_classifier_fail_closed_reset_missing_cpu_zero_gbps(kwargs, expect_reset):
    result = prof.classify_bottleneck(via_hub=True, b_max_burst=0, **kwargs)
    assert result["regime"] == "UNKNOWN"
    assert result["status"] == "COULD_NOT_LOOK"
    assert result["counter_reset"] is expect_reset


def test_analyze_snapshots_reset_never_classifies_hub_bound():
    before = (
        f"===TS===\n100.0\n===INTERRUPTS===\n{SAMPLE_INTERRUPTS_BEFORE}"
        f"===SOFTIRQS===\n{SAMPLE_SOFTIRQS_BEFORE}"
        f"===ETHTOOL_S===\n{SAMPLE_ETHTOOL_HOST_AFTER}"
        "===NET_DEV===\n"
        "  sl1: 3950000000 315000 0 0 0 0 0 0 4400000000 360000 0 0 0 0 0 0\n"
    )
    after = (
        f"===TS===\n108.0\n===INTERRUPTS===\n{SAMPLE_INTERRUPTS_AFTER}"
        f"===SOFTIRQS===\n{SAMPLE_SOFTIRQS_AFTER}"
        f"===ETHTOOL_S===\n{SAMPLE_ETHTOOL_HOST_BEFORE}"
        "===NET_DEV===\n"
        "  sl1: 4000000000 320000 0 0 0 0 0 0 4000000000 320000 0 0 0 0 0 0\n"
    )
    rep = prof.analyze_snapshots(
        iface="sl1",
        before_text=before,
        after_text=after,
        mpstat_text=SAMPLE_MPSTAT,
        via_hub=True,
        b_max_burst=0,
    )
    assert rep["counter_reset"] is True
    assert "tx_bytes" in rep["net_dev_resets"]
    assert rep["bottleneck"]["regime"] == "UNKNOWN"
    assert rep["bottleneck"]["status"] == "COULD_NOT_LOOK"
    assert rep["bottleneck"]["counter_reset"] is True


def test_analyze_snapshots_empty_ethtool_returns_unknown():
    before = (
        f"===TS===\n100.0\n===INTERRUPTS===\n{SAMPLE_INTERRUPTS_BEFORE}"
        f"===SOFTIRQS===\n{SAMPLE_SOFTIRQS_BEFORE}"
        "===ETHTOOL_S===\n"
        "===NET_DEV===\n"
        "  sl1: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
    )
    after = (
        f"===TS===\n108.0\n===INTERRUPTS===\n{SAMPLE_INTERRUPTS_AFTER}"
        f"===SOFTIRQS===\n{SAMPLE_SOFTIRQS_AFTER}"
        "===ETHTOOL_S===\n"
        "===NET_DEV===\n"
        "  sl1: 0 0 0 0 0 0 0 0 800000000 65000 0 0 0 0 0 0\n"
    )
    rep = prof.analyze_snapshots(
        iface="sl1",
        before_text=before,
        after_text=after,
        mpstat_text=SAMPLE_MPSTAT,
        via_hub=True,
        b_max_burst=0,
    )
    assert rep["derived"]["total_gbps"] == pytest.approx(0.8)
    assert rep["ethtool"]["deltas"] == {}
    assert rep["bottleneck"]["regime"] == "UNKNOWN"
    assert rep["bottleneck"]["status"] == "COULD_NOT_LOOK"


@pytest.mark.parametrize("err", ["EPERM", "EACCES", "EBUSY"])
def test_xdp_probe_inconclusive_errnos_return_unknown(err):
    raw = {
        "iface": "sl1",
        "driver": "usb_dbc_net",
        "config_xdp_sockets": "y",
        "config_xdp_sockets_diag": "n",
        "xdp_attached": False,
        "xdp_ndo_xmit_param": "Y",
        "has_ndo_bpf": True,
        "has_ndo_xsk_wakeup": False,
        "zerocopy_bind_ok": False,
        "zerocopy_bind_errno": err,
        "copy_bind_ok": False,
        "copy_bind_errno": err,
        "active_probe_performed": True,
    }
    res = prof.parse_xdp_probe_result(raw)
    assert res["xdp_zerocopy_supported"] == "UNKNOWN"
    assert res["xdp_copy_supported"] == "UNKNOWN"
    assert res["status"] == "COULD_NOT_LOOK"
    assert res["gap"] is not None
    assert "inconclusive" in res["gap"]
    assert err in res["gap"]
    assert "lacks XDP_SETUP_XSK_POOL" not in res["gap"]


@pytest.mark.parametrize("err", ["EOPNOTSUPP", "ENOTSUP", "EAFNOSUPPORT", "ENOENT"])
def test_xdp_probe_unsupported_errnos_return_false(err):
    raw = {
        "iface": "sl1",
        "driver": "usb_dbc_net",
        "config_xdp_sockets": "y",
        "config_xdp_sockets_diag": "n",
        "xdp_attached": False,
        "xdp_ndo_xmit_param": "Y",
        "has_ndo_bpf": True,
        "has_ndo_xsk_wakeup": False,
        "zerocopy_bind_ok": False,
        "zerocopy_bind_errno": err,
        "copy_bind_ok": True,
        "copy_bind_errno": None,
        "active_probe_performed": True,
    }
    res = prof.parse_xdp_probe_result(raw)
    assert res["xdp_zerocopy_supported"] is False
    assert res["xdp_copy_supported"] is True
    assert res["status"] == "OK"
    assert res["gap"] is not None
    assert "lacks XDP_SETUP_XSK_POOL" in res["gap"]


def test_xdp_probe_unknown_kconfig_returns_unknown(monkeypatch):
    raw_unknown = {
        "iface": "sl1",
        "driver": "usb_dbc_net",
        "config_xdp_sockets": "unknown",
        "config_xdp_sockets_diag": "unknown",
        "xdp_attached": False,
        "xdp_ndo_xmit_param": "Y",
        "has_ndo_bpf": True,
        "has_ndo_xsk_wakeup": False,
        "zerocopy_bind_ok": False,
        "zerocopy_bind_errno": "ENOTSUP",
        "copy_bind_ok": True,
        "copy_bind_errno": None,
        "active_probe_performed": True,
    }
    res = prof.parse_xdp_probe_result(raw_unknown)
    assert res["xdp_sockets_compiled"] == "UNKNOWN"
    assert res["xdp_sockets_diag_compiled"] == "UNKNOWN"
    assert res["status"] == "COULD_NOT_LOOK"
    assert res["gap"] is not None
    assert "COULD_NOT_LOOK" in res["gap"]
    assert "lacks CONFIG_XDP_SOCKETS" not in res["gap"]

    # Also verify _read_kconfig_flag handles unreadable config files without crashing
    monkeypatch.setattr(Path, "is_file", lambda self: True)

    def _raise_perm(self, *args, **kwargs):
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "read_text", _raise_perm)
    assert prof._read_kconfig_flag("CONFIG_XDP_SOCKETS") == "unknown"


@pytest.mark.parametrize(
    ("rc", "stdout", "raises"),
    [
        (1, "", False),
        (0, "{not-valid-json", False),
        (0, "[]", False),
        (0, "", True),
    ],
)
def test_xdp_probe_ip_link_failure_returns_unknown(monkeypatch, rc, stdout, raises):
    class _Proc:
        returncode = rc
        stdout_val = stdout

        def __init__(self):
            self.stdout = stdout

    def _fake_run(*args, **kwargs):
        if raises:
            raise OSError("ip missing")
        return _Proc()

    monkeypatch.setattr(prof.subprocess, "run", _fake_run)
    monkeypatch.setattr(prof, "_read_kconfig_flag", lambda flag: "y" if flag == "CONFIG_XDP_SOCKETS" else "n")
    res = prof.check_xdp_support("sl1", probe_bind=False)
    assert res["xdp_attached"] == "UNKNOWN"
    assert res["status"] == "COULD_NOT_LOOK"


@pytest.mark.parametrize(
    ("payload", "expected_attached", "expected_status"),
    [
        ('[{"ifname": "sl1", "xdp": []}]', "UNKNOWN", "COULD_NOT_LOOK"),
        ('[{"ifname": "sl1", "xdp": null}]', "UNKNOWN", "COULD_NOT_LOOK"),
        ('[{"ifname": "sl1", "xdp": {"attached": "yes"}}]', "UNKNOWN", "COULD_NOT_LOOK"),
        ('[{"ifname": "sl1"}]', False, "OK"),
        ('[{"ifname": "sl1", "xdp": {"attached": false}}]', False, "OK"),
        ('[{"ifname": "sl1", "xdp": {"attached": true}}]', True, "OK"),
    ],
)
def test_xdp_probe_xdp_field_shapes(monkeypatch, payload, expected_attached, expected_status):
    class _Proc:
        returncode = 0
        stdout = payload

    monkeypatch.setattr(prof.subprocess, "run", lambda *a, **k: _Proc())
    monkeypatch.setattr(prof, "_read_kconfig_flag", lambda flag: "y" if flag == "CONFIG_XDP_SOCKETS" else "n")
    monkeypatch.setattr(prof, "_probe_af_xdp_bind", lambda ifidx, flags: (True, None))
    monkeypatch.setattr(Path, "is_file", lambda self: str(self).endswith("/ifindex"))
    monkeypatch.setattr(Path, "read_text", lambda self, **k: "5\n")
    res = prof.check_xdp_support("sl1", probe_bind=True)
    assert res["xdp_attached"] == expected_attached
    assert res["status"] == expected_status


def test_ethtool_missing_crc_counter_is_none_and_fails_closed():
    before_txt = "NIC statistics:\n     tx_superframes: 100\n     rx_superframes: 100\n"
    after_txt = "NIC statistics:\n     tx_superframes: 200\n     rx_superframes: 200\n"
    eth_d = prof.delta_ethtool_stats(
        prof.parse_ethtool_stats(before_txt),
        prof.parse_ethtool_stats(after_txt),
        duration_s=8.0,
    )
    assert eth_d["v5_crc_err_delta"] is None

    cls = prof.classify_bottleneck(
        ethtool_delta=eth_d,
        mpstat_cpu5={"irq": 4.0, "soft": 10.0, "sys": 4.0, "idle": 82.0},
        perf_category_totals={},
        total_gbps=2.2,
        via_hub=True,
        b_max_burst=0,
    )
    assert cls["regime"] == "UNKNOWN"
    assert cls["status"] == "COULD_NOT_LOOK"
    assert "CRC" in cls["reasons"][0]

    # Positive control: explicit 0 is measured 0 and permits classification
    eth_d_zero = prof.delta_ethtool_stats(
        prof.parse_ethtool_stats(before_txt + "     rx_v5_crc_err: 0\n"),
        prof.parse_ethtool_stats(after_txt + "     rx_v5_crc_err: 0\n"),
        duration_s=8.0,
    )
    assert eth_d_zero["v5_crc_err_delta"] == 0
    cls_ok = prof.classify_bottleneck(
        ethtool_delta=eth_d_zero,
        mpstat_cpu5={"irq": 4.0, "soft": 10.0, "sys": 4.0, "idle": 82.0},
        perf_category_totals={},
        total_gbps=2.2,
        via_hub=True,
        b_max_burst=0,
    )
    assert cls_ok["regime"] == "HUB_TURNAROUND_BOUND"
    assert cls_ok["status"] == "OK"


def test_xdp_probe_unprobed_reports_unknown():
    raw_unprobed = {
        "iface": "sl1",
        "driver": "usb_dbc_net",
        "config_xdp_sockets": "y",
        "config_xdp_sockets_diag": "n",
        "xdp_attached": False,
        "xdp_ndo_xmit_param": "Y",
        "has_ndo_bpf": True,
        "has_ndo_xsk_wakeup": False,
        "zerocopy_bind_ok": None,
        "zerocopy_bind_errno": "NOT_PROBED",
        "copy_bind_ok": None,
        "copy_bind_errno": "NOT_PROBED",
        "active_probe_performed": False,
    }
    res = prof.parse_xdp_probe_result(raw_unprobed)
    assert res["xdp_zerocopy_supported"] == "UNKNOWN"
    assert res["xdp_copy_supported"] == "UNKNOWN"
    assert res["active_probe_performed"] is False
    assert "--probe-bind" in res["gap"]


def test_xdp_probe_parsing():
    raw_no_zc = {
        "iface": "sl1",
        "driver": "usb_dbc_net",
        "config_xdp_sockets": "y",
        "config_xdp_sockets_diag": "n",
        "xdp_attached": False,
        "xdp_ndo_xmit_param": "Y",
        "has_ndo_bpf": True,
        "has_ndo_xsk_wakeup": False,
        "zerocopy_bind_errno": "EOPNOTSUPP",
        "copy_bind_errno": None,
        "copy_bind_ok": True,
    }
    res = prof.parse_xdp_probe_result(raw_no_zc)
    assert res["xdp_sockets_compiled"] is True
    assert res["xdp_zerocopy_supported"] is False
    assert res["xdp_copy_supported"] is True
    assert res["native_xdp_available"] is True
    assert "ndo_xsk_wakeup" in res["gap"]

    raw_zc = dict(
        raw_no_zc,
        has_ndo_xsk_wakeup=True,
        zerocopy_bind_errno=None,
        zerocopy_bind_ok=True,
    )
    res_zc = prof.parse_xdp_probe_result(raw_zc)
    assert res_zc["xdp_zerocopy_supported"] is True
    assert res_zc["gap"] is None


def test_perf_report_k_suffix_and_trailing_space_perf_stat():
    rep_txt = (
        "# Total Lost Samples: 0\n"
        "# Samples: 3K of event 'cpu_core/cycles/P'\n"
        "# Event count (approx.): 3440769907\n"
        "    18.66%  swapper  [kernel.kallsyms]  [k] crc32c_x86_3way\n"
    )
    parsed = prof.parse_perf_report(rep_txt)
    assert parsed["samples"] == 3000
    assert parsed["event"] == "cpu_core/cycles/P"

    stat_txt = (
        " Performance counter stats for 'CPU(s) 5':\n\n"
        "     3,441,185,938      cpu_core/cycles/                                                      \n"
        "     2,042,998,821      cpu_core/instructions/                                                \n"
        "        62,527,853      cpu_core/cache-references/                                            \n"
        "        32,550,563      cpu_core/cache-misses/                                                \n"
        "       4.001967553 seconds time elapsed\n"
    )
    ps = prof.parse_perf_stat(stat_txt)
    assert ps["cycles"] == 3_441_185_938
    assert ps["instructions"] == 2_042_998_821
    assert ps["ipc"] == pytest.approx(2_042_998_821 / 3_441_185_938)
    assert ps["cache_miss_pct"] == pytest.approx(100.0 * 32_550_563 / 62_527_853)


def test_cli_offline_analyze(tmp_path, capsys):
    before = tmp_path / "before.txt"
    after = tmp_path / "after.txt"
    mpstat_f = tmp_path / "mpstat.txt"
    perf_f = tmp_path / "perf.txt"
    stat_f = tmp_path / "stat.txt"

    before.write_text(
        f"===TS===\n100.0\n===INTERRUPTS===\n{SAMPLE_INTERRUPTS_BEFORE}"
        f"===SOFTIRQS===\n{SAMPLE_SOFTIRQS_BEFORE}"
        f"===ETHTOOL_S===\n{SAMPLE_ETHTOOL_HOST_BEFORE}"
        "===NET_DEV===\n"
        "  sl1: 3950000000 315000 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
    )
    after.write_text(
        f"===TS===\n108.0\n===INTERRUPTS===\n{SAMPLE_INTERRUPTS_AFTER}"
        f"===SOFTIRQS===\n{SAMPLE_SOFTIRQS_AFTER}"
        f"===ETHTOOL_S===\n{SAMPLE_ETHTOOL_HOST_AFTER}"
        "===NET_DEV===\n"
        "  sl1: 4000000000 320000 0 0 0 0 0 0 4400000000 360000 0 0 0 0 0 0\n"
    )
    mpstat_f.write_text(SAMPLE_MPSTAT)
    perf_f.write_text(SAMPLE_PERF_REPORT)
    stat_f.write_text(SAMPLE_PERF_STAT)

    rc = prof.main(
        [
            "analyze",
            "--iface",
            "sl1",
            "--before",
            str(before),
            "--after",
            str(after),
            "--mpstat",
            str(mpstat_f),
            "--perf-report",
            str(perf_f),
            "--perf-stat",
            str(stat_f),
            "--via-hub",
            "--b-max-burst",
            "0",
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["bottleneck"]["regime"] == "HUB_TURNAROUND_BOUND"
    assert payload["interrupts"]["cpu_irq_per_s"] == pytest.approx(10000.0)
    assert payload["derived"]["tx_gbps"] == pytest.approx(4.4)
    assert payload["perf_report"]["symbols"][0]["symbol"] == "crc32c_x86_3way"


@pytest.mark.parametrize("missing_key", ["tx_ring_full_stops", "tx_evt_unmatched", "tx_evt_stale"])
def test_v6_prof_target_missing_or_vanished_starvation_counters_fail_closed(missing_key):
    tb = prof.parse_ethtool_stats(SAMPLE_ETHTOOL_TARGET_BEFORE)
    ta = prof.parse_ethtool_stats(SAMPLE_ETHTOOL_TARGET_AFTER)

    # Vanished mid-window (present in before, absent in after)
    ta_vanished = dict(ta)
    ta_vanished.pop(missing_key)
    d_vanished = prof.delta_ethtool_stats(tb, ta_vanished, duration_s=8.0)
    assert d_vanished["driver_family"] == "xhci_dbc_net"
    assert d_vanished["tx_urb_starved"] is None
    cls_vanished = prof.classify_bottleneck(
        ethtool_delta=d_vanished,
        mpstat_cpu5={"irq": 4.0, "soft": 10.0, "sys": 4.0, "idle": 82.0},
        perf_category_totals={},
        total_gbps=2.2,
        via_hub=True,
        b_max_burst=0,
    )
    assert cls_vanished["regime"] == "UNKNOWN"
    assert cls_vanished["status"] == "COULD_NOT_LOOK"

    # Absent in both snapshots on target family
    tb_missing = dict(tb)
    tb_missing.pop(missing_key)
    d_missing = prof.delta_ethtool_stats(tb_missing, ta_vanished, duration_s=8.0)
    assert d_missing["driver_family"] == "xhci_dbc_net"
    assert d_missing["tx_urb_starved"] is None
    cls_missing = prof.classify_bottleneck(
        ethtool_delta=d_missing,
        mpstat_cpu5={"irq": 4.0, "soft": 10.0, "sys": 4.0, "idle": 82.0},
        perf_category_totals={},
        total_gbps=2.2,
        via_hub=True,
        b_max_burst=0,
    )
    assert cls_missing["regime"] == "UNKNOWN"
    assert cls_missing["status"] == "COULD_NOT_LOOK"

    # Positive control: host usb_dbc_net omits target-only markers and stays 0 / OK
    hb = prof.parse_ethtool_stats(SAMPLE_ETHTOOL_HOST_BEFORE)
    ha = prof.parse_ethtool_stats(SAMPLE_ETHTOOL_HOST_AFTER)
    hd = prof.delta_ethtool_stats(hb, ha, duration_s=8.0)
    assert hd["driver_family"] == "usb_dbc_net"
    assert hd["tx_urb_starved"] == 0

    # Positive control: target xhci_dbc_net with all three starvation counters at 0 stays 0 / OK
    ta_zero = dict(ta, tx_ring_full_stops=0, tx_evt_unmatched=0, tx_evt_stale=0, tx_evt_short_residual=0)
    td_zero = prof.delta_ethtool_stats(tb, ta_zero, duration_s=8.0)
    assert td_zero["tx_urb_starved"] == 0
    cls_ok = prof.classify_bottleneck(
        ethtool_delta=td_zero,
        mpstat_cpu5={"irq": 4.0, "soft": 10.0, "sys": 4.0, "idle": 82.0},
        perf_category_totals={},
        total_gbps=2.2,
        via_hub=True,
        b_max_burst=0,
    )
    assert cls_ok["regime"] == "HUB_TURNAROUND_BOUND"
    assert cls_ok["status"] == "OK"


def test_v6_prof_perf_report_multi_pmu_weighting_and_distinct_events():
    # Hybrid PMU same event with event_count -> event_count_weighted (not naive sum 70%)
    rep_ev = (
        "# Total Lost Samples: 0\n"
        "# Samples: 2400 of event 'cpu_core/cycles/P'\n"
        "# Event count (approx.): 1800\n"
        "    50.00%  swapper  [kernel.kallsyms]  [k] crc32c_x86_3way\n"
        "    50.00%  swapper  [kernel.kallsyms]  [k] intel_idle\n"
        "#\n"
        "# Samples: 600 of event 'cpu_atom/cycles/P'\n"
        "# Event count (approx.): 200\n"
        "    20.00%  swapper  [kernel.kallsyms]  [k] crc32c_x86_3way\n"
        "    80.00%  swapper  [kernel.kallsyms]  [k] xhci_irq\n"
    )
    parsed_ev = prof.parse_perf_report(rep_ev)
    assert parsed_ev["aggregation"] == "event_count_weighted"
    assert parsed_ev["event_count"] == 2000
    assert parsed_ev["samples"] == 3000
    assert parsed_ev["category_totals"]["crc32c"] == pytest.approx(47.0)
    assert parsed_ev["category_totals"]["idle"] == pytest.approx(45.0)
    assert parsed_ev["category_totals"]["xhci_hcd"] == pytest.approx(8.0)
    assert len(parsed_ev["events"]) == 2
    assert parsed_ev["events"][0]["category_totals"]["crc32c"] == pytest.approx(50.0)
    assert parsed_ev["events"][1]["category_totals"]["crc32c"] == pytest.approx(20.0)

    # Hybrid PMU same event missing event_count -> sample_weighted
    rep_samp = (
        "# Samples: 2000 of event 'cpu_core/cycles/P'\n"
        "    60.00%  swapper  [kernel.kallsyms]  [k] crc32c_x86_3way\n"
        "    40.00%  swapper  [kernel.kallsyms]  [k] intel_idle\n"
        "# Samples: 500 of event 'cpu_atom/cycles/P'\n"
        "    20.00%  swapper  [kernel.kallsyms]  [k] crc32c_x86_3way\n"
        "    80.00%  swapper  [kernel.kallsyms]  [k] xhci_irq\n"
    )
    parsed_samp = prof.parse_perf_report(rep_samp)
    assert parsed_samp["aggregation"] == "sample_weighted"
    assert parsed_samp["samples"] == 2500
    assert parsed_samp["category_totals"]["crc32c"] == pytest.approx(52.0)

    # Distinct events must never be summed or mixed
    rep_distinct = (
        "# Samples: 1000 of event 'cpu_core/cycles/P'\n"
        "# Event count (approx.): 10000\n"
        "    30.00%  swapper  [kernel.kallsyms]  [k] crc32c_x86_3way\n"
        "# Samples: 500 of event 'cpu_core/cache-misses/P'\n"
        "# Event count (approx.): 5000\n"
        "    80.00%  swapper  [kernel.kallsyms]  [k] crc32c_x86_3way\n"
    )
    parsed_distinct = prof.parse_perf_report(rep_distinct)
    assert parsed_distinct["aggregation"] == "primary_block_only"
    assert parsed_distinct["category_totals"]["crc32c"] == pytest.approx(30.0)
    assert len(parsed_distinct["events"]) == 2


@pytest.mark.parametrize(
    ("payload", "expected_attached", "expected_status"),
    [
        (
            '[{"ifname": "sl1", "xdp": {"mode": 1, "attached": [{"mode": 1, "prog": {"id": 42}}]}}]',
            True,
            "OK",
        ),
        ('[{"ifname": "sl1", "xdp": {"mode": 2, "attached": []}}]', True, "OK"),
        ('[{"ifname": "sl1", "xdp": {"mode": 0, "attached": []}}]', False, "OK"),
        ('[{"ifname": "sl1", "xdp": {"attached": []}}]', "UNKNOWN", "COULD_NOT_LOOK"),
        ('[{"ifname": "sl1", "xdp": {"mode": -1, "attached": []}}]', "UNKNOWN", "COULD_NOT_LOOK"),
        ('[{"ifname": "sl1", "xdp": {"mode": 0, "attached": [null]}}]', "UNKNOWN", "COULD_NOT_LOOK"),
    ],
)
def test_v6_prof_xdp_probe_iproute2_619_list_shape(
    monkeypatch, payload, expected_attached, expected_status
):
    class _Proc:
        returncode = 0
        stdout = payload

    monkeypatch.setattr(prof.subprocess, "run", lambda *a, **k: _Proc())
    monkeypatch.setattr(prof, "_read_kconfig_flag", lambda flag: "y" if flag == "CONFIG_XDP_SOCKETS" else "n")
    monkeypatch.setattr(prof, "_probe_af_xdp_bind", lambda ifidx, flags: (True, None))
    monkeypatch.setattr(Path, "is_file", lambda self: str(self).endswith("/ifindex"))
    monkeypatch.setattr(Path, "read_text", lambda self, **k: "5\n")
    res = prof.check_xdp_support("sl1", probe_bind=True)
    assert res["xdp_attached"] == expected_attached
    assert res["status"] == expected_status
