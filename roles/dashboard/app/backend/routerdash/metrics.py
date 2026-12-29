"""Throughput sampler: a daemon thread reads /proc/net/dev byte counters
into a ring buffer; the API returns per-interface byte rates computed from
consecutive samples. Rates (not raw counters) survive client-side page
navigation — the history lives server-side.

Also hosts the DHCP lease-history sampler: unlike throughput, lease counts
are persisted to SQLite (they change slowly and the trend is interesting
across reboots), sampled every lease_sample_minutes and pruned to
lease_history_days."""

import threading
import time
from collections import deque
from typing import Optional

from .config import settings
from .db import db
from .tools import ToolUnavailable, _proc_net_dev, dhcp_leases

SAMPLE_INTERVAL_SECONDS = 5
HISTORY_SECONDS = 3600

_lock = threading.Lock()
_samples: deque = deque()  # (ts, {iface: (rx_bytes, tx_bytes)})
_thread = None


def sample_once() -> None:
    counters = {
        name: (c.get("rx_bytes", 0), c.get("tx_bytes", 0))
        for name, c in _proc_net_dev().items()
    }
    now = time.time()
    with _lock:
        _samples.append((now, counters))
        cutoff = now - HISTORY_SECONDS
        while _samples and _samples[0][0] < cutoff:
            _samples.popleft()


def _sampler_loop() -> None:
    while True:
        try:
            sample_once()
        except Exception:  # never let the sampler thread die noisily
            pass
        time.sleep(SAMPLE_INTERVAL_SECONDS)


def start_sampler() -> None:
    global _thread
    with _lock:
        if _thread is not None and _thread.is_alive():
            return
        _thread = threading.Thread(target=_sampler_loop, daemon=True, name="throughput-sampler")
        _thread.start()


def clear_samples() -> None:
    with _lock:
        _samples.clear()


def rates() -> dict:
    """Per-interface bytes/second between consecutive samples. Interfaces
    missing from either sample of a pair are skipped (hotplug, counter
    resets, sampler restart)."""
    with _lock:
        samples = list(_samples)

    series: dict = {}
    for (t0, c0), (t1, c1) in zip(samples, samples[1:]):
        dt = t1 - t0
        if dt <= 0:
            continue
        for iface, (rx1, tx1) in c1.items():
            if iface not in c0:
                continue
            rx0, tx0 = c0[iface]
            drx, dtx = rx1 - rx0, tx1 - tx0
            if drx < 0 or dtx < 0:
                continue
            series.setdefault(iface, []).append(
                {"ts": round(t1, 3), "rx": round(drx / dt, 1), "tx": round(dtx / dt, 1)}
            )
    return {"interval": SAMPLE_INTERVAL_SECONDS, "series": series}


# --- DHCP lease history (persisted) -------------------------------------------

_lease_thread = None


def sample_leases_once() -> Optional[int]:
    """Count active leases and persist (ts, count); prune past retention.
    Returns None when the DHCP tooling is unavailable (dhcp_dns role not
    applied) — the sampler then simply records nothing."""
    try:
        count = len(dhcp_leases())
    except ToolUnavailable:
        return None
    now = int(time.time())
    cutoff = now - settings.lease_history_days * 86400
    with db() as conn:
        conn.execute("INSERT INTO lease_history (ts, count) VALUES (?, ?)", (now, count))
        conn.execute("DELETE FROM lease_history WHERE ts < ?", (cutoff,))
    return count


def _lease_sampler_loop() -> None:
    from .housekeeping import run_once as run_housekeeping

    while True:
        try:
            sample_leases_once()
        except Exception:  # never let the sampler thread die noisily
            pass
        try:
            run_housekeeping()
        except Exception:
            pass
        time.sleep(max(60, settings.lease_sample_minutes * 60))


def start_lease_sampler() -> None:
    global _lease_thread
    with _lock:
        if _lease_thread is not None and _lease_thread.is_alive():
            return
        _lease_thread = threading.Thread(
            target=_lease_sampler_loop, daemon=True, name="lease-history-sampler"
        )
        _lease_thread.start()


def lease_history(limit: int = 10000) -> dict:
    with db() as conn:
        rows = conn.execute(
            "SELECT ts, count FROM lease_history ORDER BY ts ASC LIMIT ?", (limit,)
        ).fetchall()
    return {
        "interval_seconds": settings.lease_sample_minutes * 60,
        "retention_days": settings.lease_history_days,
        "points": [{"ts": row["ts"], "count": row["count"]} for row in rows],
    }
