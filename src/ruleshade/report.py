"""Batch summary.

Eleven fixed keys and nothing else: the intake counters, the table totals, the two
store counters, the three busiest tags and a version.  The text form is the same
document with sorted keys, so two runs over one batch render byte for byte the same
text.
"""

from __future__ import annotations

import json


def _busiest(records):
    counts = {}
    for record in records:
        key = record["tag"]
        counts[key] = counts.get(key, 0) + 1
    return sorted(counts, key=lambda key: (-counts[key], key))[:3]


def digest(state):
    """Collect the counters for a batch."""
    stats = state["stats"]
    counters = state["slot"].counters()
    index = state["index"]
    return {
        "accepted": int(stats["accepted"]),
        "rejected": int(stats["rejected"]),
        "reject_reasons": dict(stats["reject_reasons"]),
        "records": len(index["records"]),
        "syscalls": len(index["buckets"]),
        "requests": int(stats.get("requests", 0)),
        "hits": int(stats.get("hits", 0)),
        "slot_hits": int(counters["hits"]),
        "slot_misses": int(counters["misses"]),
        "top_tags": _busiest(index["records"]),
        "version": "1",
    }


def render(report):
    """Render a summary as text."""
    return json.dumps(report, indent=1, sort_keys=True)
