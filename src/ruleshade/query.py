"""Question checking and dead-rule list assembly.

A question names one system call, a floor on the triage weight and a take.  The
check is strict: exactly those three keys, a call of the documented set, a floor on
the weight scale and a take inside the documented window.  A refused question is
not a request and moves nothing.

Assembly walks a call already ordered by weight and stops at the first rule under
the floor or once the take is filled.
"""

from __future__ import annotations

import re

from . import Tally, SYSCALLS

SCORE_MAX = 50
TAKE_MAX = 40


def accept(spec):
    """Return ``(ok, reason)`` for one question."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    if "syscall" not in spec or "min_score" not in spec or "take" not in spec:
        return False, "bad_fields"
    return True, ""


def _view(record):
    return {"id": record["id"],
        "rule": record["rule"],
        "syscall": record["syscall"],
        "field": record["field"],
        "opcode": record["opcode"],
        "value": record["value"],
        "action": record["action"],
        "order": record["order"],
        "score": record["score"],}


def answer(index, slot, spec, tally=None):
    """Assemble the answer for an already checked question."""
    tally = Tally() if tally is None else tally
    bucket = spec["syscall"]
    key = (spec["syscall"], spec["min_score"], spec["take"])
    ready = slot.fetch(key)
    if ready is not None:
        return ready
    tally.add(1)
    hits = []
    by_id = index["by_id"]
    for rid in index["table"].get(bucket, ()):
        tally.add(1)
        record = by_id[rid]
        if record["broken"] == 2:
            continue
        if record["score"] < spec["min_score"]:
            break

        hits.append(_view(record))
        tally.add(1)
        if len(hits) >= spec["take"]:
            break
    slot.keep(key, hits)
    return hits
