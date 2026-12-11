"""Question checking and dead-rule list assembly.

A question names one system call, a floor on the triage weight and a take.  The
check is strict: exactly those three keys, a call of the documented set, a floor on
the weight scale and a take inside the documented window.  A refused question is
not a request and moves nothing.

Assembly walks a call already ordered by weight and stops at the first rule under
the floor or once the take is filled.
"""

from __future__ import annotations

from . import Tally, SYSCALLS

SCORE_MAX = 50
TAKE_MAX = 40
KEYS = ("syscall", "min_score", "take")


def accept(spec):
    """Return ``(ok, reason)`` for one question."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    if set(spec) != set(KEYS):
        return False, "bad_fields"
    syscall = spec["syscall"]
    floor = spec["min_score"]
    take = spec["take"]
    if not isinstance(syscall, str) or syscall not in SYSCALLS:
        return False, "bad_syscall"
    if type(floor) is not int or not 0 <= floor <= SCORE_MAX:
        return False, "bad_min_score"
    if type(take) is not int or not 1 <= take <= TAKE_MAX:
        return False, "bad_take"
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
    ok, reason = accept(spec)
    if not ok:
        raise ValueError(reason)
    bucket = spec["syscall"]
    floor = spec["min_score"]
    take = spec["take"]
    key = (bucket, floor, take)
    ready = slot.fetch(key)
    if ready is not None:
        return ready
    tally.add(1)
    hits = []
    by_id = index["by_id"]
    for rid in index["dead"].get(bucket, ()):
        tally.add(1)
        record = by_id[rid]
        if record["score"] < floor:
            break
        hits.append(_view(record))
        tally.add(1)
        if len(hits) >= take:
            break
    slot.keep(key, hits)
    return hits
