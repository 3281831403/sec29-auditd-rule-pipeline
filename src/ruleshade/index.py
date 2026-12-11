"""Coverage marks over accepted rules.

Rules are grouped by the pair they watch, that is by system call and field, because
only rules on the same pair can shadow one another.  Inside a group the rules are
taken in precedence order.  A rule is dead when some earlier rule in its group
covers everything it matches: an equality covers the same equality, a prefix
covers a narrower prefix or an equality that begins with it, a lower bound covers
a higher one and an upper bound covers a lower one, and an inequality covers
nothing.

A system call's rules are ordered by triage weight, then precedence, then intake
order, so a reader can stop at the first rule under the floor or once the take is
full.  The payload packs each record as a positional array under one magic.
"""

from __future__ import annotations

import json

from . import Tally

_MAGIC = "AR1"


def _covers(a_op, a_val, b_op, b_val):
    """Tell whether one comparison covers everything another one matches."""
    if a_op == "eq":
        return b_op == "eq" and a_val == b_val
    if a_op == "prefix":
        return b_op in ("prefix", "eq") and b_val.startswith(a_val)
    if a_op in ("ge", "le"):
        if b_op != a_op or not a_val.isdigit() or not b_val.isdigit():
            return False
        if a_op == "ge":
            return int(b_val) >= int(a_val)
        return int(b_val) <= int(a_val)
    return False


def _rank(records_by_id, ids):
    return sorted(ids, key=lambda rid: (-records_by_id[rid]["score"],
                                        records_by_id[rid]["order"], rid))


def _rebuild(records):
    """Assemble every view a batch needs from its records alone."""
    by_id = {record["id"]: record for record in records}
    table = {}
    for record in records:
        table.setdefault(record["syscall"], []).append(record["id"])
    for key, ids in table.items():
        table[key] = _rank(by_id, ids)
    dead = {}
    for record in records:
        if record["broken"] == 1:
            dead.setdefault(record["syscall"], []).append(record["id"])
    for key, ids in dead.items():
        dead[key] = _rank(by_id, ids)
    return {
        "records": list(records),
        "by_id": by_id,
        "table": table,
        "dead": dead,
        "buckets": sorted(table),
    }


def _resolve(records, tally):
    """Mark every rule that an earlier rule in its group already covers."""
    groups = {}
    for record in records:
        groups.setdefault((record["syscall"], record["field"]), []).append(record)
    for group in groups.values():
        group.sort(key=lambda record: (record["order"], record["id"]))
        earlier = []
        for record in group:
            tally.add(1)
            dead = 0
            for other in earlier:
                tally.add(1)
                if _covers(other["opcode"], other["value"],
                           record["opcode"], record["value"]):
                    dead = 1
                    break
            record["broken"] = dead
            earlier.append(record)
            tally.add(1)


def assemble(records, tally=None):
    """Mark the dead rules, then file every rule under its call."""
    tally = Tally() if tally is None else tally
    _resolve(records, tally)
    for record in records:
        tally.add(1)
    return _rebuild(records)


def dump(index):
    """Write the table out as bytes."""
    payload = {
        "m": _MAGIC,
        "r": [[record["id"], record["rule"], record["syscall"], record["field"],
         record["opcode"], record["value"], record["action"], record["order"],
         record["tag"], record["score"], record["broken"]]
         for record in index["records"]],
        "t": {key: list(ids) for key, ids in index["table"].items()},
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def load(data):
    """Rebuild a table from :func:`dump` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown batch payload")
    records = [{
            "id": row[0],
            "rule": row[1],
            "syscall": row[2],
            "field": row[3],
            "opcode": row[4],
            "value": row[5],
            "action": row[6],
            "order": row[7],
            "tag": row[8],
            "score": row[9],
            "broken": row[10],
        } for row in payload["r"]]
    index = _rebuild(records)
    table = {key: list(ids) for key, ids in payload["t"].items()}
    if table != index["table"]:
        raise ValueError("table does not match records")
    return index
