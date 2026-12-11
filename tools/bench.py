"""Print every counted target beside its limit for this repository.

Usage, from the repository root::

    python tools/bench.py

The batch is generated below, so a reading moves only when the implementation
moves.  One line per target: value, comparison, limit, verdict.  The final line
is the same set of readings as JSON.
"""

from __future__ import annotations

import gc
import json
import random
import re
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ruleshade import Tally, index, pipeline  # noqa: E402

CORPUS = 420
BAD = 18
QUERIES = 34
CAPACITY = 8

LARGE_CORPUS = 4200
LARGE_BAD = 180
LARGE_QUERIES = 340

ACC_MIN = 0.95
QOPS_MAX = 450
QOPS_ONE_MAX = 166
WARM_RATIO_MAX = 0.05
BYTES_MAX = 29081
BUILD_MAX = 4143
LARGE_QOPS_MAX = 3956
LARGE_MEM_MAX = 3950250
ACCEPTED = CORPUS - BAD
LARGE_ACCEPTED = LARGE_CORPUS - LARGE_BAD

CAPACITIES = (0, 2, 4, 6)

SYSCALLS = ("open", "openat", "execve", "unlink", "rename", "setuid", "mount",
            "ptrace")
BUCKETS = SYSCALLS
FIELDS = ("path", "uid", "gid", "inode", "subj")
OPCODES = ("eq", "prefix", "ge", "le", "ne")
ACTIONS = ("allow", "deny", "log")
TAGS = ("cred", "net", "fs", "mod", "priv")
NUMBER_FIELDS = ("uid", "gid")
FLOORS = (0, 15, 30, 40)
TAKE_MAX = 40
ORDER_MAX = 999

_RULE = re.compile(r"^r\d{3}$")
_VALUE = re.compile(r"^[A-Za-z0-9_./-]{1,24}$")

ACTION_RISK = {"deny": 2, "allow": 1, "log": 0}
OPCODE_RISK = {"eq": 1, "prefix": 2, "ge": 1, "le": 1, "ne": 0}

EXPECTED_FIELDS = {
    "accepted",
    "rejected",
    "reject_reasons",
    "records",
    "syscalls",
    "requests",
    "hits",
    "slot_hits",
    "slot_misses",
    "top_tags",
    "version",
}
HIT_FIELDS = {"id", "rule", "syscall", "field", "opcode", "value", "action",
              "order", "score"}
CODES = ("bad_shape", "bad_rule", "bad_syscall", "bad_field", "bad_opcode",
         "bad_value", "bad_action", "bad_order", "bad_tag")

WORDS = ("/etc", "/usr/lib", "/var/log", "/home", "/opt/app", "etc_shadow",
         "usr_bin", "var_spool")
TAILS = ("_a", "_b", "x", "y", "/conf")


def _score(action, opcode):
    return ACTION_RISK[action] * 20 + OPCODE_RISK[opcode] * 3


def make_lines(seed, n):
    """Deterministic rules: precedence wanders, many rules copy an earlier one."""
    rng = random.Random(seed)
    history = {}
    out = []
    order = 0
    for position in range(n):
        syscall = rng.choice(SYSCALLS)
        field = rng.choice(FIELDS)
        pool = history.get((syscall, field), [])
        covered = rng.choice(pool) if pool and rng.random() < 0.42 else None
        if field in NUMBER_FIELDS:
            if covered is None:
                opcode = rng.choice(("eq", "ge", "le", "ne"))
                value = str(rng.randrange(0, 65536))
            else:
                opcode = covered["opcode"]
                if opcode == "ge":
                    value = str(int(covered["value"]) + rng.randrange(0, 50))
                elif opcode == "le":
                    value = str(max(0, int(covered["value"]) - rng.randrange(0, 50)))
                else:
                    opcode = "eq"
                    value = covered["value"]
        else:
            if covered is None:
                opcode = rng.choice(("eq", "prefix", "ne"))
                value = rng.choice(WORDS)
            else:
                opcode = covered["opcode"]
                if opcode == "prefix":
                    value = (covered["value"] + rng.choice(TAILS))[:24]
                else:
                    opcode = "eq"
                    value = covered["value"]
        action = rng.choice(ACTIONS)
        tag = rng.choice(TAGS)
        step = rng.randrange(1, 5)
        if position and rng.random() < 0.12:
            order = max(0, order - rng.randrange(1, 4))
        else:
            order = min(ORDER_MAX, order + step)
        rule = "r%03d" % (position % 1000)
        sys_text = syscall.upper() if rng.random() < 0.08 else syscall
        out.append("|".join([rule, sys_text, field, opcode, value, action,
                             str(order), tag]))
        history.setdefault((syscall, field), []).append(
            {"opcode": opcode, "value": value})
    return out


def bad_lines():
    """Eighteen broken lines: two by each of the nine refusal codes."""
    return [
        "r001|open|path|eq|/etc/passwd|deny|10",
        "r001|open|path|eq|/etc/passwd|deny|10|fs|extra",
        "r01|open|path|eq|/etc/passwd|deny|10|fs",
        "rule1|open|path|eq|/etc/passwd|deny|10|fs",
        "r001|sys_open|path|eq|/etc/passwd|deny|10|fs",
        "r002|syscall|path|eq|/etc/passwd|deny|11|fs",
        "r001|open|file|eq|/etc/passwd|deny|10|fs",
        "r001|open||eq|/etc/passwd|deny|10|fs",
        "r001|open|path|match|/etc/passwd|deny|10|fs",
        "r001|open|path|eq||deny|10|fs",
        "r001|open|path|eq|/etc/passwd;rm|deny|10|fs",
        "r001|open|path|prefix|%s|deny|10|fs" % ("x" * 30),
        "r001|open|uid|ge|abc|deny|10|cred",
        "r001|open|path|le|10|deny|10|fs",
        "r001|open|path|eq|/etc/passwd|block|10|fs",
        "r001|open|path|eq|/etc/passwd|deny|1000|fs",
        "r001|open|path|eq|/etc/passwd|deny|ten|fs",
        "r001|open|path|eq|/etc/passwd|deny|10|misc",
    ]


def malformed_18():
    """Eighteen broken lines with the same spread as :func:`bad_lines`."""
    return list(bad_lines())


def batch_with_rejects(seed, total, bad):
    """A batch of ``total`` lines that carries ``bad`` broken ones."""
    good = make_lines(seed, total - bad)
    noisy = (bad_lines() * ((bad + 17) // 18))[:bad]
    half = len(good) // 2
    return good[:half] + noisy + good[half:]


def fold_lines(seed, n):
    """The batch with every system call shouted."""
    out = []
    for line in make_lines(seed, n):
        parts = line.split("|")
        parts[1] = parts[1].upper()
        out.append("|".join(parts))
    return out


def _covers(a_op, a_val, b_op, b_val):
    if a_op == "eq":
        return b_op == "eq" and a_val == b_val
    if a_op == "prefix":
        return b_op in ("eq", "prefix") and b_val.startswith(a_val)
    if a_op in ("ge", "le"):
        if b_op != a_op or not a_val.isdigit() or not b_val.isdigit():
            return False
        if a_op == "ge":
            return int(b_val) >= int(a_val)
        return int(b_val) <= int(a_val)
    return False


def parse_reference(lines):
    """Independent reading of a batch, used as ground truth."""
    records = []
    for line in lines:
        parts = line.strip().split("|")
        if len(parts) != 8:
            continue
        rule, syscall, field, opcode, value, action, order_text, tag = parts
        if not _RULE.match(rule):
            continue
        syscall = syscall.lower()
        if syscall not in SYSCALLS or field not in FIELDS:
            continue
        if opcode not in OPCODES or not _VALUE.match(value):
            continue
        if opcode in ("ge", "le") and (field not in NUMBER_FIELDS or not value.isdigit()):
            continue
        if action not in ACTIONS or tag not in TAGS:
            continue
        if not order_text.isdigit() or int(order_text) > ORDER_MAX:
            continue
        records.append({
            "id": len(records),
            "rule": rule,
            "syscall": syscall,
            "field": field,
            "opcode": opcode,
            "value": value,
            "action": action,
            "order": int(order_text),
            "tag": tag,
            "score": _score(action, opcode),
            "broken": 0,
        })
    _resolve(records)
    return records


def _resolve(records):
    groups = {}
    for record in records:
        groups.setdefault((record["syscall"], record["field"]), []).append(record)
    for group in groups.values():
        group.sort(key=lambda record: (record["order"], record["id"]))
        earlier = []
        for record in group:
            dead = 0
            for other in earlier:
                if _covers(other["opcode"], other["value"],
                           record["opcode"], record["value"]):
                    dead = 1
                    break
            record["broken"] = dead
            earlier.append(record)


def _hit(record):
    return {
        "id": record["id"],
        "rule": record["rule"],
        "syscall": record["syscall"],
        "field": record["field"],
        "opcode": record["opcode"],
        "value": record["value"],
        "action": record["action"],
        "order": record["order"],
        "score": record["score"],
    }


def reference_hits(records, spec):
    got = [
        _hit(record) for record in records
        if record["syscall"] == spec["syscall"]
        and record["broken"] == 1
        and record["score"] >= spec["min_score"]
    ]
    got.sort(key=lambda hit: (-hit["score"], hit["order"], hit["id"]))
    return got[: spec["take"]]


def spec_at(syscall, floor, take):
    return {"syscall": syscall, "min_score": floor, "take": take}


def make_specs(seed, n, take=5):
    rng = random.Random(seed)
    return [spec_at(rng.choice(SYSCALLS), rng.choice(FLOORS), take) for _ in range(n)]


def f1(got, want):
    got_ids = {hit["id"] for hit in got}
    want_ids = {hit["id"] for hit in want}
    if not want_ids:
        return 1.0 if not got_ids else 0.0
    if not got_ids:
        return 0.0
    common = len(got_ids & want_ids)
    if not common:
        return 0.0
    precision = common / len(got_ids)
    recall = common / len(want_ids)
    return 2 * precision * recall / (precision + recall)


def ids(hits):
    return [hit["id"] for hit in hits]


BAD_SPECS = [
    "not a question",
    None,
    17,
    {},
    {"syscall": SYSCALLS[0], "min_score": 0},
    {"syscall": SYSCALLS[0], "min_score": 0, "take": 5, "extra": 1},
    {"syscall": "", "min_score": 0, "take": 5},
    {"syscall": "sys_open", "min_score": 0, "take": 5},
    {"syscall": SYSCALLS[0], "min_score": 0, "take": 0},
    {"syscall": SYSCALLS[0], "min_score": 0, "take": 41},
    {"syscall": SYSCALLS[0], "min_score": -1, "take": 5},
    {"syscall": SYSCALLS[0], "min_score": 51, "take": 5},
    {"syscall": SYSCALLS[0], "min_score": True, "take": 5},
    {"syscall": SYSCALLS[0], "min_score": 0, "take": True},
    {"syscall": 5, "min_score": 0, "take": 5},
]


def readings():
    out = []
    lines = batch_with_rejects(21, CORPUS, BAD)
    reference = parse_reference(lines)

    tally = Tally()
    state = pipeline.open_batch(lines, capacity=CAPACITY, tally=tally)
    out.append(("intake units", tally.units, "<=", BUILD_MAX))
    report = pipeline.summary(state)
    out.append(("accepted records", report["accepted"], "==", ACCEPTED))
    out.append(("payload bytes", len(index.dump(state["index"])), "<=", BYTES_MAX))

    asked = pipeline.open_batch(lines, capacity=CAPACITY)
    scores = []
    for spec in make_specs(31, QUERIES):
        scores.append(f1(pipeline.ask(asked, spec)["hits"], reference_hits(reference, spec)))
    out.append(("mean overlap", round(sum(scores) / len(scores), 4), ">=", ACC_MIN))
    out.append(("question units", asked["tally"].units, "<=", QOPS_MAX))

    tight = pipeline.open_batch(lines, capacity=CAPACITY)
    for spec in make_specs(32, QUERIES, take=1):
        pipeline.ask(tight, spec)
    out.append(("take1 units", tight["tally"].units, "<=", QOPS_ONE_MAX))

    warm = pipeline.open_batch(lines, capacity=CAPACITY)
    warm_specs = [spec_at(BUCKETS[i % 3], FLOORS[i % 4], 5) for i in range(8)]
    before = warm["tally"].units
    first = [pipeline.ask(warm, spec)["hits"] for spec in warm_specs]
    first_cost = warm["tally"].units - before
    before = warm["tally"].units
    second = [pipeline.ask(warm, spec)["hits"] for spec in warm_specs]
    second_cost = warm["tally"].units - before
    out.append(("warm ratio", round(0.0 if not first_cost else second_cost / first_cost, 3),
                "<=", WARM_RATIO_MAX))
    wrong = sum(
        1 for spec, hits in zip(warm_specs, second)
        if ids(hits) != ids(reference_hits(reference, spec))
    )
    out.append(("warm mismatch", wrong + (0 if first == second else 1), "==", 0))

    large_lines = batch_with_rejects(71, LARGE_CORPUS, LARGE_BAD)
    large_reference = parse_reference(large_lines)
    large = pipeline.open_batch(large_lines, capacity=CAPACITY)
    large_scores = []
    for spec in make_specs(201, LARGE_QUERIES):
        large_scores.append(
            f1(pipeline.ask(large, spec)["hits"], reference_hits(large_reference, spec))
        )
    out.append(("tenfold overlap", round(sum(large_scores) / len(large_scores), 4),
                ">=", ACC_MIN))
    out.append(("tenfold units", large["tally"].units, "<=", LARGE_QOPS_MAX))

    memory_lines = batch_with_rejects(72, LARGE_CORPUS, LARGE_BAD)
    gc.collect()
    tracemalloc.start()
    memory_state = pipeline.open_batch(memory_lines, capacity=CAPACITY)
    for spec in make_specs(202, 100):
        pipeline.ask(memory_state, spec)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    out.append(("tenfold peak", peak, "<=", LARGE_MEM_MAX))

    faulty = pipeline.open_batch(bad_lines())
    out.append(("faulty refused", pipeline.summary(faulty)["rejected"], "==", 18))

    probe = pipeline.open_batch(make_lines(22, 80), capacity=CAPACITY)
    leaked = 0
    for spec in BAD_SPECS[:12]:
        try:
            answer = pipeline.ask(probe, spec)
            if answer.get("ok"):
                leaked += 1
        except Exception:
            leaked += 1
    out.append(("invalid accepted", leaked, "==", 0))

    one = pipeline.open_batch(make_lines(23, CORPUS), capacity=CAPACITY)
    two = pipeline.open_batch(make_lines(23, CORPUS), capacity=CAPACITY)
    out.append(("same payload", 1 if index.dump(one["index"]) == index.dump(two["index"]) else 0,
                "==", 1))
    out.append(("same summary", 1 if pipeline.summary_text(one) == pipeline.summary_text(two) else 0,
                "==", 1))
    out.append(("summary keys", len(pipeline.summary(one)), "==", len(EXPECTED_FIELDS)))
    return out


def main():
    print("%-22s %14s   %-12s %s" % ("target", "value", "threshold", "verdict"))
    failures = 0
    try:
        measured = readings()
    except Exception as exc:  # pragma: no cover - the shipped build can raise
        print("measurement failed: %r" % (exc,))
        return 1
    metrics = {}
    for name, value, op, limit in measured:
        if op == "<=":
            ok = value <= limit
        elif op == ">=":
            ok = value >= limit
        else:
            ok = value == limit
        failures += 0 if ok else 1
        metrics[name] = value
        print("%-22s %14s   %-12s %s" % (name, value, op + " " + str(limit),
                                         "PASS" if ok else "FAIL"))
    print("\n%d/%d targets met" % (len(measured) - failures, len(measured)))
    print("METRICS " + json.dumps(metrics, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
