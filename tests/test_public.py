"""Public checks for the audit rule review.

The rule set below is generated deterministically, so a failure is reproducible.
Nothing here measures a budget; these checks pin the contract the counted targets
rest on: what a batch reports about itself, what a dead rule looks like, how the
weight floor narrows a call, and that a broken line never reaches the table.
"""

from __future__ import annotations

import json
import random
import re

from ruleshade import pipeline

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


def test_batch_reports_clean_and_broken_lines():
    lines = make_lines(11, 46) + bad_lines()
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 46
    assert report["rejected"] == 18
    assert report["records"] == 46
    assert sum(report["reject_reasons"].values()) == 18


def test_hit_shape_and_ranking():
    lines = make_lines(12, 420)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    spec = spec_at(BUCKETS[0], 0, 5)
    answer = pipeline.ask(state, spec)
    assert answer["ok"] is True
    hits = answer["hits"]
    assert isinstance(hits, list)
    want = reference_hits(reference, spec)
    assert want
    assert [hit["id"] for hit in hits] == [hit["id"] for hit in want]
    for hit in hits:
        assert set(hit) == HIT_FIELDS
        assert isinstance(hit["id"], int) and not isinstance(hit["id"], bool)
        assert isinstance(hit["score"], int)
        assert hit["syscall"] == BUCKETS[0]
    order = [(-hit["score"], hit["order"], hit["id"]) for hit in hits]
    assert order == sorted(order)


def test_floor_narrows_the_bucket():
    lines = make_lines(13, 160)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    spec = spec_at(BUCKETS[1], FLOORS[2], 8)
    got = pipeline.ask(state, spec)["hits"]
    assert [hit["id"] for hit in got] == [hit["id"] for hit in reference_hits(reference, spec)]
    assert all(hit["score"] >= FLOORS[2] for hit in got)


def test_broken_lines_stay_out_of_the_payload():
    good = make_lines(14, 24)
    lines = good[:12] + bad_lines() + good[12:]
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 24
    assert report["rejected"] == 18
    assert report["records"] == 24


def test_summary_column_set():
    lines = make_lines(15, 40)
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert set(report) == EXPECTED_FIELDS
    assert report["version"] == "1"
    assert report["accepted"] == 40
    assert isinstance(report["top_tags"], list)
    assert len(report["top_tags"]) <= 3
    assert json.loads(pipeline.summary_text(state)) == report
