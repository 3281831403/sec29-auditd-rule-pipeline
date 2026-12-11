"""Intake for audit rule lines.

A line has eight bar-separated fields: rule identifier, system call, field,
comparison, value, action, precedence and tag.  A rule identifier is ``r``
followed by three digits.  The value is up to twenty four characters drawn from
letters, digits, dot, slash, underscore and dash; a range comparison on a numeric
field must carry a plain decimal.  Precedence is a plain decimal below one
thousand.

The exporter sometimes shouts the system call in upper case, so the call is folded
on the way in.  A malformed line never reaches the table.
"""

from __future__ import annotations

import re
import sys

from . import Tally, SYSCALLS

FIELDS = ("path", "uid", "gid", "inode", "subj")
OPCODES = ("eq", "prefix", "ge", "le", "ne")
ACTIONS = ("allow", "deny", "log")
TAGS = ("cred", "net", "fs", "mod", "priv")
NUMBER_FIELDS = ("uid", "gid")
ORDER_MAX = 999
_RULE = re.compile(r"^r\d{3}$")
_VALUE = re.compile(r"^[A-Za-z0-9_./-]{1,24}$")
ACTION_RISK = {"deny": 2, "allow": 1, "log": 0}
OPCODE_RISK = {"eq": 1, "prefix": 2, "ge": 1, "le": 1, "ne": 0}
_SYSCALL_LOWER = {name: name for name in SYSCALLS}
_SYSCALL_LOWER.update({name.upper(): name for name in SYSCALLS})
_FIELD_SET = frozenset(FIELDS)
_OPCODE_SET = frozenset(OPCODES)
_TAG_SET = frozenset(TAGS)


def _intern(text):
    return sys.intern(text)


def score_of(action, opcode):
    """Triage weight of one rule."""
    return ACTION_RISK[action] * 20 + OPCODE_RISK[opcode] * 3


def take(lines, tally=None):
    """Split raw lines into records; returns ``(records, refused)``."""
    tally = Tally() if tally is None else tally
    records = []
    refused = {}

    def refuse(code):
        refused[code] = refused.get(code, 0) + 1

    for line in lines:
        tally.add(1)
        parts = line.strip().split("|")
        if len(parts) != 8:
            refuse("bad_shape")
            continue
        rule, syscall, field, opcode, value, action, order_text, tag = parts
        if not _RULE.match(rule):
            refuse("bad_rule")
            continue
        syscall = _SYSCALL_LOWER.get(syscall, syscall)
        if syscall not in SYSCALLS:
            refuse("bad_syscall")
            continue
        if field not in _FIELD_SET:
            refuse("bad_field")
            continue
        if opcode not in _OPCODE_SET:
            refuse("bad_opcode")
            continue
        if not _VALUE.match(value):
            refuse("bad_value")
            continue
        if opcode in ("ge", "le") and (field not in NUMBER_FIELDS
                                       or not value.isdigit()):
            refuse("bad_value")
            continue
        if action not in ACTION_RISK:
            refuse("bad_action")
            continue
        if not order_text.isdigit() or int(order_text) > ORDER_MAX:
            refuse("bad_order")
            continue
        if tag not in _TAG_SET:
            refuse("bad_tag")
            continue
        tally.add(2)
        records.append({
            "id": len(records),
            "rule": _intern(rule),
            "syscall": _intern(syscall),
            "field": _intern(field),
            "opcode": _intern(opcode),
            "value": _intern(value),
            "action": _intern(action),
            "order": int(order_text),
            "tag": _intern(tag),
            "score": ACTION_RISK[action] * 20 + OPCODE_RISK[opcode] * 3,
            "broken": 0,
        })
    return records, refused
