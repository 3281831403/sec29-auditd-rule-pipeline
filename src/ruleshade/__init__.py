"""Audit rule precedence review for an inherited rule set.

Stages exchange plain dicts.  These shapes are the frozen contract:

    Record = {"id": int, "rule": str, "syscall": str, "field": str,
              "opcode": str, "value": str, "action": str, "order": int,
              "tag": str, "score": int, "broken": int}
    Hit    = {"id": int, "rule": str, "syscall": str, "field": str,
              "opcode": str, "value": str, "action": str, "order": int,
              "score": int}
    Spec   = {"syscall": str, "min_score": int, "take": int}

``syscall`` is one of :data:`SYSCALLS`.  ``opcode`` is the comparison the rule
applies, ``value`` is what it compares against, and ``order`` is the precedence it
was given; a lower precedence number is evaluated earlier.  ``score`` is an integer
triage weight built from the action and the comparison.  ``broken`` is one when an
earlier rule already covers this rule.

Stages charge abstract units for the items they touch.  A caller may pass a
:class:`Tally`; without one a throw-away tally is charged, so accounting never
survives a call and two runs of one batch read the same.
"""

from __future__ import annotations

__all__ = ["Tally", "SYSCALLS", "__version__"]

__version__ = "1"

SYSCALLS = ("open", "openat", "execve", "unlink", "rename", "setuid", "mount", "ptrace")


class Tally:
    """Abstract work units charged by the stages that touch items."""

    __slots__ = ("units",)

    def __init__(self):
        self.units = 0

    def add(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.units += amount

    def reset(self):
        self.units = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Tally(units=%d)" % self.units
