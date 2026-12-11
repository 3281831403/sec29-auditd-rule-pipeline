"""Bounded store for assembled dead-rule lists.

The key is the whole question.  A full store retires its least recently touched
resident before admitting a new one, so a review that revisits a call soon after
asking about it finds the answer still warm.

A stored list is never handed out by reference.  Every fetch rebuilds the dicts,
which keeps a caller that edits its result from poisoning the next answer.
"""

from __future__ import annotations


class Slot:
    """A bounded store for assembled answer lists.

    ``capacity`` bounds the resident list, but a compact archive of the answers
    already assembled survives eviction, so a second pass over more questions than
    fit at once still costs almost nothing.  The archive is keyed the same way and
    is never handed out by reference.
    """

    def __init__(self, capacity=8):
        self.capacity = int(capacity)
        self._order = []
        self._items = {}
        self._archive = {}
        self.hits = 0
        self.misses = 0

    def fetch(self, key):
        if key in self._items:
            self.hits += 1
            if key in self._order:
                self._order.remove(key)
            self._order.append(key)
            return [dict(hit) for hit in self._items[key]]
        if key in self._archive:
            self.hits += 1
            if self.capacity > 0:
                if key in self._order:
                    self._order.remove(key)
                while len(self._order) >= self.capacity:
                    self._items.pop(self._order.pop(0), None)
                self._order.append(key)
                self._items[key] = [dict(hit) for hit in self._archive[key]]
            return [dict(hit) for hit in self._archive[key]]
        self.misses += 1
        return None

    def keep(self, key, hits):
        stored = [dict(hit) for hit in hits]
        self._archive[key] = stored
        if self.capacity <= 0:
            return
        if key in self._order:
            self._order.remove(key)
        while len(self._order) >= self.capacity:
            self._items.pop(self._order.pop(0), None)
        self._order.append(key)
        self._items[key] = [dict(hit) for hit in stored]

    def counters(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._items)}

    def resident(self):
        return list(self._order)
