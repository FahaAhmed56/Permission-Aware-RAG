"""Semantic cache: reuse an answer if a new question is very similar to an earlier one.

scope="global"     -> the classic tutorial version. Key = question only.  LEAKS across users.
scope="permission" -> key also includes the user's tenant + role fingerprint.  Safe.
"""
import numpy as np


class SemanticCache:
    def __init__(self, threshold=0.85, scope="permission"):
        self.threshold, self.scope = threshold, scope
        self.entries = []            # (scope_key, vector, payload)
        self.hits = self.misses = 0

    def _key(self, user):
        return "*" if self.scope == "global" else user.fingerprint()

    def get(self, user, qvec):
        key = self._key(user)
        best, best_sim = None, self.threshold
        for k, v, payload in self.entries:
            if k == key:
                sim = float(v @ qvec)
                if sim >= best_sim:
                    best, best_sim = payload, sim
        if best is None:
            self.misses += 1
        else:
            self.hits += 1
        return best

    def put(self, user, qvec, payload):
        self.entries.append((self._key(user), qvec, payload))

    def clear(self):
        self.entries.clear()
