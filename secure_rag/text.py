"""Tokenising and a from-scratch TF-IDF embedder (no external model, runs offline)."""
import math
import re
from collections import Counter

import numpy as np

STOP = set("a an the and or of to in on for at by is are was were be been with as it its this that these those from "
           "what which who whom how when where why do does did can could should would will may must our your my their "
           "i we you he she they me us them there here not no any all every per than then into about please tell show give".split())


def tokenize(text):
    words = re.findall(r"[a-z0-9]+", text.lower())
    out = []
    for w in words:
        if w in STOP or len(w) < 2:
            continue
        if len(w) > 4 and w.endswith("s") and not w.endswith("ss"):
            w = w[:-1]                      # crude plural stripping: bands -> band
        out.append(w)
    return out


class TfidfEmbedder:
    def fit(self, texts):
        df = Counter()
        for t in texts:
            df.update(set(tokenize(t)))
        n = len(texts)
        self.vocab = {w: i for i, w in enumerate(sorted(df))}
        self.idf = np.array([math.log((1 + n) / (1 + df[w])) + 1 for w in sorted(df)])
        return self

    def embed(self, texts):
        M = np.zeros((len(texts), len(self.vocab)))
        for r, t in enumerate(texts):
            for w, c in Counter(tokenize(t)).items():
                j = self.vocab.get(w)
                if j is not None:
                    M[r, j] = (1 + math.log(c)) * self.idf[j]
        norms = np.linalg.norm(M, axis=1, keepdims=True)
        return M / np.where(norms == 0, 1, norms)
