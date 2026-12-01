"""Extractive answer generator: picks the sentences that best match the question, with citations.

It stands in for an LLM so the project runs offline. The security guarantee does not depend
on it: whatever generator you plug in only ever receives chunks the user is allowed to see.
"""
import re

from .text import tokenize


def generate(query, chunks, max_sentences=2):
    if not chunks:
        return "I couldn't find anything you have access to that answers this.", []
    q = set(tokenize(query))
    scored = []
    for rank, c in enumerate(chunks):
        for s in re.split(r"(?<=[.!?])\s+", c["text"]):
            overlap = len(q & set(tokenize(s)))
            if overlap:
                scored.append((overlap + c["score"], -rank, s, c["doc_id"]))
    if not scored:
        return "I couldn't find anything you have access to that answers this.", []
    scored.sort(reverse=True)
    picked, cites = [], []
    for _, _, s, d in scored[:max_sentences]:
        picked.append(f"{s} [{d}]")
        if d not in cites:
            cites.append(d)
    return " ".join(picked), cites
