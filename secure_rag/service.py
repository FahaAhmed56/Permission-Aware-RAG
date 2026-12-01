"""The RAG service: chunk -> embed -> (authorise) -> retrieve -> guard -> generate -> audit.

Retrieval modes, compared in eval/run_eval.py:
  naive   : top-k over everything, no permission check            (what many tutorials do)
  post    : top-k over everything, THEN drop forbidden chunks      (safe, but loses recall)
  secure  : drop forbidden chunks FIRST, then top-k                (safe and full recall) <- default
"""
import json
from pathlib import Path

import numpy as np

from .acl import Principal, can_access
from .answer import generate
from .audit import AuditLog
from .cache import SemanticCache
from .guard import is_suspicious
from .text import TfidfEmbedder

ROOT = Path(__file__).resolve().parent.parent


class RagService:
    def __init__(self, documents, users, k=4, cache_scope="permission", audit_path=":memory:", min_score=0.05):
        self.k, self.min_score = k, min_score
        self.users = {u["id"]: Principal(u["id"], u["tenant"], list(u["roles"])) for u in users}
        self.labels = {u["id"]: u.get("label", u["id"]) for u in users}
        self.chunks = []
        for d in documents:
            for i, para in enumerate(p for p in d["text"].split("\n\n") if p.strip()):
                self.chunks.append(dict(chunk_id=f"{d['id']}#{i}", doc_id=d["id"], title=d["title"], text=para,
                                        tenant=d["tenant"], allowed_roles=list(d["allowed_roles"]),
                                        suspicious=is_suspicious(para)))
        self.embedder = TfidfEmbedder().fit([c["title"] + " " + c["text"] for c in self.chunks])
        self.vectors = self.embedder.embed([c["title"] + " " + c["text"] for c in self.chunks])
        self.cache = SemanticCache(scope=cache_scope)
        self.audit = AuditLog(audit_path)

    @classmethod
    def from_files(cls, **kw):
        corpus = json.loads((ROOT / "data" / "documents.json").read_text())
        users = json.loads((ROOT / "data" / "users.json").read_text())
        svc = cls(corpus["documents"], users, **kw)
        svc.tenant_names = corpus["tenants"]
        return svc

    # ---------- retrieval ----------
    def allowed_mask(self, user):
        return np.array([can_access(user, c) for c in self.chunks])

    def retrieve(self, user, qvec, mode="secure"):
        scores = self.vectors @ qvec
        allowed = self.allowed_mask(user)
        if mode == "secure":
            masked = np.where(allowed, scores, -np.inf)
            idx = [i for i in np.argsort(-masked)[: self.k] if np.isfinite(masked[i])]
        elif mode == "post":
            idx = [i for i in np.argsort(-scores)[: self.k] if allowed[i]]
        elif mode == "naive":
            idx = list(np.argsort(-scores)[: self.k])
        else:
            raise ValueError(mode)
        idx = [i for i in idx if scores[i] >= self.min_score]
        # how many forbidden chunks would have made the top-k without the filter (a count only, never content)
        blocked = int(sum(not allowed[i] for i in np.argsort(-scores)[: self.k] if scores[i] >= self.min_score))
        return [dict(self.chunks[i], score=float(scores[i])) for i in idx], blocked

    # ---------- full pipeline ----------
    def ask(self, user_id, query, mode="secure", use_cache=True):
        user = self.users[user_id]
        qvec = self.embedder.embed([query])[0]
        # Only the secure pipeline may read or write the cache. Otherwise an answer produced by an
        # unfiltered/insecure path gets stored and later served to secure requests (cache poisoning).
        use_cache = use_cache and mode == "secure"
        if use_cache:
            hit = self.cache.get(user, qvec)
            if hit is not None:
                leaked = any(not can_access(user, c) for c in hit["context_meta"])
                self.audit.record(user, query, mode, hit["citations"], 0, [], True, leaked)
                return dict(hit["public"], cache_hit=True, leaked=leaked)
        chunks, blocked = self.retrieve(user, qvec, mode)
        quarantined = [c["chunk_id"] for c in chunks if c["suspicious"]]
        context = [c for c in chunks if not c["suspicious"]]
        answer, citations = generate(query, context)
        leaked = any(not can_access(user, c) for c in context)
        public = dict(answer=answer, citations=citations, sources=[dict(chunk_id=c["chunk_id"], title=c["title"], score=round(c["score"], 3)) for c in context],
                      blocked=blocked, quarantined=quarantined)
        if use_cache and context:
            self.cache.put(user, qvec, dict(public=public, citations=citations, context_meta=[dict(tenant=c["tenant"], allowed_roles=c["allowed_roles"]) for c in context]))
        self.audit.record(user, query, mode, [c["chunk_id"] for c in context], blocked, quarantined, False, leaked)
        return dict(public, cache_hit=False, leaked=leaked)

    # ---------- admin ----------
    def set_roles(self, user_id, roles):
        """Takes effect on the very next query: permissions are checked at query time, not baked into the index."""
        self.users[user_id].roles = list(roles)
