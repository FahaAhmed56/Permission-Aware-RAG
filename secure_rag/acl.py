"""Access control. The ONE rule every chunk is checked against, at query time."""
import hashlib
from dataclasses import dataclass, field


@dataclass
class Principal:
    id: str
    tenant: str
    roles: list = field(default_factory=list)

    def fingerprint(self):
        """Stable id for "everything that decides what this user may see". Used to scope the cache."""
        return hashlib.sha256(f"{self.tenant}|{','.join(sorted(self.roles))}".encode()).hexdigest()[:16]


def can_access(user: Principal, chunk_meta: dict) -> bool:
    """Same tenant AND at least one shared role. Deny by default."""
    return chunk_meta["tenant"] == user.tenant and bool(set(user.roles) & set(chunk_meta["allowed_roles"]))
