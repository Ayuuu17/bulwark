import hashlib

from . import db


class RateLimit:
    """At most `limit` hits per key within `seconds`, counted in the database.

    A shared count matters on serverless hosts: an in-memory counter would give every new instance
    a fresh allowance, so an attacker could simply spread requests across instances. Keys (client IP
    addresses) are hashed before they're stored, since only equality is needed.
    """

    def __init__(self, name: str, limit: int, seconds: int):
        self.name = name
        self.limit = limit
        self.seconds = seconds

    def hit(self, key: str) -> bool:
        """Record a hit. Returns False if the key is over its limit."""
        digest = hashlib.sha256(key.encode()).hexdigest()[:32]
        return db.rate_limit_hit(f"{self.name}:{digest}", self.limit, self.seconds)
