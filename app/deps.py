"""Shared runtime state, wired up once in main and used by web + DNS."""

import threading

from .challenges import EMPTY_VIEW
from .zone import SnapshotHolder, ZONE


class ChallengeHolder:
    """Atomically-swapped reference to the immutable challenge view."""

    def __init__(self):
        self._lock = threading.Lock()
        self._view = EMPTY_VIEW

    def get(self):
        with self._lock:
            return self._view

    def set(self, view):
        with self._lock:
            self._view = view


class Runtime:
    def __init__(self):
        self.store = None
        self.holder = SnapshotHolder()
        self.challenges = ChallengeHolder()
        # serializes publish+swap so snapshot order matches commit order
        self.publish_lock = threading.Lock()
        # serializes challenge register/delete + view swap, and is also taken
        # by publish so cross-checks against the zone snapshot never interleave
        self.challenge_lock = threading.RLock()
        self.zone = ZONE
        self.dns_query_host = "127.0.0.1"  # where the web UI sends real queries
        self.dns_query_port = 5353
        self.refresh_interval = 2.0  # seconds; DB re-sync safety net


runtime = Runtime()
