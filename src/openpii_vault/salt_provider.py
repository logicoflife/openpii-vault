from __future__ import annotations
from typing import Protocol
import os, base64
from datetime import datetime, timezone

class SaltProvider(Protocol):
    def get_salt_b64(self, subject_id: str) -> str: ...
    def set_salt_b64(self, subject_id: str, salt_b64: str) -> None: ...
    def delete_salt(self, subject_id: str) -> None: ...
    def status(self, subject_id: str) -> str: ...

def new_subject_salt_b64() -> str:
    return base64.b64encode(os.urandom(32)).decode("ascii")

class InMemorySaltProvider:
    def __init__(self): self._store = {}
    def get_salt_b64(self, subject_id: str) -> str:
        row = self._store.get(subject_id)
        if row and row["status"] == "active":
            return row["salt_b64"]
        salt_b64 = new_subject_salt_b64()
        self._store[subject_id] = {"salt_b64": salt_b64, "status": "active",
                                   "created_at": datetime.now(timezone.utc).isoformat()}
        return salt_b64
    def set_salt_b64(self, subject_id: str, salt_b64: str) -> None:
        self._store[subject_id] = {"salt_b64": salt_b64, "status": "active",
                                   "created_at": datetime.now(timezone.utc).isoformat()}
    def delete_salt(self, subject_id: str) -> None:
        if subject_id in self._store:
            self._store[subject_id]["status"] = "erased"
            self._store[subject_id]["erased_at"] = datetime.now(timezone.utc).isoformat()
    def status(self, subject_id: str) -> str:
        return self._store.get(subject_id, {}).get("status", "missing")
