# src/openpii_vault/tokenization.py
from __future__ import annotations

import os
import base64
import hmac
import hashlib
from dataclasses import dataclass
from typing import Optional, Protocol, Literal

TokenMode = Literal["hmac", "fpe"]


class FPEProvider(Protocol):
    """Pluggable FPE provider: deterministic, format-preserving, tweakable."""
    def encrypt(self, plaintext: str, *, tweak: bytes, key_version: str) -> str: ...
    def decrypt(self, token: str, *, tweak: bytes, key_version: str) -> str: ...


@dataclass
class TokenizationConfig:
    mode: TokenMode = "hmac"
    # HMAC mode
    hmac_secret: Optional[bytes] = None
    # FPE mode
    fpe_provider: Optional[FPEProvider] = None
    fpe_key_version: str = "v1"


def _require(ok: bool, msg: str):
    if not ok:
        raise ValueError(msg)


# ---------- Back-compat + core HMAC helpers ----------

def _hmac_token_core(value: str, subject_salt_b64: str, secret: bytes) -> str:
    salt = base64.b64decode(subject_salt_b64)
    return hmac.new(secret, salt + value.encode("utf-8"), hashlib.sha256).hexdigest()


def hmac_token(*args, **kwargs) -> str:
    """
    Backward-compatible HMAC interface.

    Supported forms:
      - New: hmac_token(value, subject_salt_b64, secret)
             (secret may be bytes or base64-encoded str)
      - Legacy: hmac_token(subject_salt_b64, value)
                (secret loaded from env OPENPII_HMAC_SECRET_B64)
      - KW: hmac_token(value=..., subject_salt_b64=..., secret=...)

    In CI, set:
      OPENPII_HMAC_SECRET_B64: base64-of-32-bytes
    """
    if len(args) == 3 and not kwargs:
        value, subject_salt_b64, secret = args
        if isinstance(secret, str):
            secret = base64.b64decode(secret)
        return _hmac_token_core(value, subject_salt_b64, secret)

    if len(args) == 2 and not kwargs:
        subject_salt_b64, value = args
        secret_b64 = os.environ.get("OPENPII_HMAC_SECRET_B64")
        if not secret_b64:
            raise TypeError(
                "Legacy hmac_token(salt_b64, value) called but OPENPII_HMAC_SECRET_B64 is not set"
            )
        secret = base64.b64decode(secret_b64)
        return _hmac_token_core(value, subject_salt_b64, secret)

    # keyword path
    value = kwargs.get("value")
    subject_salt_b64 = kwargs.get("subject_salt_b64")
    secret = kwargs.get("secret")
    if isinstance(secret, str):
        secret = base64.b64decode(secret)
    if not (value and subject_salt_b64 and secret):
        raise TypeError("hmac_token requires (value, subject_salt_b64, secret)")
    return _hmac_token_core(value, subject_salt_b64, secret)  # type: ignore[arg-type]


# ---------- FPE helpers ----------

def fpe_token(value: str, subject_salt_b64: str, provider: FPEProvider, key_version: str) -> str:
    tweak = base64.b64decode(subject_salt_b64)
    return provider.encrypt(value, tweak=tweak, key_version=key_version)


# ---------- Unified tokenization ----------

def tokenize_value(value: str, subject_salt_b64: str, cfg: TokenizationConfig) -> str:
    if cfg.mode == "hmac":
        _require(cfg.hmac_secret is not None, "hmac_secret required for HMAC mode")
        return _hmac_token_core(value, subject_salt_b64, cfg.hmac_secret)  # type: ignore[arg-type]
    if cfg.mode == "fpe":
        _require(cfg.fpe_provider is not None, "fpe_provider required for FPE mode")
        return fpe_token(value, subject_salt_b64, cfg.fpe_provider, cfg.fpe_key_version)  # type: ignore[arg-type]
    raise ValueError(f"Unknown tokenization mode: {cfg.mode}")
