# src/openpii_vault/tokenize_cdc_df.py
from __future__ import annotations

import base64
import copy
import json
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple

# --- Prefer project modules; provide lightweight fallbacks if not available ---

try:
    # canonicalizers should export: canonicalize_value(value, pii_type, **opts)
    from .canonicalizers import canonicalize_value as _canonicalize_value
except Exception:
    def _canonicalize_value(v: Any, pii_type: str, **opts) -> str:
        """Fallback canonicalizer (very simple)."""
        if v is None:
            return ""
        s = str(v).strip()
        if pii_type == "email":
            s = s.lower()
        elif pii_type == "phone":
            # keep only digits
            s = "".join(ch for ch in s if ch.isdigit())
        elif pii_type == "name":
            s = " ".join(s.split()).lower()
        elif pii_type == "address":
            s = " ".join(s.split()).lower()
        return s

try:
    # vault_utils should export: make_vault_row(...)
    from .vault_utils import make_vault_row as _make_vault_row
except Exception:
    def _make_vault_row(
        *,
        product_id: str,
        subject_id: str,
        pii_type: str,
        token: str,
        raw_value: str,
        token_mode: str,
        key_version: str,
    ) -> Dict[str, Any]:
        """Safe stub; replace by your envelope-encryption impl in vault_utils."""
        return {
            "product_id": product_id,
            "subject_id": subject_id,
            "pii_type": pii_type,
            "token": token,
            "token_mode": token_mode,
            "key_version": key_version,
            "raw_value_enc": f"STUB:{raw_value}",  # <- replace in real impl
        }

try:
    from .tokenization import TokenizationConfig, tokenize_value
except Exception as e:
    raise ImportError(
        "openpii_vault.tokenization is required. Please add tokenization.py with TokenizationConfig and tokenize_value."
    )

try:
    # Optional: Salt provider interface for fetching per-subject salts
    from .salt_provider import SaltProvider
except Exception:
    SaltProvider = object  # type: ignore


# --------------------------------------------------------------------------------------
# Minimal JSONPath utilities (support: $.a.b, $.a[*].b, $.arr[*])
# --------------------------------------------------------------------------------------

def _split_path(path: str) -> List[str]:
    p = path.strip()
    if p.startswith("$"):
        p = p[1:]
    if p.startswith("."):
        p = p[1:]
    segs: List[str] = []
    for seg in p.split(".") if p else []:
        segs.append(seg)
    return [s for s in segs if s]


def _is_wild(seg: str) -> bool:
    return seg.endswith("[*]")


def _seg_name(seg: str) -> str:
    return seg[:-3] if _is_wild(seg) else seg


@dataclass
class _PathRef:
    """Reference to a location for set/replace: (parent, key_or_index)."""
    parent: Any
    key: Any
    current_value: Any


def _iter_targets(obj: Any, path: str) -> List[_PathRef]:
    """
    Return a list of references pointing to the nodes selected by JSONPath.
    Supports: $.a.b, $.a[*].b, $.arr[*].
    """
    segs = _split_path(path)
    if not segs:
        return [_PathRef(parent=None, key=None, current_value=obj)]

    frontier: List[Tuple[Any, Optional[Any], Any]] = [(None, None, obj)]  # (parent, key, node)
    for seg in segs:
        name = _seg_name(seg)
        next_frontier: List[Tuple[Any, Optional[Any], Any]] = []
        wild = _is_wild(seg)

        for parent, key, node in frontier:
            if isinstance(node, dict):
                if name in node:
                    child = node[name]
                    if wild:
                        if isinstance(child, list):
                            for idx, item in enumerate(child):
                                next_frontier.append((child, idx, item))
                    else:
                        next_frontier.append((node, name, child))
            elif isinstance(node, list):
                for idx, item in enumerate(node):
                    if isinstance(item, dict) and name in item and not wild:
                        next_frontier.append((item, name, item[name]))
                    elif isinstance(item, dict) and name in item and wild:
                        child = item[name]
                        if isinstance(child, list):
                            for j, it in enumerate(child):
                                next_frontier.append((child, j, it))
        frontier = next_frontier

    return [_PathRef(parent=p, key=k, current_value=v) for (p, k, v) in frontier]


def _set_value(ref: _PathRef, new_value: Any) -> None:
    if ref.parent is None and ref.key is None:
        raise ValueError("Replacing the entire root object is not supported.")
    ref.parent[ref.key] = new_value


# --------------------------------------------------------------------------------------
# Public API (with back-compat wrapper)
# --------------------------------------------------------------------------------------

def _tokenize_json_str_impl(
    *,
    json_str: Any,
    subject_id: str,
    product_id: str,
    pii_specs: List[Dict[str, Any]],
    # salt
    subject_salt_b64: Optional[str] = None,
    salt_provider: Optional[SaltProvider] = None,
    # tokenization defaults (field-level overrides via pii_specs[].mode)
    token_mode: Optional[str] = None,             # "hmac" | "fpe" | None (None => per-field)
    hmac_secret_b64: Optional[str] = None,
    fpe_provider: Any = None,
    fpe_key_version: str = "v1",
    # misc
    include_metadata: bool = False,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """
    Core implementation. See 'tokenize_json_str' for the wrapper.
    """
    # Parse or clone JSON
    obj = json.loads(json_str) if isinstance(json_str, str) else copy.deepcopy(json_str)
    vault_rows: List[Dict[str, Any]] = []

    # Detect if any field uses FPE (field overrides or global default)
    any_fpe = any(
        (spec.get("mode") == "fpe") or (spec.get("mode") is None and token_mode == "fpe")
        for spec in pii_specs
    )

    # Resolve salt if needed
    if any_fpe and subject_salt_b64 is None:
        if salt_provider is None:
            raise ValueError("FPE field detected: provide subject_salt_b64 or salt_provider")
        subject_salt_b64 = salt_provider.get_salt_b64(subject_id)

    # Build base config helper
    def _cfg_for(mode: str) -> TokenizationConfig:
        return TokenizationConfig(
            mode="fpe" if mode == "fpe" else "hmac",
            hmac_secret=(base64.b64decode(hmac_secret_b64) if hmac_secret_b64 else None),
            fpe_provider=fpe_provider,
            fpe_key_version=fpe_key_version,
        )

    for spec in pii_specs:
        path = spec.get("path")
        pii_type = spec.get("type", "generic")
        field_mode = spec.get("mode", token_mode or "hmac")  # per-field > global default
        preserve_domain = bool(spec.get("preserve_domain", False))
        if not path:
            continue

        refs = _iter_targets(obj, path)
        if not refs:
            continue

        # Determine token cfg for this field
        this_cfg = _cfg_for("fpe" if field_mode == "fpe" else "hmac")

        for ref in refs:
            raw = ref.current_value

            # Skip non-scalar values (we expect str/number-like)
            if isinstance(raw, (dict, list)):
                continue

            # Canonicalize input
            canon = _canonicalize_value(raw, pii_type, preserve_domain=preserve_domain)

            # Domain-preserving email handling (tokenize local-part only)
            if pii_type == "email" and preserve_domain and "@" in str(raw):
                local, domain = str(raw).split("@", 1)
                local_canon = _canonicalize_value(local, "email", preserve_domain=False)
                token_core = tokenize_value(
                    value=local_canon,
                    subject_salt_b64=subject_salt_b64 or "",
                    cfg=this_cfg,
                )
                token_value = f"{token_core}@{domain.lower()}"
            else:
                token_core = tokenize_value(
                    value=canon,
                    subject_salt_b64=subject_salt_b64 or "",
                    cfg=this_cfg,
                )
                token_value = token_core

            # Set token into JSON
            _set_value(ref, token_value)

            # Vault row only if explicitly vaulted HMAC
            if field_mode == "hmac_vaulted":
                vr = _make_vault_row(
                    product_id=product_id,
                    subject_id=subject_id,
                    pii_type=pii_type,
                    token=token_core,            # <-- aligned param name
                    raw_value=str(raw),
                    token_mode="hmac",
                    key_version="hmac-v1",
                )
                vault_rows.append(vr)

    if include_metadata:
        obj.setdefault("_openpii_meta", {})["tokenized_by"] = "openpii-vault"
        obj["_openpii_meta"]["key_version"] = fpe_key_version
        if subject_salt_b64:
            obj["_openpii_meta"]["has_salt"] = True

    return obj, vault_rows


def _tokenize_json_str_kwonly(
    *,
    json_str: Any,
    subject_id: str,
    product_id: str,
    pii_specs: List[Dict[str, Any]],
    subject_salt_b64: Optional[str] = None,
    salt_provider: Optional[SaltProvider] = None,
    token_mode: Optional[str] = None,
    hmac_secret_b64: Optional[str] = None,
    fpe_provider: Any = None,
    fpe_key_version: str = "v1",
    include_metadata: bool = False,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    return _tokenize_json_str_impl(
        json_str=json_str,
        subject_id=subject_id,
        product_id=product_id,
        pii_specs=pii_specs,
        subject_salt_b64=subject_salt_b64,
        salt_provider=salt_provider,
        token_mode=token_mode,
        hmac_secret_b64=hmac_secret_b64,
        fpe_provider=fpe_provider,
        fpe_key_version=fpe_key_version,
        include_metadata=include_metadata,
    )


def tokenize_json_str(*args, **kwargs):
    """
    Backward-compatible wrapper:

    Legacy positional:
        tokenize_json_str(json_str, subject_id, subject_salt_b64, product_id, pii_specs)

    New keyword-only (preferred):
        tokenize_json_str(
            json_str=..., subject_id=..., product_id=..., pii_specs=...,
            subject_salt_b64=..., salt_provider=..., token_mode=...,
            hmac_secret_b64=..., fpe_provider=..., fpe_key_version=...
        )
    """
    if args and not kwargs:
        if len(args) != 5:
            raise TypeError(
                "Legacy positional form expects 5 args: "
                "(json_str, subject_id, subject_salt_b64, product_id, pii_specs)"
            )
        json_str, subject_id, subject_salt_b64, product_id, pii_specs = args
        return _tokenize_json_str_kwonly(
            json_str=json_str,
            subject_id=subject_id,
            product_id=product_id,
            pii_specs=pii_specs,
            subject_salt_b64=subject_salt_b64,
        )
    return _tokenize_json_str_kwonly(**kwargs)


# --------------------------------------------------------------------------------------
# Spark/Glue batch entrypoint (optional; requires pyspark)
# --------------------------------------------------------------------------------------

def tokenize_cdc_df(
    *,
    df,                                 # pyspark.sql.DataFrame
    subject_col: str,
    payload_col: str,
    event_ts_col: Optional[str],
    product_id: str,
    pii_specs: List[Dict[str, Any]],
    # salt
    salts_df=None,                      # optional Spark DF: (subject_id, salt_b64, salt_id?) to broadcast/join
    salt_provider: Optional[SaltProvider] = None,  # avoid using inside executors unless picklable
    # modes / keys
    token_mode: Optional[str] = None,
    hmac_secret_b64: Optional[str] = None,
    fpe_provider: Any = None,
    fpe_key_version: str = "v1",
    # output column names
    out_col: str = "payload_tokenized",
    vault_out_col: str = "vault_rows",
):
    """
    Glue-friendly batch API. Returns (facts_df, vault_df).
    facts_df contains the original columns plus `out_col` JSON.
    vault_df (if any) is an exploded DataFrame of vault rows (or empty DF).

    Note:
      * If any field uses FPE, provide subject salts either via `salts_df` join
        or resolve upstream and pass through the dataset. Avoid calling a network
        SaltProvider from within the UDF.
    """
    try:
        from pyspark.sql import functions as F, types as T
    except Exception:
        raise ImportError("PySpark is required for tokenize_cdc_df().")

    # Prepare a lookup for salts if provided as a DF
    if salts_df is not None:
        df = df.join(
            salts_df.select(F.col("subject_id").alias("__sid"), F.col("salt_b64").alias("__salt_b64")),
            on=F.col(subject_col) == F.col("__sid"),
            how="left",
        ).drop("__sid")
        salt_expr = F.col("__salt_b64")   # <-- expression (not string)
    else:
        salt_expr = F.lit(None)           # <-- literal expression

    # Broadcast static config parts to executors via literals
    cfg_token_mode = token_mode or ""  # field-level spec takes priority within the UDF
    cfg_hmac_secret_b64 = hmac_secret_b64 or ""
    cfg_fpe_key_version = fpe_key_version or "v1"

    # Serialize pii_specs once
    pii_specs_json = json.dumps(pii_specs)

    # UDF schema for vault rows (array<map<string,string>>)
    try:
        from pyspark.sql import types as T
        map_str_str = T.MapType(T.StringType(), T.StringType(), valueContainsNull=True)
        arr_map = T.ArrayType(map_str_str, containsNull=False)
    except Exception:
        raise

    @F.udf(returnType=T.StringType())
    def _tokenize_json_udf(subject_id: str, json_str: str, salt_b64: Optional[str]) -> str:
        if json_str is None:
            return None
        try:
            # Do NOT pass salt_provider into executors (not picklable/network side-effects)
            obj, _ = _tokenize_json_str_impl(
                json_str=json_str,
                subject_id=subject_id,
                product_id=product_id,
                pii_specs=json.loads(pii_specs_json),
                subject_salt_b64=salt_b64,
                salt_provider=None,
                token_mode=cfg_token_mode or None,
                hmac_secret_b64=(cfg_hmac_secret_b64 or None),
                fpe_provider=fpe_provider,
                fpe_key_version=cfg_fpe_key_version,
                include_metadata=False,
            )
            return json.dumps(obj, separators=(",", ":"))
        except Exception:
            # Fail-safe: return original payload
            return json_str

    @F.udf(returnType=arr_map)
    def _vault_rows_udf(subject_id: str, json_str: str, salt_b64: Optional[str]):
        if json_str is None:
            return []
        try:
            _, vrows = _tokenize_json_str_impl(
                json_str=json_str,
                subject_id=subject_id,
                product_id=product_id,
                pii_specs=json.loads(pii_specs_json),
                subject_salt_b64=salt_b64,
                salt_provider=None,
                token_mode=cfg_token_mode or None,
                hmac_secret_b64=(cfg_hmac_secret_b64 or None),
                fpe_provider=fpe_provider,
                fpe_key_version=cfg_fpe_key_version,
                include_metadata=False,
            )
            # Normalize to Map[string,string] for Spark
            norm = []
            for r in vrows:
                norm.append({str(k): (json.dumps(v) if not isinstance(v, (str, type(None))) else (v if v is not None else ""))
                             for k, v in r.items()})
            return norm
        except Exception:
            return []

    facts = df.withColumn(out_col, _tokenize_json_udf(
        F.col(subject_col), F.col(payload_col), salt_expr
    ))

    vault_arr = df.select(
        F.col(subject_col).alias("subject_id"),
        F.explode_outer(_vault_rows_udf(F.col(subject_col), F.col(payload_col), salt_expr)).alias("row"),
    )

    # If you want a strongly-typed vault_df schema, project keys here.
    vault_df = vault_arr.select("row")

    return facts, vault_df
