import json
from .json_path_utils import parse_json_path, walk_set
from .tokenization import hmac_token
from .canonicalizers import canon_email, canon_phone, canon_name, canon_address, canon_dob
from .vault_utils import make_vault_row
from .spark_udf import build_udf
from pyspark.sql import functions as F

def _tok_email(v, preserve_domain):
    v = (v or '').strip()
    local, domain = (v.lower().split('@',1)+[None])[:2] if '@' in v else (v, None)
    return f"{local}@{domain}" if domain else local, domain

def tokenize_json_str(json_str, subject_id, subject_salt_b64, product_id, pii_specs):
    if not json_str or not subject_salt_b64:
        return json_str, []
    try:
        obj = json.loads(json_str)
    except Exception:
        return json_str, []
    vault_rows = []
    for spec in pii_specs:
        parts = parse_json_path(spec['path'])
        ptype = spec['type']
        preserve_domain = bool(spec.get('preserve_domain'))
        def on_value(parent, key, value):
            nonlocal vault_rows
            if ptype == 'email':
                canon, domain = _tok_email(value, preserve_domain)
                tok_core = hmac_token(subject_salt_b64, canon or '')
                new_val = f"{tok_core}@{domain}" if preserve_domain and domain else tok_core
                if isinstance(parent, dict): parent[key] = new_val
                elif isinstance(parent, list): parent[key] = new_val
                vault_rows.append(make_vault_row(product_id, subject_id, ptype, tok_core, value))
            else:
                canon_map = {'phone': canon_phone, 'name': canon_name, 'address': canon_address, 'dob': canon_dob}
                canon_val = canon_map[ptype](value)
                tok_core = hmac_token(subject_salt_b64, canon_val or '')
                if isinstance(parent, dict): parent[key] = tok_core
                elif isinstance(parent, list): parent[key] = tok_core
                vault_rows.append(make_vault_row(product_id, subject_id, ptype, tok_core, value))
        walk_set(obj, parts, on_value)
    return json.dumps(obj, separators=(',',':')), vault_rows

def tokenize_cdc_df(df, *, subject_col, payload_col, event_ts_col, product_id, pii_specs, is_ddb_typed_json, salts_df):
    salts = F.broadcast(salts_df)
    df2 = df.join(salts, on=df[subject_col]==salts['subject_id'], how='left')
    udf_fn = build_udf(lambda s, sid, salt: tokenize_json_str(s, sid, salt, product_id, pii_specs))
    out = (df2
        .withColumn('tok', udf_fn(F.col(payload_col), F.col(subject_col), F.col('salt_b64')))
        .withColumn('payload_tokenized', F.col('tok.json_out'))
        .withColumn('vault_rows', F.col('tok.vault_rows'))
        .drop('tok')
    )
    facts_df = (out
        .withColumn('partition_date', F.to_date(F.col(event_ts_col) if event_ts_col in out.columns else F.current_timestamp()))
        .withColumn('product_id', F.lit(product_id))
    )
    vault_df = (facts_df
        .select(F.col(subject_col).alias('subject_id'), F.explode_outer('vault_rows').alias('vr'))
        .select(F.lit(product_id).alias('product_id'),'subject_id',
                F.col('vr.pii_type').alias('pii_type'),
                F.col('vr.token').alias('token'),
                F.col('vr.raw_value_enc').alias('raw_value_enc'),
                F.col('vr.key_version').alias('key_version'),
                F.from_unixtime(F.col('vr.created_at')).alias('created_at'),
                F.from_unixtime(F.col('vr.last_seen_at')).alias('last_seen_at'))
        .dropDuplicates(['product_id','subject_id','pii_type','token'])
    )
    return facts_df, vault_df
