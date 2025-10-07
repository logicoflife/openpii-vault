import base64, time
from typing import Dict
def encrypt_envelope(raw: str) -> bytes:
    # TODO: replace with real KMS envelope encryption
    return base64.b64encode((raw or '').encode('utf-8'))
def make_vault_row(product_id: str, subject_id: str, pii_type: str, token: str, raw_value: str, key_version: str='v1') -> Dict:
    ts = int(time.time())
    return {'product_id':product_id,'subject_id':subject_id,'pii_type':pii_type,'token':token,'raw_value_enc':encrypt_envelope(raw_value),'key_version':key_version,'created_at':ts,'last_seen_at':ts}
