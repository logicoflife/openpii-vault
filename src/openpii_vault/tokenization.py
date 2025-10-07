import hmac, hashlib, base64
def hmac_token(subject_salt_b64: str, value: str, hex_len: int = 32) -> str:
    if value is None: return None
    key = base64.b64decode(subject_salt_b64)
    digest = hmac.new(key, value.encode('utf-8'), hashlib.sha256).hexdigest()
    return digest[:hex_len]
