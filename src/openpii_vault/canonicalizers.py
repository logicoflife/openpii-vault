import re
def canon_email(v: str):
    if v is None: return None, None
    v = v.strip().lower()
    if '@' not in v: return v, None
    local, domain = v.split('@', 1)
    return f"{local}@{domain}", domain
def canon_phone(v: str):
    if v is None: return None
    digits = re.sub(r'\D','', v)
    if digits.startswith('1') and len(digits)==11: digits = digits[1:]
    return digits
def canon_name(v: str): return ' '.join((v or '').split()).lower() or None
def canon_address(v: str): return ' '.join((v or '').split()).lower() or None
def canon_dob(v: str): return (v or '').strip() or None
