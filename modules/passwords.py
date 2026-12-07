import secrets, string, hashlib, re

def generate_password(length=22):
    alphabet = string.ascii_letters + string.digits + "!@#$%_-+="
    while True:
        value = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in value) and any(c.isupper() for c in value)
            and any(c.isdigit() for c in value) and any(c in "!@#$%_-+=" for c in value)):
            return value

def password_strength(value):
    score = sum([
        len(value) >= 12, len(value) >= 16,
        bool(re.search(r"[a-z]", value)), bool(re.search(r"[A-Z]", value)),
        bool(re.search(r"\d", value)), bool(re.search(r"[^A-Za-z0-9]", value))
    ])
    return "ضعيفة" if score < 3 else "متوسطة" if score < 5 else "قوية"

def sha256_text(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
