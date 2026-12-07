from core.config import ADMIN_IDS

def is_authorized(user_id, allowed_ids=None):
    allowed = set(allowed_ids or [])
    return not allowed or int(user_id) in allowed

def is_admin(user_id):
    return int(user_id) in ADMIN_IDS
