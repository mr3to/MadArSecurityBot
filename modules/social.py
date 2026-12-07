from urllib.parse import urlparse
import requests

ALLOWED = {"instagram.com", "www.instagram.com", "tiktok.com", "www.tiktok.com",
           "snapchat.com", "www.snapchat.com", "x.com", "www.x.com",
           "t.me", "youtube.com", "www.youtube.com"}

def validate_public_profile_url(url):
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED or parsed.scheme != "https" or parsed.path in ("", "/"):
        raise ValueError("أرسل رابط حساب عام من منصة مدعومة.")
    response = requests.get(url, timeout=8, allow_redirects=True,
                            headers={"User-Agent": "Mozilla/5.0"})
    return (f"استجابة الرابط: HTTP {response.status_code}\n"
            f"الوجهة: {response.url[:250]}\n"
            "هذا تحقق اتصال أولي فقط، ولا يكشف الحسابات الخاصة أو يثبت توفر اسم المستخدم.")
