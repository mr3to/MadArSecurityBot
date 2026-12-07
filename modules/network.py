import ipaddress, socket, requests, html
from urllib.parse import urlparse

def _e(value):
    return html.escape(str(value))

def ip_report(raw):
    ip = ipaddress.ip_address(raw.strip())
    lines = [
        f"IP: <code>{_e(ip)}</code>",
        f"الإصدار: IPv{ip.version}",
        f"النطاق: {'خاص' if ip.is_private else 'عام' if ip.is_global else 'محجوز/خاص الاستخدام'}",
        f"Loopback: {ip.is_loopback}",
        f"Link-local: {ip.is_link_local}",
    ]
    try:
        lines.append("Reverse DNS: " + _e(socket.gethostbyaddr(str(ip))[0]))
    except Exception:
        lines.append("Reverse DNS: غير متوفر")
    if ip.is_global:
        try:
            data = requests.get(f"https://ipapi.co/{ip}/json/", timeout=6).json()
            if not data.get("error"):
                lines += [
                    "الدولة التقريبية: " + _e(data.get("country_name", "غير متاح")),
                    "المنطقة التقريبية: " + _e(data.get("region", "غير متاح")),
                    "ASN / مزود الخدمة: " + _e(data.get("org", "غير متاح")),
                ]
        except requests.RequestException:
            lines.append("بيانات الموقع التقريبية غير متاحة.")
    lines.append("الموقع الجغرافي تقريبي ولا يحدد عنوان المنزل أو هوية صاحب IP.")
    return "\n".join(lines)

def dns_report(domain):
    host = domain.strip().lower()
    results = sorted({item[4][0] for item in socket.getaddrinfo(host, None)})
    return f"<b>DNS: {host}</b>\n" + "\n".join(results[:20])

def website_report(url):
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError("الفحص متاح لروابط HTTPS فقط في هذا الإصدار.")
    host = parsed.hostname
    if not host:
        raise ValueError("الرابط غير صالح.")
    response = requests.get(url, timeout=8, allow_redirects=False,
                            headers={"User-Agent": "MR3TO-Defensive-Scanner/1.0"})
    keys = ["Strict-Transport-Security", "Content-Security-Policy",
            "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"]
    rows = [f"HTTP: {response.status_code}", f"النطاق: {host}"]
    rows.extend((("✅ " if response.headers.get(k) else "⚠️ ") + k +
                 (": موجود" if response.headers.get(k) else ": غير موجود")) for k in keys)
    rows.append("هذا فحص إعدادات أساسية وليس اختبار اختراق أو إثباتًا لخلو الموقع من الثغرات.")
    return "<b>تقرير فحص الموقع</b>\n" + "\n".join(rows)
