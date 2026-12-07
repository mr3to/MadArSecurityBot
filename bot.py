import os
import re
import ssl
import json
import time
import socket
import hashlib
import secrets
import string
import ipaddress
import threading
import urllib.parse
from datetime import datetime, timezone

import requests
import telebot
from telebot import types

# MadArSecurityBot - MR3TO
# Safe starter build: real local utilities + clearly marked integrations.
# Set BOT_TOKEN in your hosting environment. Never put tokens in this file.

TOKEN = os.getenv("BOT_TOKEN", "").strip()
ADMIN_IDS = {
    int(x.strip()) for x in os.getenv("ADMIN_IDS", "").split(",")
    if x.strip().isdigit()
}
MAX_FILE_SIZE = 15 * 1024 * 1024  # 15 MB safety limit
USERNAME_BATCH_SIZE = 10

if not TOKEN:
    raise RuntimeError("Missing BOT_TOKEN environment variable.")

bot = telebot.TeleBot(TOKEN, parse_mode="HTML")
user_state = {}
scan_jobs = {}
notification_subscribers = set()
state_lock = threading.Lock()

MAIN_MENU = [
    ["🛡️ الأمن السيبراني", "📡 فحص الشبكة وIP"],
    ["👤 مولّد اليوزرات", "🔐 كلمات المرور وHash"],
    ["🌐 فحص المواقع", "📂 تحليل الملفات"],
    ["🧪 مختبر الأجهزة", "🤖 المساعد الذكي"],
    ["🎓 الأكاديمية", "🔎 OSINT"],
    ["🔔 الإشعارات", "ℹ️ معلومات البوت"],
]

def main_keyboard():
    kb = types.ReplyKeyboardMarkup(resize_keyboard=True)
    for row in MAIN_MENU:
        kb.row(*[types.KeyboardButton(x) for x in row])
    return kb

def inline_menu(items, row_width=2):
    kb = types.InlineKeyboardMarkup(row_width=row_width)
    buttons = [types.InlineKeyboardButton(text, callback_data=data) for text, data in items]
    kb.add(*buttons)
    return kb

def set_state(uid, value):
    with state_lock:
        user_state[uid] = value

def get_state(uid):
    with state_lock:
        return user_state.get(uid)

def clear_state(uid):
    with state_lock:
        user_state.pop(uid, None)

def safe_html(value):
    value = str(value)
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

def is_valid_domain(host):
    if not host or len(host) > 253:
        return False
    try:
        socket.getaddrinfo(host, None)
        return True
    except Exception:
        return False

def parse_host(value):
    value = value.strip()
    if not value:
        raise ValueError("أرسل عنواناً صحيحاً.")
    candidate = value if "://" in value else "https://" + value
    parsed = urllib.parse.urlparse(candidate)
    host = parsed.hostname
    if not host:
        raise ValueError("تعذر قراءة اسم النطاق.")
    return parsed, host

def generate_password(length=20, use_symbols=True):
    alphabet = string.ascii_letters + string.digits
    if use_symbols:
        alphabet += "!@#$%^&*()-_=+[]{}"
    length = max(8, min(int(length), 128))
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in password)
            and any(c.isupper() for c in password)
            and any(c.isdigit() for c in password)
            and (not use_symbols or any(c in "!@#$%^&*()-_=+[]{}" for c in password))):
            return password

def password_strength(pw):
    score = 0
    if len(pw) >= 12: score += 1
    if len(pw) >= 16: score += 1
    if re.search(r"[a-z]", pw): score += 1
    if re.search(r"[A-Z]", pw): score += 1
    if re.search(r"\d", pw): score += 1
    if re.search(r"[^A-Za-z0-9]", pw): score += 1
    if score <= 2: return "ضعيفة"
    if score <= 4: return "متوسطة"
    return "قوية"

def probable_hash_type(value):
    value = value.strip()
    patterns = [
        (r"^[a-fA-F0-9]{32}$", "MD5 أو تنسيق مشابه"),
        (r"^[a-fA-F0-9]{40}$", "SHA-1 أو تنسيق مشابه"),
        (r"^[a-fA-F0-9]{64}$", "SHA-256 أو تنسيق مشابه"),
        (r"^[a-fA-F0-9]{128}$", "SHA-512 أو تنسيق مشابه"),
        (r"^\$2[aby]\$\d{2}\$.{53}$", "bcrypt"),
        (r"^\$argon2(id|i|d)\$", "Argon2"),
        (r"^\$scrypt\$", "scrypt (قد يختلف التنسيق)"),
    ]
    for pattern, name in patterns:
        if re.match(pattern, value):
            return name
    return "غير معروف / تنسيق مخصص"

def make_username(length, include_digits=True, include_underscore=False):
    chars = string.ascii_lowercase
    if include_digits:
        chars += string.digits
    if include_underscore:
        chars += "_"
    return "".join(secrets.choice(chars) for _ in range(length))

def get_public_ip():
    # This returns the public egress IP of the bot host, NOT the Telegram user's phone.
    r = requests.get("https://api.ipify.org", timeout=8)
    r.raise_for_status()
    return r.text.strip()

def basic_url_check(url):
    parsed, host = parse_host(url)
    result = {
        "host": host,
        "scheme": parsed.scheme,
        "https": parsed.scheme == "https",
        "resolved": False,
        "ips": [],
        "notes": [],
    }
    try:
        infos = socket.getaddrinfo(host, None)
        ips = sorted({x[4][0] for x in infos})
        result["resolved"] = True
        result["ips"] = ips[:10]
        for ip in ips:
            try:
                addr = ipaddress.ip_address(ip)
                if addr.is_private or addr.is_loopback or addr.is_link_local:
                    result["notes"].append("النطاق يحل إلى عنوان خاص/محلي؛ لا تفحصه إلا إذا كان ضمن بيئتك.")
            except ValueError:
                pass
    except Exception:
        result["notes"].append("تعذر حل اسم النطاق عبر DNS.")
    if parsed.scheme != "https":
        result["notes"].append("الاتصال ليس HTTPS.")
    result["notes"].append("هذا فحص أولي فقط، ولا يثبت أن الموقع آمن أو خبيث.")
    return result

def basic_ssl_check(host):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=8) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
            return {
                "tls": ssock.version(),
                "subject": cert.get("subject", []),
                "issuer": cert.get("issuer", []),
                "expires": cert.get("notAfter", "غير متاح"),
            }

def file_report(path, original_name):
    size = os.path.getsize(path)
    sha256 = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            sha256.update(chunk)
    digest = sha256.hexdigest()
    ext = os.path.splitext(original_name)[1].lower()
    findings = []
    # EICAR test signature detection (harmless antivirus test string).
    with open(path, "rb") as f:
        sample = f.read(min(size, 2 * 1024 * 1024))
    if b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in sample:
        findings.append("تم العثور على نص اختبار EICAR (ملف اختبار غير ضار، وليس برمجية خبيثة فعلية).")
    if ext in {".apk", ".ipa", ".exe", ".dll", ".so", ".dylib"}:
        findings.append("ملف تنفيذي/تطبيقي: لا تقم بتشغيله قبل فحصه بأدوات متخصصة.")
    if ext in {".zip", ".rar", ".7z"}:
        findings.append("أرشيف: يحتاج فحص المحتويات الداخلية في بيئة معزولة.")
    if ext in {".txt", ".pdf", ".doc", ".docx", ".jpg", ".jpeg", ".png"}:
        findings.append("نوع ملف شائع؛ الامتداد وحده لا يثبت سلامة المحتوى.")
    return {
        "name": original_name,
        "size": size,
        "sha256": digest,
        "extension": ext or "بدون امتداد",
        "findings": findings or ["لم ينفذ هذا الإصدار تحليلًا سلوكيًا أو فحصًا بمضاد فيروسات."],
    }

def help_text():
    return (
        "🛡️ <b>MadArSecurityBot</b>\n"
        "إصدار تجريبي موسّع\n"
        "حقوق التطوير: <b>MR3TO</b>\n\n"
        "بوت تعليمي لأدوات الأمن السيبراني والتحليل الدفاعي.\n"
        "بعض الأقسام تحتاج خدمة محلية أو محرك تحليل إضافي قبل أن تعمل."
    )

@bot.message_handler(commands=["start", "help"])
def start(message):
    clear_state(message.from_user.id)
    bot.send_message(
        message.chat.id,
        "أهلاً بك في <b>MadArSecurityBot</b> 🛡️\nاختر القسم المطلوب:",
        reply_markup=main_keyboard()
    )

@bot.message_handler(commands=["cancel"])
def cancel(message):
    clear_state(message.from_user.id)
    bot.send_message(message.chat.id, "تم إلغاء العملية.", reply_markup=main_keyboard())

@bot.message_handler(commands=["id"])
def show_id(message):
    bot.reply_to(message, f"Telegram ID: <code>{message.from_user.id}</code>")

@bot.message_handler(func=lambda m: m.text == "ℹ️ معلومات البوت")
def bot_info(message):
    bot.send_message(message.chat.id, help_text(), reply_markup=main_keyboard())

@bot.message_handler(func=lambda m: m.text == "🛡️ الأمن السيبراني")
def cyber_menu(message):
    text = (
        "🛡️ <b>الأمن السيبراني</b>\n"
        "أدوات مقترحة للمختبرات المصرح بها:\n"
        "• Nmap: اكتشاف المنافذ والخدمات\n"
        "• OWASP ZAP / Burp: اختبار تطبيقات الويب\n"
        "• Nuclei / Nikto: فحوصات أمنية\n"
        "• Lynis: تدقيق أنظمة Linux\n\n"
        "تنبيه: هذا البوت لا يشغّل أدوات Kali على FadeHost تلقائياً؛ يلزم عامل محلي/مختبر منفصل."
    )
    bot.send_message(message.chat.id, text)

@bot.message_handler(func=lambda m: m.text == "📡 فحص الشبكة وIP")
def network_menu(message):
    kb = inline_menu([
        ("🌍 IP خادم البوت العام", "net_public"),
        ("✍️ فحص IP أدخله", "net_manual"),
        ("📡 فحص الشبكة الحالية", "net_local"),
    ])
    bot.send_message(
        message.chat.id,
        "📡 <b>الشبكة وIP</b>\n"
        "مهم: عنوان IP العام المعروض هنا هو عنوان خادم البوت، وليس IP هاتفك.\n"
        "فحص الشبكة الحالية يحتاج تطبيقاً/خدمة مساعدة تعمل داخل نفس شبكة الجهاز.",
        reply_markup=kb
    )

@bot.callback_query_handler(func=lambda c: c.data.startswith("net_"))
def network_callbacks(call):
    bot.answer_callback_query(call.id)
    uid = call.from_user.id
    if call.data == "net_public":
        try:
            ip = get_public_ip()
            bot.send_message(call.message.chat.id, f"IP العام لخادم البوت: <code>{safe_html(ip)}</code>")
        except Exception as e:
            bot.send_message(call.message.chat.id, f"تعذر جلب IP الخادم: {safe_html(e)}")
    elif call.data == "net_manual":
        set_state(uid, "manual_ip")
        bot.send_message(call.message.chat.id, "أرسل عنوان IP لفحص صحته ونوعه (خاص/عام).")
    elif call.data == "net_local":
        bot.send_message(
            call.message.chat.id,
            "فحص الشبكة الحالية غير متاح من بوت سحابي وحده. يلزم تثبيت عميل محلي على جهاز داخل الشبكة، "
            "ثم يرسل نتائج الأجهزة المصرح بها إلى البوت. لا يمكن للبوت قراءة شبكة هاتفك مباشرة."
        )

@bot.message_handler(func=lambda m: m.text == "👤 مولّد اليوزرات")
def usernames_menu(message):
    kb = inline_menu([
        ("ثلاثي", "user_3"),
        ("رباعي", "user_4"),
        ("إيقاف التوليد", "user_stop"),
    ])
    bot.send_message(
        message.chat.id,
        "👤 <b>مولّد اليوزرات</b>\n"
        "يولّد اقتراحات من حروف وأرقام. لا يدّعي التوفر؛ فحص التوفر الفعلي يتطلب وسيلة رسمية متاحة من المنصة.",
        reply_markup=kb
    )

@bot.callback_query_handler(func=lambda c: c.data.startswith("user_"))
def username_callbacks(call):
    bot.answer_callback_query(call.id)
    uid = call.from_user.id
    if call.data == "user_stop":
        clear_state(uid)
        bot.send_message(call.message.chat.id, "تم إيقاف التوليد.")
        return
    length = 3 if call.data == "user_3" else 4
    set_state(uid, {"mode": "user_batch", "length": length})
    rows = [make_username(length) for _ in range(USERNAME_BATCH_SIZE)]
    bot.send_message(
        call.message.chat.id,
        "دفعة اقتراحات (10):\n" + "\n".join(f"<code>{x}</code>" for x in rows) +
        "\n\nأرسل «دفعة» للحصول على 10 أخرى، أو /cancel للإيقاف."
    )

@bot.message_handler(func=lambda m: m.text == "🔐 كلمات المرور وHash")
def passwords_menu(message):
    kb = inline_menu([
        ("توليد كلمة مرور", "pw_generate"),
        ("تحليل قوة كلمة مرور", "pw_strength"),
        ("تحليل Hash", "pw_hash"),
        ("إنشاء قاموس تجريبي TXT", "pw_dictionary"),
    ])
    bot.send_message(message.chat.id, "🔐 اختر أداة:", reply_markup=kb)

@bot.callback_query_handler(func=lambda c: c.data.startswith("pw_"))
def password_callbacks(call):
    bot.answer_callback_query(call.id)
    uid = call.from_user.id
    if call.data == "pw_generate":
        pw = generate_password()
        bot.send_message(call.message.chat.id, f"كلمة مرور عشوائية:\n<code>{pw}</code>\nالقوة: قوية")
    elif call.data == "pw_strength":
        set_state(uid, "pw_strength")
        bot.send_message(call.message.chat.id, "أرسل كلمة المرور لفحص قوتها. لا ترسل كلمة مرور تستخدمها فعلياً؛ استخدم مثالاً تجريبياً.")
    elif call.data == "pw_hash":
        set_state(uid, "hash")
        bot.send_message(call.message.chat.id, "أرسل سلسلة Hash تجريبية لتحديد نوعها المحتمل. لن نحاول كسرها.")
    elif call.data == "pw_dictionary":
        # Safe demo wordlist only; intentionally not a million-entry credential list.
        words = [
            "ExamplePassword123!", "TrainingOnly2026!", "BlueSky_Demo7",
            "LabAccount#42", "SafePractice!908", "SamplePhrase_2026"
        ]
        content = "\n".join(words).encode("utf-8")
        bio = __import__("io").BytesIO(content)
        bio.name = "MR3TO_training_wordlist.txt"
        bot.send_document(call.message.chat.id, bio, caption="قاموس تدريبي صغير لأغراض اختبار محلي. لا تستخدمه لتجربة تسجيل الدخول على خدمات الآخرين.")

@bot.message_handler(func=lambda m: m.text == "🌐 فحص المواقع")
def website_menu(message):
    set_state(message.from_user.id, "website")
    bot.send_message(
        message.chat.id,
        "🌐 أرسل رابط موقع تملكه أو لديك تصريح بفحصه.\n"
        "سيتم تنفيذ فحص أولي لـ DNS وHTTPS وشهادة TLS فقط؛ ليس فحص ثغرات كاملاً."
    )

@bot.message_handler(func=lambda m: m.text == "📂 تحليل الملفات")
def files_menu(message):
    bot.send_message(
        message.chat.id,
        "📂 أرسل ملفاً (حد أقصى 15MB) لتحليل النوع والحجم وبصمة SHA-256 وبعض المؤشرات الأولية.\n"
        "لا يشغّل البوت الملفات ولا يثبت أنها سليمة. لا ترسل ملفات شخصية أو سرية."
    )
    set_state(message.from_user.id, "await_file")

@bot.message_handler(content_types=["document"])
def receive_document(message):
    uid = message.from_user.id
    if get_state(uid) != "await_file":
        bot.reply_to(message, "افتح قسم تحليل الملفات أولاً ثم أرسل الملف.")
        return
    doc = message.document
    if doc.file_size and doc.file_size > MAX_FILE_SIZE:
        bot.reply_to(message, "حجم الملف يتجاوز حد هذا الإصدار (15MB).")
        return
    try:
        info = bot.get_file(doc.file_id)
        data = bot.download_file(info.file_path)
        import tempfile
        suffix = os.path.splitext(doc.file_name or "upload.bin")[1]
        fd, path = tempfile.mkstemp(suffix=suffix)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            report = file_report(path, doc.file_name or "uploaded_file")
        finally:
            try: os.remove(path)
            except OSError: pass
        findings = "\n".join("• " + safe_html(x) for x in report["findings"])
        bot.send_message(
            message.chat.id,
            "📂 <b>تقرير أولي</b>\n"
            f"الاسم: <code>{safe_html(report['name'])}</code>\n"
            f"الامتداد: {safe_html(report['extension'])}\n"
            f"الحجم: {report['size']} bytes\n"
            f"SHA-256: <code>{report['sha256']}</code>\n\n"
            f"الملاحظات:\n{findings}\n\n"
            "النتيجة: <b>غير محسومة</b> — هذا ليس محرك مكافحة فيروسات."
        )
    except Exception as e:
        bot.reply_to(message, f"تعذر تحليل الملف: {safe_html(e)}")
    finally:
        clear_state(uid)

@bot.message_handler(func=lambda m: m.text == "🧪 مختبر الأجهزة")
def device_lab(message):
    bot.send_message(
        message.chat.id,
        "🧪 <b>مختبر الأجهزة iPhone وAndroid</b>\n"
        "يمكن إضافة اقتران بموافقة صاحب الجهاز ومشاركة موقع يفعّلها المستخدم بنفسه، "
        "وعرض معلومات يشاركها التطبيق بوضوح.\n"
        "لا يوجد تحكم خفي أو تتبع دون موافقة، ولا يمكن لرسالة تيليجرام وحدها التحكم بالهاتف."
    )

@bot.message_handler(func=lambda m: m.text == "🤖 المساعد الذكي")
def ai_menu(message):
    bot.send_message(
        message.chat.id,
        "🤖 <b>المساعد المحلي</b>\n"
        "هذا الإصدار لا يحتوي نموذجاً لغوياً بمستوى ChatGPT أو DeepSeek. "
        "تشغيل نموذج محلي حقيقي يتطلب خادماً بموارد مناسبة (خصوصاً RAM/CPU/GPU) وتثبيت النموذج عليه. "
        "حالياً أستطيع عرض إرشادات ثابتة فقط من دون API أو نموذج مثبت."
    )

@bot.message_handler(func=lambda m: m.text == "🎓 الأكاديمية")
def academy(message):
    kb = inline_menu([
        ("أساسيات الشبكات", "lesson_network"),
        ("Linux وKali", "lesson_linux"),
        ("أمن الويب", "lesson_web"),
        ("CTF ومختبرات", "lesson_ctf"),
    ])
    bot.send_message(message.chat.id, "🎓 اختر درساً:", reply_markup=kb)

@bot.callback_query_handler(func=lambda c: c.data.startswith("lesson_"))
def lesson_callbacks(call):
    bot.answer_callback_query(call.id)
    lessons = {
        "lesson_network": "الشبكات: IP وDNS وGateway وSubnet وTCP/UDP. ابدأ بمختبر محلي تملكه.",
        "lesson_linux": "Linux: تعلّم pwd وls وcd وcat وgrep وchmod وإدارة الحزم.",
        "lesson_web": "أمن الويب: تعلّم HTTP والجلسات وXSS وSQLi ضمن تطبيقات تدريبية محلية.",
        "lesson_ctf": "CTF: استخدم منصات وتحديات مصممة للتدريب، ولا تختبر أنظمة حقيقية دون إذن."
    }
    bot.send_message(call.message.chat.id, "🎓 " + lessons.get(call.data, "درس غير متاح."))

@bot.message_handler(func=lambda m: m.text == "🔎 OSINT")
def osint_menu(message):
    bot.send_message(
        message.chat.id,
        "🔎 <b>OSINT</b>\n"
        "يمكن استخدامه لجمع معلومات عامة عن نطاقات تملكها أو لأغراض بحثية مشروعة. "
        "الربط مع Whois وAmass وtheHarvester وSherlock يحتاج تثبيت الأدوات أو خدمة منفصلة."
    )

@bot.message_handler(func=lambda m: m.text == "🔔 الإشعارات")
def notifications(message):
    uid = message.from_user.id
    notification_subscribers.add(uid)
    bot.send_message(
        message.chat.id,
        "🔔 تم تسجيل اشتراكك في إشعارات هذا البوت داخل ذاكرة التشغيل الحالية.\n"
        "تنبيه: الاشتراك لا يستمر بعد إعادة تشغيل الخادم في هذا الإصدار، "
        "ولا توجد آلية نشر تحديثات تلقائية حتى يضيف المدير تحديثاً."
    )

@bot.message_handler(commands=["announce"])
def announce(message):
    if message.from_user.id not in ADMIN_IDS:
        bot.reply_to(message, "هذا الأمر للمدير فقط.")
        return
    text = message.text.partition(" ")[2].strip()
    if not text:
        bot.reply_to(message, "استخدم: /announce نص الإشعار")
        return
    sent = 0
    for uid in list(notification_subscribers):
        try:
            bot.send_message(uid, "🔔 <b>تحديث جديد من MR3TO</b>\n" + safe_html(text))
            sent += 1
        except Exception:
            pass
    bot.reply_to(message, f"تم إرسال الإشعار إلى {sent} مشتركاً في الذاكرة الحالية.")

@bot.message_handler(func=lambda m: True, content_types=["text"])
def text_router(message):
    uid = message.from_user.id
    state = get_state(uid)
    text = (message.text or "").strip()

    if state == "manual_ip":
        try:
            ip = ipaddress.ip_address(text)
            kind = "خاص" if ip.is_private else "عام"
            if ip.is_loopback: kind = "Loopback"
            if ip.is_link_local: kind = "Link-local"
            bot.reply_to(message, f"العنوان صحيح: <code>{ip}</code>\nالنوع: {kind}")
        except ValueError:
            bot.reply_to(message, "صيغة IP غير صحيحة. مثال: 192.168.1.1")
        clear_state(uid)
        return

    if state == "pw_strength":
        bot.reply_to(message, f"تقدير القوة: <b>{password_strength(text)}</b>\nلا تشارك كلمات مرورك الحقيقية.")
        clear_state(uid)
        return

    if state == "hash":
        bot.reply_to(message, f"النوع المحتمل: <b>{safe_html(probable_hash_type(text))}</b>\nلا يمكن استنتاج النص الأصلي من نوع الهاش وحده.")
        clear_state(uid)
        return

    if state == "website":
        try:
            result = basic_url_check(text)
            lines = [
                "🌐 <b>فحص أولي للموقع</b>",
                f"النطاق: <code>{safe_html(result['host'])}</code>",
                f"HTTPS: {'نعم' if result['https'] else 'لا'}",
                f"DNS: {'تم' if result['resolved'] else 'تعذر'}",
                "العناوين: " + (", ".join(result["ips"]) if result["ips"] else "لا يوجد"),
            ]
            if result["https"]:
                try:
                    cert = basic_ssl_check(result["host"])
                    lines.append(f"TLS: {safe_html(cert['tls'])}")
                    lines.append(f"انتهاء الشهادة: {safe_html(cert['expires'])}")
                except Exception:
                    lines.append("تعذر قراءة شهادة TLS.")
            lines.extend("• " + safe_html(n) for n in result["notes"])
            bot.reply_to(message, "\n".join(lines))
        except Exception as e:
            bot.reply_to(message, f"تعذر فحص الرابط: {safe_html(e)}")
        clear_state(uid)
        return

    if isinstance(state, dict) and state.get("mode") == "user_batch":
        if text.lower() in {"دفعة", "التالي", "next"}:
            length = state["length"]
            rows = [make_username(length) for _ in range(USERNAME_BATCH_SIZE)]
            bot.reply_to(message, "دفعة جديدة:\n" + "\n".join(f"<code>{x}</code>" for x in rows))
        else:
            bot.reply_to(message, "أرسل «دفعة» للحصول على 10 اقتراحات أخرى أو /cancel للإيقاف.")
        return

    bot.reply_to(message, "اختر قسماً من القائمة أو أرسل /start لعرض القائمة.")

print("MadArSecurityBot (MR3TO) is running.")
bot.infinity_polling(skip_pending=True, timeout=30, long_polling_timeout=30)
