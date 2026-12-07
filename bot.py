
import os
import re
import ssl
import socket
import secrets
import string
import ipaddress
import random
import telebot
from telebot import types
from urllib.parse import urlparse

TOKEN = os.getenv("BOT_TOKEN")
if not TOKEN:
    raise RuntimeError("BOT_TOKEN is missing")

bot = telebot.TeleBot(TOKEN)

MAIN = [
    ["🛡️ الأمن السيبراني", "📡 مراقبة الشبكة"],
    ["🔎 OSINT", "🌍 فحص المواقع"],
    ["📱 TikTok", "📸 Instagram"],
    ["👻 Snapchat", "👤 مولد اليوزرات"],
    ["🔐 كلمات المرور", "📂 تحليل الملفات"],
    ["🎓 أكاديمية الاختراق", "🤖 الذكاء الاصطناعي"],
    ["⚙️ الإعدادات", "📊 التقارير"],
]

def keyboard(rows):
    kb = types.ReplyKeyboardMarkup(resize_keyboard=True)
    for row in rows:
        kb.row(*[types.KeyboardButton(x) for x in row])
    return kb

def home(chat_id, text="اختر القسم المطلوب:"):
    bot.send_message(chat_id, text, reply_markup=keyboard(MAIN))

def submenu(chat_id, title, items):
    rows = [[x] for x in items]
    rows.append(["🏠 الرئيسية"])
    bot.send_message(chat_id, title, reply_markup=keyboard(rows))

@bot.message_handler(commands=["start", "menu"])
def start(message):
    home(
        message.chat.id,
        "🛡️ أهلاً بك في MadArSecurityBot\n"
        "منصة الأمن السيبراني والتعلّم والتحليل."
    )

@bot.message_handler(commands=["help"])
def help_cmd(message):
    home(message.chat.id, "استخدم الأزرار للوصول إلى الأدوات.")

@bot.message_handler(func=lambda m: m.text == "🏠 الرئيسية")
def back(message):
    home(message.chat.id)

# ---------------- SECURITY ----------------

@bot.message_handler(func=lambda m: m.text == "🛡️ الأمن السيبراني")
def security(message):
    submenu(message.chat.id, "🛡️ الأمن السيبراني", [
        "📖 شرح أدوات Kali",
        "🧪 مختبر الاختراق الأخلاقي",
        "🔍 شرح الثغرات",
        "🛡️ نصائح الحماية",
        "📚 أوامر Linux"
    ])

@bot.message_handler(func=lambda m: m.text == "📖 شرح أدوات Kali")
def kali(message):
    bot.send_message(
        message.chat.id,
        "🐉 أدوات Kali Linux:\n\n"
        "Nmap: استكشاف الشبكات المصرّح بها.\n"
        "Wireshark: تحليل حركة الشبكة.\n"
        "Burp Suite: اختبار تطبيقات الويب.\n"
        "OWASP ZAP: فحص أمان المواقع.\n"
        "John: تدقيق كلمات المرور في المختبر.\n"
        "Metasploit: التدريب في بيئات مصرح بها.\n\n"
        "هذه شروحات تعريفية؛ تشغيل الأدوات يحتاج بيئة مناسبة."
    )

@bot.message_handler(func=lambda m: m.text == "🧪 مختبر الاختراق الأخلاقي")
def lab(message):
    bot.send_message(
        message.chat.id,
        "🧪 مختبرات التدريب:\n"
        "• OWASP Juice Shop\n"
        "• DVWA\n"
        "• TryHackMe\n"
        "• Hack The Box\n"
        "• OverTheWire\n\n"
        "تدرّب فقط على المختبرات المخصصة لذلك."
    )

@bot.message_handler(func=lambda m: m.text == "🔍 شرح الثغرات")
def vulnerabilities(message):
    bot.send_message(
        message.chat.id,
        "📚 دروس الثغرات:\n"
        "• SQL Injection\n"
        "• XSS\n"
        "• CSRF\n"
        "• IDOR\n"
        "• SSRF\n"
        "• Broken Authentication\n\n"
        "أشرح لك المفهوم والوقاية والتطبيق داخل مختبر آمن."
    )

@bot.message_handler(func=lambda m: m.text == "🛡️ نصائح الحماية")
def protection(message):
    bot.send_message(
        message.chat.id,
        "🛡️ نصائح حماية:\n"
        "1. استخدم كلمات مرور قوية.\n"
        "2. فعّل المصادقة الثنائية.\n"
        "3. حدّث أجهزتك.\n"
        "4. لا تفتح الروابط المشبوهة.\n"
        "5. راجع صلاحيات التطبيقات."
    )

@bot.message_handler(func=lambda m: m.text == "📚 أوامر Linux")
def linux(message):
    bot.send_message(
        message.chat.id,
        "🐧 أوامر Linux التعليمية:\n\n"
        "pwd - عرض المسار الحالي\n"
        "ls - عرض الملفات\n"
        "cd - تغيير المجلد\n"
        "mkdir - إنشاء مجلد\n"
        "cat - قراءة ملف نصي\n"
        "whoami - اسم المستخدم\n"
        "ip addr - معلومات الشبكة\n"
        "ping - اختبار الاتصال"
    )

# ---------------- NETWORK ----------------

@bot.message_handler(func=lambda m: m.text == "📡 مراقبة الشبكة")
def network(message):
    submenu(message.chat.id, "📡 مراقبة الشبكة", [
        "🌐 فحص DNS",
        "🔍 معلومات IP",
        "🔐 فحص SSL",
        "📋 معلومات الشبكة",
        "📡 شرح مراقبة الأجهزة"
    ])

@bot.message_handler(func=lambda m: m.text == "🌐 فحص DNS")
def dns(message):
    msg = bot.send_message(message.chat.id, "أرسل اسم النطاق:")
    bot.register_next_step_handler(msg, dns_check)

def dns_check(message):
    try:
        domain = message.text.strip()
        records = socket.getaddrinfo(domain, None)
        ips = sorted(set(x[4][0] for x in records))
        bot.reply_to(message, "نتائج DNS:\n" + "\n".join(ips))
    except Exception:
        bot.reply_to(message, "تعذر العثور على النطاق.")

@bot.message_handler(func=lambda m: m.text == "🔍 معلومات IP")
def ip_info(message):
    msg = bot.send_message(message.chat.id, "أرسل عنوان IP:")
    bot.register_next_step_handler(msg, ip_check)

def ip_check(message):
    try:
        addr = ipaddress.ip_address(message.text.strip())
        bot.reply_to(
            message,
            f"IP: {addr}\n"
            f"الإصدار: IPv{addr.version}\n"
            f"خاص: {'نعم' if addr.is_private else 'لا'}"
        )
    except Exception:
        bot.reply_to(message, "عنوان IP غير صحيح.")

@bot.message_handler(func=lambda m: m.text == "🔐 فحص SSL")
def ssl_tool(message):
    msg = bot.send_message(message.chat.id, "أرسل اسم الموقع:")
    bot.register_next_step_handler(msg, ssl_check)

def ssl_check(message):
    try:
        host = message.text.strip().replace("https://", "").split("/")[0]
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=host) as secure:
                cert = secure.getpeercert()
        bot.reply_to(
            message,
            "شهادة SSL:\n"
            f"الموقع: {host}\n"
            f"تنتهي: {cert.get('notAfter', 'غير معروف')}"
        )
    except Exception:
        bot.reply_to(message, "تعذر التحقق من SSL.")

@bot.message_handler(func=lambda m: m.text == "📋 معلومات الشبكة")
def network_info(message):
    bot.send_message(
        message.chat.id,
        "📋 معلومات الشبكة:\n"
        "يمكن عرض معلومات IP وDNS من الأدوات أعلاه.\n"
        "اكتشاف أجهزة الراوتر وMAC يحتاج برنامجًا مساعدًا "
        "داخل شبكة البيت أو واجهة الراوتر."
    )

@bot.message_handler(func=lambda m: m.text == "📡 شرح مراقبة الأجهزة")
def devices(message):
    bot.send_message(
        message.chat.id,
        "📡 مراقبة الأجهزة:\n"
        "يمكن ربط البوت براوتر China Unicom أو جهاز مساعد.\n"
        "عند الربط يمكن عرض الأجهزة التي يكشفها المصدر:\n"
        "IP وMAC واسم الجهاز والشركة المصنعة.\n\n"
        "هذه الميزة تحتاج ربطًا خارجيًا ولم تُفعّل بعد."
    )

# ---------------- OSINT ----------------

@bot.message_handler(func=lambda m: m.text == "🔎 OSINT")
def osint(message):
    submenu(message.chat.id, "🔎 أدوات OSINT", [
        "🌍 تحليل نطاق",
        "👤 معلومات اسم مستخدم",
        "📖 أدوات OSINT التعليمية"
    ])

@bot.message_handler(func=lambda m: m.text == "🌍 تحليل نطاق")
def domain_tool(message):
    msg = bot.send_message(message.chat.id, "أرسل اسم النطاق:")
    bot.register_next_step_handler(msg, domain_check)

def domain_check(message):
    try:
        host = message.text.strip().replace("https://", "").replace("http://", "").split("/")[0]
        ips = socket.gethostbyname_ex(host)[2]
        bot.reply_to(message, f"النطاق: {host}\nIP:\n" + "\n".join(ips))
    except Exception:
        bot.reply_to(message, "تعذر تحليل النطاق.")

@bot.message_handler(func=lambda m: m.text == "👤 معلومات اسم مستخدم")
def username_info(message):
    msg = bot.send_message(message.chat.id, "أرسل اسم المستخدم:")
    bot.register_next_step_handler(msg, username_result)

def username_result(message):
    username = message.text.strip().lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9._]{1,30}", username):
        bot.reply_to(message, "اسم المستخدم غير صالح.")
        return
    bot.reply_to(
        message,
        f"اسم المستخدم: @{username}\n"
        "هذا فحص تنسيق فقط، وليس تأكيدًا لوجود الحساب."
    )

@bot.message_handler(func=lambda m: m.text == "📖 أدوات OSINT التعليمية")
def osint_guide(message):
    bot.send_message(
        message.chat.id,
        "أدوات OSINT:\n"
        "Whois - بيانات تسجيل النطاق.\n"
        "Amass - اكتشاف النطاقات الفرعية المصرح بها.\n"
        "theHarvester - جمع معلومات عامة.\n"
        "Sherlock - البحث عن أسماء مستخدمين عامة.\n"
        "هذه الأدوات تحتاج إعدادًا وربطًا خارجيًا."
    )

# ---------------- WEBSITE ----------------

@bot.message_handler(func=lambda m: m.text == "🌍 فحص المواقع")
def website(message):
    submenu(message.chat.id, "🌍 تحليل المواقع", [
        "🛡️ تحليل رابط",
        "🔐 فحص SSL"
    ])

@bot.message_handler(func=lambda m: m.text == "🛡️ تحليل رابط")
def link(message):
    msg = bot.send_message(message.chat.id, "أرسل الرابط:")
    bot.register_next_step_handler(msg, link_check)

def link_check(message):
    try:
        url = message.text.strip()
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError()
        bot.reply_to(
            message,
            f"الرابط: {url}\n"
            f"النطاق: {parsed.hostname}\n"
            f"HTTPS: {'نعم' if parsed.scheme == 'https' else 'لا'}\n"
            "هذا تحليل أولي ولا يثبت سلامة الموقع."
        )
    except Exception:
        bot.reply_to(message, "الرابط غير صحيح.")

# ---------------- SOCIAL ----------------

@bot.message_handler(func=lambda m: m.text == "📱 TikTok")
def tiktok(message):
    submenu(message.chat.id, "📱 TikTok", [
        "🎲 توليد يوزرات TikTok",
        "📖 معلومات TikTok",
        "🆘 مساعدة استعادة TikTok"
    ])

@bot.message_handler(func=lambda m: m.text == "📸 Instagram")
def instagram(message):
    submenu(message.chat.id, "📸 Instagram", [
        "📖 معلومات Instagram",
        "🆘 مساعدة استعادة Instagram"
    ])

@bot.message_handler(func=lambda m: m.text == "👻 Snapchat")
def snapchat(message):
    submenu(message.chat.id, "👻 Snapchat", [
        "📖 معلومات Snapchat",
        "🆘 مساعدة استعادة Snapchat"
    ])

@bot.message_handler(func=lambda m: m.text in [
    "📖 معلومات TikTok", "📖 معلومات Instagram", "📖 معلومات Snapchat"
])
def social_info(message):
    bot.send_message(
        message.chat.id,
        "يمكن تحليل معلومات وروابط عامة ومساعدتك في إعدادات الخصوصية والأمان.\n"
        "لا نوفر الدخول إلى حسابات الآخرين أو تجاوز حماية المنصات."
    )

@bot.message_handler(func=lambda m: m.text in [
    "🆘 مساعدة استعادة TikTok",
    "🆘 مساعدة استعادة Instagram",
    "🆘 مساعدة استعادة Snapchat"
])
def recovery(message):
    bot.send_message(
        message.chat.id,
        "🆘 لاستعادة حسابك:\n"
        "استخدم خيار استعادة الحساب الرسمي داخل التطبيق.\n"
        "لا تشارك كلمة المرور أو رمز التحقق مع أي شخص."
    )

# ---------------- USERNAMES ----------------

@bot.message_handler(func=lambda m: m.text == "👤 مولد اليوزرات")
def usernames(message):
    submenu(message.chat.id, "👤 مولد اليوزرات", [
        "🎲 توليد يوزرات ثلاثية",
        "🎲 توليد يوزرات رباعية"
    ])

def generate_usernames(length):
    chars = string.ascii_lowercase + string.digits
    return sorted({
        "".join(secrets.choice(chars) for _ in range(length))
        for _ in range(25)
    })

@bot.message_handler(func=lambda m: m.text in [
    "🎲 توليد يوزرات ثلاثية", "🎲 توليد يوزرات رباعية"
])
def generate(message):
    length = 3 if "ثلاثية" in message.text else 4
    names = generate_usernames(length)
    bot.send_message(
        message.chat.id,
        "اليوزرات المقترحة:\n" + "\n".join("@" + n for n in names) +
        "\n\nالتوليد لا يؤكد أن الاسم متاح."
    )

# ---------------- PASSWORDS ----------------

@bot.message_handler(func=lambda m: m.text == "🔐 كلمات المرور")
def passwords(message):
    submenu(message.chat.id, "🔐 أدوات كلمات المرور", [
        "🔑 توليد كلمة مرور",
        "💪 اختبار قوة كلمة مرور"
    ])

@bot.message_handler(func=lambda m: m.text == "🔑 توليد كلمة مرور")
def password_generate(message):
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    value = "".join(secrets.choice(alphabet) for _ in range(20))
    bot.send_message(message.chat.id, f"كلمة المرور:\n`{value}`", parse_mode="Markdown")

@bot.message_handler(func=lambda m: m.text == "💪 اختبار قوة كلمة مرور")
def password_strength(message):
    msg = bot.send_message(message.chat.id, "أدخل كلمة تجريبية لا تستخدمها لحساباتك:")
    bot.register_next_step_handler(msg, check_strength)

def check_strength(message):
    value = message.text
    score = sum([
        len(value) >= 12,
        bool(re.search(r"[a-z]", value)),
        bool(re.search(r"[A-Z]", value)),
        bool(re.search(r"[0-9]", value)),
        bool(re.search(r"[^a-zA-Z0-9]", value))
    ])
    level = ["ضعيفة جدًا", "ضعيفة", "متوسطة", "جيدة", "قوية", "قوية جدًا"][score]
    bot.reply_to(message, f"تقييم القوة: {level}\nلا تشارك كلمات مرورك الحقيقية.")

# ---------------- FILES ----------------

@bot.message_handler(func=lambda m: m.text == "📂 تحليل الملفات")
def files(message):
    bot.send_message(
        message.chat.id,
        "📂 تحليل الملفات:\n"
        "ExifTool: بيانات الصور.\n"
        "YARA: قواعد كشف الملفات المشبوهة.\n"
        "Binwalk: تحليل ملفات Firmware.\n"
        "APKTool: تحليل تطبيقات Android.\n\n"
        "هذه الأدوات تحتاج محرك تحليل خارجيًا، ولم يتم ربطها بعد."
    )

# ---------------- AI ----------------

@bot.message_handler(func=lambda m: m.text == "🤖 الذكاء الاصطناعي")
def ai(message):
    bot.send_message(
        message.chat.id,
        "🤖 مساعد الذكاء الاصطناعي:\n"
        "قسم مخصص لشرح الثغرات والأوامر ونتائج الفحوصات.\n"
        "يحتاج إضافة مفتاح API لخدمة ذكاء اصطناعي حتى يعمل."
    )

# ---------------- ACADEMY ----------------

@bot.message_handler(func=lambda m: m.text == "🎓 أكاديمية الاختراق")
def academy(message):
    submenu(message.chat.id, "🎓 أكاديمية الاختراق الأخلاقي", [
        "📘 الدرس الأول: أساسيات الشبكات",
        "📘 الدرس الثاني: Linux",
        "📘 الدرس الثالث: DNS و IP",
        "📘 الدرس الرابع: أمن المواقع",
        "📘 الدرس الخامس: SQL Injection",
        "📘 الدرس السادس: XSS",
        "🏆 تحديات CTF"
    ])

LESSONS = {
    "📘 الدرس الأول: أساسيات الشبكات":
        "الشبكات تربط الأجهزة لتبادل البيانات. تعلّم IP وTCP وUDP وDNS.",
    "📘 الدرس الثاني: Linux":
        "Linux نظام تشغيل مهم في الأمن السيبراني. ابدأ بأوامر pwd وls وcd وmkdir.",
    "📘 الدرس الثالث: DNS و IP":
        "DNS يحوّل أسماء النطاقات إلى عناوين IP. عنوان IP يحدد واجهة اتصال على الشبكة.",
    "📘 الدرس الرابع: أمن المواقع":
        "تعلم HTTPS وCookies وHeaders والتحقق من المدخلات.",
    "📘 الدرس الخامس: SQL Injection":
        "ثغرة تنتج عن إدخال بيانات غير آمنة في استعلام قاعدة البيانات. الوقاية باستخدام الاستعلامات المعلّمة.",
    "📘 الدرس السادس: XSS":
        "تنفيذ نص غير موثوق في المتصفح. الوقاية بترميز المخرجات والتحقق من المدخلات.",
    "🏆 تحديات CTF":
        "ابدأ بتحديات تعليمية في OverTheWire وTryHackMe وHack The Box."
}

@bot.message_handler(func=lambda m: m.text in LESSONS)
def lesson(message):
    bot.send_message(message.chat.id, LESSONS[message.text])

# ---------------- SETTINGS ----------------

@bot.message_handler(func=lambda m: m.text == "⚙️ الإعدادات")
def settings(message):
    submenu(message.chat.id, "⚙️ الإعدادات", [
        "🌍 اللغات المتاحة",
        "ℹ️ معلومات البوت",
        "🔔 الإشعارات"
    ])

@bot.message_handler(func=lambda m: m.text == "🌍 اللغات المتاحة")
def languages(message):
    bot.send_message(
        message.chat.id,
        "🌍 اللغات المقترحة:\n"
        "العربية 🇸🇦\nEnglish 🇬🇧\n中文 🇨🇳\nDeutsch 🇩🇪\n"
        "Français 🇫🇷\nEspañol 🇪🇸\nTürkçe 🇹🇷\n"
        "Русский 🇷🇺\n日本語 🇯🇵\n한국어 🇰🇷\n"
        "हिन्दी 🇮🇳\nاردو 🇵🇰\nBahasa Indonesia 🇮🇩\n"
        "Português 🇵🇹\n\n"
        "واجهة هذه النسخة عربية؛ تفعيل الترجمات يحتاج إضافة ملفات ترجمة."
    )

@bot.message_handler(func=lambda m: m.text in ["ℹ️ معلومات البوت", "🔔 الإشعارات"])
def settings_info(message):
    bot.send_message(message.chat.id, "MadArSecurityBot\nإصدار تجريبي موسّع.")

# ---------------- REPORTS ----------------

@bot.message_handler(func=lambda m: m.text == "📊 التقارير")
def reports(message):
    bot.send_message(
        message.chat.id,
        "📊 التقارير:\n"
        "يمكنك استخدام نتائج الأدوات أعلاه.\n"
        "الحفظ التلقائي والتصدير PDF يحتاجان إضافة قاعدة بيانات."
    )

# ---------------- UNKNOWN ----------------

@bot.message_handler(func=lambda m: True)
def unknown(message):
    home(message.chat.id, "لم أفهم طلبك. اختر قسمًا من القائمة.")

print("MadArSecurityBot is running")
bot.infinity_polling(skip_pending=True)
