import os
import socket
import secrets
import string
import requests
import telebot
from urllib.parse import urlparse

TOKEN = os.getenv("BOT_TOKEN")
bot = telebot.TeleBot(TOKEN)

@bot.message_handler(commands=["start"])
def start(message):
    kb = telebot.types.ReplyKeyboardMarkup(
        resize_keyboard=True
    )
    buttons = [
        "🌐 فحص DNS",
        "🔍 معلومات IP",
        "🔐 فحص SSL",
        "🔑 توليد كلمة مرور",
        "🛡️ تحليل رابط"
    ]
    for item in buttons:
        kb.add(item)

    bot.send_message(
        message.chat.id,
        "🛡️ أهلاً بك في MadArSecurityBot\nاختر الأداة:",
        reply_markup=kb
    )

@bot.message_handler(func=lambda m: m.text == "🌐 فحص DNS")
def dns(message):
    msg = bot.send_message(message.chat.id, "أرسل اسم النطاق:")
    bot.register_next_step_handler(msg, dns_check)

def dns_check(message):
    try:
        domain = message.text.strip()
        result = socket.getaddrinfo(domain, None)
        ips = sorted(set(x[4][0] for x in result))
        bot.reply_to(message, "نتائج DNS:\n" + "\n".join(ips))
    except Exception:
        bot.reply_to(message, "تعذر العثور على النطاق.")

@bot.message_handler(func=lambda m: m.text == "🔍 معلومات IP")
def ip(message):
    msg = bot.send_message(message.chat.id, "أرسل عنوان IP:")
    bot.register_next_step_handler(msg, ip_check)

def ip_check(message):
    try:
        import ipaddress
        address = ipaddress.ip_address(message.text.strip())
        bot.reply_to(message, f"IP: {address}\nالنوع: {address.version}")
    except Exception:
        bot.reply_to(message, "عنوان IP غير صحيح.")

@bot.message_handler(func=lambda m: m.text == "🔐 فحص SSL")
def ssl(message):
    msg = bot.send_message(message.chat.id, "أرسل اسم الموقع:")
    bot.register_next_step_handler(msg, ssl_check)

def ssl_check(message):
    import ssl as ssl_lib
    import urllib.parse
    try:
        host = urlparse(
            message.text if "://" in message.text
            else "https://" + message.text
        ).hostname
        if not host:
            raise ValueError()
        context = ssl_lib.create_default_context()
        with socket.create_connection((host, 443), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=host) as secure:
                cert = secure.getpeercert()
        bot.reply_to(
            message,
            "✅ شهادة SSL صالحة\n"
            f"الموقع: {host}\n"
            f"تنتهي: {cert.get('notAfter', 'غير معروف')}"
        )
    except Exception:
        bot.reply_to(message, "تعذر التحقق من شهادة SSL.")

@bot.message_handler(func=lambda m: m.text == "🔑 توليد كلمة مرور")
def password(message):
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    result = ''.join(secrets.choice(alphabet) for _ in range(20))
    bot.reply_to(message, f"🔐 كلمة المرور:\n`{result}`", parse_mode="Markdown")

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
            f"الاتصال المشفر: {'نعم' if parsed.scheme == 'https' else 'لا'}\n"
            "هذا تحليل أولي وليس حكمًا على سلامة الموقع."
        )
    except Exception:
        bot.reply_to(message, "الرابط غير صحيح.")

bot.infinity_polling()
