import os
import telebot
from telebot import types
from core.config import BOT_TOKEN, ADMIN_IDS
from core.db import init_db, log_event
from core.router import detect_input
from modules.network import ip_report, dns_report, website_report
from modules.server import host_metrics
from modules.passwords import generate_password, password_strength, sha256_text
from modules.osint import cve_lookup
from modules.social import validate_public_profile_url
from core.security import is_authorized
from keyboards.menus import main_keyboard, section_keyboard, MENU

if not BOT_TOKEN:
    raise SystemExit("Missing BOT_TOKEN environment variable.")

bot = telebot.TeleBot(BOT_TOKEN, parse_mode="HTML")
init_db()

def safe_send(chat_id, text, **kwargs):
    # Telegram messages are limited to 4096 characters.
    bot.send_message(chat_id, str(text)[:3900], **kwargs)

@bot.message_handler(commands=["start", "help"])
def start(message):
    log_event(message.from_user.id, "start")
    safe_send(message.chat.id,
        "أهلاً بك في <b>MadArSecurityBot</b>\n"
        "منصة MR3TO للأمن الدفاعي وتحليل الشبكات.\n"
        "اختر قسمًا أو أرسل IP أو نطاقًا أو رابطًا مباشرة.",
        reply_markup=main_keyboard())

@bot.message_handler(commands=["id"])
def show_id(message):
    safe_send(message.chat.id, f"Telegram ID: <code>{message.from_user.id}</code>")

@bot.message_handler(commands=["cancel"])
def cancel(message):
    safe_send(message.chat.id, "تم الإلغاء. أرسل /start للعودة للقائمة.", reply_markup=main_keyboard())

@bot.message_handler(func=lambda m: bool(m.text) and m.text in MENU)
def show_section(message):
    safe_send(message.chat.id, f"<b>{message.text}</b>\nاختر الأداة:", reply_markup=section_keyboard(message.text))

@bot.callback_query_handler(func=lambda c: True)
def callbacks(call):
    bot.answer_callback_query(call.id)
    key = call.data
    chat_id = call.message.chat.id
    uid = call.from_user.id
    log_event(uid, "tool", key)
    try:
        if key == "ip_public":
            import requests
            r = requests.get("https://api.ipify.org", timeout=7)
            r.raise_for_status()
            safe_send(chat_id, f"IP العام لخادم البوت: <code>{r.text.strip()}</code>")
        elif key == "server_status":
            safe_send(chat_id, "<b>حالة خادم البوت</b>\n" + host_metrics())
        elif key == "password":
            safe_send(chat_id, "كلمة مرور مقترحة:\n<code>" + generate_password() + "</code>")
        elif key == "help":
            safe_send(chat_id, "أرسل IP أو نطاقًا أو رابط HTTPS مباشرة. استخدم /start للقائمة.")
        elif key == "cve":
            bot.send_message(chat_id, "أرسل رقم CVE مثل CVE-2024-0001.")
            bot.register_next_step_handler(call.message, cve_step)
        elif key == "hash":
            bot.send_message(chat_id, "أرسل نصًا تجريبيًا لحساب SHA-256.")
            bot.register_next_step_handler(call.message, hash_step)
        else:
            safe_send(chat_id, "الأداة غير متاحة في هذا الإصدار بعد.")
    except Exception as exc:
        safe_send(chat_id, "تعذر تنفيذ الأداة: " + str(exc)[:500])

def cve_step(message):
    try:
        safe_send(message.chat.id, cve_lookup(message.text.strip()))
    except Exception as exc:
        safe_send(message.chat.id, "تعذر البحث: " + str(exc)[:400])

def hash_step(message):
    safe_send(message.chat.id, "SHA-256:\n<code>" + sha256_text(message.text or "") + "</code>")

@bot.message_handler(content_types=["text"])
def text_router(message):
    text = (message.text or "").strip()
    if not text or text.startswith("/"):
        return
    # If the user explicitly chose a section, menu handlers above take precedence.
    kind, value = detect_input(text)
    if kind == "ip":
        safe_send(message.chat.id, ip_report(value))
    elif kind == "url":
        safe_send(message.chat.id, website_report(value))
    elif kind == "domain":
        safe_send(message.chat.id, dns_report(value))
    elif kind == "profile":
        safe_send(message.chat.id, validate_public_profile_url(value))
    elif kind == "password":
        safe_send(message.chat.id, "تقدير قوة النص المدخل: <b>" + password_strength(value) + "</b>\nلا ترسل كلمة مرور تستخدمها فعليًا.")
    else:
        safe_send(message.chat.id, "ما قدرت أحدد نوع المدخل. أرسل IP أو نطاقًا أو رابطًا، أو اختر قسمًا من القائمة.", reply_markup=main_keyboard())

if __name__ == "__main__":
    print("MadArSecurityBot Enterprise by MR3TO is running.")
    bot.infinity_polling(skip_pending=True, timeout=30, long_polling_timeout=30)
