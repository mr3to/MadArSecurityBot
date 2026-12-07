from telebot import types

MENU = {
    "🔷 مركز الشبكات": [("تحليل IP عام", "ip_public"), ("مساعدة", "help")],
    "🌐 تحليل المواقع": [("فحص رابط / TLS / Headers", "help")],
    "🖥️ إدارة السيرفر": [("حالة خادم البوت", "server_status")],
    "🔐 مختبر كلمات المرور": [("توليد كلمة مرور", "password"), ("SHA-256", "hash")],
    "🛰️ معلومات التهديدات": [("بحث CVE", "cve")],
}
def main_keyboard():
    kb = types.ReplyKeyboardMarkup(resize_keyboard=True)
    for name in MENU:
        kb.add(types.KeyboardButton(name))
    return kb
def section_keyboard(name):
    kb = types.InlineKeyboardMarkup(row_width=2)
    for label, key in MENU.get(name, []):
        kb.add(types.InlineKeyboardButton(label, callback_data=key))
    return kb
