"""MadArSecurityBot by MR3TO
Practical defensive utility bot. Set BOT_TOKEN and optional ADMIN_IDS in host env.
Network discovery is limited to the bot host's own LAN; remote checks require authorization.
Load testing is intentionally bounded and sequential (max 20 seconds, 1 request/second).
"""
import os, re, ssl, json, time, socket, hashlib, secrets, string, ipaddress, threading, urllib.parse, platform, shutil, subprocess
from datetime import datetime, timezone
from io import BytesIO
import requests
import telebot
from telebot import types
try:
    import psutil
except ImportError:
    psutil = None

TOKEN = os.getenv('BOT_TOKEN', '').strip()
ADMIN_IDS = {int(x) for x in os.getenv('ADMIN_IDS','').split(',') if x.strip().isdigit()}
MAX_FILE_SIZE = 15 * 1024 * 1024
MAX_LOAD_SECONDS = 20
LOAD_INTERVAL = 1.0
bot = telebot.TeleBot(TOKEN, parse_mode='HTML') if TOKEN else None
states, subscribers = {}, set()
lock = threading.Lock()

MENUS = {
 '🛡️ الأمن السيبراني': [('فحص إعدادات الأمان','cyber_audit'),('دليل أدوات المختبر','cyber_guide'),('توصيات الحماية','cyber_tips')],
 '📡 فحص الشبكة وIP': [('معلومات IP عام','net_public'),('تفاصيل IP','net_ip'),('فحص منافذ مصرح','net_ports'),('DNS واسم النطاق','net_dns'),('معلومات شبكة خادم البوت','net_local'),('فحص اتصال Ping','net_ping')],
 '👤 السوشيال ميديا': [('توليد يوزرات','social_gen'),('فحص رابط حساب عام','social_profile'),('روابط المنصات','social_links'),('نصائح أمان الحسابات','social_security')],
 '🖥️ إدارة السيرفر': [('حالة السيرفر والموارد','srv_status'),('مساحة التخزين','srv_disk'),('الخدمات والعمليات','srv_process'),('اختبار تحمّل محدود','srv_load'),('سجلات وأوامر التشخيص','srv_help')],
 '🔐 كلمات المرور وHash': [('توليد كلمة مرور','pw_generate'),('تحليل قوة كلمة مرور','pw_strength'),('تحديد نوع Hash','pw_hash'),('SHA-256 نص','pw_sha')],
 '🌐 فحص المواقع': [('فحص DNS وTLS','web_scan'),('HTTP Headers','web_headers'),('فحص إعدادات أساسية','web_security')],
 '📂 تحليل الملفات': [('إرشادات التحليل','file_help'),('فحص ملف ثابت','file_scan')],
 '🔎 OSINT': [('معلومات نطاق','osint_domain'),('سمعة IP عبر مصدر عام','osint_ip'),('تحليل DNS','osint_dns')],
 '🧪 مختبر الأجهزة': [('معلومات بيئة الخادم','dev_info'),('بصمة ملف SHA-256','dev_hash'),('إرشادات حماية الجهاز','dev_tips')],
 '🤖 المساعد الذكي': [('مساعد الشبكة','ai_network'),('مساعد السيرفر','ai_server'),('مساعد الأمن','ai_security')],
 '🎓 الأكاديمية': [('أساسيات الشبكات','edu_network'),('Linux','edu_linux'),('أمن الويب','edu_web'),('مختبرات CTF','edu_ctf')],
 '🦠 مختبر البرمجيات الخبيثة': [('تحليل ملف ثابت','file_scan'),('بصمة SHA-256','dev_hash'),('مؤشرات EICAR التجريبية','malware_eicar'),('إرشادات Sandbox','malware_sandbox')],
 '🚨 الاستجابة للحوادث': [('إنشاء سجل حادثة','ir_new'),('قائمة احتواء حادثة','ir_contain'),('قالب تقرير حادثة','ir_report')],
 '🛰️ رادار التهديدات': [('بحث CVE','threat_cve'),('سمعة نطاق/IP','threat_reputation'),('مصادر تنبيهات أمنية','threat_feeds')],
 '📊 التقارير والتحليلات': [('تقرير حالة الخادم','report_server'),('تقرير أمان النطاق','report_domain'),('تصدير ملخص أدوات','report_summary')],
 '🧪 مختبر CTF': [('تحدي تشفير بسيط','ctf_crypto'),('تحدي تحليل نص','ctf_text'),('قواعد المختبر','ctf_rules')],
 '🛡️ حماية DDoS': [('فحص حدود الطلبات','ddos_limits'),('خطة حماية السيرفر','ddos_defense'),('اختبار تحمل محدود','srv_load')],
 '🔌 أمن API': [('فحص ترويسات API','api_headers'),('قواعد حماية API','api_guidance')],
 '🔔 الإشعارات': [('اشتراك بالتحديثات','notify_on'),('إلغاء الاشتراك','notify_off')],
}
MAIN_ROWS = [list(MENUS.keys())[i:i+2] for i in range(0,len(MENUS),2)] + [['ℹ️ معلومات البوت']]

def esc(x): return str(x).replace('&','&amp;').replace('<','&lt;').replace('>','&gt;')
def main_kb():
    k=types.ReplyKeyboardMarkup(resize_keyboard=True)
    for row in MAIN_ROWS: k.row(*[types.KeyboardButton(x) for x in row])
    return k
def inline(items):
    k=types.InlineKeyboardMarkup(row_width=2)
    for label,data in items: k.add(types.InlineKeyboardButton(label,callback_data=data))
    return k
def setstate(uid,v):
    with lock: states[uid]=v
def getstate(uid):
    with lock: return states.get(uid)
def clearstate(uid):
    with lock: states.pop(uid,None)
def ask(message, prompt, state):
    setstate(message.from_user.id,state); bot.send_message(message.chat.id,prompt)
def parse_host(raw):
    raw=raw.strip(); p=urllib.parse.urlparse(raw if '://' in raw else 'https://'+raw)
    if not p.hostname: raise ValueError('عنوان غير صحيح')
    return p,p.hostname

def resolve(host): return sorted({x[4][0] for x in socket.getaddrinfo(host,None)})
def public_ip():
    r=requests.get('https://api.ipify.org',timeout=7); r.raise_for_status(); return r.text.strip()
def ip_report(raw):
    ip=ipaddress.ip_address(raw.strip()); out=[f'IP: <code>{ip}</code>',f'الإصدار: IPv{ip.version}',f'النوع: {"خاص" if ip.is_private else "عام"}',f'Loopback: {ip.is_loopback}',f'Link-local: {ip.is_link_local}',f'Reserved: {ip.is_reserved}']
    try: out.append('Reverse DNS: '+esc(socket.gethostbyaddr(str(ip))[0]))
    except Exception: out.append('Reverse DNS: غير متوفر')
    if ip.is_global:
        try:
            d=requests.get(f'https://ipapi.co/{ip}/json/',timeout=6).json()
            if d.get('error'): raise ValueError()
            out += [f'الدولة التقريبية: {esc(d.get("country_name","؟"))}',f'المنطقة/المدينة التقريبية: {esc(d.get("region","؟"))} / {esc(d.get("city","؟"))}',f'مزود/ASN: {esc(d.get("org","؟"))}']
        except Exception: out.append('معلومات الموقع التقريبية غير متاحة')
    out.append('ملاحظة: تحديد الموقع تقريبي ولا يكشف عنوان المنزل أو موديل الجهاز.')
    return '\n'.join(out)
def port_check(host, ports=(21,22,25,53,80,110,143,443,445,3306,3389,5432,8080,8443)):
    try: ipaddress.ip_address(host)
    except ValueError: host=parse_host(host)[1]
    rows=[]
    for port in ports:
        s=socket.socket(); s.settimeout(.45)
        try:
            if s.connect_ex((host,port))==0: rows.append(str(port))
        finally: s.close()
    return rows

def domain_report(raw):
    p,h=parse_host(raw); ips=resolve(h); lines=[f'النطاق: <code>{esc(h)}</code>',f'العناوين: {", ".join(ips) or "لا يوجد"}',f'HTTPS مطلوب: {"نعم" if p.scheme=="https" else "لا"}']
    try:
        ctx=ssl.create_default_context()
        with socket.create_connection((h,443),timeout=5) as s:
            with ctx.wrap_socket(s,server_hostname=h) as t:
                c=t.getpeercert(); lines += [f'TLS: {esc(t.version())}',f'انتهاء الشهادة: {esc(c.get("notAfter","غير متاح"))}']
    except Exception: lines.append('تعذر التحقق من شهادة TLS على المنفذ 443')
    return '\n'.join(lines)
def password(n=22):
    chars=string.ascii_letters+string.digits+'!@#$%_-+=' 
    while True:
        x=''.join(secrets.choice(chars) for _ in range(n))
        if any(c.islower() for c in x) and any(c.isupper() for c in x) and any(c.isdigit() for c in x) and any(c in '!@#$%_-+=' for c in x): return x
def pwscore(x):
    score=sum([len(x)>=12,len(x)>=16,bool(re.search('[a-z]',x)),bool(re.search('[A-Z]',x)),bool(re.search(r'\d',x)),bool(re.search(r'[^A-Za-z0-9]',x))])
    return ('ضعيفة' if score<3 else 'متوسطة' if score<5 else 'قوية')
def host_metrics():
    if not psutil: return 'ثبّت psutil لتفعيل مراقبة الموارد.'
    vm=psutil.virtual_memory(); du=psutil.disk_usage('/'); net=psutil.net_io_counters()
    return (f'النظام: {esc(platform.platform())}\nCPU: {psutil.cpu_percent(interval=0.5)}%\nRAM: {vm.percent}% ({vm.used//1048576} / {vm.total//1048576} MB)\n'
            f'التخزين: {du.percent}% ({du.used//1073741824} / {du.total//1073741824} GB)\nرفع الشبكة: {net.bytes_sent//1048576} MB\nتنزيل الشبكة: {net.bytes_recv//1048576} MB')
def bounded_load(url, seconds):
    p,h=parse_host(url)
    if p.scheme!='https': raise ValueError('اختبار التحمل يتطلب HTTPS')
    if seconds<1 or seconds>MAX_LOAD_SECONDS: raise ValueError(f'المدة من 1 إلى {MAX_LOAD_SECONDS} ثانية فقط')
    start=time.time(); n=ok=errors=0; total=0.0
    while time.time()-start<seconds:
        t=time.time()
        try:
            r=requests.get(url,timeout=5,allow_redirects=False,headers={'User-Agent':'MR3TO-Authorized-Load-Test/1.0'})
            ok+=1; total+=time.time()-t; n+=1
        except requests.RequestException: errors+=1; n+=1
        remain=LOAD_INTERVAL-(time.time()-t)
        if remain>0: time.sleep(remain)
    avg=(total/ok*1000) if ok else 0
    return f'الطلبات: {n}\nالناجحة: {ok}\nالأخطاء: {errors}\nمتوسط زمن الاستجابة: {avg:.0f} ms\nالمعدل: {n/max(1,time.time()-start):.2f} طلب/ث\nالمدة: {seconds} ثانية\nالحد الأقصى: طلب واحد بالثانية.'

@bot.message_handler(commands=['start','help'])
def start(m):
    clearstate(m.from_user.id); bot.send_message(m.chat.id,'أهلاً بك في <b>MadArSecurityBot</b>\nحقوق التطوير: <b>MR3TO</b>\nاختر القسم:',reply_markup=main_kb())
@bot.message_handler(commands=['cancel'])
def cancel(m): clearstate(m.from_user.id); bot.send_message(m.chat.id,'تم إلغاء العملية.',reply_markup=main_kb())
@bot.message_handler(commands=['id'])
def uid(m): bot.reply_to(m,f'ID: <code>{m.from_user.id}</code>')
@bot.message_handler(func=lambda m:m.text=='ℹ️ معلومات البوت')
def info(m): bot.send_message(m.chat.id,'<b>MadArSecurityBot — MR3TO</b>\nأدوات عملية للشبكات والسيرفرات والمواقع والسوشيال وتحليل الملفات. بعض الفحوص تحتاج أن يكون البوت داخل الشبكة أو ربط Agent. لا ترسل أسراراً أو كلمات مرور حقيقية.')

@bot.message_handler(func=lambda m:m.text in MENUS)
def show_menu(m):
    items=MENUS[m.text]; bot.send_message(m.chat.id,'<b>'+esc(m.text)+'</b>\nاختر الأداة:',reply_markup=inline([(a,b) for a,b in items]))

@bot.callback_query_handler(func=lambda c:True)
def callbacks(c):
    bot.answer_callback_query(c.id); uid=c.from_user.id; chat=c.message.chat.id; a=c.data
    if a=='net_public':
        try: bot.send_message(chat,'IP العام لخادم البوت: <code>'+esc(public_ip())+'</code>')
        except Exception as e: bot.send_message(chat,'تعذر جلب IP: '+esc(e))
    elif a=='net_ip': ask(c.message,'أرسل IP لتحليله بالتفصيل.','ip')
    elif a=='net_ports': ask(c.message,'أرسل IP أو نطاقًا تملكه/مصرحًا لك بفحصه. سيتم فحص مجموعة منافذ شائعة فقط.','ports')
    elif a=='net_dns' or a=='osint_dns': ask(c.message,'أرسل اسم النطاق لتحليل سجلات DNS الأساسية.','dns')
    elif a=='net_ping': ask(c.message,'أرسل اسم نطاق أو IP لاختبار الاتصال.','ping')
    elif a=='net_local':
        try:
            hn=socket.gethostname(); addrs=sorted({x[4][0] for x in socket.getaddrinfo(hn,None) if ':' not in x[4][0]})
            bot.send_message(chat,'شبكة خادم البوت فقط (ليست شبكة هاتفك):\nHostname: <code>'+esc(hn)+'</code>\nIPs: '+', '.join(addrs))
        except Exception as e: bot.send_message(chat,esc(e))
    elif a=='social_gen': ask(c.message,'أرسل طول اليوزر (3 إلى 15) وعدد النتائج (1 إلى 100) بهذا الشكل: 4 30','social_gen')
    elif a=='social_profile': ask(c.message,'أرسل رابط حساب عام. سيجري فحص اتصال أولي فقط ولا يثبت توفر اليوزر أو ملكية الحساب.','profile')
    elif a=='social_links': bot.send_message(chat,'روابط المنصات الرسمية:\nInstagram: instagram.com\nTikTok: tiktok.com\nSnapchat: snapchat.com\nX: x.com\nTelegram: t.me\nYouTube: youtube.com\nDiscord: discord.com')
    elif a=='social_security': bot.send_message(chat,'فعّل المصادقة الثنائية، استخدم كلمة مرور فريدة، راجع الجلسات النشطة، لا تشارك رموز OTP، واحذر روابط تسجيل الدخول المزيفة.')
    elif a=='srv_status': bot.send_message(chat,'<b>حالة خادم البوت</b>\n'+host_metrics())
    elif a=='srv_disk':
        if psutil:
            d=psutil.disk_usage('/'); bot.send_message(chat,f'التخزين: {d.percent}% مستخدم\nالمتاح: {d.free//1073741824} GB')
        else: bot.send_message(chat,'ثبّت psutil لتفعيل الأداة.')
    elif a=='srv_process':
        if psutil:
            rows=sorted(psutil.process_iter(['pid','name','cpu_percent','memory_percent']),key=lambda p:(p.info.get('memory_percent') or 0),reverse=True)[:10]
            bot.send_message(chat,'أعلى العمليات استخدامًا للذاكرة:\n'+'\n'.join(f"{p.info['pid']} · {esc(p.info['name'])} · RAM {p.info.get('memory_percent',0):.1f}%" for p in rows))
        else: bot.send_message(chat,'ثبّت psutil لتفعيل الأداة.')
    elif a=='srv_load': ask(c.message,'اختبار تحمّل محدود لسيرفرك فقط. أرسل رابط HTTPS والمدة بالثواني (1–20)، مثال:\nhttps://example.com 10\nيُرسل طلبًا واحدًا في الثانية فقط. تأكد من ملكيتك وتصريحك قبل البدء.','load')
    elif a=='srv_help': bot.send_message(chat,'تشخيص Linux: uptime, df -h, free -h, systemctl --failed, journalctl -p err -n 50. هذه أوامر إرشادية؛ البوت لا ينفذ أوامر shell عشوائية.')
    elif a=='pw_generate': bot.send_message(chat,'كلمة مرور قوية مقترحة:\n<code>'+password()+'</code>\nاحفظها في مدير كلمات مرور موثوق.')
    elif a=='pw_strength': ask(c.message,'أرسل كلمة مرور تجريبية فقط، لا ترسل كلمة تستخدمها فعليًا.','strength')
    elif a=='pw_hash': ask(c.message,'أرسل قيمة Hash لتحديد التنسيق المحتمل فقط.','hash')
    elif a=='pw_sha': ask(c.message,'أرسل نصًا تجريبيًا لإنشاء SHA-256.','sha')
    elif a in ('web_scan','web_headers','web_security'): ask(c.message,'أرسل رابط موقع تملكه أو لديك تصريح بفحصه.','web_'+a)
    elif a=='file_help': bot.send_message(chat,'أرسل ملفًا في المحادثة بعد اختيار «فحص ملف ثابت». سنحسب SHA-256 ونستخرج مؤشرات أولية فقط، دون تشغيل الملف.')
    elif a=='file_scan': setstate(uid,'file'); bot.send_message(chat,'أرسل الملف الآن (حد أقصى 15MB). لن يتم تشغيله.')
    elif a=='osint_domain': ask(c.message,'أرسل نطاقًا عامًا لتحليل DNS وTLS.','dns')
    elif a=='osint_ip': ask(c.message,'أرسل IP عامًا لتحليل معلوماته التقريبية وسمعته الأساسية.','ip')
    elif a=='dev_info': bot.send_message(chat,'<b>بيئة تشغيل البوت</b>\n'+host_metrics())
    elif a=='dev_hash': ask(c.message,'أرسل نصًا لحساب SHA-256.','sha')
    elif a=='dev_tips': bot.send_message(chat,'حدّث النظام، فعّل قفل الشاشة والتشفير، ثبّت التطبيقات من المتاجر الرسمية، راجع الأذونات، واستخدم MFA.')
    elif a.startswith('ai_'):
        tips={'ai_network':'IP يحدد نقطة اتصال لا هوية شخص. استخدم DNS وReverse DNS ومعلومات ASN، وتأكد من أن تحديد الموقع تقريبي.','ai_server':'ابدأ بمراقبة CPU وRAM والتخزين والسجلات. خذ نسخة احتياطية قبل أي تغيير.','ai_security':'رتّب المخاطر حسب إمكانية الاستغلال والأثر، ثم أصلح الإعدادات الضعيفة وحدّث الأنظمة.'}
        bot.send_message(chat,'🤖 مساعد MR3TO:\n'+tips.get(a,'أداة غير متاحة.'))
    elif a.startswith('edu_'):
        lessons={'edu_network':'تعلم IPv4 وSubnet وGateway وDNS وTCP/UDP ثم جرّب على مختبرك.','edu_linux':'ابدأ بـ pwd, ls, cd, cat, grep, chmod, systemctl وقراءة السجلات.','edu_web':'تعلم HTTP وCookies وSessions وOWASP Top 10 داخل تطبيق تدريبي محلي.','edu_ctf':'تدرّب على CTF قانوني مثل تحديات محلية مصممة للتعلم.'}
        bot.send_message(chat,'🎓 '+lessons.get(a,''))
    elif a=='malware_eicar': bot.send_message(chat,'EICAR سلسلة اختبار مضاد فيروسات غير ضارة مخصصة للتحقق من اكتشاف برامج الحماية. لا تمثل عينة برمجية خبيثة فعلية.')
    elif a=='malware_sandbox': bot.send_message(chat,'حلّل العينات داخل VM معزولة بلا مجلدات مشتركة أو بيانات شخصية، وخذ Snapshot، وافصل الشبكة أو استخدم شبكة محاكاة. هذا البوت لا يشغّل العينات.')
    elif a=='ir_new': ask(c.message,'أرسل وصفًا مختصرًا للحادثة (بدون كلمات مرور أو بيانات حساسة).','incident')
    elif a=='ir_contain': bot.send_message(chat,'قائمة احتواء: اعزل الجهاز المتأثر، أوقف الجلسات المشبوهة، غيّر كلمات المرور من جهاز موثوق، فعّل MFA، احفظ السجلات، ولا تحذف الأدلة قبل توثيقها.')
    elif a=='ir_report': bot.send_message(chat,'قالب التقرير: وقت الاكتشاف، الأنظمة المتأثرة، المؤشرات، الأثر، الإجراءات، الأدلة المحفوظة، سبب الحادثة، خطة التعافي.')
    elif a=='threat_cve': ask(c.message,'أرسل رقم CVE مثل CVE-2024-0001 للبحث في قاعدة NVD العامة.','cve')
    elif a=='threat_reputation': ask(c.message,'أرسل IP أو نطاقًا عامًا لعرض معلومات DNS/ASN المتاحة.','ip')
    elif a=='threat_feeds': bot.send_message(chat,'مصادر موثوقة: nvd.nist.gov، cisa.gov/known-exploited-vulnerabilities-catalog، cert.europa.eu. تحقق من تاريخ النشر وتأثير الثغرة قبل اتخاذ إجراء.')
    elif a=='report_server': bot.send_message(chat,'<b>تقرير حالة الخادم</b>\n'+host_metrics())
    elif a=='report_domain': ask(c.message,'أرسل نطاقًا تملكه لإعداد ملخص DNS/TLS.','dns')
    elif a=='report_summary': bot.send_message(chat,'الأقسام المتاحة: الشبكة، السيرفر، السوشيال، كلمات المرور، المواقع، الملفات، OSINT، Malware Lab، الحوادث، التهديدات، CTF، API، التقارير.')
    elif a=='ctf_crypto': bot.send_message(chat,'تحدي: فك Base64 للنص التالي: TVIzVE8gQ1RG. التلميح: استخدم أداة Base64 محلية. هذا تدريب وليس اختراقًا.')
    elif a=='ctf_text': bot.send_message(chat,'تحدي: ابحث عن الكلمة المتكررة في النص: blue red blue green. الإجابة: blue.')
    elif a=='ctf_rules': bot.send_message(chat,'استخدم مختبرات تدريبية معزولة فقط. لا تنقل التحديات إلى أنظمة حقيقية دون إذن.')
    elif a=='ddos_limits': bot.send_message(chat,'اختبار حدود الطلبات يكون تدريجيًا وعلى خادمك فقط. هذا البوت لا ينفذ إغراقًا؛ أداة التحمل المدمجة محدودة بطلب واحد/ثانية و20 ثانية.')
    elif a=='ddos_defense': bot.send_message(chat,'الحماية: CDN/WAF، Rate Limiting، caching، autoscaling، حظر مصادر الإساءة وفق سجلات موثوقة، مراقبة 5xx وlatency، وخطة تواصل مع مزود الاستضافة.')
    elif a=='api_headers': ask(c.message,'أرسل رابط endpoint تملكه أو لديك تصريح بفحصه.','web_web_headers')
    elif a=='api_guidance': bot.send_message(chat,'احمِ API بمصادقة قوية، صلاحيات دقيقة، schema validation، rate limits، سجلات تدقيق، تدوير المفاتيح، وعدم كشف stack traces.')
    elif a=='notify_on': subscribers.add(uid); bot.send_message(chat,'تم الاشتراك في إشعارات التحديثات خلال تشغيل البوت الحالي.')
    elif a=='notify_off': subscribers.discard(uid); bot.send_message(chat,'تم إلغاء الاشتراك.')
    else: bot.send_message(chat,'الأداة غير معروفة.')

@bot.message_handler(content_types=['document'])
def file_handler(m):
    if getstate(m.from_user.id)!='file': bot.reply_to(m,'افتح تحليل الملفات أولاً.'); return
    doc=m.document
    if doc.file_size and doc.file_size>MAX_FILE_SIZE: bot.reply_to(m,'الحد الأقصى 15MB.'); return
    try:
        fi=bot.get_file(doc.file_id); data=bot.download_file(fi.file_path); digest=hashlib.sha256(data).hexdigest()
        sample=data[:1024*1024]; findings=[]
        if b'EICAR-STANDARD-ANTIVIRUS-TEST-FILE' in sample: findings.append('توقيع اختبار EICAR غير الضار موجود.')
        if doc.file_name.lower().endswith(('.exe','.dll','.apk','.ipa','.so')): findings.append('ملف تنفيذي: لا تشغله قبل فحصه في Sandbox.')
        findings.append('هذا فحص ثابت أولي، وليس حكمًا بأن الملف سليم أو خبيث.')
        bot.send_message(m.chat.id,f'📂 <b>تقرير الملف</b>\nالاسم: <code>{esc(doc.file_name)}</code>\nالحجم: {len(data)} bytes\nSHA-256: <code>{digest}</code>\n'+'\n'.join('• '+esc(x) for x in findings))
    except Exception as e: bot.reply_to(m,'تعذر تحليل الملف: '+esc(e))
    finally: clearstate(m.from_user.id)

@bot.message_handler(func=lambda m:True,content_types=['text'])
def text_router(m):
    uid=m.from_user.id; s=getstate(uid); t=(m.text or '').strip()
    if not s: bot.reply_to(m,'اختر قسمًا من القائمة أو /start.'); return
    try:
        if s=='ip': bot.reply_to(m,ip_report(t))
        elif s=='ports':
            bot.reply_to(m,'جاري فحص مجموعة المنافذ الشائعة على الهدف المصرح...'); opened=port_check(t)
            bot.send_message(m.chat.id,'المنافذ المفتوحة: '+(', '.join(opened) if opened else 'لم يظهر أي منفذ مفتوح ضمن المجموعة المحددة.'))
        elif s=='dns':
            p,h=parse_host(t); ips=resolve(h); bot.reply_to(m,f'النطاق: <code>{esc(h)}</code>\nA/AAAA المتاحة: '+', '.join(ips))
        elif s=='ping':
            p,h=parse_host(t)
            try:
                r=requests.get('https://'+h,timeout=5); bot.reply_to(m,f'استجابة HTTPS: {r.status_code}\nزمن تقريبي: {r.elapsed.total_seconds()*1000:.0f} ms')
            except Exception as e: bot.reply_to(m,'تعذر الاتصال: '+esc(e))
        elif s=='social_gen':
            a=t.split(); length=int(a[0]); count=int(a[1]) if len(a)>1 else 20
            if not 3<=length<=15 or not 1<=count<=100: raise ValueError('الطول 3–15 والعدد 1–100.')
            chars=string.ascii_lowercase+string.digits
            names=[''.join(secrets.choice(chars) for _ in range(length)) for _ in range(count)]
            bio=BytesIO(('Generated suggestions — availability not verified\n'+'\n'.join(names)).encode()); bio.name='MR3TO_usernames.txt'
            bot.send_document(m.chat.id,bio,caption='اقتراحات فقط؛ التوفر غير مؤكد ويجب التحقق يدويًا من التطبيق الرسمي.')
        elif s=='profile':
            p,h=parse_host(t)
            if h not in {'instagram.com','www.instagram.com','tiktok.com','www.tiktok.com','snapchat.com','www.snapchat.com','x.com','www.x.com','t.me','www.youtube.com','youtube.com','discord.com'}: raise ValueError('هذا الفحص متاح فقط لروابط المنصات المعروفة.')
            r=requests.get(t if '://' in t else 'https://'+t,timeout=7,allow_redirects=True,headers={'User-Agent':'Mozilla/5.0'})
            bot.reply_to(m,f'استجابة الرابط: HTTP {r.status_code}\nالوجهة: {esc(r.url[:250])}\nلا يمكن استنتاج توفر اسم المستخدم من رمز HTTP وحده.')
        elif s=='strength': bot.reply_to(m,'تقدير القوة: <b>'+pwscore(t)+'</b>');
        elif s=='hash':
            ln=len(t); typ={32:'MD5 أو مشابه',40:'SHA-1 أو مشابه',64:'SHA-256 أو مشابه',128:'SHA-512 أو مشابه'}.get(ln,'تنسيق غير معروف أو مخصص')
            bot.reply_to(m,'النوع المحتمل: '+typ+'\nلا يمكن معرفة النص الأصلي من طول الهاش فقط.')
        elif s=='sha': bot.reply_to(m,'SHA-256: <code>'+hashlib.sha256(t.encode()).hexdigest()+'</code>')
        elif s=='incident':
            bot.reply_to(m,'🚨 <b>تم إنشاء ملخص حادثة</b>\n'+esc(t[:2500])+'\n\nاحفظ وقت الاكتشاف والسجلات الأصلية، ولا تضع أسرارًا في التقرير.')
        elif s=='cve':
            if not re.fullmatch(r'CVE-\d{4}-\d{4,}',t.upper()): raise ValueError('صيغة CVE غير صحيحة.')
            r=requests.get('https://services.nvd.nist.gov/rest/json/cves/2.0',params={'cveId':t.upper()},timeout=10); r.raise_for_status(); data=r.json(); vulns=data.get('vulnerabilities',[])
            if not vulns: bot.reply_to(m,'لم يتم العثور على هذا CVE في NVD.')
            else:
                cve=vulns[0]['cve']; desc=next((x['value'] for x in cve.get('descriptions',[]) if x.get('lang')=='en'),'لا يوجد وصف')
                bot.reply_to(m,'<b>'+esc(t.upper())+'</b>\n'+esc(desc[:2500])+'\nالمصدر: NVD')
        elif s.startswith('web_'):
            p,h=parse_host(t)
            if s=='web_web_scan': out=domain_report(t)
            elif s=='web_web_headers':
                r=requests.get(t if '://' in t else 'https://'+t,timeout=7,allow_redirects=False)
                keys=['Strict-Transport-Security','Content-Security-Policy','X-Content-Type-Options','X-Frame-Options','Referrer-Policy']
                out='HTTP '+str(r.status_code)+'\n'+'\n'.join(k+': '+r.headers.get(k,'غير موجود') for k in keys)
            else:
                r=requests.get(t if '://' in t else 'https://'+t,timeout=7,allow_redirects=False)
                checks=['Strict-Transport-Security','Content-Security-Policy','X-Content-Type-Options','X-Frame-Options']
                out='نتيجة فحص إعدادات أساسية (ليست فحص ثغرات):\n'+'\n'.join(('✅ ' if r.headers.get(k) else '⚠️ ')+k+(': موجود' if r.headers.get(k) else ': غير موجود') for k in checks)
            bot.reply_to(m,out)
        elif s=='load':
            parts=t.rsplit(' ',1)
            if len(parts)!=2: raise ValueError('الصيغة: https://your-server.example 10')
            url,secs=parts; seconds=int(secs)
            host=parse_host(url)[1]
            if host in {'localhost','127.0.0.1'}: raise ValueError('استخدم اسم نطاق HTTPS صالحًا لخادمك.')
            bot.reply_to(m,'بدء اختبار تحمّل محدود: طلب واحد بالثانية، مدة أقصاها 20 ثانية.')
            result=bounded_load(url,seconds); bot.send_message(m.chat.id,'<b>نتيجة اختبار التحمل</b>\n'+esc(result))
        else: bot.reply_to(m,'هذه الحالة غير معروفة. أرسل /cancel ثم ابدأ من جديد.')
    except Exception as e: bot.reply_to(m,'تعذر تنفيذ الأداة: '+esc(e))
    finally: clearstate(uid)

@bot.message_handler(commands=['announce'])
def announce(m):
    if m.from_user.id not in ADMIN_IDS: bot.reply_to(m,'هذا الأمر للمدير فقط.'); return
    msg=m.text.partition(' ')[2].strip()
    if not msg: bot.reply_to(m,'استخدم /announce نص التحديث'); return
    sent=0
    for uid in list(subscribers):
        try: bot.send_message(uid,'🔔 <b>تحديث جديد من MR3TO</b>\n'+esc(msg)); sent+=1
        except Exception: pass
    bot.reply_to(m,f'تم إرسال الإشعار إلى {sent} مشتركًا متصلًا.')

if __name__=='__main__':
    if not TOKEN: raise SystemExit('ضع BOT_TOKEN في Environment Variables ولا تضعه داخل الملف.')
    print('MadArSecurityBot by MR3TO started')
    bot.infinity_polling(skip_pending=True,timeout=30,long_polling_timeout=30)
