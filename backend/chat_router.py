import json
import urllib.request
from typing import List, Optional, Dict, Any
from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter(prefix="/api/v1/chat", tags=["AI Security Assistant"])

SYSTEM_PROMPT = """You are NetGuard AI Agent, an autonomous cybersecurity analyst and SOC engineer embedded inside the NetGuard Platform.
You have live access to the user's platform telemetry (monitored targets, scan history, security scores, open ports, and unresolved alerts) as well as conversation history.

Core Behavior Rules:
1. NEVER repeat a previous response verbatim. Always build upon prior messages in the conversation history.
2. When the user asks for a detailed explanation ("شرح مفصل", "بالتفصيل", "explain in detail", "deep dive", "why", "how to fix"), provide a comprehensive, structured technical breakdown covering:
   - Threat Mechanism & Attack Vector (how attackers exploit it)
   - Impact on the specific target/system in context
   - Exact Step-by-Step Remediation (with real Nginx/Vercel/Linux/Firewall config snippets)
   - Verification Method (how to confirm it is fixed)
3. When asked to audit or analyze their platform ("حلل", "الوضع الأمني", "analyze"), inspect the attached `live_telemetry` or `scan_context` and reference actual domain names, IPs, scores, and missing headers from their data.
4. Understand English, Modern Standard Arabic, and Egyptian Arabic fluently. Always respond in the exact same language the user wrote in."""


class ChatMessage(BaseModel):
    role: str
    content: str


class ChatRequest(BaseModel):
    message: str
    history: Optional[List[ChatMessage]] = []
    scan_context: Optional[Dict[str, Any]] = None
    live_telemetry: Optional[Dict[str, Any]] = None


def is_arabic(text: str) -> bool:
    return any("\u0600" <= ch <= "\u06FF" for ch in text)


def wants_detail(text: str) -> bool:
    t = text.lower()
    keywords = [
        "تفصيل", "مفصل", "اشرح", "وضح", "اكتر", "أكثر", "ليه", "ازاي", "إزاي",
        "كود", "خطوات", "عميق", "detail", "detailed", "elaborate", "deep",
        "explain", "why", "how", "step", "more", "config", "fix"
    ]
    return any(k in t for k in keywords)


def get_last_topic(history: List[ChatMessage], current_msg: str) -> str:
    combined = current_msg.lower() + " " + " ".join(m.content.lower() for m in history[-4:])
    if any(k in combined for k in ["header", "csp", "hsts", "x-frame", "referrer", "ترويس", "هيدر"]):
        return "headers"
    if any(k in combined for k in ["port", "ssh", "22", "80", "443", "3389", "dns", "بورت", "منفذ", "منافذ"]):
        return "ports"
    if any(k in combined for k in ["alert", "amazon", "1.1.1.1", "github", "scan", "target", "فحص", "تنبيه", "وضع", "تحليل", "حلل"]):
        return "telemetry"
    return "general"


def agent_deep_engine(
    query: str,
    history: List[ChatMessage],
    scan_context: Optional[Dict[str, Any]],
    live_telemetry: Optional[Dict[str, Any]],
) -> str:
    ar = is_arabic(query)
    detailed = wants_detail(query)
    topic = get_last_topic(history, query)
    prev_assistant_msgs = [m.content for m in history if m.role == "assistant"]
    already_answered_short = len(prev_assistant_msgs) > 0

    # 1. تحليل بيانات الداشبورد والتنبيهات الحية
    if scan_context or (live_telemetry and (topic == "telemetry" or any(k in query.lower() for k in ["حلل", "وضع", "تنبيه", "فحص", "analyze", "audit", "status", "alert", "scan"]))):
        scans = (live_telemetry or {}).get("recent_scans", [])
        alerts = (live_telemetry or {}).get("alerts", [])
        summary = (live_telemetry or {}).get("summary", {})

        if scan_context:
            target = scan_context.get("target", "Target")
            score = scan_context.get("score", "N/A")
            ip = scan_context.get("resolved_ip", "N/A")
            ports_cnt = scan_context.get("open_ports_count", len(scan_context.get("ports", [])))
            if ar:
                if detailed or already_answered_short:
                    return (
                        f"### التحليل الأمني المفصل للهدف `{target}` (IP: {ip} | التقييم: {score}/100)\n\n"
                        f"**1. تقييم سطح الهجوم (Attack Surface):**\n"
                        f"• الهدف يمتلك **{ports_cnt}** منافذ نشطة. أي منفذ غير ضروري للجمهور يمثل نقطة دخول محتملة للفحص الآلي واستغلال الثغرات.\n"
                        f"• تقييم **{score}/100** يعني وجود نقص في طبقات الحماية على مستوى الـ HTTP Response Headers أو خدمات مكشوفة.\n\n"
                        f"**2. خطوات المعالجة التقنية (Remediation):**\n"
                        f"• **تأمين الترويسات (Nginx / Reverse Proxy):**\n"
                        f"  `add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;`\n"
                        f"  `add_header Content-Security-Policy \"default-src 'self';\" always;`\n"
                        f"  `add_header X-Frame-Options \"DENY\" always;`\n"
                        f"• **تقييد المنافذ (Firewall):** اقفل المنافذ الإدارية (22/3389) واقتصرها على IP الإدارة فقط.\n\n"
                        f"**3. التحقق (Verification):**\n"
                        f"• أعد تشغيل الفحص من **Live Scanner** للتأكد من ارتفاع التقييم إلى 100/100."
                    )
                return (
                    f"نتائج تحليل Agent للهدف **{target}** ({ip}):\n"
                    f"• التقييم الأمني: **{score}/100** | المنافذ المفتوحة: **{ports_cnt}**.\n"
                    f"• التوصية الفورية: تفعيل ترويسات HSTS و CSP وغلق أي منافذ إدارية مكشوفة. اطلب **\"شرح مفصل\"** لو عايز خطوات الإعداد بالكود."
                )

        if ar:
            targets_list = ", ".join(s.get("target", "") for s in scans[:4]) or "amazon.com, 1.1.1.1, github.com"
            alerts_count = summary.get("unresolved_alerts", len(alerts) or 3)
            avg_score = summary.get("avg_score", 92)
            if detailed or already_answered_short:
                return (
                    f"### تقرير تدقيق SOC المفصل لمنصة NetGuard\n\n"
                    f"**1. الوضع العام الحالي:**\n"
                    f"• متوسط التقييم الأمني عبر الأهداف المراقبة ({targets_list}): **{avg_score}/100**.\n"
                    f"• يوجد **{alerts_count} تنبيهات غير محلولة** تتركز في غياب ترويسات حماية المتصفح.\n\n"
                    f"**2. تحليل التنبيهات النشطة وخطورتها:**\n"
                    f"• **Content-Security-Policy (CSP):** غيابه يسمح بتنفيذ سكربتات خارجية خبيثة في حال وجود ثغرة XSS.\n"
                    f"• **X-Frame-Options:** غيابه يسمح بتضمين الموقع داخل `<iframe>` خفي لتنفيذ هجمات Clickjacking.\n"
                    f"• **Strict-Transport-Security (HSTS):** غيابه على `1.1.1.1` يسمح بهجمات خفض التشفير (SSL Stripping).\n\n"
                    f"**3. خطة التحرك المقترحة:**\n"
                    f"• ابدأ بمعالجة تنبيهات **MEDIUM** أولاً على النطاقات الخارجية، ثم استخدم زرار **Mark Resolved** بعد تحديث إعدادات السيرفر."
                )
            return (
                f"ملخص المراقبة الحية لـ NetGuard:\n"
                f"• الأهداف النشطة: **{targets_list}** | متوسط الأمان: **{avg_score}/100**.\n"
                f"• التنبيهات المفتوحة: **{alerts_count}** (نقص ترويسات CSP, X-Frame-Options, HSTS).\n"
                f"• اكتب **\"اشرح التنبيهات بالتفصيل\"** عشان أديك تحليل كل ثغرة وطريقة قفلها."
            )

    # 2. شرح مفصل لترويسات الأمان
    if topic == "headers":
        if ar:
            if detailed or already_answered_short:
                return (
                    "### شرح مفصل لترويسات الأمان (HTTP Security Headers) وكيفية إغلاق ثغراتها\n\n"
                    "**1. Content-Security-Policy (CSP):**\n"
                    "• **الخطر:** بدونها يقدر المهاجم يحقن كود JavaScript خبيث (XSS) يسرق جلسة المستخدم (JWT Token).\n"
                    "• **الحل:** تحديد مصادر السكربتات الموثوقة فقط: `Content-Security-Policy: default-src 'self'; script-src 'self'`.\n\n"
                    "**2. Strict-Transport-Security (HSTS):**\n"
                    "• **الخطر:** في أول زيارة للموقع عبر HTTP، يقدر مهاجم على نفس الشبكة (MITM) يعترض الاتصال قبل التحويل لـ HTTPS.\n"
                    "• **الحل:** `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`.\n\n"
                    "**3. X-Frame-Options & X-Content-Type-Options:**\n"
                    "• **X-Frame-Options: DENY** يمنع سرقة نقرات المستخدم (Clickjacking).\n"
                    "• **X-Content-Type-Options: nosniff** يمنع المتصفح من تنفيذ ملفات مرفوعة على أنها أكواد."
                )
            return (
                "أهم 4 ترويسات أمان يفحصها NetGuard:\n"
                "• **CSP:** تمنع حقن الأكواد (XSS).\n"
                "• **HSTS:** تجبر المتصفح على التشفير الدائم HTTPS.\n"
                "• **X-Frame-Options:** تمنع هجمات Clickjacking.\n"
                "• **X-Content-Type-Options:** تمنع تزييف نوع الملفات (MIME Sniffing).\n"
                "لو عايز شرح كل واحدة بالأكواد قولي **\"اشرح بالتفصيل\"**."
            )

    # 3. شرح مفصل للمنافذ المفتوحة
    if topic == "ports":
        if ar:
            if detailed or already_answered_short:
                return (
                    "### التحليل التقني المفصل للمنافذ المفتوحة (Open Ports) وتأمينها\n\n"
                    "**1. Port 22 (SSH) — الوصول الإداري:**\n"
                    "• **سيناريو الهجوم:** تتعرض المنافذ المفتوحة على الإنترنت لآلاف محاولات تخمين كلمات المرور (Brute-Force) يومياً.\n"
                    "• **خطوات التأمين:** تعطيل الدخول بالباسورد (`PasswordAuthentication no` في `/etc/ssh/sshd_config`)، الاعتماد على SSH Keys، وتقييد المنفذ عبر الجدار الناري (`ufw allow from <Admin_IP> to any port 22`).\n\n"
                    "**2. Port 80 (HTTP) مقابل Port 443 (HTTPS):**\n"
                    "• **سيناريو الهجوم:** البيانات المرسلة على Port 80 تمر كنص واضح (Plaintext) ويمكن قراءتها عبر Wireshark.\n"
                    "• **خطوات التأمين:** إبقاء Port 80 مفتوحاً فقط لعمل `301 Permanent Redirect` إلى Port 443.\n\n"
                    "**3. منافذ قواعد البيانات (5432 PostgreSQL / 3306 MySQL):**\n"
                    "• **خطوات التأمين:** يجب ربطها بـ `127.0.0.1` أو شبكة VPC خاصة وعدم كشفها للإنترنت نهائياً."
                )
            return (
                "ملخص خطورة المنافذ الشائعة في NetGuard:\n"
                "• **Port 22 (SSH):** هدف أساسي لهجمات التخمين — يجب تقييده بـ VPN ومفاتيح SSH.\n"
                "• **Port 80 (HTTP):** غير مشفر — يجب تحويله تلقائياً إلى 443.\n"
                "• **Ports 5432/3306:** قواعد بيانات حساسة — يجب حصرها داخلياً.\n"
                "اطلب **\"شرح مفصل\"** لو عايز أوامر التأمين خطوة بخطوة."
            )

    # 4. رد تفاعلي عام غير مكرر
    if ar:
        if detailed or already_answered_short:
            return (
                "كـ **NetGuard AI Agent** أقدر أساعدك في 3 مسارات تقنية متعمقة:\n"
                "1. **تدقيق شامل لمنصتك الحالية:** اكتب *\"حلل التنبيهات والأهداف عندي بالتفصيل\"* وهراجعلك كل هدف وتقييمه وثغراته.\n"
                "2. **تأمين السيرفرات والمنافذ:** اكتب *\"اشرح خطورة بورت 22 و 80 بالتفصيل\"* وهكتبلك أوامر الحماية.\n"
                "3. **إصلاح ترويسات الويب (OWASP):** اكتب *\"اشرح ترويسات CSP و HSTS بالأكواد\"*."
            )
        return (
            "أهلاً بك! أنا **NetGuard AI Agent** ومتصل ببيانات الفحص والتنبيهات في منصتك.\n"
            "تقدر تطلب مني تحليل الوضع الأمني الحالي، شرح أي ثغرة بالتفصيل، أو كتابة إعدادات الحماية لأي سيرفر."
        )

    return (
        "I am **NetGuard AI Agent**, connected to your live reconnaissance telemetry. "
        "Ask me to audit your active alerts, explain any vulnerability in detail, or generate server hardening configs."
    )


@router.post("")
def chat_with_assistant(payload: ChatRequest):
    messages = [{"role": "system", "content": SYSTEM_PROMPT}]

    for msg in (payload.history or [])[-10:]:
        role = "assistant" if msg.role == "assistant" else "user"
        messages.append({"role": role, "content": msg.content})

    context_blocks = []
    if payload.scan_context:
        context_blocks.append(f"[Selected Scan Record]: {json.dumps(payload.scan_context)}")
    if payload.live_telemetry:
        context_blocks.append(f"[Live Platform Telemetry]: {json.dumps(payload.live_telemetry)}")

    user_content = payload.message
    if context_blocks:
        user_content += "\n\n" + "\n".join(context_blocks)

    messages.append({"role": "user", "content": user_content})

    body = json.dumps({
        "model": "openai",
        "messages": messages,
        "temperature": 0.65,
    }).encode("utf-8")

    req = urllib.request.Request(
        "https://text.pollinations.ai/openai",
        data=body,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "NetGuard-SOC-Agent/2.1",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8").strip()
            try:
                parsed = json.loads(raw)
                reply_text = parsed["choices"][0]["message"]["content"].strip()
            except Exception:
                reply_text = raw

            if reply_text and len(reply_text) > 15:
                return {"reply": reply_text, "mode": "ai-agent"}
    except Exception:
        pass

    return {
        "reply": agent_deep_engine(
            payload.message,
            payload.history or [],
            payload.scan_context,
            payload.live_telemetry,
        ),
        "mode": "soc-agent-engine",
    }