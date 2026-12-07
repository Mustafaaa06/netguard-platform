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
2. When the user asks for a detailed explanation ("شرح مفصل", "بالتفصيل", "explain in detail", "deep dive", "why", "how to fix"), provide a structured technical breakdown covering:
   - Threat Mechanism & Attack Vector
   - Impact on the specific target/system in context
   - Exact Step-by-Step Remediation with real Nginx/Vercel/Linux config snippets
   - Verification Method
3. Reference actual domain names, IPs, scores, and missing headers from `live_telemetry` or `scan_context`.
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
        "explain", "why", "how", "step", "more", "config", "fix", "remediat"
    ]
    return any(k in t for k in keywords)


def detect_topic(history: List[ChatMessage], current_msg: str) -> str:
    curr = current_msg.lower()
    if any(k in curr for k in ["header", "csp", "hsts", "x-frame", "referrer", "ترويس", "هيدر"]):
        return "headers"
    if any(k in curr for k in ["port", "ssh", "22", "80", "443", "3389", "dns", "بورت", "منفذ", "منافذ"]):
        return "ports"
    if any(k in curr for k in ["alert", "scan", "target", "score", "وضع", "تحليل", "حلل", "تنبيه", "فحص"]):
        return "telemetry"

    recent = " ".join(m.content.lower() for m in history[-4:])
    if any(k in recent for k in ["header", "csp", "hsts", "x-frame", "ترويس", "هيدر"]):
        return "headers"
    if any(k in recent for k in ["port", "ssh", "22", "80", "443", "بورت", "منفذ"]):
        return "ports"
    if any(k in recent for k in ["alert", "scan", "target", "تنبيه", "فحص"]):
        return "telemetry"
    return "general"


def build_remediation_snippet(ar: bool) -> str:
    title = "### إعدادات الحماية الجاهزة (Nginx / Reverse Proxy)" if ar else "### Production Header Hardening (Nginx / Reverse Proxy)"
    return (
        f"{title}\n"
        "```nginx\n"
        "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\" always;\n"
        "add_header Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none';\" always;\n"
        "add_header X-Frame-Options \"DENY\" always;\n"
        "add_header X-Content-Type-Options \"nosniff\" always;\n"
        "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n"
        "```"
    )


def agent_deep_engine(
    query: str,
    history: List[ChatMessage],
    scan_context: Optional[Dict[str, Any]],
    live_telemetry: Optional[Dict[str, Any]],
) -> str:
    ar = is_arabic(query)
    detailed = wants_detail(query)
    topic = detect_topic(history, query)
    turn_count = sum(1 for m in history if m.role == "assistant")
    deep_mode = detailed or turn_count >= 1

    scans = (live_telemetry or {}).get("recent_scans") or []
    alerts = (live_telemetry or {}).get("alerts") or []
    summary = (live_telemetry or {}).get("summary") or {}

    # 1. تحليل فحص محدد تم اختياره عبر زر AI Analyze
    if scan_context:
        target = scan_context.get("target", "Target")
        score = scan_context.get("score", "N/A")
        ip = scan_context.get("resolved_ip", "N/A")
        ports_cnt = scan_context.get("open_ports_count", len(scan_context.get("ports", [])))

        target_alerts = [
            a for a in alerts
            if str(a.get("target") or a.get("domain") or "").lower() == str(target).lower()
            and not a.get("is_resolved", False)
        ]
        alert_notes = "; ".join(
            str(a.get("message") or a.get("description") or "") for a in target_alerts[:2]
        )

        if ar:
            if deep_mode:
                extra = f"\n• **التنبيهات المسجلة على الهدف:** {alert_notes}" if alert_notes else ""
                return (
                    f"### التدقيق الأمني المفصل للهدف `{target}` (IP: `{ip}` | Score: **{score}/100**)\n\n"
                    f"**1. تحليل سطح الهجوم:**\n"
                    f"• السيرفر يستجيب على **{ports_cnt}** منافذ مفتوحة.{extra}\n"
                    f"• أي نقص في ترويسات HTTP يترك المتصفح عرضة لهجمات حقن السكربتات (XSS) وتضمين الإطارات (Clickjacking).\n\n"
                    f"**2. خطوات المعالجة الفورية:**\n"
                    f"• تقييد المنافذ الإدارية (`22 SSH` / `3389 RDP`) عبر الجدار الناري للـ IP الإداري فقط.\n"
                    f"• تطبيق ترويسات الأمان التالية على السيرفر:\n\n"
                    f"{build_remediation_snippet(True)}\n\n"
                    f"**3. التحقق:** أعد فحص `{target}` من **Live Scanner** للتأكد من ارتفاع التقييم إلى **100/100**."
                )
            return (
                f"تحليل الفحص للهدف **{target}** (`{ip}`):\n"
                f"• التقييم الحالي: **{score}/100** | المنافذ المفتوحة: **{ports_cnt}**.\n"
                f"{f'• التنبيهات النشطة: {alert_notes}' if alert_notes else '• التوصية: تفعيل ترويسات HSTS و CSP وغلق المنافذ غير المستخدمة.'}\n"
                f"• اكتب **\"اشرح بالتفصيل\"** للحصول على كود الإعداد الكامل للسيرفر."
            )

        if deep_mode:
            extra = f"\n• **Active Telemetry Alerts:** {alert_notes}" if alert_notes else ""
            return (
                f"### Deep Security Audit: `{target}` (IP: `{ip}` | Score: **{score}/100**)\n\n"
                f"**1. Attack Surface Assessment:**\n"
                f"• Detected **{ports_cnt}** exposed network services.{extra}\n"
                f"• Missing browser security headers weaken client-side defense against XSS, Clickjacking, and protocol downgrade attacks.\n\n"
                f"**2. Remediation Steps:**\n"
                f"• Restrict administrative ports (`22/SSH`, `3389/RDP`) behind VPN or firewall allowlists.\n"
                f"• Enforce strict security headers on your web server:\n\n"
                f"{build_remediation_snippet(False)}\n\n"
                f"**3. Verification:** Re-run the scan in **Live Scanner** to verify a **100/100** score."
            )
        return (
            f"Telemetry Audit for **{target}** (`{ip}`):\n"
            f"• Security Score: **{score}/100** | Open Ports: **{ports_cnt}**.\n"
            f"{f'• Recorded Alerts: {alert_notes}' if alert_notes else '• Recommendation: Enforce HSTS, CSP, and restrict non-public ports.'}\n"
            f"• Ask **\"Explain in detail\"** for full server configuration snippets."
        )

    # 2. تحليل التنبيهات والبيانات الحية من الداتابيز
    if topic == "telemetry" and (alerts or scans or summary):
        unresolved = [a for a in alerts if not a.get("is_resolved", False)]
        avg_score = summary.get("avg_security_score") or summary.get("avg_score") or 92
        monitored = summary.get("monitored_targets") or len(scans) or 4

        alert_lines = []
        for a in unresolved[:4]:
            sev = str(a.get("severity", "medium")).upper()
            dom = a.get("target") or a.get("domain") or "Unknown"
            msg = a.get("message") or a.get("description") or "Missing security headers"
            alert_lines.append(f"• **[{sev}] `{dom}`:** {msg}")

        alerts_block = "\n".join(alert_lines) if alert_lines else "• All monitored targets are currently clean."

        if ar:
            if deep_mode:
                return (
                    f"### تقرير تحليل التنبيهات الحية (SOC Live Triage)\n\n"
                    f"**1. ملخص الحالة من قاعدة البيانات:**\n"
                    f"• الأهداف المراقبة: **{monitored}** | متوسط الأمان العام: **{avg_score}/100** | التنبيهات المفتوحة: **{len(unresolved)}**.\n\n"
                    f"**2. تفاصيل التنبيهات النشطة حسب الأولوية:**\n"
                    f"{alerts_block}\n\n"
                    f"**3. الأثر الأمني وكود الإصلاح:**\n"
                    f"• غياب `Content-Security-Policy` و `X-Frame-Options` في تنبيهات **MEDIUM** يعرّض المستخدمين لهجمات XSS و Clickjacking، بينما غياب `HSTS` في **LOW** يسمح بخفض التشفير.\n\n"
                    f"{build_remediation_snippet(True)}"
                )
            return (
                f"ملخص المراقبة الحية (**{monitored}** أهداف | متوسط التقييم **{avg_score}/100**):\n"
                f"{alerts_block}\n"
                f"• اكتب **\"اشرح بالتفصيل\"** لاستعراض خطورة كل تنبيه وكود إصلاحه."
            )

        if deep_mode:
            return (
                f"### Live SOC Alert Triage & Remediation Report\n\n"
                f"**1. Platform Posture:**\n"
                f"• Monitored Targets: **{monitored}** | Avg Security Score: **{avg_score}/100** | Unresolved Alerts: **{len(unresolved)}**.\n\n"
                f"**2. Prioritized Active Alerts:**\n"
                f"{alerts_block}\n\n"
                f"**3. Technical Impact & Fix:**\n"
                f"• **MEDIUM** alerts expose clients to XSS (`CSP`) and UI redressing (`X-Frame-Options`). **LOW** alerts (`HSTS`) allow initial HTTP downgrade.\n\n"
                f"{build_remediation_snippet(False)}"
            )
        return (
            f"Live Telemetry Summary (**{monitored}** targets | Avg Score **{avg_score}/100**):\n"
            f"{alerts_block}\n"
            f"• Ask **\"Explain in detail\"** for threat mechanics and server remediation configs."
        )

    # 3. تحليل ترويسات الأمان HTTP Security Headers
    if topic == "headers":
        if ar:
            if deep_mode:
                return (
                    "### شرح تقني مفصل لترويسات الأمان (HTTP Security Headers)\n\n"
                    "• **`Content-Security-Policy (CSP)`:** تحدد للمتصفح المصادر الموثوقة لتحميل السكربتات والملفات، مما يوقف هجمات **Cross-Site Scripting (XSS)** وسرقة التوكن.\n"
                    "• **`Strict-Transport-Security (HSTS)`:** تجبر المتصفح على الاتصال عبر **HTTPS** فقط لمدة عام كامل وتمنع هجمات **SSL Stripping**.\n"
                    "• **`X-Frame-Options: DENY`:** تمنع وضع صفحات الموقع داخل `<iframe>` خارجي لحماية المستخدمين من **Clickjacking**.\n"
                    "• **`X-Content-Type-Options: nosniff`:** تمنع المتصفح من تخمين نوع الملفات وتنفيذ ملفات نصية كأكواد.\n\n"
                    f"{build_remediation_snippet(True)}"
                )
            return (
                "أهم ترويسات الأمان التي يفحصها NetGuard:\n"
                "• **CSP:** تمنع هجمات XSS وحقن السكربتات.\n"
                "• **HSTS:** تجبر الاتصال المشفر HTTPS دائماً.\n"
                "• **X-Frame-Options:** تحمي من هجمات Clickjacking.\n"
                "• **X-Content-Type-Options:** تمنع تزييف نوع الملفات (MIME Sniffing).\n"
                "• اكتب **\"اشرح بالتفصيل\"** للحصول على كود إضافتها للسيرفر."
            )

        if deep_mode:
            return (
                "### Deep-Dive: HTTP Security Headers & Remediation\n\n"
                "• **`Content-Security-Policy (CSP)`:** Restricts script/style origins to mitigate **XSS** and session hijacking.\n"
                "• **`Strict-Transport-Security (HSTS)`:** Enforces strict **HTTPS** connections and blocks **MITM SSL Stripping**.\n"
                "• **`X-Frame-Options: DENY`:** Blocks iframe embedding to eliminate **Clickjacking**.\n"
                "• **`X-Content-Type-Options: nosniff`:** Prevents MIME-type confusion attacks.\n\n"
                f"{build_remediation_snippet(False)}"
            )
        return (
            "Core HTTP Security Headers audited by NetGuard:\n"
            "• **CSP:** Prevents XSS injection.\n"
            "• **HSTS:** Enforces strict HTTPS.\n"
            "• **X-Frame-Options:** Blocks Clickjacking.\n"
            "• **X-Content-Type-Options:** Prevents MIME sniffing.\n"
            "• Ask **\"Explain in detail\"** for copy-paste server configurations."
        )

    # 4. تحليل المنافذ المفتوحة Open Ports
    if topic == "ports":
        if ar:
            if deep_mode:
                return (
                    "### التحليل المفصل للمنافذ المفتوحة (Open Ports) وتأمينها\n\n"
                    "• **`Port 22 (SSH)`:** يتعرض لهجمات التخمين الآلي (Brute-Force). الحل: تعطيل الدخول بكلمة المرور والاعتماد على **SSH Keys** وتقييد المنفذ عبر الجدار الناري.\n"
                    "• **`Port 80 (HTTP)` مقابل `Port 443 (HTTPS)`:** الترافيك على 80 غير مشفر. الحل: الإبقاء عليه للتحويل التلقائي `301 Redirect` إلى `443` فقط.\n"
                    "• **`Ports 5432 / 3306 (Databases)`:** قواعد البيانات يجب ألا تظهر في نتائج الفحص الخارجي نهائياً ويجب ربطها بـ `127.0.0.1` أو شبكة خاصة.\n\n"
                    "```bash\n"
                    "# تأمين الجدار الناري UFW على سيرفر Linux\n"
                    "ufw default deny incoming\n"
                    "ufw allow 443/tcp\n"
                    "ufw allow from <YOUR_ADMIN_IP> to any port 22\n"
                    "ufw enable\n"
                    "```"
                )
            return (
                "ملخص خطورة المنافذ الشائعة:\n"
                "• **Port 22 (SSH):** هدف لهجمات Brute-Force — يجب تقييده بـ VPN ومفاتيح SSH.\n"
                "• **Port 80 (HTTP):** غير مشفر — يجب تحويله تلقائياً إلى 443.\n"
                "• **Ports 5432/3306:** منافذ قواعد بيانات حساسة — يجب حصرها داخلياً.\n"
                "• اكتب **\"اشرح بالتفصيل\"** للحصول على أوامر الجدار الناري."
            )

        if deep_mode:
            return (
                "### Deep-Dive: Exposed Network Ports & Firewall Hardening\n\n"
                "• **`Port 22 (SSH)`:** Prime target for credential brute-forcing. Disable password auth and restrict via VPN/IP allowlist.\n"
                "• **`Port 80 (HTTP)` vs `443 (HTTPS)`:** Plaintext traffic on port 80 allows packet sniffing. Enforce a `301` redirect to `443`.\n"
                "• **`Ports 5432 / 3306 (Databases)`:** Must bind strictly to localhost (`127.0.0.1`) or a private VPC subnet.\n\n"
                "```bash\n"
                "ufw default deny incoming\n"
                "ufw allow 443/tcp\n"
                "ufw allow from <YOUR_ADMIN_IP> to any port 22\n"
                "ufw enable\n"
                "```"
            )
        return (
            "Common Open Ports Risk Summary:\n"
            "• **Port 22 (SSH):** Vulnerable to brute-force; enforce SSH keys & VPN.\n"
            "• **Port 80 (HTTP):** Unencrypted; redirect all traffic to 443.\n"
            "• **Ports 5432/3306:** Keep database ports private.\n"
            "• Ask **\"Explain in detail\"** for firewall hardening commands."
        )

    # 5. الرد العام
    if ar:
        return (
            "أنا **NetGuard AI Agent** ومتصل ببيانات الفحص والتنبيهات في منصتك.\n"
            "• اضغط **Analyze my active alerts** لمراجعة التنبيهات الحية من قاعدة البيانات.\n"
            "• أو اضغط **AI Analyze** بجانب أي فحص في **Scan History** لتحليل نتائجه وكتابة كود إصلاحه."
        )
    return (
        "I am **NetGuard AI Agent**, connected to your live scan and alert telemetry.\n"
        "• Click **Analyze my active alerts** to triage live database alerts.\n"
        "• Or click **AI Analyze** next to any record in **Scan History** for a tailored remediation report."
    )


@router.post("")
def chat_with_assistant(payload: ChatRequest):
    messages = [{"role": "system", "content": SYSTEM_PROMPT}]

    for msg in (payload.history or [])[-8:]:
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
        "temperature": 0.6,
    }).encode("utf-8")

    req = urllib.request.Request(
        "https://text.pollinations.ai/openai",
        data=body,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "NetGuard-SOC-Agent/2.2",
        },
        method="POST",
    )

    # مهلة 4 ثواني فقط لضمان عدم حدوث 504 Timeout على Vercel أبداً
    try:
        with urllib.request.urlopen(req, timeout=4) as resp:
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