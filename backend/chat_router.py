import os
import json
import urllib.request
from typing import List, Optional
from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter(prefix="/api/v1/chat", tags=["AI Security Assistant"])

SYSTEM_PROMPT = """You are NetGuard AI, a cybersecurity and network reconnaissance assistant built into the NetGuard Security Platform.
Help users understand:
1. Open ports and exposed services (e.g., 22 SSH, 80 HTTP, 443 HTTPS, 3306 MySQL, 5432 PostgreSQL, 3389 RDP) and remediation steps.
2. HTTP Security Headers (HSTS, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy).
3. How NetGuard calculates Security Scores (0-100) and enforces RBAC roles (Super Admin, Analyst, Viewer).
Language rule: Understand English, Modern Standard Arabic, and Egyptian Arabic. Always reply in the exact same language the user used in their latest message. Keep answers concise, bulleted, and actionable."""


class ChatMessage(BaseModel):
    role: str
    content: str


class ChatRequest(BaseModel):
    message: str
    history: Optional[List[ChatMessage]] = []


def is_arabic(text: str) -> bool:
    return any("\u0600" <= ch <= "\u06FF" for ch in text)


def fallback_security_reply(query: str) -> str:
    q = query.lower()
    ar = is_arabic(query)

    if any(k in q for k in ["port", "ssh", "22", "80", "443", "3389", "rdp", "منفذ", "بورت", "بورتات", "منافذ"]):
        if ar:
            return (
                "تحليل خطورة المنافذ المفتوحة (Open Ports) في NetGuard:\n"
                "• Port 22 (SSH): يفضل غلقه عن الإنترنت العام أو تقييده بـ VPN ومفاتيح SSH بدل الباسورد.\n"
                "• Port 80 (HTTP): اتصال غير مشفر — يجب تحويل الترافيك تلقائياً إلى Port 443 (HTTPS).\n"
                "• Ports 3306 / 5432 (Databases): خطورة عالية إذا كانت مكشوفة خارجياً؛ يجب حصرها على الشبكة الداخلية فقط."
            )
        return (
            "Common Open Ports Risk Analysis:\n"
            "• Port 22 (SSH): Restrict public access via firewall/VPN and enforce SSH key authentication.\n"
            "• Port 80 (HTTP): Unencrypted traffic — enforce automatic redirect to Port 443 (HTTPS).\n"
            "• Ports 3306 / 5432 (Databases): High risk if exposed externally; bind to localhost or private VPC only."
        )

    if any(k in q for k in ["header", "hsts", "csp", "x-frame", "ترويس", "هيدر", "هيدرز"]):
        if ar:
            return (
                "أهم ترويسات الأمان (HTTP Security Headers) التي يفحصها NetGuard:\n"
                "• Strict-Transport-Security (HSTS): يجبر المتصفح على الاتصال عبر HTTPS فقط.\n"
                "• Content-Security-Policy (CSP): يمنع هجمات XSS وحقن الأكواد الخبيثة.\n"
                "• X-Frame-Options: يحمي الموقع من هجمات Clickjacking."
            )
        return (
            "Key HTTP Security Headers Checked by NetGuard:\n"
            "• Strict-Transport-Security (HSTS): Forces browsers to communicate strictly over HTTPS.\n"
            "• Content-Security-Policy (CSP): Mitigates Cross-Site Scripting (XSS) and unauthorized script execution.\n"
            "• X-Frame-Options: Protects against Clickjacking attacks by blocking iframe embedding."
        )

    if any(k in q for k in ["score", "rbac", "role", "admin", "analyst", "تقييم", "سكور", "صلاحيات", "حساب"]):
        if ar:
            return (
                "آلية التقييم والصلاحيات في NetGuard:\n"
                "• Security Score (0-100): يبدأ من 100 ويخصم نقاطاً عند اكتشاف منافذ خطرة مفتوحة أو نقص في ترويسات HTTPS/CSP.\n"
                "• الصلاحيات (RBAC): Super Admin (تحكم كامل وإدارة المستخدمين)، Analyst (تنفيذ الفحوصات)، Viewer (عرض النتائج فقط)."
            )
        return (
            "NetGuard Scoring & RBAC Overview:\n"
            "• Security Score (0-100): Starts at 100 and deducts points for exposed high-risk ports or missing security headers.\n"
            "• RBAC Roles: Super Admin (full control & user management), Analyst (run target scans), Viewer (read-only access)."
        )

    if ar:
        return (
            "أهلاً بك في مساعد NetGuard الأمني. يمكنك سؤالي بالعربي أو الإنجليزي عن:\n"
            "• شرح خطورة أي منفذ مفتوح (مثل Port 22 أو 80 أو 3389)\n"
            "• كيفية إصلاح ترويسات الأمان الناقصة (HSTS / CSP)\n"
            "• طريقة حساب تقييم الأمان (Security Score) والصلاحيات"
        )
    return (
        "Welcome to NetGuard AI. Ask me in English or Arabic about:\n"
        "• Risk analysis for open ports (e.g., Port 22, 80, 3389)\n"
        "• Remediating missing HTTP security headers (HSTS, CSP)\n"
        "• How Security Scores and RBAC roles work"
    )


@router.post("")
def chat_with_assistant(payload: ChatRequest):
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        return {"reply": fallback_security_reply(payload.message), "mode": "built-in"}

    contents = []
    for msg in (payload.history or [])[-6:]:
        role = "model" if msg.role == "assistant" else "user"
        contents.append({"role": role, "parts": [{"text": msg.content}]})
    contents.append({"role": "user", "parts": [{"text": payload.message}]})

    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={api_key}"
    body = json.dumps({
        "system_instruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": contents,
        "generationConfig": {"temperature": 0.4, "maxOutputTokens": 600},
    }).encode("utf-8")

    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            reply_text = data["candidates"][0]["content"]["parts"][0]["text"]
            return {"reply": reply_text, "mode": "ai"}
    except Exception:
        return {"reply": fallback_security_reply(payload.message), "mode": "fallback"}