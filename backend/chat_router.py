import os
import json
import urllib.request
import urllib.error
from typing import List, Optional
from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter(prefix="/api/v1/chat", tags=["AI Security Assistant"])

SYSTEM_PROMPT = """You are NetGuard AI, a cybersecurity & network reconnaissance assistant built into the NetGuard Security Platform.
Help users understand:
1. Open ports & exposed services (e.g., 22 SSH, 80 HTTP, 443 HTTPS, 3306 MySQL, 3389 RDP) and how to secure them.
2. HTTP Security Headers (HSTS, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy).
3. How NetGuard calculates Security Scores and manages RBAC roles (Super Admin, Analyst, Viewer).
Keep answers concise, practical, bulleted, and directly actionable. Reply in the same language the user asks in (Arabic or English)."""


class ChatMessage(BaseModel):
    role: str
    content: str


class ChatRequest(BaseModel):
    message: str
    history: Optional[List[ChatMessage]] = []


def fallback_security_reply(query: str) -> str:
    q = query.lower()
    if any(k in q for k in ["port", "ssh", "22", "80", "443", "منفذ", "بورت"]):
        return (
            "تحليل المنافذ الشائعة في NetGuard:\n"
            "• Port 22 (SSH): يفضل غلقه عن الإنترنت العام أو تقييده بـ VPN ومفاتيح SSH بدل الباسورد.\n"
            "• Port 80 (HTTP): غير مشفر — يجب تحويل كل الترافيك تلقائياً إلى Port 443 (HTTPS).\n"
            "• Ports 3306 / 5432 (DB): خطورة عالية إذا كانت مكشوفة خارجياً؛ يجب حصرها على الشبكة الداخلية فقط."
        )
    if any(k in q for k in ["header", "hsts", "csp", "x-frame", "ترويس", "هيدر"]):
        return (
            "أهم ترويسات الأمان (HTTP Security Headers) التي يفحصها NetGuard:\n"
            "• Strict-Transport-Security (HSTS): يجبر المتصفح على استخدام HTTPS.\n"
            "• Content-Security-Policy (CSP): يمنع هجمات XSS وحقن الأكواد.\n"
            "• X-Frame-Options: يحمي الموقع من هجمات Clickjacking."
        )
    if any(k in q for k in ["score", "تقييم", "سكور", "rb", "role", "صلاحيات"]):
        return (
            "نظام العمل في NetGuard:\n"
            "• Security Score (0-100): يبدأ من 100 ويخصم نقاطاً عند وجود منافذ خطرة مفتوحة أو نقص في ترويسات HTTPS/CSP.\n"
            "• الصلاحيات (RBAC): Super Admin (تحكم كامل)، Analyst (تشغيل الفحوصات والتقارير)، Viewer (عرض النتائج فقط)."
        )
    return (
        "أهلاً بك في مساعد NetGuard الأمني. يمكنك سؤالي عن:\n"
        "• شرح خطورة أي منفذ مفتوح (مثل Port 22 أو 80 أو 3389)\n"
        "• كيفية إصلاح ترويسات الأمان الناقصة (HSTS / CSP)\n"
        "• طريقة حساب تقييم الأمان (Security Score) والصلاحيات"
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