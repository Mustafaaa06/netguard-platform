import os
import json
import urllib.request
from typing import List, Optional, Dict, Any
from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter(prefix="/api/v1/chat", tags=["AI Security Assistant"])

SYSTEM_PROMPT = """You are NetGuard AI, a senior cybersecurity analyst integrated into the NetGuard Security Platform.
When scan_context is provided, analyze that specific target's Security Score, open ports, and missing HTTP security headers, and provide a prioritized remediation checklist.
Language rule: Understand English and Arabic (MSA & Egyptian). Always reply in the exact same language used in the user's message. Keep responses concise, bulleted, and actionable."""


class ChatMessage(BaseModel):
    role: str
    content: str


class ChatRequest(BaseModel):
    message: str
    history: Optional[List[ChatMessage]] = []
    scan_context: Optional[Dict[str, Any]] = None


def is_arabic(text: str) -> bool:
    return any("\u0600" <= ch <= "\u06FF" for ch in text)


def analyze_scan_fallback(ctx: Dict[str, Any], ar: bool) -> str:
    target = ctx.get("target", "Target")
    score = ctx.get("score", "N/A")
    ports = ctx.get("ports", [])
    missing = ctx.get("missing_headers", [])

    ports_str = ", ".join(str(p) for p in ports) if ports else ("None" if not ar else "لا يوجد")
    headers_str = ", ".join(str(h) for h in missing) if missing else ("None" if not ar else "لا يوجد")

    if ar:
        return (
            f"تقرير تحليل الذكاء الاصطناعي للهدف: {target} (التقييم: {score}/100)\n"
            f"• المنافذ المفتوحة المكتشفة: {ports_str}\n"
            f"• ترويسات الأمان الناقصة: {headers_str}\n"
            f"• خطة الإصلاح المقترحة:\n"
            f"  1. أغلق أي منافذ إدارية (مثل 22 أو 3389) عن الإنترنت العام واحصرها بـ VPN.\n"
            f"  2. فعّل ترويسات HSTS و Content-Security-Policy في إعدادات السيرفر لرفع التقييم إلى 100/100."
        )
    return (
        f"AI Security Audit for {target} (Score: {score}/100):\n"
        f"• Exposed Open Ports: {ports_str}\n"
        f"• Missing Security Headers: {headers_str}\n"
        f"• Prioritized Remediation:\n"
        f"  1. Restrict administrative ports (e.g., 22 SSH, 3389 RDP) behind firewall/VPN rules.\n"
        f"  2. Enforce HSTS, CSP, and X-Frame-Options headers on the web server to reach 100/100."
    )


def fallback_security_reply(query: str, scan_context: Optional[Dict[str, Any]] = None) -> str:
    ar = is_arabic(query)
    if scan_context:
        return analyze_scan_fallback(scan_context, ar)

    q = query.lower()
    if any(k in q for k in ["port", "ssh", "22", "80", "443", "3389", "rdp", "منفذ", "بورت"]):
        return (
            "تحليل المنافذ الشائعة:\n• Port 22 (SSH): قيده بـ VPN ومفاتيح SSH.\n• Port 80 (HTTP): حوّل كل الترافيك تلقائياً إلى 443 (HTTPS).\n• Ports 3306/5432: احصر قواعد البيانات على الشبكة الداخلية فقط."
            if ar else
            "Open Ports Risk Summary:\n• Port 22 (SSH): Restrict via VPN & SSH keys.\n• Port 80 (HTTP): Enforce HTTPS redirect to 443.\n• Ports 3306/5432: Bind databases to internal/private networks only."
        )
    if any(k in q for k in ["header", "hsts", "csp", "x-frame", "ترويس", "هيدر"]):
        return (
            "أهم ترويسات الأمان:\n• HSTS: يجبر المتصفح على HTTPS.\n• CSP: يمنع هجمات XSS.\n• X-Frame-Options: يحمي من Clickjacking."
            if ar else
            "Key HTTP Security Headers:\n• HSTS: Enforces strict HTTPS.\n• CSP: Mitigates XSS attacks.\n• X-Frame-Options: Prevents Clickjacking."
        )
    return (
        "اسألني عن أي منفذ مفتوح، ترويسات الأمان، أو اضغط Analyze with AI بجانب أي فحص في السجل."
        if ar else
        "Ask me about open ports, HTTP headers, or click 'Analyze with AI' on any scan in Scan History."
    )


@router.post("")
def chat_with_assistant(payload: ChatRequest):
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        return {"reply": fallback_security_reply(payload.message, payload.scan_context), "mode": "built-in"}

    contents = []
    for msg in (payload.history or [])[-6:]:
        role = "model" if msg.role == "assistant" else "user"
        contents.append({"role": role, "parts": [{"text": msg.content}]})

    user_text = payload.message
    if payload.scan_context:
        user_text += f"\n\n[Attached Scan Telemetry]: {json.dumps(payload.scan_context)}"
    contents.append({"role": "user", "parts": [{"text": user_text}]})

    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={api_key}"
    body = json.dumps({
        "system_instruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": contents,
        "generationConfig": {"temperature": 0.4, "maxOutputTokens": 650},
    }).encode("utf-8")

    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            reply_text = data["candidates"][0]["content"]["parts"][0]["text"]
            return {"reply": reply_text, "mode": "ai"}
    except Exception:
        return {"reply": fallback_security_reply(payload.message, payload.scan_context), "mode": "fallback"}