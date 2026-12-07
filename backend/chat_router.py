import json
import urllib.request
from typing import List, Optional, Dict, Any
from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter(prefix="/api/v1/chat", tags=["AI Security Assistant"])

SYSTEM_PROMPT = """You are NetGuard AI, an expert, friendly, and sharp cybersecurity & network reconnaissance assistant built into the NetGuard Security Platform.
Your capabilities:
1. Analyze network scan results (open ports, exposed services, resolved IPs, missing HTTP security headers, and Security Scores).
2. Give exact, actionable remediation commands/configs (Nginx, Apache, Vercel, UFW firewall, SSH hardening).
3. Answer any cybersecurity, networking, OWASP Top 10, Linux, or web security question naturally and thoroughly.
4. Explain NetGuard features (Live Scanner, Drift Detection, RBAC roles: Super Admin, Analyst, Viewer).

Rules:
- Understand English, Modern Standard Arabic, and Egyptian Arabic fluently.
- Always respond in the exact same language and tone the user used in their message.
- Be conversational, clear, structured with concise bullet points, and directly helpful without robotic filler."""


class ChatMessage(BaseModel):
    role: str
    content: str


class ChatRequest(BaseModel):
    message: str
    history: Optional[List[ChatMessage]] = []
    scan_context: Optional[Dict[str, Any]] = None


def is_arabic(text: str) -> bool:
    return any("\u0600" <= ch <= "\u06FF" for ch in text)


def local_knowledge_backup(query: str, scan_context: Optional[Dict[str, Any]] = None) -> str:
    ar = is_arabic(query)
    if scan_context:
        target = scan_context.get("target", "Target")
        score = scan_context.get("score", "N/A")
        ports = scan_context.get("ports") or scan_context.get("open_ports_count", "N/A")
        missing = scan_context.get("missing_headers", [])
        missing_str = ", ".join(missing) if missing else ("HSTS / CSP / X-Frame-Options" if not ar else "ترويسات الحماية القياسية")
        if ar:
            return (
                f"تحليل الفحص للهدف **{target}** (التقييم: {score}/100):\n"
                f"• المنافذ المفتوحة: {ports}\n"
                f"• الترويسات الناقصة: {missing_str}\n"
                f"• خطوات التأمين:\n"
                f"  1. اقفل أي منافذ إدارية (زي 22 SSH أو 3389 RDP) عن الإنترنت العام وخليها من خلال VPN فقط.\n"
                f"  2. ضيف ترويسات `Strict-Transport-Security` و `Content-Security-Policy` و `X-Frame-Options` في إعدادات السيرفر عشان توصل لتقييم 100/100."
            )
        return (
            f"Security Analysis for **{target}** (Score: {score}/100):\n"
            f"• Exposed Ports: {ports}\n"
            f"• Missing Headers: {missing_str}\n"
            f"• Actionable Fixes:\n"
            f"  1. Restrict administrative ports (22 SSH, 3389 RDP) behind a VPN or firewall allowlist.\n"
            f"  2. Enforce `Strict-Transport-Security`, `Content-Security-Policy`, and `X-Frame-Options` to reach 100/100."
        )

    if ar:
        return (
            "معاك NetGuard AI. اسألني في أي حاجة تخص الأمن السيبراني، تحليل البورتات، ثغرات OWASP، "
            "أو اضغط **AI Analyze** جنب أي فحص في صفحة السجل عشان أراجعلك التقرير بتاعه بالتفصيل."
        )
    return (
        "I'm NetGuard AI. Ask me anything about cybersecurity, open ports, OWASP vulnerabilities, "
        "server hardening, or click **AI Analyze** next to any scan in Scan History for a tailored audit."
    )


@router.post("")
def chat_with_assistant(payload: ChatRequest):
    messages = [{"role": "system", "content": SYSTEM_PROMPT}]

    for msg in (payload.history or [])[-8:]:
        role = "assistant" if msg.role == "assistant" else "user"
        messages.append({"role": role, "content": msg.content})

    user_content = payload.message
    if payload.scan_context:
        user_content += f"\n\n[Live Scan Context Data]: {json.dumps(payload.scan_context)}"
    messages.append({"role": "user", "content": user_content})

    body = json.dumps({
        "model": "openai",
        "messages": messages,
        "temperature": 0.5,
    }).encode("utf-8")

    req = urllib.request.Request(
        "https://text.pollinations.ai/openai",
        data=body,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "NetGuard-SOC-Client/2.0",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=18) as resp:
            raw = resp.read().decode("utf-8").strip()
            try:
                parsed = json.loads(raw)
                reply_text = parsed["choices"][0]["message"]["content"].strip()
            except Exception:
                reply_text = raw

            if reply_text:
                return {"reply": reply_text, "mode": "free-llm"}
    except Exception:
        pass

    return {"reply": local_knowledge_backup(payload.message, payload.scan_context), "mode": "built-in"}