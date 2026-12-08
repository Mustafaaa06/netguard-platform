import time
import hashlib
from collections import defaultdict
from starlette.middleware.base import BaseHTTPMiddleware
from fastapi.responses import JSONResponse


class SecurityAndRateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, max_requests: int = 60, window_seconds: int = 60):
        super().__init__(app)
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.requests_log = defaultdict(list)

    @staticmethod
    def _verify_pow_token(token: str) -> bool:
        if not token:
            return False
        parts = token.split(":")
        if len(parts) != 4:
            return False
        ts_str, salt, nonce, client_hash = parts
        try:
            ts = int(ts_str)
        except ValueError:
            return False

        # صلاحية التوكن 5 دقائق فقط لمنع إعادة الاستخدام (Replay Attacks)
        if abs(time.time() - ts) > 300:
            return False
        if len(salt) < 8 or len(nonce) > 20:
            return False

        expected_hash = hashlib.sha256(f"{ts_str}:{salt}:{nonce}".encode("utf-8")).hexdigest()
        return expected_hash == client_hash and expected_hash.startswith("000")

    async def dispatch(self, request, call_next):
        if request.method == "OPTIONS" or request.url.path in ("/api/health", "/docs", "/openapi.json"):
            response = await call_next(request)
            return self._add_security_headers(response)

        # التحقق التشفيري قبل السماح بمحاولات تسجيل الدخول أو التسجيل
        if request.method == "POST" and request.url.path in ("/api/v1/auth/login", "/api/v1/auth/register"):
            pow_token = request.headers.get("x-netguard-pow", "")
            if not self._verify_pow_token(pow_token):
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Anti-bot cryptographic verification failed. Refresh and try again."},
                )

        forwarded = request.headers.get("x-forwarded-for")
        client_ip = forwarded.split(",")[0].strip() if forwarded else (request.client.host if request.client else "unknown")

        now = time.time()
        window_start = now - self.window_seconds
        self.requests_log[client_ip] = [t for t in self.requests_log[client_ip] if t > window_start]

        if len(self.requests_log[client_ip]) >= self.max_requests:
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Too many requests, please try again shortly."},
                headers={"Retry-After": str(self.window_seconds)},
            )

        self.requests_log[client_ip].append(now)
        remaining = max(0, self.max_requests - len(self.requests_log[client_ip]))

        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(self.max_requests)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        if request.url.path in ("/api/v1/auth/login", "/api/v1/auth/register"):
            response.headers["X-Bot-Protection"] = "Verified-SHA256-PoW"
        return self._add_security_headers(response)

    @staticmethod
    def _add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response