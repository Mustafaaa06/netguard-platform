import { useState, useEffect, useRef, useCallback } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { apiRequest } from "../api";
import { User, Lock, Eye, EyeOff, Check, Loader2 } from "lucide-react";

async function solveProofOfWork() {
  const ts = Math.floor(Date.now() / 1000);
  const randBytes = new Uint8Array(8);
  window.crypto.getRandomValues(randBytes);
  const salt = Array.from(randBytes, (b) => b.toString(16).padStart(2, "0")).join("");

  const encoder = new TextEncoder();
  let nonce = 0;

  while (true) {
    const payload = `${ts}:${salt}:${nonce}`;
    const digest = await window.crypto.subtle.digest("SHA-256", encoder.encode(payload));
    const hex = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
    if (hex.startsWith("000")) {
      return `${payload}:${hex}`;
    }
    nonce++;
  }
}

function NetGuardLogo() {
  return (
    <div className="flex flex-col items-center select-none">
      <svg
        viewBox="0 0 100 110"
        className="w-24 h-28 drop-shadow-[0_0_18px_rgba(239,35,60,0.4)]"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
      >
        <defs>
          <linearGradient id="shieldBg" x1="50" y1="6" x2="50" y2="104" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#2b090e" />
            <stop offset="55%" stopColor="#140609" />
            <stop offset="100%" stopColor="#090406" />
          </linearGradient>
          <linearGradient id="shieldStroke" x1="12" y1="6" x2="88" y2="104" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#ff2a44" />
            <stop offset="50%" stopColor="#b91c1c" />
            <stop offset="100%" stopColor="#ef233c" />
          </linearGradient>
        </defs>

        <path
          d="M50 6 L88 22 V52 C88 78 71 96 50 104 C29 96 12 78 12 52 V22 Z"
          fill="url(#shieldBg)"
          stroke="url(#shieldStroke)"
          strokeWidth="2.5"
        />
        <path
          d="M50 13 L81 26.5 V51.5 C81 73.5 67 89 50 96 C33 89 19 73.5 19 51.5 V26.5 Z"
          stroke="#7f1d1d"
          strokeWidth="1"
        />

        <g stroke="#7f1d1d" strokeWidth="1" opacity="0.85">
          <path d="M34 25 V42 L28 47" />
          <circle cx="34" cy="24" r="1.8" fill="#ef233c" />
          <path d="M66 25 V42 L72 47" />
          <circle cx="66" cy="24" r="1.8" fill="#ef233c" />
          <path d="M34 83 V66 L28 61" />
          <circle cx="34" cy="84" r="1.8" fill="#ef233c" />
          <path d="M66 83 V66 L72 61" />
          <circle cx="66" cy="84" r="1.8" fill="#ef233c" />
          <path d="M50 18 V32" />
          <circle cx="50" cy="18" r="1.8" fill="#ef233c" />
          <path d="M50 90 V74" />
          <circle cx="50" cy="90" r="1.8" fill="#ef233c" />
        </g>

        <path
          d="M15 54 H34 L40 40 L46 69 L52 32 L58 62 L63 54 H85"
          stroke="#ff2a44"
          strokeWidth="2.8"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>

      <div className="mt-2 text-2xl sm:text-[28px] font-mono font-extrabold tracking-[0.22em]">
        <span className="text-[#ef233c] drop-shadow-[0_0_10px_rgba(239,35,60,0.45)]">NET</span>
        <span className="text-slate-100">GUARD</span>
      </div>
    </div>
  );
}

export default function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();

  const [mode, setMode] = useState("login");
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  const [verified, setVerified] = useState(false);
  const [verifying, setVerifying] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const powTokenRef = useRef("");

  const runVerification = useCallback(async () => {
    setVerified(false);
    setVerifying(true);
    powTokenRef.current = "";
    try {
      const token = await solveProofOfWork();
      powTokenRef.current = token;
      setVerified(true);
    } catch {
      setVerified(false);
    } finally {
      setVerifying(false);
    }
  }, []);

  useEffect(() => {
    runVerification();
    // تجديد التوكن تلقائياً كل 4 دقائق قبل انتهاء صلاحيته
    const refreshTimer = setInterval(runVerification, 240_000);

    // حقن هيدر التحقق التشفيري تلقائياً في طلبات تسجيل الدخول والتسجيل
    const originalFetch = window.fetch.bind(window);
    window.fetch = (input, init = {}) => {
      const url = typeof input === "string" ? input : input?.url || "";
      if (url.includes("/api/v1/auth/login") || url.includes("/api/v1/auth/register")) {
        const headers = new Headers(init.headers || (typeof input !== "string" ? input.headers : undefined));
        if (powTokenRef.current) {
          headers.set("X-NetGuard-PoW", powTokenRef.current);
        }
        return originalFetch(input, { ...init, headers });
      }
      return originalFetch(input, init);
    };

    return () => {
      clearInterval(refreshTimer);
      window.fetch = originalFetch;
    };
  }, [runVerification]);

  const switchMode = (newMode) => {
    setMode(newMode);
    setError("");
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!verified || !powTokenRef.current) {
      setError("Please wait for cryptographic security verification to complete.");
      return;
    }

    setError("");
    setLoading(true);
    try {
      if (mode === "register") {
        await apiRequest("/api/v1/auth/register", {
          method: "POST",
          body: JSON.stringify({
            email: email.trim(),
            password,
            full_name: fullName.trim() || email.split("@")[0],
          }),
        });
      }
      await login(email.trim(), password);
      navigate("/dashboard");
    } catch (err) {
      setError(err?.message || "Authentication failed. Verify your credentials.");
      runVerification();
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#07090d] text-slate-200 flex flex-col items-center justify-center px-4 py-8">
      <NetGuardLogo />

      <p className="mt-7 mb-6 text-[11px] font-mono tracking-[0.28em] text-[#ef233c]/90 uppercase text-center">
        [ AUTHENTICATION REQUIRED ]
      </p>

      <div className="relative w-full max-w-[430px] bg-[#0d1117] border border-slate-800/80 rounded-xl p-6 sm:p-8 shadow-2xl">
        <span className="pointer-events-none absolute -top-[1px] -left-[1px] w-4 h-4 border-t-2 border-l-2 border-[#ef233c] rounded-tl-xl" />
        <span className="pointer-events-none absolute -bottom-[1px] -right-[1px] w-4 h-4 border-b-2 border-r-2 border-[#ef233c] rounded-br-xl" />

        <div className="grid grid-cols-2 border-b border-slate-800/90 mb-6">
          <button
            type="button"
            onClick={() => switchMode("login")}
            className={`pb-3 text-xs font-mono tracking-[0.18em] uppercase transition ${
              mode === "login"
                ? "text-[#ef233c] border-b-2 border-[#ef233c] font-semibold"
                : "text-slate-500 hover:text-slate-300"
            }`}
          >
            ACCESS TERMINAL
          </button>
          <button
            type="button"
            onClick={() => switchMode("register")}
            className={`pb-3 text-xs font-mono tracking-[0.18em] uppercase transition ${
              mode === "register"
                ? "text-[#ef233c] border-b-2 border-[#ef233c] font-semibold"
                : "text-slate-500 hover:text-slate-300"
            }`}
          >
            REGISTER
          </button>
        </div>

        {error && (
          <div className="mb-4 px-3.5 py-2.5 rounded-lg bg-red-950/50 border border-red-800/70 text-red-300 text-xs font-mono">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-5">
          {mode === "register" && (
            <div>
              <label className="flex items-center gap-1.5 text-[11px] font-mono tracking-[0.18em] text-slate-400 uppercase mb-2">
                <span className="text-[#ef233c]">›</span> OPERATOR NAME
              </label>
              <div className="relative flex items-center">
                <User className="w-4 h-4 text-slate-500 absolute left-3.5 pointer-events-none" />
                <input
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="enter operator alias..."
                  className="w-full bg-[#090d13] border border-slate-800 focus:border-[#ef233c]/70 rounded-lg pl-10 pr-4 py-2.5 text-sm font-mono text-slate-200 placeholder:text-slate-600 focus:outline-none transition"
                />
              </div>
            </div>
          )}

          <div>
            <label className="flex items-center gap-1.5 text-[11px] font-mono tracking-[0.18em] text-slate-400 uppercase mb-2">
              <span className="text-[#ef233c]">›</span> USERNAME
            </label>
            <div className="relative flex items-center">
              <User className="w-4 h-4 text-slate-500 absolute left-3.5 pointer-events-none" />
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="enter identifier..."
                className="w-full bg-[#090d13] border border-slate-800 focus:border-[#ef233c]/70 rounded-lg pl-10 pr-4 py-2.5 text-sm font-mono text-slate-200 placeholder:text-slate-600 focus:outline-none transition"
              />
            </div>
          </div>

          <div>
            <label className="flex items-center gap-1.5 text-[11px] font-mono tracking-[0.18em] text-slate-400 uppercase mb-2">
              <span className="text-[#ef233c]">›</span> PASSWORD
            </label>
            <div className="relative flex items-center">
              <Lock className="w-4 h-4 text-slate-500 absolute left-3.5 pointer-events-none" />
              <input
                type={showPassword ? "text" : "password"}
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="enter passphrase..."
                className="w-full bg-[#090d13] border border-slate-800 focus:border-[#ef233c]/70 rounded-lg pl-10 pr-10 py-2.5 text-sm font-mono text-slate-200 placeholder:text-slate-600 focus:outline-none transition"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                className="absolute right-3 text-slate-500 hover:text-slate-300 transition"
                aria-label="Toggle password visibility"
              >
                {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>

          {/* Cryptographic SHA-256 Proof-of-Work Widget */}
          <div
            onClick={runVerification}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => e.key === "Enter" && runVerification()}
            title="Click to regenerate SHA-256 Proof-of-Work challenge token"
            className="mx-auto w-full max-w-[300px] bg-[#161b22] border border-slate-700/80 hover:border-slate-600 rounded px-3.5 py-2.5 flex items-center justify-between cursor-pointer select-none transition"
          >
            <div className="flex items-center gap-2.5">
              {verifying ? (
                <Loader2 className="w-6 h-6 text-emerald-400 animate-spin" />
              ) : (
                <span className="w-6 h-6 rounded-full bg-[#16a34a] flex items-center justify-center text-white shadow">
                  <Check className="w-4 h-4 stroke-[3]" />
                </span>
              )}
              <span className="text-sm text-slate-200 font-medium">
                {verifying ? "Solving PoW..." : "Success!"}
              </span>
            </div>

            <div className="flex flex-col items-end">
              <div className="flex items-center gap-1">
                <svg viewBox="0 0 24 16" className="w-6 h-4 fill-[#f38020]">
                  <path d="M18.5 14H6.2C3.9 14 2 12.1 2 9.8c0-2.1 1.6-3.9 3.6-4.1C6.4 3.5 8.5 2 11 2c2.8 0 5.1 2 5.6 4.7.6-.2 1.2-.3 1.9-.3 2.5 0 4.5 2 4.5 4.3 0 1.8-1.5 3.3-4.5 3.3z" />
                </svg>
              </div>
              <span className="text-[9px] font-bold tracking-wider text-slate-200">SECURITY</span>
              <span className="text-[8px] font-mono text-slate-400">SHA-256 PoW</span>
            </div>
          </div>

          <button
            type="submit"
            disabled={loading || verifying}
            className="w-full py-3 rounded-lg bg-[#230b10] hover:bg-[#330f17] border border-[#ef233c]/80 text-[#ef233c] font-mono text-xs tracking-[0.25em] font-semibold uppercase flex items-center justify-center gap-2.5 shadow-[0_0_20px_rgba(239,35,60,0.14)] disabled:opacity-50 transition cursor-pointer"
          >
            <span className="text-[10px]">▶</span>
            <span>{loading ? "PROCESSING..." : mode === "login" ? "AUTHENTICATE" : "INITIALIZE"}</span>
          </button>
        </form>
      </div>

      <div className="w-full max-w-[430px] text-right mt-2.5">
        <span className="text-[10px] font-mono tracking-[0.2em] text-slate-600 uppercase">
          SECURE ACCESS GATEWAY · v2.0.0
        </span>
      </div>
    </div>
  );
}