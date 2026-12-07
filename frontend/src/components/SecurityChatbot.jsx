import { useState, useRef, useEffect } from "react";

const API_URL = import.meta.env.VITE_API_URL || "http://localhost:8000";

const QUICK_PROMPTS = [
  "Explain Open Ports risk",
  "How to fix HSTS & CSP?",
  "How is Security Score calculated?",
];

export default function SecurityChatbot() {
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [activeContext, setActiveContext] = useState(null);
  const [messages, setMessages] = useState([
    {
      role: "assistant",
      content:
        "NetGuard AI online. Ask me in English or Arabic about open ports, security headers, or click 'AI Analyze' on any scan.",
    },
  ]);
  const endRef = useRef(null);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, open]);

  const sendMessage = async (textToSend, overrideContext = null) => {
    const text = (textToSend ?? input).trim();
    if (!text || loading) return;

    const contextToUse = overrideContext ?? activeContext;
    const updated = [...messages, { role: "user", content: text }];
    setMessages(updated);
    setInput("");
    setLoading(true);

    try {
      const res = await fetch(`${API_URL}/api/v1/chat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          message: text,
          history: updated.slice(-6),
          scan_context: contextToUse,
        }),
      });
      const data = await res.json();
      setMessages((prev) => [
        ...prev,
        { role: "assistant", content: data.reply || "Unable to process request right now." },
      ]);
    } catch {
      setMessages((prev) => [
        ...prev,
        { role: "assistant", content: "Connection error. Please check your network and try again." },
      ]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const handleAnalyzeEvent = (e) => {
      const ctx = e.detail;
      if (!ctx) return;
      setOpen(true);
      setActiveContext(ctx);
      sendMessage(`Analyze scan results for ${ctx.target} and recommend security fixes.`, ctx);
    };
    window.addEventListener("netguard:analyze-scan", handleAnalyzeEvent);
    return () => window.removeEventListener("netguard:analyze-scan", handleAnalyzeEvent);
  });

  return (
    <div className="fixed bottom-5 right-5 z-50">
      {open && (
        <div className="relative mb-3 w-[calc(100vw-2.5rem)] sm:w-96 rounded-xl bg-[#0d1117] border border-slate-800/90 shadow-2xl flex flex-col overflow-hidden">
          <span className="pointer-events-none absolute top-0 left-0 w-3.5 h-3.5 border-t-2 border-l-2 border-[#ef233c] rounded-tl-xl z-10" />
          <span className="pointer-events-none absolute bottom-0 right-0 w-3.5 h-3.5 border-b-2 border-r-2 border-[#ef233c] rounded-br-xl z-10" />

          <div className="px-4 py-3 bg-[#090c10] border-b border-slate-800 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-[#ef233c] animate-pulse" />
              <span className="text-xs font-mono tracking-[0.16em] uppercase font-bold text-slate-100">
                NETGUARD <span className="text-[#ef233c]">AI</span> TERMINAL
              </span>
            </div>
            <button
              type="button"
              onClick={() => setOpen(false)}
              className="text-slate-400 hover:text-[#ef233c] text-lg leading-none px-1 transition"
              aria-label="Close chat"
            >
              ×
            </button>
          </div>

          {activeContext && (
            <div className="px-3 py-1.5 bg-[#230b10]/80 border-b border-[#ef233c]/40 flex items-center justify-between text-[11px] font-mono text-red-200">
              <span className="truncate">
                TARGET: <strong>{activeContext.target}</strong> ({activeContext.score}/100)
              </span>
              <button
                type="button"
                onClick={() => setActiveContext(null)}
                className="text-[#ef233c] hover:text-white ml-2 uppercase"
              >
                Clear
              </button>
            </div>
          )}

          <div className="p-3 h-72 overflow-y-auto space-y-2.5 text-xs">
            {messages.map((m, idx) => (
              <div
                key={idx}
                dir="auto"
                className={`p-2.5 rounded-lg whitespace-pre-line leading-relaxed ${
                  m.role === "user"
                    ? "bg-[#2b0d14] border border-[#ef233c]/60 text-red-100 ml-8"
                    : "bg-[#131822] text-slate-200 mr-6 border border-slate-800"
                }`}
              >
                {m.content}
              </div>
            ))}
            {loading && (
              <div className="p-2.5 rounded-lg bg-[#131822] border border-slate-800 text-[#ef233c] font-mono mr-12">
                Analyzing telemetry...
              </div>
            )}
            <div ref={endRef} />
          </div>

          <div className="px-3 pb-2 flex gap-1.5 overflow-x-auto">
            {QUICK_PROMPTS.map((q) => (
              <button
                key={q}
                type="button"
                onClick={() => sendMessage(q)}
                className="shrink-0 px-2.5 py-1 rounded-full bg-[#131822] hover:bg-[#230b10] hover:border-[#ef233c]/60 text-slate-300 hover:text-red-200 text-[11px] font-mono border border-slate-800 transition"
              >
                {q}
              </button>
            ))}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              sendMessage();
            }}
            className="p-2.5 border-t border-slate-800 flex gap-2 bg-[#090c10]"
          >
            <input
              type="text"
              dir="auto"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Query security AI (EN / عربي)..."
              className="flex-1 px-3 py-1.5 rounded-lg bg-[#0d1117] border border-slate-800 text-slate-100 text-xs font-mono focus:outline-none focus:border-[#ef233c]/70"
            />
            <button
              type="submit"
              disabled={loading}
              className="px-3.5 py-1.5 rounded-lg bg-[#230b10] hover:bg-[#330f17] border border-[#ef233c]/80 disabled:opacity-50 text-[#ef233c] text-xs font-mono uppercase tracking-wider font-semibold transition"
            >
              Send
            </button>
          </form>
        </div>
      )}

      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="ml-auto flex items-center gap-2 px-4 py-3 rounded-full bg-[#230b10] hover:bg-[#330f17] border border-[#ef233c]/80 text-[#ef233c] font-mono text-xs tracking-widest uppercase font-semibold shadow-[0_0_20px_rgba(239,35,60,0.25)] transition cursor-pointer"
      >
        <span className="w-2 h-2 rounded-full bg-[#ef233c] animate-pulse" />
        <span>{open ? "Close AI" : "NetGuard AI"}</span>
      </button>
    </div>
  );
}