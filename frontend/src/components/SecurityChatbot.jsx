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
        "Hi! I'm NetGuard AI. Ask me in English or Arabic about open ports, security headers, or click 'AI Analyze' on any scan.",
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
        <div className="mb-3 w-[calc(100vw-2.5rem)] sm:w-96 rounded-xl bg-slate-900 border border-slate-800 shadow-2xl flex flex-col overflow-hidden">
          <div className="px-4 py-3 bg-slate-950 border-b border-slate-800 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-full bg-emerald-400 animate-pulse" />
              <span className="text-sm font-semibold text-slate-100">NetGuard AI Assistant</span>
            </div>
            <button
              type="button"
              onClick={() => setOpen(false)}
              className="text-slate-400 hover:text-white text-lg leading-none px-1"
              aria-label="Close chat"
            >
              ×
            </button>
          </div>

          {activeContext && (
            <div className="px-3 py-1.5 bg-sky-950/70 border-b border-sky-800/50 flex items-center justify-between text-[11px] text-sky-200">
              <span className="truncate">
                Context: <strong>{activeContext.target}</strong> ({activeContext.score}/100)
              </span>
              <button
                type="button"
                onClick={() => setActiveContext(null)}
                className="text-sky-400 hover:text-white ml-2"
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
                    ? "bg-sky-600 text-white ml-8"
                    : "bg-slate-800/90 text-slate-200 mr-6 border border-slate-700/60"
                }`}
              >
                {m.content}
              </div>
            ))}
            {loading && (
              <div className="p-2.5 rounded-lg bg-slate-800/70 text-slate-400 mr-12">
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
                className="shrink-0 px-2.5 py-1 rounded-full bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px] border border-slate-700"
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
            className="p-2.5 border-t border-slate-800 flex gap-2 bg-slate-950"
          >
            <input
              type="text"
              dir="auto"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask a security question (EN / عربي)..."
              className="flex-1 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-100 text-xs focus:outline-none focus:border-sky-500"
            />
            <button
              type="submit"
              disabled={loading}
              className="px-3.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white text-xs font-medium"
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
        <span>{open ? "Close AI" : "NetGuard AI"}</span>
      </button>
    </div>
  );
}