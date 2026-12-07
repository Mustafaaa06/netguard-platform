import { useState, useRef, useEffect } from "react";
import { apiRequest } from "../api";

const API_URL = import.meta.env.VITE_API_URL || "http://localhost:8000";

const QUICK_PROMPTS = [
  "Analyze my active alerts",
  "Explain Open Ports in detail",
  "How to fix CSP & HSTS?",
];

function renderInline(text) {
  const tokens = text.split(/(`[^`\n]+`|\*\*[^*\n]+\*\*)/g);
  return tokens.map((token, idx) => {
    if (token.startsWith("`") && token.endsWith("`") && token.length > 2) {
      return (
        <code
          key={idx}
          className="px-1.5 py-0.5 rounded bg-black/70 border border-slate-800 text-[#ef233c] font-mono text-[11px]"
        >
          {token.slice(1, -1)}
        </code>
      );
    }
    if (token.startsWith("**") && token.endsWith("**") && token.length > 4) {
      return (
        <strong key={idx} className="text-white font-semibold">
          {token.slice(2, -2)}
        </strong>
      );
    }
    return <span key={idx}>{token}</span>;
  });
}

function FormattedMessage({ text }) {
  const blocks = text.split(/(```[\s\S]*?```)/g);

  return (
    <div className="space-y-1.5">
      {blocks.map((block, bIdx) => {
        if (block.startsWith("```") && block.endsWith("```") && block.length >= 6) {
          const content = block.replace(/^```[^\n]*\n?/, "").replace(/```$/, "");
          return (
            <pre
              key={bIdx}
              dir="ltr"
              className="p-2.5 rounded-lg bg-black/80 border border-slate-800 text-emerald-300 font-mono text-[11px] overflow-x-auto whitespace-pre"
            >
              {content}
            </pre>
          );
        }

        return block.split("\n").map((line, lIdx) => {
          const trimmed = line.trim();
          if (trimmed.startsWith("### ")) {
            return (
              <div
                key={`${bIdx}-${lIdx}`}
                className="pt-1.5 font-mono text-xs font-bold text-[#ef233c] tracking-wide"
              >
                {renderInline(trimmed.slice(4))}
              </div>
            );
          }
          if (!trimmed) {
            return <div key={`${bIdx}-${lIdx}`} className="h-1" />;
          }
          return (
            <div key={`${bIdx}-${lIdx}`} className="leading-relaxed">
              {renderInline(line)}
            </div>
          );
        });
      })}
    </div>
  );
}

export default function SecurityChatbot() {
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [activeContext, setActiveContext] = useState(null);
  const [telemetry, setTelemetry] = useState(null);
  const [messages, setMessages] = useState([
    {
      role: "assistant",
      content:
        "NetGuard AI Agent online. I have live visibility into your targets, scans, and alerts. Ask me to audit your security posture or request a detailed technical breakdown.",
    },
  ]);
  const endRef = useRef(null);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, open]);

  const fetchLiveTelemetry = async () => {
    try {
      const [scansRes, alertsRes, dashRes] = await Promise.allSettled([
        apiRequest("/api/v1/scans?page=1&limit=5"),
        apiRequest("/api/v1/alerts"),
        apiRequest("/api/v1/dashboard"),
      ]);

      const nextTelemetry = {
        recent_scans: scansRes.status === "fulfilled" ? scansRes.value?.items || [] : [],
        alerts: alertsRes.status === "fulfilled" ? alertsRes.value || [] : [],
        summary: dashRes.status === "fulfilled" ? dashRes.value || {} : {},
      };
      setTelemetry(nextTelemetry);
      return nextTelemetry;
    } catch {
      return telemetry;
    }
  };

  useEffect(() => {
    if (open) {
      fetchLiveTelemetry();
    }
  }, [open]);

  const sendMessage = async (textToSend, overrideContext = null) => {
    const text = (textToSend ?? input).trim();
    if (!text || loading) return;

    const contextToUse = overrideContext ?? activeContext;
    const updated = [...messages, { role: "user", content: text }];
    setMessages(updated);
    setInput("");
    setLoading(true);

    try {
      const latestTelemetry = telemetry || (await fetchLiveTelemetry());
      const res = await fetch(`${API_URL}/api/v1/chat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          message: text,
          history: updated.slice(-10),
          scan_context: contextToUse,
          live_telemetry: latestTelemetry,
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
        { role: "assistant", content: "Connection error. Please verify network connectivity." },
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
      sendMessage(`Analyze scan results for ${ctx.target} in detail and provide remediation steps.`, ctx);
    };
    window.addEventListener("netguard:analyze-scan", handleAnalyzeEvent);
    return () => window.removeEventListener("netguard:analyze-scan", handleAnalyzeEvent);
  });

  return (
    <div className="fixed bottom-5 right-5 z-50">
      {open && (
        <div className="relative mb-3 w-[calc(100vw-2.5rem)] sm:w-[420px] rounded-xl bg-[#0d1117] border border-slate-800/90 shadow-2xl flex flex-col overflow-hidden">
          <span className="pointer-events-none absolute top-0 left-0 w-3.5 h-3.5 border-t-2 border-l-2 border-[#ef233c] rounded-tl-xl z-10" />
          <span className="pointer-events-none absolute bottom-0 right-0 w-3.5 h-3.5 border-b-2 border-r-2 border-[#ef233c] rounded-br-xl z-10" />

          <div className="px-4 py-3 bg-[#090b10] border-b border-slate-800 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-[#ef233c] animate-pulse" />
              <span className="text-xs font-mono tracking-[0.16em] uppercase font-bold text-slate-100">
                NETGUARD <span className="text-[#ef233c]">AI</span> AGENT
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

          <div className="p-3 h-80 overflow-y-auto space-y-2.5 text-xs">
            {messages.map((m, idx) => (
              <div
                key={idx}
                dir="auto"
                className={`p-3 rounded-lg ${
                  m.role === "user"
                    ? "bg-[#2b0d14] border border-[#ef233c]/60 text-red-100 ml-8"
                    : "bg-[#12161f] text-slate-200 mr-4 border border-slate-800/90"
                }`}
              >
                <FormattedMessage text={m.content} />
              </div>
            ))}
            {loading && (
              <div className="p-2.5 rounded-lg bg-[#12161f] border border-slate-800 text-[#ef233c] font-mono mr-12">
                Agent analyzing telemetry...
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
                className="shrink-0 px-2.5 py-1 rounded-full bg-[#12161f] hover:bg-[#230b10] hover:border-[#ef233c]/60 text-slate-300 hover:text-red-200 text-[11px] font-mono border border-slate-800 transition"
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
            className="p-2.5 border-t border-slate-800 flex gap-2 bg-[#090b10]"
          >
            <input
              type="text"
              dir="auto"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask agent or request detailed analysis..."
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