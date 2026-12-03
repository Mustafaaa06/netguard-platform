import { useState } from "react";
import { apiRequest, getReportDownloadUrl } from "../api";
import { Search, Shield, Server, Globe, Download, AlertCircle } from "lucide-react";

export default function ScannerPage() {
  const [target, setTarget] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  const handleScan = async (e) => {
    e.preventDefault();
    if (!target.trim()) return;

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const data = await apiRequest("/api/v1/scans", {
        method: "POST",
        body: JSON.stringify({ target: target.trim(), workspace_id: 1 }),
      });
      setResult(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const getScoreColor = (score) => {
    if (score >= 80) return "text-emerald-400";
    if (score >= 50) return "text-amber-400";
    return "text-red-400";
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white">Live Reconnaissance Scanner</h2>
        <p className="text-sm text-slate-400">
          Inspect open TCP ports, HTTP security headers, DNS records, and automated risk scoring
        </p>
      </div>

      <form onSubmit={handleScan} className="flex flex-col sm:flex-row gap-3">
        <input
          type="text"
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder="Enter domain or IP (e.g., github.com, example.com, 1.1.1.1)"
          className="flex-1 px-4 py-3 rounded-xl bg-[#111827] border border-slate-700 text-white text-sm focus:outline-none focus:border-sky-500"
        />
        <button
          type="submit"
          disabled={loading}
          className="px-6 py-3 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:bg-slate-700 text-white font-semibold text-sm flex items-center justify-center gap-2 transition"
        >
          <Search className="w-4 h-4" />
          <span>{loading ? "Scanning Target..." : "Run Deep Scan"}</span>
        </button>
      </form>

      {error && (
        <div className="p-4 rounded-xl bg-red-950/70 border border-red-800 text-red-200 text-sm flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {result && (
        <div className="space-y-6">
          {/* Overview Card */}
          <div className="bg-[#111827] border border-slate-800 rounded-xl p-6">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-4 mb-4">
              <div>
                <h3 className="text-lg font-bold text-white flex items-center gap-2">
                  <Shield className="w-5 h-5 text-sky-400" />
                  <span>Target Overview: {result.target}</span>
                </h3>
                <p className="text-xs text-slate-400 mt-1">Scan ID #{result.id}</p>
              </div>
              <div className="flex items-center gap-4">
                <div className="text-right">
                  <p className="text-xs text-slate-400">Security Score</p>
                  <p className={`text-2xl font-bold ${getScoreColor(result.security_score)}`}>
                    {result.security_score} / 100
                  </p>
                </div>
                {result.report_url && (
                  <a
                    href={getReportDownloadUrl(result.report_url)}
                    target="_blank"
                    rel="noreferrer"
                    className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-sky-300 text-xs font-semibold flex items-center gap-1.5 border border-slate-700"
                  >
                    <Download className="w-4 h-4" />
                    <span>Export Report</span>
                  </a>
                )}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-sm">
              <div className="bg-slate-900/80 p-3.5 rounded-lg border border-slate-800">
                <span className="text-slate-400 block text-xs">Resolved IP</span>
                <span className="text-white font-mono font-medium">{result.resolved_ip}</span>
              </div>
              <div className="bg-slate-900/80 p-3.5 rounded-lg border border-slate-800">
                <span className="text-slate-400 block text-xs">HTTP Status</span>
                <span className="text-white font-medium">{result.http.status_code}</span>
              </div>
              <div className="bg-slate-900/80 p-3.5 rounded-lg border border-slate-800">
                <span className="text-slate-400 block text-xs">Web Server</span>
                <span className="text-white font-medium">{result.http.server}</span>
              </div>
            </div>
          </div>

          {/* Open TCP Ports */}
          <div className="bg-[#111827] border border-slate-800 rounded-xl p-6">
            <h3 className="text-base font-semibold text-white flex items-center gap-2 mb-4">
              <Server className="w-4 h-4 text-sky-400" />
              <span>Open TCP Ports ({result.open_ports.length})</span>
            </h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2.5 px-3">Port</th>
                    <th className="py-2.5 px-3">Service</th>
                    <th className="py-2.5 px-3">State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {result.open_ports.length === 0 ? (
                    <tr>
                      <td colSpan="3" className="py-4 px-3 text-slate-400">
                        No common open ports detected.
                      </td>
                    </tr>
                  ) : (
                    result.open_ports.map((p) => (
                      <tr key={p.port}>
                        <td className="py-2.5 px-3 font-mono text-white">{p.port}</td>
                        <td className="py-2.5 px-3 text-slate-300">{p.service}</td>
                        <td className="py-2.5 px-3">
                          <span className="px-2.5 py-0.5 rounded-full text-xs font-medium bg-emerald-500/20 text-emerald-300 border border-emerald-500/30">
                            {p.status}
                          </span>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* HTTP Security Headers */}
          <div className="bg-[#111827] border border-slate-800 rounded-xl p-6">
            <h3 className="text-base font-semibold text-white mb-4">HTTP Security Headers</h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2.5 px-3 w-60">Header Name</th>
                    <th className="py-2.5 px-3">Value / Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {Object.entries(result.http.headers).map(([key, val]) => (
                    <tr key={key} className="align-top">
                      <td className="py-3 px-3 font-medium text-slate-200 whitespace-nowrap">
                        {key}
                      </td>
                      <td className="py-3 px-3 text-slate-300 break-all leading-relaxed">
                        {val === "Missing" ? (
                          <span className="px-2.5 py-0.5 rounded-full text-xs font-medium bg-red-500/20 text-red-300 border border-red-500/30">
                            Missing
                          </span>
                        ) : val === "Unreachable" ? (
                          <span className="px-2.5 py-0.5 rounded-full text-xs font-medium bg-slate-700 text-slate-300">
                            Unreachable
                          </span>
                        ) : (
                          val
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* DNS Records */}
          <div className="bg-[#111827] border border-slate-800 rounded-xl p-6 space-y-2.5 text-sm">
            <h3 className="text-base font-semibold text-white flex items-center gap-2 mb-3">
              <Globe className="w-4 h-4 text-sky-400" />
              <span>DNS Records</span>
            </h3>
            <p className="text-slate-300 break-all">
              <strong className="text-slate-400">A Records:</strong>{" "}
              {result.dns.A?.join(", ") || "None"}
            </p>
            <p className="text-slate-300 break-all">
              <strong className="text-slate-400">MX Records:</strong>{" "}
              {result.dns.MX?.join(", ") || "None"}
            </p>
            <p className="text-slate-300 break-all">
              <strong className="text-slate-400">NS Records:</strong>{" "}
              {result.dns.NS?.join(", ") || "None"}
            </p>
          </div>
        </div>
      )}
    </div>
  );
}