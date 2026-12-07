import { useEffect, useState } from "react";
import { apiRequest, getReportDownloadUrl } from "../api";
import { Download, ChevronLeft, ChevronRight, Search, Sparkles } from "lucide-react";
import {
  computeDriftMap,
  triggerAiAnalysis,
  exportExecutivePdf,
  exportScanJson,
} from "../utils/scanInsights";

export default function HistoryPage() {
  const [items, setItems] = useState([]);
  const [page, setPage] = useState(1);
  const [pages, setPages] = useState(1);
  const [total, setTotal] = useState(0);
  const [search, setSearch] = useState("");
  const [minScore, setMinScore] = useState("");
  const [loading, setLoading] = useState(true);

  const fetchHistory = async (targetPage = page) => {
    setLoading(true);
    try {
      const params = new URLSearchParams({
        page: String(targetPage),
        limit: "8",
      });
      if (search.trim()) params.append("search", search.trim());
      if (minScore !== "") params.append("min_score", minScore);

      const data = await apiRequest(`/api/v1/scans?${params.toString()}`);
      setItems(data.items);
      setPage(data.page);
      setPages(Math.max(data.pages, 1));
      setTotal(data.total);
    } catch {
      // handled silently
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchHistory(1);
  }, []);

  const handleFilter = (e) => {
    e.preventDefault();
    fetchHistory(1);
  };

  const driftMap = computeDriftMap(items);

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white">Audit & Scan History</h2>
        <p className="text-sm text-slate-400">
          Server-side paginated audit logs with drift tracking, AI analysis, and report exports
        </p>
      </div>

      <form
        onSubmit={handleFilter}
        className="bg-[#111827] border border-slate-800 rounded-xl p-4 flex flex-col sm:flex-row gap-3"
      >
        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Filter by domain or IP..."
          className="flex-1 px-3.5 py-2 rounded-lg bg-slate-900 border border-slate-700 text-white text-sm focus:outline-none focus:border-sky-500"
        />
        <select
          value={minScore}
          onChange={(e) => setMinScore(e.target.value)}
          className="px-3.5 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 text-sm focus:outline-none focus:border-sky-500"
        >
          <option value="">All Security Scores</option>
          <option value="80">Score ≥ 80 (Strong)</option>
          <option value="50">Score ≥ 50 (Moderate)</option>
        </select>
        <button
          type="submit"
          className="px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-sm font-medium flex items-center justify-center gap-2"
        >
          <Search className="w-4 h-4" />
          <span>Apply Filters</span>
        </button>
      </form>

      <div className="bg-[#111827] border border-slate-800 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-900/60 text-slate-400">
                <th className="py-3 px-4">ID</th>
                <th className="py-3 px-4">Target & Drift</th>
                <th className="py-3 px-4">Resolved IP</th>
                <th className="py-3 px-4">Open Ports</th>
                <th className="py-3 px-4">Score</th>
                <th className="py-3 px-4">Actions & Reports</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {loading ? (
                <tr>
                  <td colSpan="6" className="py-8 text-center text-slate-400">
                    Loading scan records...
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan="6" className="py-8 text-center text-slate-400">
                    No scan records match your criteria.
                  </td>
                </tr>
              ) : (
                items.map((item) => {
                  const drift = driftMap[item.id];
                  const hasRiskIncrease =
                    drift && !drift.isBaseline && (drift.scoreDelta < 0 || drift.portsDelta > 0);

                  return (
                    <tr key={item.id} className="hover:bg-slate-800/30">
                      <td className="py-3 px-4 font-mono text-slate-400">#{item.id}</td>
                      <td className="py-3 px-4">
                        <div className="font-medium text-white">{item.target}</div>
                        {drift && !drift.isBaseline && (
                          <span
                            className={`inline-block mt-1 px-2 py-0.5 rounded text-[11px] font-medium ${
                              hasRiskIncrease
                                ? "bg-amber-950/80 text-amber-300 border border-amber-800/70"
                                : drift.scoreDelta > 0 || drift.portsDelta < 0
                                ? "bg-emerald-950/80 text-emerald-300 border border-emerald-800/70"
                                : "bg-slate-800/80 text-slate-400 border border-slate-700/70"
                            }`}
                          >
                            {drift.scoreDelta === 0 && drift.portsDelta === 0
                              ? "No Drift"
                              : `Score ${
                                  drift.scoreDelta >= 0 ? `+${drift.scoreDelta}` : drift.scoreDelta
                                } | Ports ${
                                  drift.portsDelta >= 0 ? `+${drift.portsDelta}` : drift.portsDelta
                                }`}
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-300">{item.resolved_ip}</td>
                      <td className="py-3 px-4 text-slate-300">{item.open_ports_count}</td>
                      <td className="py-3 px-4 font-semibold text-sky-400">
                        {item.security_score} / 100
                      </td>
                      <td className="py-3 px-4">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => triggerAiAnalysis(item)}
                            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-sky-950 hover:bg-sky-900 border border-sky-700/80 text-sky-200 text-xs font-medium transition"
                          >
                            <Sparkles className="w-3 h-3" />
                            <span>AI Analyze</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => exportExecutivePdf(item, drift)}
                            className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs transition"
                          >
                            PDF
                          </button>
                          <button
                            type="button"
                            onClick={() => exportScanJson(item)}
                            className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300 text-xs transition"
                          >
                            JSON
                          </button>
                          {item.report_url && (
                            <a
                              href={getReportDownloadUrl(item.report_url)}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs text-sky-400 hover:text-sky-300"
                            >
                              <Download className="w-3 h-3" />
                              <span>Raw</span>
                            </a>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        <div className="px-4 py-3 border-t border-slate-800 flex items-center justify-between text-xs text-slate-400">
          <span>
            Showing page {page} of {pages} ({total} total scans)
          </span>
          <div className="flex items-center gap-2">
            <button
              disabled={page <= 1}
              onClick={() => fetchHistory(page - 1)}
              className="p-1.5 rounded bg-slate-800 disabled:opacity-40 text-white"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <button
              disabled={page >= pages}
              onClick={() => fetchHistory(page + 1)}
              className="p-1.5 rounded bg-slate-800 disabled:opacity-40 text-white"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}