import { useEffect, useState } from "react";
import { apiRequest } from "../api";
import { useAuth } from "../context/AuthContext";
import { Plus, Trash2, CheckCircle, AlertTriangle, Globe } from "lucide-react";

export default function TargetsAlertsPage() {
  const { user } = useAuth();
  const [targets, setTargets] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [newDomain, setNewDomain] = useState("");
  const [isMonitored, setIsMonitored] = useState(true);
  const [error, setError] = useState("");

  const canModify = user?.role === "super_admin" || user?.role === "analyst";

  const loadData = async () => {
    try {
      const [targetsData, alertsData] = await Promise.all([
        apiRequest("/api/v1/targets"),
        apiRequest("/api/v1/alerts"),
      ]);
      setTargets(targetsData);
      setAlerts(alertsData);
    } catch (err) {
      setError(err.message);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleAddTarget = async (e) => {
    e.preventDefault();
    if (!newDomain.trim()) return;
    setError("");
    try {
      await apiRequest("/api/v1/targets", {
        method: "POST",
        body: JSON.stringify({
          domain_or_ip: newDomain.trim(),
          label: newDomain.trim(),
          is_monitored: isMonitored,
          scan_interval_minutes: 60,
        }),
      });
      setNewDomain("");
      loadData();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleDeleteTarget = async (id) => {
    try {
      await apiRequest(`/api/v1/targets/${id}`, { method: "DELETE" });
      loadData();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleResolveAlert = async (id) => {
    try {
      await apiRequest(`/api/v1/alerts/${id}/resolve`, { method: "PATCH" });
      loadData();
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div className="space-y-8">
      <div>
        <h2 className="text-2xl font-bold text-white">Monitored Targets & Security Alerts</h2>
        <p className="text-sm text-slate-400">
          Configure automated background monitoring targets and triage detected vulnerabilities
        </p>
      </div>

      {error && (
        <div className="p-3.5 rounded-lg bg-red-950/70 border border-red-800 text-red-200 text-sm">
          {error}
        </div>
      )}

      {/* Monitored Targets Section */}
      <div className="bg-[#111827] border border-slate-800 rounded-xl p-6 space-y-4">
        <h3 className="text-base font-semibold text-white flex items-center gap-2">
          <Globe className="w-4 h-4 text-sky-400" />
          <span>Registered Targets</span>
        </h3>

        {canModify && (
          <form onSubmit={handleAddTarget} className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={newDomain}
              onChange={(e) => setNewDomain(e.target.value)}
              placeholder="Add domain or IP for monitoring (e.g., cloudflare.com)"
              className="flex-1 px-3.5 py-2 rounded-lg bg-slate-900 border border-slate-700 text-white text-sm focus:outline-none focus:border-sky-500"
            />
            <label className="flex items-center gap-2 text-xs text-slate-300 px-2">
              <input
                type="checkbox"
                checked={isMonitored}
                onChange={(e) => setIsMonitored(e.target.checked)}
              />
              <span>Auto-Monitor (Background Job)</span>
            </label>
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-sm font-medium flex items-center justify-center gap-1.5"
            >
              <Plus className="w-4 h-4" />
              <span>Add Target</span>
            </button>
          </form>
        )}

        <div className="divide-y divide-slate-800">
          {targets.map((t) => (
            <div key={t.id} className="py-3 flex items-center justify-between gap-4">
              <div>
                <p className="font-medium text-white text-sm">{t.domain_or_ip}</p>
                <p className="text-xs text-slate-400">
                  {t.is_monitored
                    ? `Background Monitoring Active (Every ${t.scan_interval_minutes}m)`
                    : "Manual Scan Only"}
                </p>
              </div>
              {user?.role === "super_admin" && (
                <button
                  onClick={() => handleDeleteTarget(t.id)}
                  className="p-2 rounded-lg text-red-400 hover:bg-red-950/60"
                  title="Delete Target"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              )}
            </div>
          ))}
        </div>
      </div>

      {/* Security Alerts Section */}
      <div className="bg-[#111827] border border-slate-800 rounded-xl p-6 space-y-4">
        <h3 className="text-base font-semibold text-white flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-amber-400" />
          <span>Security Alerts ({alerts.length})</span>
        </h3>

        {alerts.length === 0 ? (
          <p className="text-sm text-slate-400">No security alerts triggered yet.</p>
        ) : (
          <div className="space-y-3">
            {alerts.map((a) => (
              <div
                key={a.id}
                className="p-4 rounded-lg bg-slate-900/90 border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div>
                  <div className="flex items-center gap-2 mb-1">
                    <span className="text-xs uppercase font-bold px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/30">
                      {a.severity}
                    </span>
                    <span className="text-sm font-semibold text-white">{a.target}</span>
                  </div>
                  <p className="text-xs text-slate-300">{a.message}</p>
                </div>

                {a.is_resolved ? (
                  <span className="text-xs text-emerald-400 flex items-center gap-1 shrink-0">
                    <CheckCircle className="w-4 h-4" />
                    <span>Resolved</span>
                  </span>
                ) : (
                  canModify && (
                    <button
                      onClick={() => handleResolveAlert(a.id)}
                      className="px-3 py-1.5 rounded-lg bg-emerald-600/20 hover:bg-emerald-600/30 text-emerald-300 border border-emerald-600/40 text-xs font-medium shrink-0"
                    >
                      Mark Resolved
                    </button>
                  )
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}