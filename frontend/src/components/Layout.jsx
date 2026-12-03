import { useState, useEffect } from "react";
import { NavLink, useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import {
  Shield,
  Activity,
  Search,
  Clock,
  AlertTriangle,
  Users,
  LogOut,
  Menu,
  X,
  Wifi,
  WifiOff,
} from "lucide-react";

export default function Layout({ children }) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [wsConnected, setWsConnected] = useState(false);
  const [liveToast, setLiveToast] = useState(null);

  useEffect(() => {
    const wsUrl = import.meta.env.VITE_WS_URL || "ws://127.0.0.1:8000/ws/updates";
    let ws;
    try {
      ws = new WebSocket(wsUrl);
      ws.onopen = () => setWsConnected(true);
      ws.onclose = () => setWsConnected(false);
      ws.onerror = () => setWsConnected(false);
      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data);
          setLiveToast(
            `Live Update: Scan #${msg.scan_id} on ${msg.target} finished (Score: ${msg.security_score}/100)`
          );
          setTimeout(() => setLiveToast(null), 6000);
        } catch {
          // ignore malformed messages
        }
      };
    } catch {
      setWsConnected(false);
    }

    return () => {
      if (ws) ws.close();
    };
  }, []);

  const handleLogout = () => {
    logout();
    navigate("/login");
  };

  const navItems = [
    { to: "/dashboard", label: "Dashboard", icon: Activity },
    { to: "/scanner", label: "Live Scanner", icon: Search },
    { to: "/history", label: "Scan History", icon: Clock },
    { to: "/targets-alerts", label: "Targets & Alerts", icon: AlertTriangle },
  ];

  if (user?.role === "super_admin") {
    navItems.push({ to: "/admin/users", label: "User RBAC", icon: Users });
  }

  const roleBadgeColor = {
    super_admin: "bg-purple-500/20 text-purple-300 border-purple-500/40",
    analyst: "bg-sky-500/20 text-sky-300 border-sky-500/40",
    user: "bg-emerald-500/20 text-emerald-300 border-emerald-500/40",
  };

  return (
    <div className="min-h-screen bg-[#090d16] text-slate-200 flex flex-col md:flex-row">
      {/* Mobile Header */}
      <header className="md:hidden flex items-center justify-between px-4 py-3 bg-[#111827] border-b border-slate-800">
        <div className="flex items-center gap-2 font-bold text-sky-400">
          <Shield className="w-6 h-6" />
          <span>NetGuard</span>
        </div>
        <button
          onClick={() => setMobileOpen(!mobileOpen)}
          aria-label="Toggle Menu"
          className="p-2 rounded-lg bg-slate-800 text-slate-200"
        >
          {mobileOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
        </button>
      </header>

      {/* Sidebar */}
      <aside
        className={`${
          mobileOpen ? "block" : "hidden"
        } md:flex md:flex-col md:w-64 bg-[#111827] border-r border-slate-800 p-4 justify-between shrink-0`}
      >
        <div>
          <div className="hidden md:flex items-center gap-2.5 px-2 py-3 mb-6 border-b border-slate-800">
            <Shield className="w-7 h-7 text-sky-400" />
            <div>
              <h1 className="font-bold text-lg text-white leading-tight">NetGuard</h1>
              <p className="text-xs text-slate-400">Cloud Security Platform</p>
            </div>
          </div>

          <nav className="space-y-1.5" aria-label="Main Navigation">
            {navItems.map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  onClick={() => setMobileOpen(false)}
                  className={({ isActive }) =>
                    `flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium transition ${
                      isActive
                        ? "bg-sky-600 text-white"
                        : "text-slate-300 hover:bg-slate-800/80 hover:text-white"
                    }`
                  }
                >
                  <Icon className="w-4 h-4" />
                  <span>{item.label}</span>
                </NavLink>
              );
            })}
          </nav>
        </div>

        <div className="mt-8 pt-4 border-t border-slate-800 space-y-3">
          <div className="flex items-center gap-2 text-xs px-2">
            {wsConnected ? (
              <>
                <Wifi className="w-3.5 h-3.5 text-emerald-400" />
                <span className="text-emerald-400">Live WebSocket Active</span>
              </>
            ) : (
              <>
                <WifiOff className="w-3.5 h-3.5 text-slate-500" />
                <span className="text-slate-500">WebSocket Reconnecting</span>
              </>
            )}
          </div>

          <div className="bg-slate-900/90 p-3 rounded-lg border border-slate-800">
            <p className="text-sm font-semibold text-white truncate">{user?.full_name}</p>
            <p className="text-xs text-slate-400 truncate mb-2">{user?.email}</p>
            <span
              className={`inline-block text-[11px] uppercase tracking-wider px-2 py-0.5 rounded border font-semibold ${
                roleBadgeColor[user?.role] || roleBadgeColor.user
              }`}
            >
              {user?.role?.replace("_", " ")}
            </span>
          </div>

          <button
            onClick={handleLogout}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg bg-red-950/60 hover:bg-red-900/70 text-red-300 text-sm font-medium border border-red-900/60 transition"
          >
            <LogOut className="w-4 h-4" />
            <span>Sign Out</span>
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 p-4 md:p-8 overflow-y-auto">
        {liveToast && (
          <div className="mb-5 px-4 py-3 rounded-lg bg-sky-950/90 border border-sky-500/50 text-sky-200 text-sm flex items-center justify-between">
            <span>{liveToast}</span>
            <button onClick={() => setLiveToast(null)} className="text-sky-400 hover:text-white">
              <X className="w-4 h-4" />
            </button>
          </div>
        )}
        <div className="max-w-6xl mx-auto">{children}</div>
      </main>
    </div>
  );
}