import { useState } from "react";
import { NavLink, useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import {
  Activity,
  Search,
  History,
  AlertTriangle,
  Users,
  LogOut,
  Menu,
  X,
} from "lucide-react";

function SidebarShieldLogo() {
  return (
    <svg
      viewBox="0 0 100 110"
      className="w-9 h-10 shrink-0 drop-shadow-[0_0_10px_rgba(239,35,60,0.45)]"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
    >
      <path
        d="M50 6 L88 22 V52 C88 78 71 96 50 104 C29 96 12 78 12 52 V22 Z"
        fill="#140609"
        stroke="#ef233c"
        strokeWidth="3.5"
      />
      <path
        d="M17 54 H34 L40 40 L46 69 L52 32 L58 62 L63 54 H83"
        stroke="#ff2a44"
        strokeWidth="3.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export default function Layout({ children }) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [mobileOpen, setMobileOpen] = useState(false);

  const handleLogout = () => {
    logout();
    navigate("/login");
  };

  const navItems = [
    { to: "/dashboard", label: "Dashboard", icon: Activity },
    { to: "/scanner", label: "Live Scanner", icon: Search },
    { to: "/history", label: "Scan History", icon: History },
    { to: "/targets-alerts", label: "Targets & Alerts", icon: AlertTriangle },
  ];

  if (user?.role === "super_admin") {
    navItems.push({ to: "/admin/users", label: "User RBAC", icon: Users });
  }

  const SidebarContent = () => (
    <div className="flex flex-col h-full bg-[#0a0d12] border-r border-slate-800/80 select-none">
      {/* Brand Header */}
      <div className="px-5 py-5 border-b border-slate-800/70 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <SidebarShieldLogo />
          <div>
            <div className="text-lg font-mono font-extrabold tracking-[0.16em] leading-none">
              <span className="text-[#ef233c]">NET</span>
              <span className="text-white">GUARD</span>
            </div>
            <p className="text-[10px] font-mono tracking-[0.12em] text-slate-500 uppercase mt-1">
              Cloud Security SOC
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setMobileOpen(false)}
          className="lg:hidden text-slate-400 hover:text-white p-1"
          aria-label="Close sidebar"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      {/* Navigation Links */}
      <nav className="flex-1 px-3 py-5 space-y-1.5 overflow-y-auto">
        {navItems.map(({ to, label, icon: Icon }) => (
          <NavLink
            key={to}
            to={to}
            onClick={() => setMobileOpen(false)}
            className={({ isActive }) =>
              `flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-mono tracking-wide transition ${
                isActive
                  ? "bg-[#230b10] text-[#ef233c] border border-[#ef233c]/60 font-semibold shadow-[0_0_16px_rgba(239,35,60,0.14)]"
                  : "text-slate-400 hover:text-slate-100 hover:bg-slate-900/70 border border-transparent"
              }`
            }
          >
            <Icon className="w-4 h-4 shrink-0" />
            <span>{label}</span>
          </NavLink>
        ))}
      </nav>

      {/* Bottom Status & User Profile */}
      <div className="p-4 border-t border-slate-800/70 space-y-3">
        <div className="flex items-center gap-2 px-1 text-[11px] font-mono text-emerald-400">
          <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
          <span>LIVE TELEMETRY ACTIVE</span>
        </div>

        <div className="relative bg-[#0d1117] border border-slate-800/90 rounded-lg p-3">
          <span className="pointer-events-none absolute -top-[1px] -left-[1px] w-2.5 h-2.5 border-t border-l border-[#ef233c]" />
          <span className="pointer-events-none absolute -bottom-[1px] -right-[1px] w-2.5 h-2.5 border-b border-r border-[#ef233c]" />

          <div className="text-sm font-semibold text-white truncate">
            {user?.full_name || "Security Operator"}
          </div>
          <div className="text-xs font-mono text-slate-400 truncate mt-0.5">
            {user?.email || "operator@netguard.io"}
          </div>
          <span className="inline-block mt-2 px-2 py-0.5 rounded bg-[#230b10] border border-[#ef233c]/50 text-[#ef233c] text-[10px] font-mono font-bold tracking-wider uppercase">
            {(user?.role || "viewer").replace("_", " ")}
          </span>
        </div>

        <button
          type="button"
          onClick={handleLogout}
          className="w-full py-2.5 px-3 rounded-lg bg-[#1a080c] hover:bg-[#2b0d14] border border-[#ef233c]/60 text-[#ef233c] text-xs font-mono tracking-[0.16em] uppercase font-semibold flex items-center justify-center gap-2 transition cursor-pointer"
        >
          <LogOut className="w-3.5 h-3.5" />
          <span>Sign Out</span>
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#07090d] text-slate-200 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-64 shrink-0 fixed inset-y-0 left-0 z-30">
        <SidebarContent />
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/75 backdrop-blur-xs"
            onClick={() => setMobileOpen(false)}
          />
          <div className="relative w-64 max-w-[80vw] h-full z-10">
            <SidebarContent />
          </div>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 lg:pl-64 flex flex-col min-w-0">
        {/* Mobile Top Header */}
        <header className="lg:hidden sticky top-0 z-20 bg-[#0a0d12]/95 backdrop-blur border-b border-slate-800/80 px-4 py-3 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <SidebarShieldLogo />
            <span className="font-mono font-extrabold tracking-[0.16em] text-base">
              <span className="text-[#ef233c]">NET</span>
              <span className="text-white">GUARD</span>
            </span>
          </div>
          <button
            type="button"
            onClick={() => setMobileOpen(true)}
            className="p-2 rounded-lg bg-[#140609] border border-[#ef233c]/50 text-[#ef233c]"
            aria-label="Open menu"
          >
            <Menu className="w-5 h-5" />
          </button>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-7xl w-full mx-auto">
          {children}
        </main>
      </div>
    </div>
  );
}