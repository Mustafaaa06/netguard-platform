import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { Shield, Lock, AlertCircle } from "lucide-react";

export default function LoginPage() {
  const { login, register } = useAuth();
  const navigate = useNavigate();

  const [isRegister, setIsRegister] = useState(false);
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const validateForm = () => {
    if (isRegister && fullName.trim().length < 3) {
      return "Full name must be at least 3 characters.";
    }
    if (!email.includes("@") || !email.includes(".")) {
      return "Please enter a valid email address.";
    }
    if (password.length < 6) {
      return "Password must be at least 6 characters long.";
    }
    return "";
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    const validationError = validateForm();
    if (validationError) {
      setError(validationError);
      return;
    }

    setLoading(true);
    setError("");
    try {
      if (isRegister) {
        await register(fullName.trim(), email.trim(), password);
      } else {
        await login(email.trim(), password);
      }
      navigate("/dashboard");
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const quickFill = (demoEmail, demoPass) => {
    setIsRegister(false);
    setEmail(demoEmail);
    setPassword(demoPass);
    setError("");
  };

  return (
    <div className="min-h-screen bg-[#090d16] flex items-center justify-center p-4">
      <div className="w-full max-w-md bg-[#111827] border border-slate-800 rounded-2xl p-6 md:p-8 shadow-xl">
        <div className="flex flex-col items-center text-center mb-6">
          <div className="p-3 rounded-xl bg-sky-500/10 border border-sky-500/30 mb-3">
            <Shield className="w-8 h-8 text-sky-400" />
          </div>
          <h1 className="text-2xl font-bold text-white">NetGuard Security</h1>
          <p className="text-sm text-slate-400 mt-1">
            Network Reconnaissance & Header Auditing Platform
          </p>
        </div>

        <div className="grid grid-cols-2 gap-2 p-1 bg-slate-900 rounded-lg mb-6">
          <button
            type="button"
            onClick={() => {
              setIsRegister(false);
              setError("");
            }}
            className={`py-2 text-sm font-medium rounded-md transition ${
              !isRegister ? "bg-sky-600 text-white" : "text-slate-400 hover:text-white"
            }`}
          >
            Sign In
          </button>
          <button
            type="button"
            onClick={() => {
              setIsRegister(true);
              setError("");
            }}
            className={`py-2 text-sm font-medium rounded-md transition ${
              isRegister ? "bg-sky-600 text-white" : "text-slate-400 hover:text-white"
            }`}
          >
            Create Account
          </button>
        </div>

        {error && (
          <div className="mb-4 p-3 rounded-lg bg-red-950/70 border border-red-800 text-red-200 text-sm flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          {isRegister && (
            <div>
              <label htmlFor="fullName" className="block text-xs font-medium text-slate-300 mb-1">
                Full Name
              </label>
              <input
                id="fullName"
                type="text"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Mustafa Mahmoud"
                className="w-full px-3.5 py-2.5 rounded-lg bg-slate-900 border border-slate-700 text-white text-sm focus:outline-none focus:border-sky-500"
              />
            </div>
          )}

          <div>
            <label htmlFor="email" className="block text-xs font-medium text-slate-300 mb-1">
              Email Address
            </label>
            <input
              id="email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="admin@netguard.io"
              className="w-full px-3.5 py-2.5 rounded-lg bg-slate-900 border border-slate-700 text-white text-sm focus:outline-none focus:border-sky-500"
            />
          </div>

          <div>
            <label htmlFor="password" className="block text-xs font-medium text-slate-300 mb-1">
              Password
            </label>
            <input
              id="password"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••"
              className="w-full px-3.5 py-2.5 rounded-lg bg-slate-900 border border-slate-700 text-white text-sm focus:outline-none focus:border-sky-500"
            />
          </div>

          <button
            type="submit"
            disabled={loading}
            className="w-full py-2.5 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:bg-slate-700 text-white font-semibold text-sm flex items-center justify-center gap-2 transition"
          >
            <Lock className="w-4 h-4" />
            <span>{loading ? "Authenticating..." : isRegister ? "Register Account" : "Sign In"}</span>
          </button>
        </form>

        {/* Quick Demo Role Switcher for Testing & Defense */}
        <div className="mt-6 pt-5 border-t border-slate-800">
          <p className="text-xs text-slate-400 text-center mb-2.5">
            Quick Demo Credentials (3 RBAC Roles)
          </p>
          <div className="grid grid-cols-3 gap-2">
            <button
              type="button"
              onClick={() => quickFill("admin@netguard.io", "Admin@123")}
              className="px-2 py-1.5 rounded bg-purple-950/60 hover:bg-purple-900/70 border border-purple-800/60 text-purple-200 text-xs font-medium"
            >
              Super Admin
            </button>
            <button
              type="button"
              onClick={() => quickFill("analyst@netguard.io", "Analyst@123")}
              className="px-2 py-1.5 rounded bg-sky-950/60 hover:bg-sky-900/70 border border-sky-800/60 text-sky-200 text-xs font-medium"
            >
              Analyst
            </button>
            <button
              type="button"
              onClick={() => quickFill("user@netguard.io", "User@123")}
              className="px-2 py-1.5 rounded bg-emerald-950/60 hover:bg-emerald-900/70 border border-emerald-800/60 text-emerald-200 text-xs font-medium"
            >
              Viewer User
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}