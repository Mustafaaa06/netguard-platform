import { createContext, useContext, useState } from "react";
import { apiRequest } from "../api";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(() => {
    const saved = localStorage.getItem("netguard_user");
    return saved ? JSON.parse(saved) : null;
  });

  const [token, setToken] = useState(() =>
    localStorage.getItem("netguard_token")
  );

  const login = async (email, password) => {
    const data = await apiRequest("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
    localStorage.setItem("netguard_token", data.access_token);
    localStorage.setItem("netguard_user", JSON.stringify(data.user));
    setToken(data.access_token);
    setUser(data.user);
    return data.user;
  };

  const register = async (full_name, email, password) => {
    const data = await apiRequest("/api/v1/auth/register", {
      method: "POST",
      body: JSON.stringify({ full_name, email, password }),
    });
    localStorage.setItem("netguard_token", data.access_token);
    localStorage.setItem("netguard_user", JSON.stringify(data.user));
    setToken(data.access_token);
    setUser(data.user);
    return data.user;
  };

  const logout = () => {
    localStorage.removeItem("netguard_token");
    localStorage.removeItem("netguard_user");
    setToken(null);
    setUser(null);
  };

  return (
    <AuthContext.Provider value={{ user, token, login, register, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  return useContext(AuthContext);
}