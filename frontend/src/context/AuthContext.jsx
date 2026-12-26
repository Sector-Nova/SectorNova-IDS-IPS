import { createContext, useContext, useEffect, useMemo, useState } from "react";
import client from "../api/client";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (!localStorage.getItem("admin_access_token")) {
      setLoading(false);
      return;
    }
    client.get("/api/admin/auth/me")
      .then(({ data }) => {
        localStorage.setItem("user", JSON.stringify(data));
        setUser(data);
      })
      .catch(() => {
        localStorage.removeItem("admin_access_token");
        localStorage.removeItem("user");
        setUser(null);
      })
      .finally(() => setLoading(false));
  }, []);

  async function login(username, password, totpCode) {
    const { data } = await client.post("/api/admin/auth/login", {
      username,
      password,
      totp_code: totpCode || undefined,
    });
    localStorage.setItem("admin_access_token", data.access_token);
    const me = await client.get("/api/admin/auth/me");
    localStorage.setItem("user", JSON.stringify(me.data));
    setUser(me.data);
  }

  async function logout() {
    try {
      await client.post("/api/admin/auth/logout");
    } catch (error) {
      console.warn("Server logout failed; clearing this browser session.", error.message);
    }
    localStorage.removeItem("admin_access_token");
    localStorage.removeItem("user");
    setUser(null);
  }

  async function changePassword(currentPassword, newPassword) {
    await client.post("/api/admin/auth/change-password", {
      current_password: currentPassword,
      new_password: newPassword,
    });
    const me = await client.get("/api/admin/auth/me");
    localStorage.setItem("user", JSON.stringify(me.data));
    setUser(me.data);
  }

  const value = useMemo(() => ({ user, loading, login, logout, changePassword }), [user, loading]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  return useContext(AuthContext);
}
