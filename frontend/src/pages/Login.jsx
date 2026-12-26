import { useEffect, useState } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import BrandLogo from "../components/BrandLogo";
import client from "../api/client";

export default function Login() {
  const { user, login } = useAuth();
  const navigate = useNavigate();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [totpEnabled, setTotpEnabled] = useState(false);
  useEffect(() => {
    client.get("/api/admin/auth/config")
      .then(({ data }) => setTotpEnabled(Boolean(data.totp_enabled)))
      .catch(() => setError("Could not load sign-in security settings. Confirm your source IP is allowed and the server is available."));
  }, []);
  if (user) return <Navigate to="/admin" replace />;

  async function submit(event) {
    event.preventDefault();
    setError("");
    setBusy(true);
    try {
      const form = new FormData(event.currentTarget);
      await login(form.get("username"), form.get("password"), form.get("totp_code"));
      navigate("/admin");
    } catch (reason) {
      setError(reason.response?.data?.detail || "Unable to sign in. Check that the API is running.");
    } finally { setBusy(false); }
  }

  return <main className="login-page"><form className="login-card" onSubmit={submit}><BrandLogo tagline /><div className="eyebrow">SECURE CONSOLE</div><h1>Welcome back</h1><p className="muted">Sign in to SectorNova Security System.</p>
    {error && <div className="error-box">{error}</div>}<label>Username<input name="username" required autoComplete="username" /></label><label>Password<input name="password" type="password" required autoComplete="current-password" /></label>{totpEnabled && <label>Authenticator code<input name="totp_code" inputMode="numeric" pattern="[0-9]{6}" maxLength="6" required autoComplete="one-time-code" /></label>}<button className="primary-button" disabled={busy}>{busy ? "Signing in..." : "Sign in"}</button><p className="fine-print">Create the first account using <code>python scripts/seed_admin.py</code>.</p>
  </form></main>;
}
