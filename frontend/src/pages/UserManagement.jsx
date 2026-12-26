import { useEffect, useState } from "react";
import client from "../api/client";

export default function UserManagement() {
  const [users, setUsers] = useState([]);
  const [error, setError] = useState("");
  const load = () => client.get("/api/admin/users").then(({ data }) => setUsers(data)).catch(() => setError("Administrator access is required."));
  useEffect(() => { load(); }, []);
  async function create(event) {
    event.preventDefault(); setError("");
    const form = new FormData(event.currentTarget);
    try { await client.post("/api/admin/users", { username: form.get("username"), password: form.get("password"), role: form.get("role") }); event.currentTarget.reset(); load(); }
    catch (reason) { setError(reason.response?.data?.detail || "Unable to create user."); }
  }
  return <><div className="page-intro"><div><div className="eyebrow">ADMINISTRATION</div><h1>User management</h1><p>Create analyst and administrator accounts.</p></div></div>{error && <div className="error-box">{error}</div>}<div className="detail-grid"><section className="panel"><h2>New user</h2><form className="stack-form" onSubmit={create}><label>Username<input name="username" minLength="3" required /></label><label>Password<input name="password" type="password" minLength="12" required /></label><label>Role<select name="role"><option value="analyst">Analyst</option><option value="admin">Admin</option></select></label><button className="primary-button">Create user</button></form></section><section className="panel"><h2>Accounts</h2>{users.map((user) => <div key={user.id} className="block-row"><b>{user.username}</b><span className="severity low">{user.role}</span></div>)}</section></div></>;
}
