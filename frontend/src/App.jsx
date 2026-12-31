import { lazy, Suspense, useEffect } from "react";
import { BrowserRouter, Navigate, Route, Routes, useLocation } from "react-router-dom";
import Academy from "./pages/Academy";
import AccessBlockedGuard from "./components/AccessBlockedGuard";
import { BRAND_NAME, ACADEMY_NAME } from "./config/brand";

const AdminPortal = lazy(() => import("./AdminPortal"));

function AdminEntry() {
  const location = useLocation();
  if (
    location.pathname !== "/admin/login"
    && !localStorage.getItem("admin_access_token")
    && localStorage.getItem("site_access_token")
  ) {
    return <Navigate to="/" replace />;
  }
  return <Suspense fallback={<div className="session-loading">Loading secure console…</div>}><AdminPortal /></Suspense>;
}

function PageTitle() {
  const location = useLocation();
  useEffect(() => {
    document.title = location.pathname.startsWith("/admin")
      ? BRAND_NAME
      : ACADEMY_NAME;
  }, [location.pathname]);
  return null;
}

export default function App() {
  return <AccessBlockedGuard>
    <BrowserRouter>
      <PageTitle />
      <Routes>
        <Route path="/admin/*" element={<AdminEntry />} />
        <Route path="*" element={<Academy />} />
      </Routes>
    </BrowserRouter>
  </AccessBlockedGuard>;
}
