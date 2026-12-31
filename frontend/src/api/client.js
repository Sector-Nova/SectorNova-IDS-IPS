import axios from "axios";

const client = axios.create({ baseURL: "" });
client.interceptors.request.use((config) => {
  const isSiteRequest = config.url?.startsWith("/api/site/");
  const token = localStorage.getItem(isSiteRequest ? "site_access_token" : "admin_access_token");
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});
function isAccessBlockedResponse(error) {
  const response = error?.response;
  if (!response || response.status !== 403) return false;
  if (response.headers?.["x-access-blocked"] === "1") return true;
  const data = response.data;
  const text = typeof data === "string" ? data : data?.detail || "";
  return String(text).includes("Access blocked by SectorNova Security System");
}

client.interceptors.response.use(
  (response) => response,
  (error) => {
    if (isAccessBlockedResponse(error)) {
      const data = error.response?.data;
      const message = typeof data === "string" ? data : data?.detail;
      window.dispatchEvent(new CustomEvent("sectornova:access-blocked", {
        detail: { message },
      }));
      return Promise.reject(error);
    }
    if (error.response?.status === 401 && window.location.pathname.startsWith("/admin") && window.location.pathname !== "/admin/login") {
      localStorage.removeItem("admin_access_token");
      localStorage.removeItem("user");
      window.location.assign("/admin/login");
    }
    return Promise.reject(error);
  },
);

export default client;
