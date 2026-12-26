import axios from "axios";

const client = axios.create({ baseURL: "" });
client.interceptors.request.use((config) => {
  const isSiteRequest = config.url?.startsWith("/api/site/");
  const token = localStorage.getItem(isSiteRequest ? "site_access_token" : "admin_access_token");
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});
client.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401 && window.location.pathname.startsWith("/admin") && window.location.pathname !== "/admin/login") {
      localStorage.removeItem("admin_access_token");
      localStorage.removeItem("user");
      window.location.assign("/admin/login");
    }
    return Promise.reject(error);
  },
);

export default client;
