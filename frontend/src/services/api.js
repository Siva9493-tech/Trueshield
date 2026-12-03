import axios from "axios";

// Default "/api" works in dev (Vite proxy) and in production (backend serves the built site).
// Set VITE_API_URL only if the backend lives on a different address.
const api = axios.create({ baseURL: import.meta.env.VITE_API_URL || "/api", timeout: 120000 });

export const scanText = (text, type) => api.post("/scan/text", { text, type }).then((r) => r.data);
export const scanUrl = (url) => api.post("/scan/url", { url }).then((r) => r.data);
export const scanFile = (file) => {
  const data = new FormData();
  data.append("file", file);
  return api.post("/scan/file", data).then((r) => r.data); // axios sets the multipart boundary itself
};
