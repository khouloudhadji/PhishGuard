
import axios from "axios";

const api = axios.create({
  baseURL: "http://127.0.0.1:5000",
  timeout: 15000,
});

// URL analysis
export const analyzeURL = async (url) => {
  const response = await api.post("/api/analyze/url", { url });
  return response.data;
};
// Threat Intelligence analysis
export const analyzeThreatIntel = async (url) => {
  const response = await api.post(
    "/api/analyze/threat-intel",
    { url },
    { timeout: 45000 }
  );

  return response.data;
};
// Email analysis
export const analyzeEmail = async (file) => {
  const formData = new FormData();
  formData.append("file", file);

  const response = await api.post(
    "/api/analyze/email",
    formData
  );

  return response.data;
};

// Download email security report (PDF or JSON)
export const downloadEmailReport = async (file, format) => {
  if (!["pdf", "json"].includes(format)) {
    throw new Error("Unsupported report format.");
  }

  const formData = new FormData();
  formData.append("file", file);

  try {
    const response = await api.post(
      `/api/reports/email/${format}`,
      formData,
      {
        responseType: "blob",
        timeout: 60000,
      }
    );

    const blob = new Blob([response.data], {
      type: format === "pdf"
        ? "application/pdf"
        : "application/json",
    });

    const filename = file.name.replace(/\.eml$/i, "");

    const url = window.URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = `PhishGuard_${filename}_report.${format}`;

    document.body.appendChild(link);
    link.click();
    link.remove();

    window.URL.revokeObjectURL(url);

    return true;

  } catch (error) {
    if (error.response?.data instanceof Blob) {
      try {
        const errorText = await error.response.data.text();
        const errorData = JSON.parse(errorText);

        throw new Error(
          errorData.message || "Report generation failed."
        );
      } catch (parseError) {
        if (parseError instanceof SyntaxError) {
          throw new Error("Unable to generate the report.");
        }
        throw parseError;
      }
    }

    throw new Error(
      error.message || "Unable to download the report."
    );
  }
};

// History
export const getHistory = async () => {
  const response = await api.get("/api/history");
  return response.data;
};

export const deleteHistoryItem = async (id) => {
  const response = await api.delete(`/api/history/${id}`);
  return response.data;
};

export default api;
