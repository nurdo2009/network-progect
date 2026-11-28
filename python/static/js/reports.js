(() => {
  const form = document.getElementById("report-form");
  if (!form) return;
  const modeBadge = document.getElementById("report-mode");
  const updateMode = async () => {
    try {
      const status = await window.apiRequest("/api/status");
      modeBadge.textContent = `${status.mode} ACTIVE`;
      form.elements.mode.value = status.mode;
    } catch (error) { window.showToast(error.message); }
  };
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const params = new URLSearchParams(new FormData(form));
    const summary = document.getElementById("report-summary");
    summary.textContent = "Preparing export…";
    try {
      const response = await fetch(`/api/reports?${params}`);
      if (!response.ok) {
        const result = await response.json();
        throw new Error(result.error || "Export failed.");
      }
      const blob = await response.blob();
      const disposition = response.headers.get("Content-Disposition") || "";
      const match = disposition.match(/filename=([^;]+)/);
      const filename = match ? match[1] : `network-traffic.${form.elements.format.value}`;
      const link = document.createElement("a");
      link.href = URL.createObjectURL(blob);
      link.download = filename;
      document.body.append(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(link.href);
      summary.textContent = `Downloaded ${filename}. The export is limited to ${params.get("mode")} data.`;
      window.showToast("Report downloaded.");
    } catch (error) {
      summary.textContent = error.message;
      window.showToast(error.message);
    }
  });
  document.addEventListener("DOMContentLoaded", updateMode);
})();
