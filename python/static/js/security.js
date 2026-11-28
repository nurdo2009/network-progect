(() => {
  const rows = document.getElementById("alert-rows");
  if (!rows) return;

  async function refresh() {
    try {
      const data = await window.apiRequest("/api/alerts");
      document.getElementById("alert-total").textContent = `${data.alerts.length} ALERTS`;
      rows.replaceChildren();
      if (!data.alerts.length) {
        rows.innerHTML = '<tr><td colspan="6" class="empty-state">No alerts recorded for this mode.</td></tr>';
        return;
      }
      data.alerts.forEach((alert) => {
        const row = document.createElement("tr");
        const level = String(alert.level || "").toLowerCase();
        row.innerHTML = `<td class="mono">${window.escapeHtml(new Date(alert.timestamp).toLocaleString())}</td><td><span class="severity ${window.escapeHtml(level)}">${window.escapeHtml(alert.level.toUpperCase())}</span></td><td class="mono">${window.escapeHtml(alert.rule)}</td><td class="mono">${window.escapeHtml(alert.source_ip)}</td><td>${window.escapeHtml(alert.message)}</td><td>${window.escapeHtml(alert.mode)}</td>`;
        rows.append(row);
      });
    } catch (error) { window.showToast(error.message); }
  }

  document.getElementById("refresh-alerts").addEventListener("click", refresh);
  document.addEventListener("DOMContentLoaded", () => { refresh(); setInterval(refresh, 3000); });
})();
