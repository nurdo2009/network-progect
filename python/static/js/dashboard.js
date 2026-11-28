(() => {
  const colors = ["#38bdf8", "#a78bfa", "#34d399", "#fbbf24", "#fb7185", "#60a5fa", "#94a3b8"];
  const number = (value) => Number(value || 0).toLocaleString();
  const bytes = (value) => {
    const amount = Number(value || 0);
    if (amount < 1024) return `${number(amount)} B`;
    if (amount < 1024 * 1024) return `${(amount / 1024).toFixed(1)} KB`;
    return `${(amount / (1024 * 1024)).toFixed(1)} MB`;
  };
  let protocolChart;
  let trafficChart;
  const labels = [];
  const points = [];
  let previousTotal = null;
  let previousMode = null;

  function setupCharts() {
    if (!window.Chart) return;
    const trafficCanvas = document.getElementById("traffic-chart");
    const protocolCanvas = document.getElementById("protocol-chart");
    if (trafficCanvas) {
      trafficChart = new Chart(trafficCanvas, {
        type: "line",
        data: { labels, datasets: [{ label: "Packets", data: points, borderColor: "#38bdf8", backgroundColor: "#38bdf81a", fill: true, tension: 0.35, pointRadius: 2 }] },
        options: { maintainAspectRatio: false, animation: false, plugins: { legend: { display: false } }, scales: { x: { grid: { color: "#202e44" }, ticks: { color: "#8290a6", maxTicksLimit: 7 } }, y: { beginAtZero: true, grid: { color: "#202e44" }, ticks: { color: "#8290a6", precision: 0 } } } },
      });
    }
    if (protocolCanvas) {
      protocolChart = new Chart(protocolCanvas, {
        type: "doughnut",
        data: { labels: [], datasets: [{ data: [], backgroundColor: colors, borderColor: "#111a2b", borderWidth: 3 }] },
        options: { maintainAspectRatio: false, cutout: "72%", plugins: { legend: { display: false } } },
      });
    }
  }

  function render(data) {
    const counters = data.counters || {};
    for (const [field, key] of [["total", "total"], ["tcp", "tcp"], ["udp", "udp"], ["icmp", "icmp"], ["dns", "dns"]]) {
      const element = document.getElementById(`stat-${field}`);
      if (element) element.textContent = number(counters[key]);
    }
    const byteElement = document.getElementById("stat-bytes");
    if (byteElement) byteElement.textContent = bytes(counters.bytes);

    const protocols = data.protocols || [];
    if (protocolChart) {
      protocolChart.data.labels = protocols.map((item) => item.protocol);
      protocolChart.data.datasets[0].data = protocols.map((item) => item.count);
      protocolChart.update("none");
    }
    const legend = document.getElementById("protocol-legend");
    if (legend) {
      legend.replaceChildren();
      protocols.forEach((item, index) => {
        const entry = document.createElement("span");
        entry.className = "legend-item";
        const swatch = document.createElement("i");
        swatch.className = "legend-swatch";
        swatch.style.background = colors[index % colors.length];
        const label = document.createElement("span");
        label.textContent = `${item.protocol} ${number(item.count)}`;
        entry.append(swatch, label);
        legend.append(entry);
      });
    }
    const ips = data.top_ips || [];
    const tbody = document.getElementById("top-ip-rows");
    if (tbody) {
      tbody.replaceChildren();
      if (!ips.length) {
        tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No packet activity yet.</td></tr>';
      } else {
        const max = Math.max(...ips.map((item) => Number(item.count)));
        ips.forEach((item) => {
          const row = document.createElement("tr");
          const classification = item.type || "IP";
          row.innerHTML = `<td class="mono">${window.escapeHtml(item.ip)}</td><td><span class="ip-type ${classification === "external" ? "external" : ""}">${classification.toUpperCase()}</span></td><td class="mono">${number(item.count)}</td><td class="mono">${number(item.connections)}</td><td><div class="activity-track"><span style="width:${Math.max(3, item.count / max * 100)}%"></span></div></td>`;
          tbody.append(row);
        });
      }
    }
  }

  async function refresh() {
    try {
      const data = await window.apiRequest("/api/dashboard");
      render(data);
      const now = new Date();
      labels.push(now.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }));
      const currentTotal = Number((data.counters || {}).total || 0);
      if (previousMode !== data.mode) previousTotal = null;
      points.push(previousTotal === null ? 0 : Math.max(0, currentTotal - previousTotal));
      previousTotal = currentTotal;
      previousMode = data.mode;
      if (labels.length > 30) { labels.shift(); points.shift(); }
      if (trafficChart) trafficChart.update("none");
    } catch (error) {
      window.showToast(error.message);
    }
  }

  async function renderAlerts(alerts) {
    const container = document.getElementById("recent-alerts");
    if (!container) return;
    container.replaceChildren();
    if (!alerts.length) {
      container.innerHTML = '<div class="empty-state">No alerts recorded.</div>';
      return;
    }
    alerts.slice(0, 5).forEach((alert) => {
      const item = document.createElement("div");
      item.className = "recent-alert";
      const level = String(alert.level || "").toLowerCase();
      item.innerHTML = `<i class="alert-dot ${window.escapeHtml(level)}"></i><div><strong>${window.escapeHtml(String(alert.rule).replaceAll("_", " "))}</strong><small>${window.escapeHtml(alert.source_ip)} · ${window.escapeHtml(alert.message)}</small></div><time>${window.escapeHtml(new Date(alert.timestamp).toLocaleTimeString())}</time>`;
      container.append(item);
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    setupCharts();
    refresh();
    const socketScript = window.io;
    if (socketScript) {
      window.addEventListener("traffic-update", (event) => {
        if (event.detail.dashboard) render(event.detail.dashboard);
        if (event.detail.alerts) renderAlerts(event.detail.alerts);
      });
    }
    setInterval(refresh, 2000);
  });
})();
