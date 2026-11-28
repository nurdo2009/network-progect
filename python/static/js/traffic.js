(() => {
  const form = document.getElementById("packet-filters");
  if (!form) return;
  let page = 1;
  let total = 0;
  let pageSize = 50;

  async function loadInterfaces() {
    const select = document.getElementById("interface-select");
    try {
      const result = await window.apiRequest("/api/interfaces");
      select.replaceChildren(new Option("Select interface", ""));
      result.interfaces.forEach((name) => select.add(new Option(name, name)));
    } catch (error) {
      select.replaceChildren(new Option("Unavailable — DEMO mode still works", ""));
      window.showToast(error.message);
    }
  }

  function renderPackets(items) {
    const rows = document.getElementById("packet-rows");
    rows.replaceChildren();
    if (!items.length) {
      rows.innerHTML = '<tr><td colspan="7" class="empty-state">No packets match these filters.</td></tr>';
      return;
    }
    items.forEach((packet) => {
      const row = document.createElement("tr");
      const time = new Date(packet.timestamp).toLocaleTimeString();
      const source = `${packet.src_ip}${packet.src_port ? `:${packet.src_port}` : ""}`;
      const destination = `${packet.dst_ip}${packet.dst_port ? `:${packet.dst_port}` : ""}`;
      row.innerHTML = `<td class="mono">${window.escapeHtml(time)}</td><td class="mono">${window.escapeHtml(source)}</td><td class="mono">${window.escapeHtml(destination)}</td><td><span class="ip-type">${window.escapeHtml(packet.protocol)}</span></td><td class="mono">${window.escapeHtml(packet.size)} B</td><td>${window.escapeHtml(packet.direction)}</td><td>${window.escapeHtml(packet.mode)}</td>`;
      rows.append(row);
    });
  }

  async function loadPackets() {
    const params = new URLSearchParams(new FormData(form));
    params.set("page", String(page));
    try {
      const result = await window.apiRequest(`/api/packets?${params}`);
      total = result.total;
      pageSize = result.page_size;
      renderPackets(result.items);
      document.getElementById("packet-count").textContent = `${total.toLocaleString()} records`;
      document.getElementById("page-label").textContent = `Page ${page} of ${Math.max(1, Math.ceil(total / pageSize))}`;
      document.getElementById("prev-page").disabled = page <= 1;
      document.getElementById("next-page").disabled = page * pageSize >= total;
    } catch (error) {
      window.showToast(error.message);
    }
  }

  form.addEventListener("submit", (event) => { event.preventDefault(); page = 1; loadPackets(); });
  document.getElementById("clear-filters").addEventListener("click", () => { form.reset(); page = 1; loadPackets(); });
  document.getElementById("prev-page").addEventListener("click", () => { if (page > 1) { page -= 1; loadPackets(); } });
  document.getElementById("next-page").addEventListener("click", () => { if (page * pageSize < total) { page += 1; loadPackets(); } });
  document.getElementById("refresh-interfaces").addEventListener("click", loadInterfaces);

  document.getElementById("mode-select").addEventListener("change", async (event) => {
    try {
      const status = await window.apiRequest("/api/mode", {
        method: "POST",
        body: JSON.stringify({ mode: event.target.value }),
      });
      window.updateStatus(status);
      loadPackets();
    } catch (error) {
      window.showToast(error.message);
      event.target.value = event.target.value === "DEMO" ? "LIVE" : "DEMO";
    }
  });

  document.getElementById("start-capture").addEventListener("click", async () => {
    const mode = document.getElementById("mode-select").value;
    const authorized = document.getElementById("live-authorized").checked;
    if (mode === "LIVE" && !authorized) {
      window.showToast("Confirm that you are authorized to monitor this network.");
      return;
    }
    if (mode === "LIVE" && !window.confirm("LIVE capture will inspect metadata on your selected interface. Continue only if you own this network or have explicit permission. No payloads are stored or decrypted.")) return;
    try {
      const status = await window.apiRequest("/api/capture/start", {
        method: "POST",
        body: JSON.stringify({
          mode,
          interface: document.getElementById("interface-select").value,
          authorized,
        }),
      });
      window.updateStatus(status);
      window.showToast(`${mode} capture started.`);
      loadPackets();
    } catch (error) { window.showToast(error.message); }
  });

  document.getElementById("stop-capture").addEventListener("click", async () => {
    try {
      const status = await window.apiRequest("/api/capture/stop", { method: "POST", body: "{}" });
      window.updateStatus(status);
      window.showToast("Capture stopped.");
      loadPackets();
    } catch (error) { window.showToast(error.message); }
  });

  document.addEventListener("DOMContentLoaded", () => {
    loadInterfaces();
    loadPackets();
    setInterval(loadPackets, 2500);
  });
})();
