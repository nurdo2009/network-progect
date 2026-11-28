(() => {
  const toast = document.getElementById("toast");
  let toastTimer;
  window.showToast = (message) => {
    if (!toast) return;
    toast.textContent = message;
    toast.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.remove("show"), 3500);
  };
  window.escapeHtml = (value) => {
    const element = document.createElement("span");
    element.textContent = value == null ? "" : String(value);
    return element.innerHTML;
  };
  window.updateStatus = (status) => {
    const badge = document.getElementById("mode-badge");
    const capture = document.getElementById("capture-state");
    const error = document.getElementById("runtime-error");
    const indicator = document.getElementById("connection-indicator");
    if (badge && status.mode) {
      badge.textContent = `${status.mode} MODE`;
      badge.className = `mode-badge ${status.mode.toLowerCase()}`;
    }
    const modeSelect = document.getElementById("mode-select");
    if (modeSelect && status.mode) modeSelect.value = status.mode;
    if (capture) {
      capture.textContent = status.running ? "● CAPTURING" : "● STOPPED";
      capture.className = `state-pill ${status.running ? "running" : "stopped"}`;
    }
    const startButton = document.getElementById("start-capture");
    const stopButton = document.getElementById("stop-capture");
    if (startButton) startButton.disabled = Boolean(status.running);
    if (stopButton) stopButton.disabled = !status.running;
    if (error) {
      error.textContent = status.error || "";
      error.classList.toggle("hidden", !status.error);
    }
    if (indicator) {
      indicator.classList.remove("offline");
      indicator.lastElementChild.textContent = "LOCAL";
    }
  };
  window.apiRequest = async (url, options = {}) => {
    const response = await fetch(url, {
      ...options,
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || `Request failed (${response.status}).`);
    return data;
  };
  const refresh = async () => {
    try {
      const status = await window.apiRequest("/api/status");
      window.updateStatus(status);
    } catch (error) {
      const indicator = document.getElementById("connection-indicator");
      if (indicator) {
        indicator.classList.add("offline");
        indicator.lastElementChild.textContent = "OFFLINE";
      }
    }
  };
  window.addEventListener("DOMContentLoaded", () => {
    refresh();
    setInterval(refresh, 4000);
    if (window.io) {
      const socket = window.io();
      socket.on("traffic_update", (data) => {
        if (data.status) window.updateStatus(data.status);
        window.dispatchEvent(new CustomEvent("traffic-update", { detail: data }));
      });
      socket.on("connect", refresh);
      socket.on("disconnect", () => {
        const indicator = document.getElementById("connection-indicator");
        if (indicator) {
          indicator.classList.add("offline");
          indicator.lastElementChild.textContent = "OFFLINE";
        }
      });
    }
  });
})();
