(function () {
  "use strict";
  const { api, el, toast, setStatus, formatTime, clearChildren } = window.NG;
  const form = document.getElementById("settings-form");
  const statusNode = document.getElementById("settings-status");
  let limits = null;

  function fill(settings) {
    document.getElementById("s-timeout").value = settings.scan_timeout;
    document.getElementById("s-ports").value = settings.max_ports_per_scan;
    document.getElementById("s-workers").value = settings.max_workers;
    document.getElementById("s-history").value = settings.history_max_scans;
    document.getElementById("s-banners").checked = !!settings.grab_banners;
    document.getElementById("s-title").value = settings.report_title;
  }

  function applyLimits() {
    const t = document.getElementById("s-timeout");
    t.min = limits.timeout_min; t.max = limits.timeout_max;
    document.getElementById("h-timeout").textContent = `Allowed ${limits.timeout_min}–${limits.timeout_max} seconds.`;
    document.getElementById("s-ports").max = limits.max_ports_per_scan;
    document.getElementById("h-ports").textContent = `Hard maximum ${limits.max_ports_per_scan}.`;
    document.getElementById("s-workers").max = limits.max_workers;
    document.getElementById("h-workers").textContent = `Hard maximum ${limits.max_workers}; the server caps simultaneous connections.`;
    document.getElementById("s-history").min = limits.history_min;
    document.getElementById("s-history").max = limits.history_max;
  }

  async function loadSettings() {
    try {
      const data = await api("/api/settings");
      limits = data.limits;
      applyLimits();
      fill(data.settings);
      setStatus(statusNode, "info", `Current limits: ${limits.max_concurrent_jobs} scan(s) at a time, ${limits.scan_rate_per_minute} scan requests per minute.`);
    } catch (err) {
      setStatus(statusNode, "error", `Could not load settings: ${err.message}`);
    }
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const payload = {
      scan_timeout: Number(document.getElementById("s-timeout").value),
      max_ports_per_scan: Number(document.getElementById("s-ports").value),
      max_workers: Number(document.getElementById("s-workers").value),
      history_max_scans: Number(document.getElementById("s-history").value),
      grab_banners: document.getElementById("s-banners").checked,
      report_title: document.getElementById("s-title").value,
    };
    try {
      const data = await api("/api/settings", { method: "PUT", body: payload });
      fill(data.settings);
      setStatus(statusNode, "success", "Settings saved. The server validated every value.");
      toast("Settings saved.", "success");
      loadAudit();
    } catch (err) {
      setStatus(statusNode, "error", err.message);
      toast(err.message, "error");
    }
  });

  async function loadAudit() {
    try {
      const data = await api("/api/audit?limit=50");
      const body = document.getElementById("audit-body");
      clearChildren(body);
      if (!data.events.length) {
        body.appendChild(el("tr", {}, [el("td", { colspan: "4", class: "muted", text: "No events recorded yet." })]));
        return;
      }
      data.events.forEach((e) => {
        const details = Object.entries(e.detail || {}).map(([k, v]) => `${k}=${v}`).join(", ");
        body.appendChild(el("tr", {}, [
          el("td", { class: "small", text: formatTime(e.occurred_at) }),
          el("td", { class: "mono small", text: e.event }),
          el("td", { class: "mono small", text: e.client_address || "–" }),
          el("td", { class: "small muted", text: details || "–" }),
        ]));
      });
    } catch (err) {
      toast(`Could not load audit log: ${err.message}`, "error");
    }
  }

  document.getElementById("audit-refresh").addEventListener("click", loadAudit);
  document.addEventListener("DOMContentLoaded", () => { loadSettings(); loadAudit(); });
})();
