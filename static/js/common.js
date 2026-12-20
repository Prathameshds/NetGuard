/* Shared helpers. All dynamic content is inserted with textContent or DOM
   construction, so server data is always treated as plain text. */
(function () {
  "use strict";

  function csrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") : "";
  }

  async function api(path, options) {
    const opts = Object.assign({ method: "GET", headers: {} }, options || {});
    if (opts.body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
    if (opts.method !== "GET") {
      opts.headers["X-CSRF-Token"] = csrfToken();
    }
    let response;
    try {
      response = await fetch(path, opts);
    } catch (networkError) {
      throw new Error("Cannot reach the NetGuard server. Check that it is still running.");
    }
    let data = null;
    try { data = await response.json(); } catch (parseError) { data = null; }
    if (!response.ok) {
      const message = (data && data.error) || `Request failed (HTTP ${response.status}).`;
      const err = new Error(message);
      err.status = response.status;
      throw err;
    }
    return data;
  }

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    Object.entries(attrs || {}).forEach(([key, value]) => {
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = value;
      else if (key === "style" && value && typeof value === "object") Object.assign(node.style, value);
      else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2), value);
      else if (value !== null && value !== undefined) node.setAttribute(key, String(value));
    });
    (children || []).forEach((child) => {
      if (child === null || child === undefined) return;
      node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
    });
    return node;
  }

  function toast(message, kind) {
    const root = document.getElementById("toast-root");
    if (!root) return;
    const item = el("div", { class: `toast toast-${kind || "info"}`, text: message });
    root.appendChild(item);
    setTimeout(() => item.classList.add("toast-hide"), 4200);
    setTimeout(() => item.remove(), 4800);
  }

  function confirmAction(title, message, okLabel) {
    const dialog = document.getElementById("confirm-dialog");
    if (!dialog || typeof dialog.showModal !== "function") {
      return Promise.resolve(window.confirm(message));
    }
    document.getElementById("confirm-title").textContent = title;
    document.getElementById("confirm-message").textContent = message;
    document.getElementById("confirm-ok").textContent = okLabel || "Confirm";
    return new Promise((resolve) => {
      dialog.addEventListener("close", function handler() {
        dialog.removeEventListener("close", handler);
        resolve(dialog.returnValue === "ok");
      });
      dialog.showModal();
    });
  }

  function setStatus(node, kind, message) {
    if (!node) return;
    node.hidden = false;
    node.className = `status status-${kind}`;
    node.textContent = message;
  }

  function badge(text, variant) {
    return el("span", { class: `badge badge-${variant || "info"}`, text });
  }

  const STATE_BADGES = {
    open: ["OPEN", "ok"],
    closed: ["CLOSED (REFUSED)", "muted"],
    filtered_or_timeout: ["FILTERED / TIMEOUT", "warn"],
    error: ["ERROR", "bad"],
  };
  function stateBadge(state) {
    const [text, variant] = STATE_BADGES[state] || [String(state).toUpperCase(), "info"];
    return badge(text, variant);
  }

  const SEVERITY_LABELS = { critical: "CRITICAL", high: "HIGH", medium: "MEDIUM", low: "LOW", info: "INFO" };
  function severityBadge(severity) {
    return el("span", { class: `sev sev-${severity}`, text: SEVERITY_LABELS[severity] || severity.toUpperCase() });
  }

  function statusBadge(status) {
    const map = {
      completed: ["COMPLETED", "ok"], running: ["RUNNING", "info"], queued: ["QUEUED", "info"],
      failed: ["FAILED", "bad"], responded: ["RESPONDED", "ok"], no_response: ["NO RESPONSE", "muted"],
      unknown: ["UNKNOWN", "warn"],
    };
    const [text, variant] = map[status] || [String(status).toUpperCase(), "info"];
    return badge(text, variant);
  }

  function formatTime(iso) {
    if (!iso) return "–";
    const date = new Date(iso);
    return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
  }

  function formatDuration(ms) {
    if (ms === null || ms === undefined) return "–";
    if (ms < 1000) return `${ms} ms`;
    return `${(ms / 1000).toFixed(1)} s`;
  }

  function setProgress(barEl, wrapEl, done, total) {
    const pct = total > 0 ? Math.min(100, Math.round((done / total) * 100)) : 0;
    if (barEl) barEl.style.width = pct + "%";
    if (wrapEl) wrapEl.setAttribute("aria-valuenow", String(pct));
    return pct;
  }

  /* Poll a scan until it completes or fails. Calls onUpdate with each snapshot. */
  function pollScan(scanId, onUpdate, intervalMs) {
    return new Promise((resolve, reject) => {
      const tick = async () => {
        try {
          const scan = await api(`/api/scans/${encodeURIComponent(scanId)}`);
          onUpdate(scan);
          if (scan.status === "completed" || scan.status === "failed") {
            resolve(scan);
            return;
          }
          setTimeout(tick, intervalMs || 600);
        } catch (err) {
          reject(err);
        }
      };
      tick();
    });
  }

  function clearChildren(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  window.NG = {
    api, el, toast, confirmAction, setStatus, badge, stateBadge, severityBadge, statusBadge,
    formatTime, formatDuration, setProgress, pollScan, clearChildren,
  };

  // API health indicator in the top bar.
  document.addEventListener("DOMContentLoaded", () => {
    const pill = document.getElementById("api-health");
    if (!pill) return;
    api("/api/health").then((data) => {
      pill.textContent = `Online · ${data.active_jobs} active scan(s)`;
      pill.className = "badge badge-ok";
    }).catch(() => {
      pill.textContent = "Offline";
      pill.className = "badge badge-bad";
    });
  });
})();
