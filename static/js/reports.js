(function () {
  "use strict";
  const { api, el, setStatus, formatTime, clearChildren } = window.NG;
  const select = document.getElementById("report-scan");
  const summary = document.getElementById("report-summary");
  const statusNode = document.getElementById("report-status");
  const linkIds = {
    "dl-pdf": (id) => `/api/scans/${id}/report?format=pdf`,
    "dl-json": (id) => `/api/scans/${id}/report?format=json`,
    "dl-csv-ports": (id) => `/api/scans/${id}/report?format=csv&section=ports`,
    "dl-csv-findings": (id) => `/api/scans/${id}/report?format=csv&section=findings`,
    "dl-csv-hosts": (id) => `/api/scans/${id}/report?format=csv&section=hosts`,
  };

  function setLinks(scanId) {
    Object.entries(linkIds).forEach(([id, build]) => {
      const link = document.getElementById(id);
      if (scanId) {
        link.href = build(scanId);
        link.setAttribute("aria-disabled", "false");
        link.classList.remove("is-disabled");
      } else {
        link.removeAttribute("href");
        link.setAttribute("aria-disabled", "true");
        link.classList.add("is-disabled");
      }
    });
  }

  async function showScan(scanId) {
    setLinks(scanId);
    summary.hidden = true;
    if (!scanId) return;
    try {
      const s = await api(`/api/scans/${scanId}`);
      clearChildren(summary);
      [["Target", s.target], ["Type", s.scan_type === "discovery" ? "Discovery" : "Port scan"],
       ["Finished", formatTime(s.finished_at)], ["Findings", Object.values(s.severity_counts).reduce((a, b) => a + b, 0)]]
        .forEach(([k, v]) => { summary.appendChild(el("dt", { text: k })); summary.appendChild(el("dd", { text: String(v) })); });
      summary.hidden = false;
      setStatus(statusNode, "info", "Choose a format above. Downloads are generated from the stored record.");
    } catch (err) {
      setStatus(statusNode, "error", `Could not load scan: ${err.message}`);
    }
  }

  async function loadScans() {
    const preselect = document.body.dataset.preselect || (document.currentScript && document.currentScript.dataset.preselect) || "";
    try {
      const data = await api("/api/scans?status=completed&per_page=100");
      clearChildren(select);
      select.appendChild(el("option", { value: "", text: data.scans.length ? "Select a scan" : "No completed scans yet" }));
      data.scans.forEach((s) => select.appendChild(el("option", {
        value: s.id, text: `${s.scan_type === "discovery" ? "Discovery" : "Port scan"} · ${s.target} · ${formatTime(s.created_at)}`,
      })));
      const wanted = preselect || new URLSearchParams(location.search).get("scan") || "";
      if (wanted && data.scans.some((s) => s.id === wanted)) select.value = wanted;
      showScan(select.value);
    } catch (err) {
      setStatus(statusNode, "error", `Could not load scans: ${err.message}`);
    }
  }

  select.addEventListener("change", () => showScan(select.value));
  document.addEventListener("DOMContentLoaded", loadScans);
})();
