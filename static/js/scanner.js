(function () {
  "use strict";
  const { api, el, toast, pollScan, setProgress, stateBadge, clearChildren, formatDuration } = window.NG;
  const form = document.getElementById("scan-form");
  const submit = document.getElementById("scan-submit");
  const errorBox = document.getElementById("scan-error");
  const progressSection = document.getElementById("progress-section");
  const resultsSection = document.getElementById("results-section");
  const profileInputs = document.querySelectorAll('input[name="profile"]');
  let limits = null;
  let settings = null;

  function selectedProfile() {
    const checked = document.querySelector('input[name="profile"]:checked');
    return checked ? checked.value : "range";
  }

  function syncProfileFields() {
    const profile = selectedProfile();
    document.getElementById("range-fields").hidden = profile !== "range";
    document.getElementById("custom-fields").hidden = profile !== "custom";
  }

  function showError(message) {
    errorBox.textContent = message;
    errorBox.hidden = false;
  }

  function renderLimits() {
    if (!limits || !settings) return;
    document.getElementById("limits-text").textContent =
      `Your configured maximum is ${settings.max_ports_per_scan} ports per scan (hard limit ${limits.max_ports_per_scan}). ` +
      `Timeout ${limits.timeout_min}–${limits.timeout_max} s. Up to ${settings.max_workers} concurrent connections. ` +
      `${limits.scan_rate_per_minute} scan requests per minute.`;
  }

  function renderResults(scan) {
    const summary = scan.port_summary;
    document.getElementById("res-total").textContent = summary.total;
    document.getElementById("res-open").textContent = summary.open;
    document.getElementById("res-closed").textContent = summary.closed;
    document.getElementById("res-filtered").textContent = summary.filtered_or_timeout;
    document.getElementById("res-error").textContent = summary.error;
    document.getElementById("result-meta").textContent =
      `${scan.target} · ${scan.port_count} ports · ${scan.finished_at || ""} · ${formatDuration(scan.duration_ms)}`;
    const body = document.getElementById("port-body");
    clearChildren(body);
    scan.ports.forEach((p) => body.appendChild(el("tr", {}, [
      el("td", { class: "mono", text: `${p.port}/tcp` }),
      el("td", {}, [stateBadge(p.state)]),
      el("td", { text: p.state !== "open" ? "–" : (p.service_name || "unidentified") }),
      el("td", { class: "muted", text: p.state === "open" && p.service_confidence ? p.service_confidence.replace(/_/g, " ") : "–" }),
      el("td", { class: "mono small", text: p.banner || "–" }),
      el("td", { class: "muted small", text: p.reason || "–" }),
    ])));
    document.getElementById("limitations").textContent = scan.limitations;
    document.getElementById("view-detail").href = `/history/${scan.id}`;
    document.getElementById("view-assessment").href = `/assessment?scan=${scan.id}`;
    document.getElementById("view-report").href = `/reports?scan=${scan.id}`;
    resultsSection.hidden = false;
  }

  profileInputs.forEach((input) => input.addEventListener("change", syncProfileFields));

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    errorBox.hidden = true;
    resultsSection.hidden = true;
    submit.disabled = true;
    const profile = selectedProfile();
    const payload = {
      target: document.getElementById("target").value.trim(),
      profile,
      timeout: Number(document.getElementById("timeout").value),
    };
    if (profile === "range") {
      payload.start_port = Number(document.getElementById("start-port").value);
      payload.end_port = Number(document.getElementById("end-port").value);
    } else if (profile === "custom") {
      payload.custom_ports = document.getElementById("custom-ports").value;
    }
    try {
      const created = await api("/api/scans", { method: "POST", body: payload });
      progressSection.hidden = false;
      document.getElementById("progress-state").textContent = "RUNNING";
      const scan = await pollScan(created.scan_id, (snapshot) => {
        const pct = setProgress(document.getElementById("progress-bar"),
          document.querySelector('[role="progressbar"]'), snapshot.progress_done, snapshot.progress_total);
        document.getElementById("progress-text").textContent =
          `${snapshot.progress_done} of ${snapshot.progress_total} ports checked (${pct}%)`;
        document.getElementById("progress-state").textContent = snapshot.status.toUpperCase();
      });
      if (scan.status === "failed") {
        document.getElementById("progress-state").textContent = "FAILED";
        showError(scan.error_message || "The scan failed.");
        return;
      }
      document.getElementById("progress-state").textContent = "COMPLETED";
      const detail = await api(`/api/scans/${created.scan_id}`);
      renderResults(detail);
      toast("Scan completed.", "success");
    } catch (err) {
      showError(err.message);
      toast(err.message, "error");
    } finally {
      submit.disabled = false;
    }
  });

  document.addEventListener("DOMContentLoaded", async () => {
    syncProfileFields();
    try {
      const data = await api("/api/settings");
      limits = data.limits;
      settings = data.settings;
      document.getElementById("timeout").value = data.settings.scan_timeout;
      document.getElementById("end-port").value = Math.min(100, data.settings.max_ports_per_scan);
      renderLimits();
    } catch (err) {
      document.getElementById("limits-text").textContent = `Could not load limits: ${err.message}`;
    }
  });
})();
