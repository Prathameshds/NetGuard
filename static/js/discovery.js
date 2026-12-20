(function () {
  "use strict";
  const { api, el, toast, setStatus, statusBadge, setProgress, pollScan, clearChildren } = window.NG;
  const form = document.getElementById("discovery-form");
  const submit = document.getElementById("discovery-submit");
  const errorBox = document.getElementById("discovery-error");
  const progressSection = document.getElementById("progress-section");
  const resultsSection = document.getElementById("results-section");
  let lastHosts = [];

  function showError(message) {
    errorBox.textContent = message;
    errorBox.hidden = false;
  }

  function renderHosts() {
    const onlyResponding = document.getElementById("only-responding").checked;
    const body = document.getElementById("host-body");
    clearChildren(body);
    const rows = lastHosts.filter((h) => !onlyResponding || h.status === "responded");
    if (!rows.length) {
      body.appendChild(el("tr", {}, [el("td", { colspan: "5", class: "muted", text: "No hosts match this view." })]));
      return;
    }
    rows.forEach((h) => body.appendChild(el("tr", {}, [
      el("td", { class: "mono", text: h.ip_address }),
      el("td", {}, [statusBadge(h.status)]),
      el("td", { text: h.hostname || "unknown" }),
      el("td", { class: "mono", text: h.mac_address || "unknown" }),
      el("td", { class: "muted", text: h.detail || "–" }),
    ])));
  }

  function renderResults(scan) {
    lastHosts = scan.hosts || [];
    const responding = lastHosts.filter((h) => h.status === "responded").length;
    const none = lastHosts.filter((h) => h.status === "no_response").length;
    document.getElementById("res-checked").textContent = lastHosts.length;
    document.getElementById("res-responding").textContent = responding;
    document.getElementById("res-none").textContent = none;
    document.getElementById("result-meta").textContent = `${scan.target} · ${scan.port_spec} probe ports · timeout ${scan.timeout_seconds}s`;
    document.getElementById("open-detail").href = `/history/${scan.id}`;
    renderHosts();
    resultsSection.hidden = false;
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    errorBox.hidden = true;
    resultsSection.hidden = true;
    submit.disabled = true;
    try {
      const payload = {
        network: document.getElementById("network").value.trim(),
        timeout: Number(document.getElementById("timeout").value),
      };
      const created = await api("/api/discovery", { method: "POST", body: payload });
      progressSection.hidden = false;
      document.getElementById("progress-state").textContent = "RUNNING";
      const scan = await pollScan(created.scan_id, (snapshot) => {
        const pct = setProgress(document.getElementById("progress-bar"),
          document.querySelector('[role="progressbar"]'), snapshot.progress_done, snapshot.progress_total);
        document.getElementById("progress-text").textContent =
          `${snapshot.progress_done} of ${snapshot.progress_total} ${snapshot.progress_total === 1 ? "address" : "addresses"} checked (${pct}%)`;
        document.getElementById("progress-state").textContent = snapshot.status.toUpperCase();
      });
      if (scan.status === "failed") {
        document.getElementById("progress-state").textContent = "FAILED";
        showError(scan.error_message || "Discovery failed.");
        return;
      }
      document.getElementById("progress-state").textContent = "COMPLETED";
      const detail = await api(`/api/scans/${created.scan_id}`);
      renderResults(detail);
      toast("Discovery completed.", "success");
    } catch (err) {
      showError(err.message);
      toast(err.message, "error");
    } finally {
      submit.disabled = false;
    }
  });

  document.getElementById("only-responding").addEventListener("change", renderHosts);
})();
