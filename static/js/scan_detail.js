(function () {
  "use strict";
  const { api, el, toast, setStatus, statusBadge, stateBadge, severityBadge, formatTime, formatDuration,
          setProgress, pollScan, clearChildren, confirmAction } = window.NG;
  const scanId = document.currentScript ? document.currentScript.dataset.scanId : document.body.dataset.scanId;
  const statusNode = document.getElementById("detail-status");

  function kv(label, value) {
    return [el("dt", { text: label }), el("dd", { text: value === null || value === undefined || value === "" ? "–" : String(value) })];
  }

  function renderConfig(scan) {
    const dl = document.getElementById("d-config");
    clearChildren(dl);
    const items = [
      ["Target", scan.target], ["Type", scan.scan_type === "discovery" ? "Discovery" : "Port scan"],
      ["Profile", scan.profile], ["Ports / probes", scan.port_spec], ["Port count", scan.port_count],
      ["Timeout (s)", scan.timeout_seconds], ["Workers", scan.workers],
      ["Banner grabbing", scan.grab_banners ? "enabled" : "disabled"],
      ["Created", formatTime(scan.created_at)], ["Finished", formatTime(scan.finished_at)],
      ["Duration", formatDuration(scan.duration_ms)],
    ];
    items.forEach(([label, value]) => kv(label, value).forEach((n) => dl.appendChild(n)));
  }

  function renderPorts(scan) {
    const panel = document.getElementById("d-port-panel");
    if (scan.scan_type !== "port") return;
    panel.hidden = false;
    const s = scan.port_summary;
    document.getElementById("d-port-summary").textContent =
      `open ${s.open} · closed ${s.closed} · filtered/timeout ${s.filtered_or_timeout} · error ${s.error}`;
    const body = document.getElementById("d-port-body");
    clearChildren(body);
    scan.ports.forEach((p) => body.appendChild(el("tr", {}, [
      el("td", { class: "mono", text: `${p.port}/tcp` }),
      el("td", {}, [stateBadge(p.state)]),
      el("td", { text: p.state !== "open" ? "–" : (p.service_name || "unidentified") }),
      el("td", { class: "muted", text: p.state === "open" && p.service_confidence ? p.service_confidence.replace(/_/g, " ") : "–" }),
      el("td", { class: "mono small", text: p.banner || "–" }),
      el("td", { class: "muted small", text: p.reason || "–" }),
    ])));
  }

  function renderHosts(scan) {
    if (scan.scan_type !== "discovery") return;
    document.getElementById("d-host-panel").hidden = false;
    const responding = scan.hosts.filter((h) => h.status === "responded").length;
    document.getElementById("d-host-summary").textContent = `${responding} responding of ${scan.hosts.length} checked`;
    const body = document.getElementById("d-host-body");
    clearChildren(body);
    scan.hosts.filter((h) => h.status === "responded").forEach((h) => body.appendChild(el("tr", {}, [
      el("td", { class: "mono", text: h.ip_address }), el("td", {}, [statusBadge(h.status)]),
      el("td", { text: h.hostname || "unknown" }), el("td", { class: "mono", text: h.mac_address || "unknown" }),
      el("td", { class: "muted", text: h.detail || "–" }),
    ])));
  }

  function renderFindings(scan) {
    document.getElementById("d-findings-panel").hidden = scan.scan_type !== "port";
    const container = document.getElementById("d-findings");
    clearChildren(container);
    if (!scan.findings.length) {
      container.appendChild(el("p", { class: "muted", text: "No exposure findings for this scan." }));
      return;
    }
    scan.findings.forEach((f) => container.appendChild(el("div", { class: "finding-row" }, [
      severityBadge(f.severity), " ", el("strong", { text: f.title }),
      el("span", { class: "muted small", text: `  ${f.rule_id}${f.port ? ` · port ${f.port}` : ""} · ${f.confidence.replace(/_/g, " ")}` }),
      el("p", { class: "small", text: f.remediation }),
    ])));
  }

  function renderScan(scan) {
    document.getElementById("detail").hidden = false;
    document.getElementById("d-title").textContent = scan.scan_type === "discovery"
      ? `Discovery of ${scan.target}` : `Port scan of ${scan.target}`;
    document.getElementById("d-meta").textContent = `Created ${formatTime(scan.created_at)}`;
    const badge = document.getElementById("d-status");
    const fresh = statusBadge(scan.status);
    badge.textContent = fresh.textContent;
    badge.className = fresh.className;
    const pct = setProgress(document.getElementById("d-progress-bar"), document.getElementById("d-progress"),
      scan.progress_done, scan.progress_total);
    document.getElementById("d-progress").hidden = scan.status === "completed" || scan.status === "failed";
    renderConfig(scan);
    const err = document.getElementById("d-error");
    if (scan.error_message) { err.textContent = scan.error_message; err.hidden = false; }
    const reportsReady = scan.status === "completed";
    ["d-report-pdf", "d-report-json"].forEach((id) => {
      const link = document.getElementById(id);
      link.hidden = !reportsReady;
      link.href = `/api/scans/${scan.id}/report?format=${id === "d-report-pdf" ? "pdf" : "json"}`;
    });
    document.getElementById("d-limitations").textContent = scan.limitations;
    renderPorts(scan);
    renderHosts(scan);
    renderFindings(scan);
  }

  async function load() {
    setStatus(statusNode, "info", "Loading scan…");
    try {
      const scan = await api(`/api/scans/${encodeURIComponent(scanId)}`);
      statusNode.hidden = true;
      renderScan(scan);
      if (scan.status === "queued" || scan.status === "running") {
        const finished = await pollScan(scanId, renderScan);
        renderScan(await api(`/api/scans/${encodeURIComponent(finished.id)}`));
      }
    } catch (err) {
      setStatus(statusNode, "error", `Could not load scan: ${err.message}`);
    }
  }

  document.getElementById("d-delete").addEventListener("click", async () => {
    const ok = await confirmAction("Delete this scan?",
      "This permanently removes the scan, its results, findings and host records from this database. The audit log keeps a record that the deletion happened.",
      "Delete scan");
    if (!ok) return;
    try {
      await api(`/api/scans/${encodeURIComponent(scanId)}`, { method: "DELETE" });
      toast("Scan deleted.", "success");
      setTimeout(() => { window.location.href = "/history"; }, 600);
    } catch (err) {
      toast(err.message, "error");
    }
  });

  document.addEventListener("DOMContentLoaded", load);
})();
