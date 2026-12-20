(function () {
  "use strict";
  const { api, el, setStatus, statusBadge, formatTime, formatDuration } = window.NG;
  const statusNode = document.getElementById("dash-status");
  const SEVERITIES = ["critical", "high", "medium", "low", "info"];

  function renderBars(counts) {
    const container = document.getElementById("severity-bars");
    window.NG.clearChildren(container);
    const max = Math.max(1, ...SEVERITIES.map((s) => counts[s] || 0));
    SEVERITIES.forEach((severity) => {
      const value = counts[severity] || 0;
      const pct = Math.round((value / max) * 100);
      container.appendChild(el("div", { class: "bar-row" }, [
        el("span", { class: `sev sev-${severity}`, text: severity.toUpperCase() }),
        el("div", { class: "bar-track", role: "img", "aria-label": `${severity}: ${value}` },
          [el("div", { class: `bar-fill bar-${severity}`, style: { width: `${value ? Math.max(pct, 4) : 0}%` } })]),
        el("strong", { text: String(value) }),
      ]));
    });
  }

  function renderLatest(latest) {
    const container = document.getElementById("latest-assessment");
    window.NG.clearChildren(container);
    if (!latest) {
      container.appendChild(el("p", { class: "muted", text: "No completed port scan yet. Run a port scan to see an assessment here." }));
      return;
    }
    container.appendChild(el("p", {}, [
      el("strong", { text: latest.target }),
      el("span", { class: "muted", text: `  ·  ${formatTime(latest.finished_at || latest.created_at)}` }),
    ]));
    container.appendChild(el("p", { text: `${latest.open_ports} open port(s) recorded.` }));
    if (latest.findings.length === 0) {
      container.appendChild(el("p", { class: "muted", text: "No exposure findings were generated for this scan." }));
    } else {
      const list = el("ul", { class: "plain-list" });
      latest.findings.forEach((f) => list.appendChild(el("li", {}, [
        window.NG.severityBadge(f.severity), " ", f.title, f.port ? ` (port ${f.port})` : "",
      ])));
      container.appendChild(list);
    }
    container.appendChild(el("a", { class: "btn btn-secondary", href: `/assessment?scan=${latest.scan_id}`, text: "Open assessment" }));
  }

  function renderRecent(rows) {
    const body = document.getElementById("recent-body");
    window.NG.clearChildren(body);
    if (!rows.length) {
      body.appendChild(el("tr", {}, [el("td", { colspan: "6", class: "muted", text: "No scans yet." })]));
      return;
    }
    rows.forEach((row) => {
      const portsText = row.scan_type === "discovery" ? `${row.port_count} probe ports` : `${row.port_count} ports`;
      body.appendChild(el("tr", { class: "clickable", onclick: () => { window.location.href = `/history/${row.id}`; } }, [
        el("td", { class: "nowrap", text: row.scan_type === "discovery" ? "Discovery" : "Port scan" }),
        el("td", { class: "mono nowrap", text: row.target }),
        el("td", { class: "nowrap" }, [statusBadge(row.status)]),
        el("td", { text: portsText }),
        el("td", { text: formatTime(row.created_at) }),
        el("td", { text: formatDuration(row.duration_ms) }),
      ]));
    });
  }

  async function load() {
    setStatus(statusNode, "info", "Loading dashboard…");
    try {
      const data = await api("/api/dashboard");
      document.getElementById("stat-scans").textContent = data.scans_total;
      document.getElementById("stat-hosts").textContent = data.hosts_discovered;
      document.getElementById("stat-open").textContent = data.open_ports_recorded;
      const totalFindings = SEVERITIES.reduce((sum, s) => sum + (data.severity_counts[s] || 0), 0);
      document.getElementById("stat-findings").textContent = totalFindings;
      renderBars(data.severity_counts);
      renderLatest(data.latest_port_assessment);
      renderRecent(data.recent_scans);
      statusNode.hidden = true;
    } catch (err) {
      setStatus(statusNode, "error", `Could not load dashboard data: ${err.message}`);
    }
  }

  document.addEventListener("DOMContentLoaded", load);
})();
