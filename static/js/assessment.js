(function () {
  "use strict";
  const { api, el, setStatus, severityBadge, clearChildren, formatTime } = window.NG;
  const statusNode = document.getElementById("assess-status");
  const list = document.getElementById("findings-list");
  const select = document.getElementById("scan-select");
  const search = document.getElementById("finding-search");
  const chips = document.querySelectorAll(".chip");
  let findings = [];
  let severity = "";

  function renderFindings() {
    clearChildren(list);
    const needle = search.value.trim().toLowerCase();
    const shown = findings.filter((f) => {
      if (severity && f.severity !== severity) return false;
      if (!needle) return true;
      return f.title.toLowerCase().includes(needle) || String(f.port || "").includes(needle)
        || f.rule_id.toLowerCase().includes(needle);
    });
    if (!shown.length) {
      list.appendChild(el("p", { class: "muted", text: findings.length ? "No findings match the current filter." : "No findings for this selection." }));
      return;
    }
    shown.forEach((f) => list.appendChild(findingCard(f)));
  }

  function findingCard(f) {
    const evidence = el("ul", { class: "plain-list evidence" });
    f.evidence.forEach((item) => {
      const parts = [`Port ${item.port}: ${item.state || "open"}`];
      if (item.service_name) parts.push(`service ${item.service_name} (${(item.service_confidence || "").replace(/_/g, " ")})`);
      if (item.banner) parts.push(`banner "${item.banner}"`);
      if (item.observed) parts.push(item.observed);
      evidence.appendChild(el("li", { text: parts.join(" · ") }));
    });
    return el("details", { class: "finding" }, [
      el("summary", {}, [
        severityBadge(f.severity), " ",
        el("span", { class: "finding-title", text: f.title }),
        el("span", { class: "muted small", text: `  ${f.rule_id} · ${f.confidence.replace(/_/g, " ")}` }),
      ]),
      el("div", { class: "finding-body" }, [
        el("h3", { text: "Description" }), el("p", { text: f.description }),
        el("h3", { text: "Evidence" }), evidence,
        el("h3", { text: "Potential impact" }), el("p", { text: f.impact }),
        el("h3", { text: "Recommended remediation" }), el("p", { text: f.remediation }),
        el("h3", { text: "Limitations" }), el("p", { class: "muted", text: f.limitations }),
        el("p", { class: "small muted", text: `Scan ${f.scan_id.slice(0, 8)} · recorded findings are stored locally.` }),
      ]),
    ]);
  }

  async function loadFindings() {
    setStatus(statusNode, "info", "Loading findings…");
    try {
      const params = new URLSearchParams();
      if (select.value) params.set("scan_id", select.value);
      const data = await api(`/api/findings?${params.toString()}`);
      findings = data.findings;
      const c = data.severity_counts;
      setStatus(statusNode, "success",
        `${findings.length} finding(s): ${c.critical} critical, ${c.high} high, ${c.medium} medium, ${c.low} low, ${c.info} info.`);
      renderFindings();
    } catch (err) {
      setStatus(statusNode, "error", `Could not load findings: ${err.message}`);
    }
  }

  async function loadScans() {
    const preselect = document.body.dataset.preselect || new URLSearchParams(location.search).get("scan") || "";
    try {
      const data = await api("/api/scans?type=port&status=completed&per_page=100");
      data.scans.forEach((s) => select.appendChild(el("option", {
        value: s.id, text: `${s.target} · ${formatTime(s.created_at)}`,
      })));
      if (preselect && data.scans.some((s) => s.id === preselect)) select.value = preselect;
    } catch (err) {
      setStatus(statusNode, "error", `Could not load scans: ${err.message}`);
    }
    loadFindings();
  }

  select.addEventListener("change", loadFindings);
  search.addEventListener("input", renderFindings);
  chips.forEach((chip) => chip.addEventListener("click", () => {
    severity = chip.dataset.severity;
    chips.forEach((c) => c.classList.toggle("is-active", c === chip));
    renderFindings();
  }));
  document.addEventListener("DOMContentLoaded", loadScans);
})();
