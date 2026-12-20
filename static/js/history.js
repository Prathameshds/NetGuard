(function () {
  "use strict";
  const { api, el, setStatus, statusBadge, formatTime, formatDuration, clearChildren } = window.NG;
  const body = document.getElementById("history-body");
  const statusNode = document.getElementById("history-status");
  const pageLabel = document.getElementById("page-label");
  const prev = document.getElementById("prev");
  const next = document.getElementById("next");
  const q = document.getElementById("q");
  const type = document.getElementById("type");
  const status = document.getElementById("status");
  const PER_PAGE = 20;
  let page = 1;
  let total = 0;
  let debounce = null;

  async function load() {
    setStatus(statusNode, "info", "Loading scans…");
    const params = new URLSearchParams({ page: String(page), per_page: String(PER_PAGE) });
    if (q.value.trim()) params.set("q", q.value.trim());
    if (type.value) params.set("type", type.value);
    if (status.value) params.set("status", status.value);
    try {
      const data = await api(`/api/scans?${params.toString()}`);
      total = data.total;
      clearChildren(body);
      if (!data.scans.length) {
        body.appendChild(el("tr", {}, [el("td", { colspan: "6", class: "muted", text: "No scans match these filters." })]));
        setStatus(statusNode, "info", "No results.");
      } else {
        data.scans.forEach((s) => body.appendChild(el("tr", {
          class: "clickable", tabindex: "0",
          onclick: () => { window.location.href = `/history/${s.id}`; },
          onkeydown: (e) => { if (e.key === "Enter") window.location.href = `/history/${s.id}`; },
        }, [
          el("td", { text: formatTime(s.created_at) }),
          el("td", { text: s.scan_type === "discovery" ? "Discovery" : "Port scan" }),
          el("td", { class: "mono", text: s.target }),
          el("td", { text: s.scan_type === "discovery" ? "Default probe set" : s.port_spec || "–" }),
          el("td", {}, [statusBadge(s.status)]),
          el("td", { text: formatDuration(s.duration_ms) }),
        ])));
        setStatus(statusNode, "success", `${total} scan(s) stored.`);
      }
      const pages = Math.max(1, Math.ceil(total / PER_PAGE));
      pageLabel.textContent = `Page ${page} of ${pages}`;
      prev.disabled = page <= 1;
      next.disabled = page >= pages;
    } catch (err) {
      setStatus(statusNode, "error", `Could not load scans: ${err.message}`);
    }
  }

  const reload = () => { page = 1; load(); };
  q.addEventListener("input", () => { clearTimeout(debounce); debounce = setTimeout(reload, 300); });
  type.addEventListener("change", reload);
  status.addEventListener("change", reload);
  prev.addEventListener("click", () => { page -= 1; load(); });
  next.addEventListener("click", () => { page += 1; load(); });
  document.addEventListener("DOMContentLoaded", load);
})();
