const workbench = document.querySelector("[data-topology]");
const map = document.getElementById("topology-map");
const stateKey = "auditledger-topology:" + location.pathname;
let restored;
let viewState = () => null;
try {
  restored = JSON.parse(sessionStorage.getItem(stateKey) || "null");
  sessionStorage.removeItem(stateKey);
} catch {
  restored = null;
}

if (map) {
  const viewport = map.querySelector(".topology-map-viewport");
  const svg = viewport.querySelector("svg");
  const dimensions = svg.viewBox.baseVal;
  const list = document.getElementById("topology-list");
  const inspector = workbench.querySelector("[data-inspector]");
  const empty = inspector.querySelector("[data-inspector-empty]");
  const clear = inspector.querySelector("[data-clear-node]");
  const search = workbench.querySelector("[data-node-search]");
  const searchStatus = workbench.querySelector("[data-search-status]");
  const rows = [...list.querySelectorAll("[data-node-row]")];
  const details = new Map([...inspector.querySelectorAll("[data-inspector-node]")].map(node => [node.id, node]));
  const markers = [...svg.querySelectorAll("[data-node]")];
  const edges = [...svg.querySelectorAll("[data-from]")];
  const views = [...workbench.querySelectorAll("button[data-view]")];
  let matching = rows;
  let selected;
  let previousLink;
  let zoom = 1;
  let fitted = restored?.fitted ?? true;
  let fitAll = restored?.fitAll ?? false;

  function resizeMap(scale) {
    zoom = scale;
    svg.setAttribute("width", Math.round(dimensions.width * scale));
    svg.setAttribute("height", Math.round(dimensions.height * scale));
  }

  function fitMap(showAll = fitAll) {
    fitted = true;
    fitAll = showAll;
    if (map.hidden) return;
    const scale = fitAll
      ? Math.min(1.4, (viewport.clientWidth - 16) / dimensions.width, (viewport.clientHeight - 16) / dimensions.height)
      : Math.min(1.4, (viewport.clientWidth - 16) / Math.min(540, dimensions.width));
    resizeMap(!fitAll && viewport.clientWidth < 520 ? Math.max(0.82, scale) : scale);
  }

  function setView(view) {
    map.hidden = view !== "map";
    list.hidden = view !== "list";
    for (const button of views) button.setAttribute("aria-pressed", String(button.dataset.view === view));
    if (fitted) fitMap();
  }

  function selectNode(id, focus = false) {
    selected = details.get(id);
    for (const panel of details.values()) panel.hidden = panel !== selected;
    for (const link of workbench.querySelectorAll("a[data-node]")) {
      if (selected && link.dataset.node === id) link.setAttribute("aria-current", "location");
      else link.removeAttribute("aria-current");
    }
    const address = selected?.querySelector("code").textContent;
    svg.classList.toggle("has-selection", Boolean(address));
    for (const edge of edges) {
      edge.classList.toggle("is-connected", Boolean(address) && (edge.dataset.from === address || edge.dataset.to === address));
    }
    inspector.classList.toggle("has-node", Boolean(selected));
    empty.hidden = Boolean(selected);
    clear.hidden = !selected;
    if (selected) {
      selected.open = true;
      if (focus) selected.querySelector("summary").focus();
    }
  }

  function choose(id, source) {
    previousLink = source;
    if (location.hash !== "#" + id) history.pushState(null, "", "#" + id);
    selectNode(id, true);
  }

  function filterNodes() {
    const query = search.value.trim().toLocaleLowerCase();
    for (const row of rows) row.hidden = !row.dataset.search.toLocaleLowerCase().includes(query);
    matching = rows.filter(row => !row.hidden);
    const ids = new Set(matching.map(row => row.dataset.nodeRow));
    const addresses = new Set();
    for (const marker of markers) {
      const match = ids.has(marker.dataset.node);
      marker.classList.toggle("is-filtered", !match);
      if (match) addresses.add(marker.dataset.address);
    }
    for (const edge of edges) {
      edge.classList.toggle("is-filtered", !addresses.has(edge.dataset.from) || !addresses.has(edge.dataset.to));
    }
    searchStatus.textContent = matching.length ? `Найдено узлов · ${matching.length}` : "Подходящих узлов нет.";
    searchStatus.hidden = !query;
  }

  workbench.addEventListener("click", (event) => {
    const link = event.target.closest("a[data-node]");
    if (link && details.has(link.dataset.node) && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey) {
      event.preventDefault();
      choose(link.dataset.node, selected?.contains(link) ? previousLink : link);
    }
  });
  for (const button of views) button.addEventListener("click", () => setView(button.dataset.view));
  for (const button of workbench.querySelectorAll("[data-zoom]")) {
    button.addEventListener("click", () => {
      if (button.dataset.zoom === "fit") {
        fitMap(true);
        viewport.scrollTo(0, 0);
      }
      else {
        fitted = false;
        resizeMap(Math.max(0.15, Math.min(2.6, zoom * (button.dataset.zoom === "in" ? 1.25 : 0.8))));
      }
    });
  }
  search.addEventListener("input", filterNodes);
  search.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && search.value.trim() && matching.length) choose(matching[0].dataset.nodeRow, search);
  });
  clear.addEventListener("click", () => {
    history.pushState(null, "", location.pathname + location.search);
    selectNode("");
    (previousLink?.getClientRects().length ? previousLink : search).focus();
  });
  window.addEventListener("hashchange", () => selectNode(location.hash.slice(1)));
  new ResizeObserver(() => { if (fitted) fitMap(); }).observe(viewport);
  workbench.querySelector("[data-topology-controls]").hidden = false;
  workbench.querySelector("[data-map-controls]").hidden = false;
  workbench.classList.add("is-interactive");
  selectNode(location.hash.slice(1));
  setView(restored?.view === "list" ? "list" : "map");
  if (restored) {
    if (!fitted && Number.isFinite(restored.zoom)) resizeMap(restored.zoom);
    search.value = restored.search || "";
    filterNodes();
    requestAnimationFrame(() => viewport.scrollTo(restored.left || 0, restored.top || 0));
  }
  viewState = () => ({zoom, fitted, fitAll, view: map.hidden ? "list" : "map", search: search.value,
    left: viewport.scrollLeft, top: viewport.scrollTop});
}

if (workbench?.dataset.statusUrl) {
  const roleFields = Array.from(workbench.querySelectorAll(".device-role-form select"),
    (field) => ({field, savedValue: field.value}));
  const editingRole = () => workbench.querySelector(".device-role-form:focus-within") ||
    roleFields.some(({field, savedValue}) => field.value !== savedValue);
  let pending = false;
  const refresh = async () => {
    if (pending || document.hidden || editingRole()) return;
    pending = true;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const response = await fetch(workbench.dataset.statusUrl, {cache: "no-store", signal: controller.signal});
      if (response.status === 401 || response.status === 403) clearInterval(poll);
      if (!response.ok) return;
      const {revision} = await response.json();
      if (revision === workbench.dataset.revision || editingRole()) return;
      try { sessionStorage.setItem(stateKey, JSON.stringify(viewState())); } catch { /* Браузерное хранилище необязательно. */ }
      const target = new URL(location.href);
      target.searchParams.set("refresh", "1");
      if (target.href === location.href) location.reload();
      else location.replace(target);
    } catch {
      // Последняя наблюдавшаяся карта остаётся видимой при временном сбое сервера.
    } finally {
      clearTimeout(timer);
      pending = false;
    }
  };
  const poll = setInterval(refresh, 20000);
}
