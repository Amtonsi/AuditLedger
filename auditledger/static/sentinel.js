import "./supernova.js";

const STORAGE_KEY = "auditledger.motion.paused";
const ACTIVE_STATUSES = ".status.running, .status.scanning, .status.queued, .status.pending, .status.leased, .status.cancel_requested";
const match = window.matchMedia("(prefers-reduced-motion: reduce)");
const toggle = document.querySelector("[data-motion-toggle]");
const toggleLabel = document.querySelector("[data-motion-label]");
const sentinels = [...document.querySelectorAll("[data-sentinel]")];
let paused = false;
try { paused = localStorage.getItem(STORAGE_KEY) === "1"; } catch { paused = false; }
let frame = 0;
let lastTimestamp;
let elapsed = 0;


export function shouldAnimate({ paused: isPaused, reduced, hidden, state }) {
  return !isPaused && !reduced && !hidden && (state === "scanning" || state === "live");
}

export function resolveState(element, root = document) {
  if (root.querySelector(ACTIVE_STATUSES)) return "scanning";
  return ["scanning", "live", "idle"].includes(element.dataset.networkState) ? element.dataset.networkState : "idle";
}

// The live plane is a single SVG surface. Its physical separation follows the
// run state, while the camera and the other layers stay under CSS control.
function render(item, state) {
  const phase = state === "scanning" ? 2.4 : 0.9;
  item.style.setProperty("--signal", (0.55 + 0.45 * Math.sin(phase * elapsed)).toFixed(3));
}

function stopFrames() {
  if (frame) cancelAnimationFrame(frame);
  frame = 0;
  lastTimestamp = undefined;
  document.documentElement.dataset.motionRunning = "false";
}

function tick(timestamp) {
  const delta = lastTimestamp === undefined ? 0 : Math.min((timestamp - lastTimestamp) / 1000, 0.05);
  lastTimestamp = timestamp;
  elapsed += delta;
  for (const item of sentinels) {
    const state = item.dataset.simulationState;
    if (state === "scanning" || state === "live") render(item, state);
  }
  frame = requestAnimationFrame(tick);
}

function sync() {
  stopFrames();
  const hidden = document.hidden;
  const reduced = match.matches;
  document.documentElement.dataset.motion = paused || reduced || hidden ? "still" : "enabled";
  let active = false;
  for (const item of sentinels) {
    const state = resolveState(item);
    item.dataset.simulationState = reduced ? "static" : paused ? "paused" : state;
    if (shouldAnimate({ paused, reduced, hidden, state })) active = true;
    else if (state === "idle" || reduced) item.style.removeProperty("--signal");
  }
  if (toggle) {
    toggle.disabled = match.matches || (!sentinels.length && !document.querySelector("[data-supernova]"));
    toggle.setAttribute("aria-pressed", String(paused));
    const label = match.matches ? "Статично" : paused ? "Продолжить" : "Пауза";
    toggleLabel.textContent = label;
    toggle.setAttribute("aria-label", match.matches ? "Статично. Движение отключено в настройках системы" : paused ? "Продолжить анимацию" : "Пауза анимации");
    toggle.title = match.matches ? "prefers-reduced-motion: reduce" : (!sentinels.length && !document.querySelector("[data-supernova]")) ? "На странице нет анимации" : "Запомнить выбор в этом браузере";
  }
  document.dispatchEvent(new CustomEvent("auditledger:motion", { detail: { paused, reduced: match.matches, hidden: document.hidden } }));
  if (active) {
    document.documentElement.dataset.motionRunning = "true";
    frame = requestAnimationFrame(tick);
  }
}

toggle?.addEventListener("click", () => {
  paused = !paused;
  try { localStorage.setItem(STORAGE_KEY, paused ? "1" : "0"); } catch { /* Хранилище может быть недоступно в профилях с усиленной защитой. */ }
  sync();
});
match.addEventListener("change", sync);
document.addEventListener("visibilitychange", sync);
const observer = new MutationObserver((records) => {
  if (records.some(({ target, addedNodes, removedNodes }) =>
    target.closest?.(".status") || [...addedNodes, ...removedNodes].some((node) =>
      node.matches?.(".status") || node.querySelector?.(".status")))) sync();
});
if (sentinels.length) observer.observe(document.body, { attributes: true, attributeFilter: ["class"], childList: true, subtree: true });
sync();

// Only project workspaces opt into cross-document transitions. Do not keep a
// captured form visible on sign-out, session expiry, or when a secret is typed.
// A POST that ends the session redirects to the same URL as the project list.
let endingSession = false;
document.addEventListener("submit", (event) => {
  if (!event.defaultPrevented) {
    endingSession = event.target.matches('form[action="/logout"], form[action="/account/sessions"]');
  }
});
window.addEventListener("pageshow", () => { endingSession = false; });
window.addEventListener("pageswap", (event) => {
  if (!event.viewTransition) return;
  const next = event.activation?.entry?.url;
  const destination = next ? new URL(next, location.href) : null;
  const path = destination?.pathname;
  if (endingSession || destination?.searchParams.get("session") === "expired"
      || paused || match.matches || !path || !(path === "/" || path.startsWith("/projects/"))
      || document.querySelector('input[type="password"]')) {
    event.viewTransition.skipTransition();
  }
});
