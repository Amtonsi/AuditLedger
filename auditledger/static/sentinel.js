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
let frames = 0;

export function shouldAnimate({ paused: isPaused, reduced, hidden, state }) {
  return !isPaused && !reduced && !hidden && (state === "scanning" || state === "live");
}

export function resolveState(element, root = document) {
  if (root.querySelector(ACTIVE_STATUSES)) return "scanning";
  return ["scanning", "live", "idle"].includes(element.dataset.networkState) ? element.dataset.networkState : "idle";
}

function palette(state) {
  if (state === "scanning") return "#d69900";
  if (state === "live") return "#68d9c2";
  return "#8b8882";
}

function line(ctx, points) {
  ctx.beginPath();
  points.forEach(([x, y], index) => index ? ctx.lineTo(x, y) : ctx.moveTo(x, y));
  ctx.stroke();
}

function rect(ctx, x, y, width, height, fill = false) {
  if (fill) ctx.fillRect(x, y, width, height);
  else ctx.strokeRect(x, y, width, height);
}

function circle(ctx, x, y, radius, fill = false) {
  ctx.beginPath();
  ctx.arc(x, y, radius, 0, Math.PI * 2);
  fill ? ctx.fill() : ctx.stroke();
}

function text(ctx, value, x, y, size = 9) {
  ctx.font = `${size}px ui-monospace, Consolas, monospace`;
  ctx.fillText(value, x, y);
}

function drawSentinel(ctx, state, time) {
  const accent = palette(state);
  ctx.clearRect(0, 0, 560, 400);
  ctx.lineWidth = 1;
  ctx.strokeStyle = "rgba(254,241,232,.045)";
  for (let x = 20; x < 560; x += 12) line(ctx, [[x, 0], [x, 400]]);
  for (let y = 16; y < 400; y += 12) line(ctx, [[0, y], [560, y]]);
  ctx.strokeStyle = "rgba(254,241,232,.12)";
  for (let x = 80; x < 560; x += 60) line(ctx, [[x, 24], [x, 376]]);
  for (let y = 40; y < 376; y += 60) line(ctx, [[24, y], [536, y]]);

  ctx.fillStyle = "#a29d94";
  text(ctx, "FRONT / SNT-01", 142, 40);
  text(ctx, "SIDE / ACT", 380, 140);
  text(ctx, "X:042.120 / Y:018.600", 24, 390);
  text(ctx, "640 MM", 76, 210);
  text(ctx, "412 MM / DATUM A", 208, 374);

  ctx.strokeStyle = "#6f6b64";
  line(ctx, [[116, 70], [94, 70], [94, 326], [116, 326]]);
  line(ctx, [[98, 70], [108, 70]]); line(ctx, [[98, 326], [108, 326]]);
  line(ctx, [[142, 354], [316, 354]]); line(ctx, [[142, 348], [142, 360]]); line(ctx, [[316, 348], [316, 360]]);

  ctx.strokeStyle = "#c8c0b5";
  ctx.fillStyle = "#1c1c1b";
  line(ctx, [[174, 106], [190, 92], [270, 92], [286, 106], [286, 166], [270, 182], [190, 182], [174, 166], [174, 106]]);
  rect(ctx, 188, 112, 84, 48, true); rect(ctx, 188, 112, 84, 48);
  rect(ctx, 204, 126, 52, 18);
  ctx.fillStyle = accent; rect(ctx, 210, 132, 40, 4, true); circle(ctx, 264, 118, 3, true);
  ctx.fillStyle = "#1c1c1b";
  line(ctx, [[198, 182], [198, 196], [262, 196], [262, 182]]); rect(ctx, 214, 196, 32, 14);
  line(ctx, [[172, 210], [196, 196], [264, 196], [288, 210], [288, 286], [266, 306], [194, 306], [172, 286], [172, 210]]);
  rect(ctx, 194, 220, 72, 48, true); rect(ctx, 194, 220, 72, 48);
  line(ctx, [[204, 230], [256, 230]]); line(ctx, [[204, 240], [256, 240]]); line(ctx, [[204, 250], [232, 250]]);
  line(ctx, [[172, 222], [150, 232], [134, 278], [148, 284], [168, 250]]);
  line(ctx, [[288, 222], [310, 232], [326, 278], [312, 284], [292, 250]]);
  [[158, 232], [302, 232], [142, 284], [318, 284], [208, 310], [252, 310]].forEach(([x, y]) => { circle(ctx, x, y, 10, true); circle(ctx, x, y, 10); circle(ctx, x, y, 3); });
  line(ctx, [[196, 306], [184, 342], [210, 342], [222, 306]]); line(ctx, [[264, 306], [276, 342], [250, 342], [238, 306]]);
  rect(ctx, 168, 342, 46, 10); rect(ctx, 246, 342, 46, 10);

  line(ctx, [[390, 158], [430, 158], [444, 174], [444, 224], [430, 238], [390, 238], [380, 224], [380, 174], [390, 158]]);
  rect(ctx, 394, 174, 34, 44, true); rect(ctx, 394, 174, 34, 44);
  line(ctx, [[404, 238], [404, 252], [426, 252], [426, 238]]);
  line(ctx, [[394, 252], [438, 252], [448, 272], [448, 316], [432, 330], [398, 330], [386, 316], [386, 272], [394, 252]]);
  rect(ctx, 400, 272, 34, 32); line(ctx, [[386, 278], [368, 296], [368, 332]]); line(ctx, [[448, 278], [466, 296], [466, 332]]);
  line(ctx, [[406, 330], [396, 358], [418, 358], [424, 330]]); line(ctx, [[432, 330], [444, 358], [466, 358]]); circle(ctx, 416, 328, 9);

  const pulse = state === "scanning" ? 3 * Math.sin(time * 4) : 0;
  ctx.strokeStyle = accent;
  ctx.fillStyle = accent;
  [[230, 82], [230, 244], [418, 286]].forEach(([x, y], index) => {
    const active = state !== "idle" && (state === "live" || Math.floor(time * 5) % 3 === index);
    circle(ctx, x, y, 6 + (active ? Math.abs(pulse) : 0));
    circle(ctx, x, y, 2, active);
  });
  line(ctx, [[264, 118], [330, 100], [354, 100]]); line(ctx, [[266, 244], [334, 262], [356, 262]]); line(ctx, [[418, 286], [484, 272], [510, 272]]);
  text(ctx, "OPT / DUAL", 360, 104); text(ctx, "ACT-02 / BUS", 362, 266); text(ctx, "LNK-03", 452, 264);

  if (state !== "idle") {
    const speed = state === "scanning" ? 1.7 : 0.35;
    const angle = time * speed - Math.PI * 0.85;
    ctx.beginPath(); ctx.arc(230, 210, 116, angle, angle + (state === "scanning" ? 0.8 : 0.24)); ctx.stroke();
    const x = 230 + Math.cos(angle + 0.8) * 116;
    const y = 210 + Math.sin(angle + 0.8) * 116;
    circle(ctx, x, y, state === "scanning" ? 3 : 2, true);
    text(ctx, state === "scanning" ? "SCAN / ACTIVE" : "LINK / LIVE", 316, 128);
  }
}

function resizeCanvas(item) {
  if (!item.ctx) return;
  const bounds = item.canvas.getBoundingClientRect();
  const ratio = Math.min(window.devicePixelRatio || 1, 2);
  const width = Math.max(1, Math.round(bounds.width * ratio));
  const height = Math.max(1, Math.round(bounds.height * ratio));
  if (item.canvas.width !== width || item.canvas.height !== height) {
    item.canvas.width = width;
    item.canvas.height = height;
  }
  item.ctx.setTransform(width / 560, 0, 0, height / 400, 0, 0);
}

function render(item, state) {
  if (!item.ctx) return;
  resizeCanvas(item);
  drawSentinel(item.ctx, state, elapsed);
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
  let scheduled = false;
  for (const item of sentinels) {
    const state = resolveState(item.element);
    if (!shouldAnimate({ paused, reduced: match.matches, hidden: document.hidden, state })) continue;
    elapsed += delta;
    frames += 1;
    item.element.dataset.simulationState = state;
    item.element.querySelector("[data-sentinel-state]").textContent = state;
    item.element.querySelector("[data-sentinel-frames]").textContent = String(frames).padStart(6, "0");
    render(item, state);
    scheduled = true;
  }
  if (scheduled) {
    document.documentElement.dataset.motionRunning = "true";
    frame = requestAnimationFrame(tick);
  } else {
    stopFrames();
  }
}

function sync() {
  stopFrames();
  const active = sentinels.some((item) => shouldAnimate({
    paused,
    reduced: match.matches,
    hidden: document.hidden,
    state: resolveState(item.element),
  }));
  for (const item of sentinels) {
    const state = resolveState(item.element);
    const animated = shouldAnimate({ paused, reduced: match.matches, hidden: document.hidden, state });
    item.element.dataset.simulationState = match.matches ? "static" : paused ? "paused" : state;
    item.element.querySelector("[data-sentinel-state]").textContent = state;
    item.element.classList.toggle("is-canvas", animated && Boolean(item.ctx));
    if (animated && !item.ctx) {
      try {
        item.ctx = item.canvas.getContext("2d", { alpha: true });
      } catch { item.ctx = null; }
    }
    if (animated && item.ctx) {
      item.element.classList.add("is-canvas");
      render(item, state);
    }
  }
  if (toggle) {
    toggle.disabled = match.matches || (!sentinels.length && !document.querySelector("[data-supernova]"));
    toggle.setAttribute("aria-pressed", String(paused));
    const label = match.matches ? "Статично" : paused ? "Продолжить" : "Пауза";
    toggleLabel.textContent = label;
    toggle.setAttribute("aria-label", match.matches ? "Симуляция отключена системной настройкой reduced motion" : paused ? "Возобновить симуляцию сети" : "Приостановить симуляцию сети");
    toggle.title = match.matches ? "prefers-reduced-motion: reduce" : (!sentinels.length && !document.querySelector("[data-supernova]")) ? "На этой странице нет симуляции" : "Pause / Resume · сохраняется локально";
  }
  document.dispatchEvent(new CustomEvent("auditledger:motion", { detail: { paused, reduced: match.matches, hidden: document.hidden } }));
  if (active) frame = requestAnimationFrame(tick);
}

const items = sentinels.map((element) => ({ element, canvas: element.querySelector("[data-sentinel-canvas]"), ctx: null }));
sentinels.splice(0, sentinels.length, ...items);

toggle?.addEventListener("click", () => {
  paused = !paused;
  try { localStorage.setItem(STORAGE_KEY, paused ? "1" : "0"); } catch { /* Хранилище может быть недоступно в профилях с усиленной защитой. */ }
  sync();
});
match.addEventListener("change", sync);
document.addEventListener("visibilitychange", sync);
window.addEventListener("resize", () => {
  for (const item of sentinels) if (item.element.classList.contains("is-canvas")) render(item, resolveState(item.element));
});
const observer = new MutationObserver((records) => {
  if (records.some((record) => record.target.closest?.(".status"))) sync();
});
observer.observe(document.body, { attributes: true, attributeFilter: ["class"], childList: true, characterData: true, subtree: true });
sync();
