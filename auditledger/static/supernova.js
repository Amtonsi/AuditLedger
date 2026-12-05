import { createPlasmaRenderer } from "./star-renderer.js";

const star = document.querySelector(".portal-star");
const canvas = star.querySelector(".portal-canvas");
const remnant = star.querySelector(".portal-remnant");
const page = document.documentElement;
const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
let engine;
let renderer;
let triedRenderer = false;
let collapse;
let frame;
let lastFrame;
let elapsed = 0;
let inView = true;

function draw(timestamp) {
  const delta = lastFrame === undefined ? 0 : (timestamp - lastFrame) / 1000;
  elapsed += delta;
  lastFrame = timestamp;
  const angle = engine.star_angle(elapsed);
  const progress = collapse?.effect.getComputedTiming().progress ?? 0;
  const scale = engine.star_scale(elapsed) * engine.star_contract(progress);
  const brightness = engine.star_brightness(elapsed);
  star.style.setProperty("--star-angle", `${angle}turn`);
  star.style.setProperty("--star-scale", scale);
  star.style.setProperty("--star-brightness", brightness);
  star.style.setProperty("--star-halo", engine.star_halo(elapsed));
  star.style.setProperty("--star-depth", `${72 * engine.star_recoil(elapsed, 1.6)}px`);
  star.style.setProperty("--star-pitch", `${18 * engine.star_recoil(elapsed, 1.64)}deg`);
  star.style.setProperty("--star-yaw", `${-22 * engine.star_recoil(elapsed, 1.54)}deg`);
  if (renderer) {
    const birth = page.classList.contains("assembling") ? engine.star_recoil(elapsed, 0.82) : 0;
    const recoil = engine.star_recoil(elapsed, 1.6);
    renderer.render(delta, elapsed, {
      pitch: engine.star_pitch(elapsed) + 0.78 * birth,
      yaw: engine.star_yaw(elapsed) - 0.92 * birth,
      roll: angle * Math.PI * 2,
      depth: 0.23 * birth + 0.18 * recoil,
      scale,
      brightness,
    });
  }
  frame = requestAnimationFrame(draw);
}

export async function collapseStar() {
  page.classList.add("login-success");
  collapse = remnant.getAnimations?.().find((animation) => animation.animationName === "supernova-collapse");
  if (!collapse) return;
  let timer;
  try {
    await Promise.race([
      collapse.finished.catch(() => {}),
      new Promise((resolve) => { timer = setTimeout(resolve, 1000); }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function syncMotion() {
  cancelAnimationFrame(frame);
  lastFrame = undefined;
  if (reducedMotion.matches) star.classList.remove("is-live", "is-rendered");
  if (engine && inView && !document.hidden && !reducedMotion.matches) {
    if (!triedRenderer) {
      triedRenderer = true;
      try {
        renderer = createPlasmaRenderer(canvas, engine);
      } catch {
        // The prepared image also works when WebGL cannot render the plasma.
      }
    }
    frame = requestAnimationFrame((timestamp) => {
      draw(timestamp);
      star.classList.add("is-live");
      star.classList.toggle("is-rendered", Boolean(renderer));
    });
  }
}

async function loadEngine() {
  try {
    const response = await fetch(new URL("./supernova.wasm", import.meta.url));
    if (!response.ok) return;
    const { instance } = await WebAssembly.instantiate(await response.arrayBuffer());
    engine = instance.exports;
    syncMotion();
  } catch {
    // The CSS animation is already running when WebAssembly is unavailable.
  }
}

document.addEventListener("visibilitychange", syncMotion);
reducedMotion.addEventListener("change", syncMotion);
canvas.addEventListener("webglcontextlost", (event) => {
  event.preventDefault();
  renderer = null;
  star.classList.remove("is-rendered");
});
canvas.addEventListener("webglcontextrestored", () => {
  triedRenderer = false;
  syncMotion();
});
new ResizeObserver(() => renderer?.resize()).observe(remnant);
if (star.closest(".workspace-sky")) {
  new IntersectionObserver(([entry]) => {
    inView = entry.isIntersecting;
    syncMotion();
  }).observe(star);
}
loadEngine();
