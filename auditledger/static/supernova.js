import { createPlasmaRenderer } from "./star-renderer.js";

const STORAGE_KEY = "auditledger.motion.paused";
const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
const page = document.documentElement;
const scenes = [...document.querySelectorAll("[data-supernova]")].map((star) => ({
  star,
  canvas: star.querySelector(".portal-canvas"),
  remnant: star.querySelector(".portal-remnant"),
  engine: null,
  renderer: null,
  triedRenderer: false,
  collapse: null,
  frame: 0,
  lastFrame: undefined,
  elapsed: 0,
  frames: 0,
  paused: false,
  compact: Boolean(star.closest(".workspace-sky")),
  inView: true,
}));
let enginePromise;

function loadEngine() {
  if (!enginePromise) {
    enginePromise = (async () => {
      try {
        const response = await fetch(new URL("./supernova.wasm", import.meta.url));
        if (!response.ok) return null;
        const { instance } = await WebAssembly.instantiate(await response.arrayBuffer());
        return instance.exports;
      } catch {
        return null;
      }
    })();
  }
  return enginePromise;
}

function shouldRun(scene) {
  return !scene.paused && !reducedMotion.matches && !document.hidden && scene.inView;
}

function stop(scene) {
  if (scene.frame) cancelAnimationFrame(scene.frame);
  scene.frame = 0;
  scene.lastFrame = undefined;
  scene.star.dataset.supernovaRunning = "false";
}

function sync(scene) {
  const { star } = scene;
  stop(scene);
  star.classList.remove("is-paused");
  if (reducedMotion.matches) {
    star.classList.remove("is-live", "is-rendered");
    star.dataset.supernovaState = "static";
    return;
  }
  if (!shouldRun(scene)) {
    star.classList.remove("is-live");
    star.classList.add("is-paused");
    star.dataset.supernovaState = scene.paused ? "paused" : "idle";
    return;
  }
  if (scene.engine && !scene.triedRenderer) {
    scene.triedRenderer = true;
    try {
      scene.renderer = createPlasmaRenderer(scene.canvas, scene.engine);
    } catch {
      scene.renderer = null;
    }
  }
  if (!scene.engine) {
    star.classList.remove("is-live", "is-rendered");
    star.dataset.supernovaState = "css";
    star.dataset.supernovaRunning = "css";
    return;
  }
  star.classList.add("is-live");
  star.classList.toggle("is-rendered", Boolean(scene.renderer));
  star.dataset.supernovaState = "live";
  star.dataset.supernovaRunning = "true";
  scene.frame = requestAnimationFrame((timestamp) => draw(scene, timestamp));
}

function draw(scene, timestamp) {
  const { star, engine } = scene;
  const delta = scene.lastFrame === undefined ? 0 : Math.min((timestamp - scene.lastFrame) / 1000, scene.compact ? 0.15 : 0.05);
  // A small project mark needs few updates and no full-size GPU buffer.
  if (scene.compact && scene.lastFrame !== undefined && timestamp - scene.lastFrame < 100) {
    scene.frame = requestAnimationFrame((next) => draw(scene, next));
    return;
  }
  scene.elapsed += delta;
  scene.lastFrame = timestamp;
  scene.frames += 1;
  star.dataset.supernovaFrames = String(scene.frames);
  if (!engine) {
    scene.frame = requestAnimationFrame((next) => draw(scene, next));
    return;
  }
  const angle = engine.star_angle(scene.elapsed);
  const progress = scene.collapse?.effect.getComputedTiming().progress ?? 0;
  const scale = engine.star_scale(scene.elapsed) * engine.star_contract(progress);
  const brightness = engine.star_brightness(scene.elapsed);
  star.style.setProperty("--star-angle", `${angle}turn`);
  star.style.setProperty("--star-scale", scale);
  star.style.setProperty("--star-brightness", brightness);
  star.style.setProperty("--star-halo", engine.star_halo(scene.elapsed));
  star.style.setProperty("--star-depth", `${72 * engine.star_recoil(scene.elapsed, 1.6)}px`);
  star.style.setProperty("--star-pitch", `${18 * engine.star_recoil(scene.elapsed, 1.64)}deg`);
  star.style.setProperty("--star-yaw", `${-22 * engine.star_recoil(scene.elapsed, 1.54)}deg`);
  if (scene.renderer) {
    const birth = page.classList.contains("assembling") ? engine.star_recoil(scene.elapsed, 0.82) : 0;
    const recoil = engine.star_recoil(scene.elapsed, 1.6);
    scene.renderer.render(delta, scene.elapsed, {
      pitch: engine.star_pitch(scene.elapsed) + 0.78 * birth,
      yaw: engine.star_yaw(scene.elapsed) - 0.92 * birth,
      roll: angle * Math.PI * 2,
      depth: 0.23 * birth + 0.18 * recoil,
      scale,
      brightness,
    });
  }
  scene.frame = requestAnimationFrame((next) => draw(scene, next));
}

export async function collapseStar() {
  const scene = scenes[0];
  if (scene?.paused || reducedMotion.matches) return;
  page.classList.add("login-success");
  if (!scene?.remnant) return;
  scene.collapse = scene.remnant.getAnimations?.().find((animation) => animation.animationName === "supernova-collapse");
  if (!scene.collapse) return;
  let timer;
  try {
    await Promise.race([
      scene.collapse.finished.catch(() => {}),
      new Promise((resolve) => { timer = setTimeout(resolve, 1000); }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

for (const scene of scenes) {
  try { scene.paused = localStorage.getItem(STORAGE_KEY) === "1"; } catch { scene.paused = false; }
  if (scene.canvas) {
    scene.canvas.addEventListener("webglcontextlost", (event) => {
      event.preventDefault();
      scene.renderer = null;
      scene.star.classList.remove("is-rendered");
    });
    scene.canvas.addEventListener("webglcontextrestored", () => {
      scene.triedRenderer = false;
      sync(scene);
    });
  }
  if (scene.remnant && window.ResizeObserver) {
    new ResizeObserver(() => scene.renderer?.resize()).observe(scene.remnant);
  }
  if (scene.compact && window.IntersectionObserver) {
    new IntersectionObserver(([entry]) => {
      scene.inView = entry.isIntersecting;
      sync(scene);
    }).observe(scene.star);
  }
  loadEngine().then((engine) => {
    scene.engine = engine;
    sync(scene);
  });
}

document.addEventListener("auditledger:motion", (event) => {
  for (const scene of scenes) {
    scene.paused = Boolean(event.detail?.paused);
    sync(scene);
  }
});
document.addEventListener("visibilitychange", () => scenes.forEach(sync));
reducedMotion.addEventListener("change", () => scenes.forEach(sync));
