import "./supernova.js";

const STORAGE_KEY = "auditledger.motion.paused";
const hero = document.querySelector(".portal-hero");
const camera = hero?.querySelector(".portal-camera");
const motion = window.matchMedia("(hover: hover) and (pointer: fine) and (prefers-reduced-motion: no-preference)");
let paused = false;
try { paused = localStorage.getItem(STORAGE_KEY) === "1"; } catch { paused = false; }
let frame;

function resetCamera() {
  if (!camera) return;
  window.cancelAnimationFrame(frame);
  camera.style.removeProperty("--camera-x");
  camera.style.removeProperty("--camera-y");
}

if (hero && camera) {
  hero.addEventListener("pointermove", (event) => {
    if (paused || !motion.matches || event.pointerType === "touch") return;

    window.cancelAnimationFrame(frame);
    frame = window.requestAnimationFrame(() => {
      const bounds = hero.getBoundingClientRect();
      const x = (event.clientX - bounds.left) / bounds.width - 0.5;
      const y = (event.clientY - bounds.top) / bounds.height - 0.5;
      camera.style.setProperty("--camera-x", `${-9 * x}deg`);
      camera.style.setProperty("--camera-y", `${6 * y}deg`);
    });
  });
  hero.addEventListener("pointerleave", resetCamera);
  motion.addEventListener("change", resetCamera);
  document.addEventListener("auditledger:motion", (event) => {
    paused = Boolean(event.detail?.paused);
    resetCamera();
  });
}
