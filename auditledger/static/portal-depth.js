import "./supernova.js";

const hero = document.querySelector(".portal-hero");
const camera = hero.querySelector(".portal-camera");
const motion = window.matchMedia("(hover: hover) and (pointer: fine) and (prefers-reduced-motion: no-preference)");
let frame;

function resetCamera() {
  window.cancelAnimationFrame(frame);
  camera.style.removeProperty("--camera-x");
  camera.style.removeProperty("--camera-y");
}

hero.addEventListener("pointermove", (event) => {
  if (!motion.matches || event.pointerType === "touch") return;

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
