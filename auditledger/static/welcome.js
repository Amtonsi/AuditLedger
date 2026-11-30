const page = document.documentElement;
const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
let timer;

function finish() {
  window.clearTimeout(timer);
  window.removeEventListener("keydown", skip);
  motion.removeEventListener("change", finish);
  page.classList.remove("assembling");
  window.history.replaceState(null, "", "/");
}

function skip(event) {
  event.preventDefault();
  finish();
}

if (motion.matches) {
  finish();
} else {
  page.classList.add("assembling");
  window.addEventListener("keydown", skip);
  motion.addEventListener("change", finish, { once: true });
  document.addEventListener("DOMContentLoaded", () => {
    if (!page.classList.contains("assembling")) return;
    document.getElementById("welcome-continue").addEventListener("click", finish, { once: true });
    timer = window.setTimeout(finish, 4700);
  }, { once: true });
}
