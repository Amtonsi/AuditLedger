const page = document.documentElement;
const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
let timer;
let continueButton;

function finish() {
  window.clearTimeout(timer);
  window.removeEventListener("keydown", skip);
  motion.removeEventListener("change", finish);
  const moveFocus = continueButton && document.activeElement === continueButton;
  if (continueButton) continueButton.hidden = true;
  page.classList.remove("assembling");
  window.history.replaceState(null, "", "/");
  if (moveFocus) document.getElementById("available-projects")?.focus();
}

function skip(event) {
  if (event.key === "Tab" || event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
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
    continueButton = document.getElementById("welcome-continue");
    if (!continueButton) {
      finish();
      return;
    }
    continueButton.hidden = false;
    continueButton.addEventListener("click", finish, { once: true });
    timer = window.setTimeout(finish, 4700);
  }, { once: true });
}
