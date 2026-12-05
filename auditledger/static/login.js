import { collapseStar } from "./supernova.js";

const form = document.querySelector(".login form");
const message = document.getElementById("login-message");
const button = form.querySelector("button");
const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");

function showError(detail) {
  message.textContent = detail;
  message.hidden = false;
  button.disabled = false;
  form.removeAttribute("aria-busy");
  form.elements.password.focus();
  form.elements.password.select();
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (button.disabled) return;
  button.disabled = true;
  form.setAttribute("aria-busy", "true");
  message.hidden = true;

  let result;
  const controller = new AbortController();
  const requestTimer = setTimeout(() => controller.abort(), 12000);
  try {
    const response = await fetch(form.action, {
      method: "POST",
      body: new URLSearchParams(new FormData(form)),
      headers: { Accept: "application/json" },
      mode: "same-origin",
      redirect: "error",
      signal: controller.signal,
    });
    result = await response.json();
    if (!response.ok) {
      showError(typeof result.detail === "string" ? result.detail : "Проверьте данные для входа.");
      return;
    }
  } catch {
    showError("Не удалось связаться с сервером. Попробуйте ещё раз.");
    return;
  } finally {
    clearTimeout(requestTimer);
  }

  if (result.location === "/account" || result.location === "/account/mfa") {
    window.location.replace(result.location);
    return;
  }
  if (result.location !== "/welcome") {
    showError("Не удалось открыть рабочую область.");
    return;
  }
  form.elements.password.value = "";
  if (!reducedMotion.matches) await collapseStar();
  window.location.replace("/welcome");
});
