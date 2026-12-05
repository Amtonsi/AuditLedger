(() => {
  const form = document.querySelector("[data-session-seconds]");
  if (!form) return;

  const csrf = form.elements.csrf.value;
  const activityInterval = 3000;
  const statusInterval = 15000;
  let deadline = Date.now() + Number(form.dataset.sessionSeconds) * 1000;
  let lastActivityRequest = 0;
  let statusTimer;
  let activityTimer;
  let busy = false;
  let stopped = false;

  function returnToLogin() {
    stopped = true;
    clearTimeout(statusTimer);
    clearTimeout(activityTimer);
    window.location.replace("/?session=expired");
  }

  async function checkSession(activity = false) {
    if (stopped || busy) return;
    busy = true;
    if (activity) lastActivityRequest = Date.now();
    const started = Date.now();
    const controller = new AbortController();
    const requestTimer = setTimeout(() => controller.abort(), 5000);
    try {
      const response = await fetch("/session/activity", activity ? {
        method: "POST", body: new URLSearchParams({csrf}), cache: "no-store",
        signal: controller.signal,
      } : {
        headers: {"X-CSRF-Token": csrf}, cache: "no-store", signal: controller.signal,
      });
      if (response.status === 401 || response.status === 403) return returnToLogin();
      if (response.ok) {
        const {seconds_left: secondsLeft} = await response.json();
        if (!Number.isFinite(secondsLeft) || secondsLeft < 0) throw new TypeError("Invalid session duration");
        deadline = started + secondsLeft * 1000;
      } else if (Date.now() >= deadline) return returnToLogin();
    } catch {
      if (Date.now() >= deadline) return returnToLogin();
    } finally {
      clearTimeout(requestTimer);
      busy = false;
      if (!stopped) scheduleStatus();
    }
  }

  function scheduleStatus() {
    clearTimeout(statusTimer);
    statusTimer = setTimeout(() => checkSession(), Math.max(250, Math.min(statusInterval, deadline - Date.now())));
  }

  function recordActivity(event) {
    if (!event.isTrusted || document.hidden || stopped || activityTimer) return;
    activityTimer = setTimeout(async () => {
      activityTimer = undefined;
      if (busy) return recordActivity(event);
      if (!document.hidden) await checkSession(true);
    }, Math.max(busy ? 250 : 0, lastActivityRequest + activityInterval - Date.now()));
  }

  for (const name of ["pointermove", "pointerdown", "keydown", "wheel", "input"]) {
    document.addEventListener(name, recordActivity, {passive: true});
  }
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) checkSession();
  });
  window.addEventListener("pageshow", (event) => {
    if (event.persisted) checkSession();
  });
  scheduleStatus();
})();
