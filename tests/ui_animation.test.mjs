import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const temporaryModules = [];

function importUi(name) {
  const directory = fs.mkdtempSync(path.join(ROOT, "tests", ".ui-animation-"));
  temporaryModules.push(directory);
  fs.cpSync(path.join(ROOT, "auditledger", "static"), directory, { recursive: true });
  fs.writeFileSync(path.join(directory, "package.json"), '{"type":"module"}\n');
  return import(pathToFileURL(path.join(directory, name)).href);
}

process.on("exit", () => {
  for (const directory of temporaryModules) fs.rmSync(directory, { recursive: true, force: true });
});

class Events {
  constructor() {
    this.listeners = new Map();
  }

  addEventListener(type, callback, options = {}) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push({ callback, once: Boolean(options?.once) });
  }

  removeEventListener(type, callback) {
    const listeners = this.listeners.get(type) || [];
    this.listeners.set(type, listeners.filter((item) => item.callback !== callback));
  }

  dispatchEvent(event) {
    event.target ||= this;
    for (const item of [...(this.listeners.get(event.type) || [])]) {
      if (item.once) this.removeEventListener(event.type, item.callback);
      item.callback.call(this, event);
    }
    return !event.defaultPrevented;
  }
}

function event(type, properties = {}) {
  return {
    type,
    defaultPrevented: false,
    preventDefault() { this.defaultPrevented = true; },
    ...properties,
  };
}

class Classes {
  constructor() { this.values = new Set(); }
  add(...names) { names.forEach((name) => this.values.add(name)); }
  remove(...names) { names.forEach((name) => this.values.delete(name)); }
  contains(name) { return this.values.has(name); }
}

class Styles {
  constructor() { this.values = new Map(); }
  setProperty(name, value) { this.values.set(name, value); }
  removeProperty(name) { this.values.delete(name); }
}

class Media extends Events {
  constructor(matches) {
    super();
    this.matches = matches;
  }

  change(matches) {
    this.matches = matches;
    this.dispatchEvent(event("change", { matches }));
  }
}

function expose(t, values) {
  const previous = new Map(Object.keys(values).map((key) => [key, Object.getOwnPropertyDescriptor(globalThis, key)]));
  Object.assign(globalThis, values);
  t.after(() => {
    for (const [key, descriptor] of previous) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else delete globalThis[key];
    }
  });
}

function animationFrames() {
  let sequence = 0;
  const pending = new Map();
  const request = (callback) => {
    pending.set(++sequence, callback);
    return sequence;
  };
  const cancel = (id) => pending.delete(id);
  const flush = () => {
    for (const [id, callback] of [...pending]) {
      pending.delete(id);
      callback(16);
    }
  };
  return { pending, request, cancel, flush };
}

function portalFixture(t, storedPause) {
  const camera = { style: new Styles() };
  const hero = new Events();
  hero.querySelector = (selector) => selector === ".portal-camera" ? camera : null;
  hero.getBoundingClientRect = () => ({ left: 0, top: 0, width: 200, height: 100 });
  const pointerMotion = new Media(true);
  const reducedMotion = new Media(false);
  const document = new Events();
  document.hidden = false;
  document.documentElement = { classList: new Classes() };
  document.querySelectorAll = () => [];
  document.querySelector = (selector) => selector === ".portal-hero" ? hero : null;
  const raf = animationFrames();
  const window = new Events();
  window.matchMedia = (query) => query.includes("no-preference") ? pointerMotion : reducedMotion;
  window.requestAnimationFrame = raf.request;
  window.cancelAnimationFrame = raf.cancel;
  const localStorage = { getItem: () => storedPause };
  expose(t, {
    window,
    document,
    localStorage,
    matchMedia: window.matchMedia,
    requestAnimationFrame: raf.request,
    cancelAnimationFrame: raf.cancel,
  });
  return { camera, hero, pointerMotion, document, raf };
}

function pointer(hero) {
  hero.dispatchEvent(event("pointermove", { pointerType: "mouse", clientX: 150, clientY: 75 }));
}

test("portal parallax honors persisted Global Pause before the first pointer event", async (t) => {
  const fixture = portalFixture(t, "1");
  await importUi("portal-depth.js");
  pointer(fixture.hero);
  assert.equal(fixture.raf.pending.size, 0);
});

test("portal motion event resets pause, resumes once, and coalesces pointer RAF", async (t) => {
  const fixture = portalFixture(t, "0");
  await importUi("portal-depth.js");
  pointer(fixture.hero);
  pointer(fixture.hero);
  assert.equal(fixture.raf.pending.size, 1);

  fixture.document.dispatchEvent(event("auditledger:motion", { detail: { paused: true } }));
  assert.equal(fixture.raf.pending.size, 0);
  pointer(fixture.hero);
  assert.equal(fixture.raf.pending.size, 0);

  fixture.document.dispatchEvent(event("auditledger:motion", { detail: { paused: false } }));
  pointer(fixture.hero);
  pointer(fixture.hero);
  assert.equal(fixture.raf.pending.size, 1);
  fixture.raf.flush();
  assert.equal(fixture.camera.style.values.get("--camera-x"), "-2.25deg");
  assert.equal(fixture.camera.style.values.get("--camera-y"), "1.5deg");
});

test("portal reduced-motion changes reset and restore parallax without extra RAF", async (t) => {
  const fixture = portalFixture(t, "0");
  await importUi("portal-depth.js");
  pointer(fixture.hero);
  fixture.raf.flush();
  fixture.pointerMotion.change(false);
  assert.equal(fixture.raf.pending.size, 0);
  assert.equal(fixture.camera.style.values.size, 0);
  pointer(fixture.hero);
  assert.equal(fixture.raf.pending.size, 0);
  fixture.pointerMotion.change(true);
  pointer(fixture.hero);
  assert.equal(fixture.raf.pending.size, 1);
});

function welcomeFixture(t, { reduced = false, withContinue = true } = {}) {
  const page = { classList: new Classes() };
  const motion = new Media(reduced);
  const button = new Events();
  button.hidden = false;
  const projects = {
    focusCount: 0,
    focus() { this.focusCount += 1; document.activeElement = this; },
  };
  const document = new Events();
  document.documentElement = page;
  document.activeElement = button;
  document.getElementById = (id) => {
    if (id === "welcome-continue") return withContinue ? button : null;
    if (id === "available-projects") return projects;
    return null;
  };
  const window = new Events();
  const replacements = [];
  const timers = new Map();
  let timerSequence = 0;
  window.matchMedia = () => motion;
  window.history = { replaceState: (_state, _title, url) => replacements.push(url) };
  window.setTimeout = (callback) => {
    timers.set(++timerSequence, callback);
    return timerSequence;
  };
  window.clearTimeout = (id) => timers.delete(id);
  expose(t, { window, document, matchMedia: window.matchMedia });
  return { page, motion, button, projects, document, window, replacements, timers };
}

test("welcome leaves Tab and focus navigation intact while assembly is running", async (t) => {
  const fixture = welcomeFixture(t);
  await importUi("welcome.js");
  fixture.document.dispatchEvent(event("DOMContentLoaded"));
  assert.ok(fixture.page.classList.contains("assembling"));
  const tab = event("keydown", { key: "Tab" });
  fixture.window.dispatchEvent(tab);
  assert.equal(tab.defaultPrevented, false);
  assert.ok(fixture.page.classList.contains("assembling"));
});

test("welcome ignores standalone Shift and Shift+Tab until an explicit skip", async (t) => {
  const fixture = welcomeFixture(t);
  await importUi("welcome.js");
  fixture.document.dispatchEvent(event("DOMContentLoaded"));

  const shift = event("keydown", { key: "Shift", shiftKey: true });
  fixture.window.dispatchEvent(shift);
  assert.equal(shift.defaultPrevented, false);
  assert.ok(fixture.page.classList.contains("assembling"));
  assert.deepEqual(fixture.replacements, []);

  const tab = event("keydown", { key: "Tab", shiftKey: true });
  fixture.window.dispatchEvent(tab);
  assert.equal(tab.defaultPrevented, false);
  assert.ok(fixture.page.classList.contains("assembling"));
  assert.deepEqual(fixture.replacements, []);

  const enter = event("keydown", { key: "Enter" });
  fixture.window.dispatchEvent(enter);
  assert.equal(enter.defaultPrevented, true);
  assert.equal(fixture.page.classList.contains("assembling"), false);
  assert.deepEqual(fixture.replacements, ["/"]);
});

test("welcome never eats form input, link activation, or a composition event", async (t) => {
  const fixture = welcomeFixture(t);
  await importUi("welcome.js");
  fixture.document.dispatchEvent(event("DOMContentLoaded"));
  for (const options of [
    { key: "Ж", target: { tagName: "INPUT" } },
    { key: "Enter", target: { tagName: "A" } },
    { key: " ", target: { tagName: "SUMMARY" } },
    { key: "Enter", target: { tagName: "BUTTON" } },
    { key: "Enter", isComposing: true },
    { key: "ArrowDown" },
  ]) {
    const keydown = event("keydown", options);
    fixture.window.dispatchEvent(keydown);
    assert.equal(keydown.defaultPrevented, false);
    assert.equal(fixture.page.classList.contains("assembling"), true);
  }
  assert.deepEqual(fixture.replacements, []);
});

test("welcome skips assembly when pause was saved on the previous page", async (t) => {
  const fixture = welcomeFixture(t);
  fixture.window.localStorage = { getItem: key => key === "auditledger.motion.paused" ? "1" : null };
  await importUi("welcome.js");
  fixture.document.dispatchEvent(event("DOMContentLoaded"));
  assert.deepEqual(fixture.replacements, ["/"]);
  assert.equal(fixture.timers.size, 0);
  assert.equal(fixture.page.classList.contains("assembling"), false);
});

test("welcome timer finishes assembly without a keyboard command", async (t) => {
  const fixture = welcomeFixture(t);
  await importUi("welcome.js");
  fixture.document.dispatchEvent(event("DOMContentLoaded"));
  assert.equal(fixture.timers.size, 1);
  assert.deepEqual(fixture.replacements, []);

  const [finishTimer] = fixture.timers.values();
  finishTimer();
  assert.equal(fixture.page.classList.contains("assembling"), false);
  assert.deepEqual(fixture.replacements, ["/"]);
  assert.equal(fixture.timers.size, 0);
});

test("welcome continue hides itself and transfers focus to available projects", async (t) => {
  const fixture = welcomeFixture(t);
  await importUi("welcome.js");
  fixture.document.dispatchEvent(event("DOMContentLoaded"));
  fixture.button.dispatchEvent(event("click"));
  assert.equal(fixture.button.hidden, true);
  assert.equal(fixture.projects.focusCount, 1);
  assert.equal(fixture.page.classList.contains("assembling"), false);
  assert.deepEqual(fixture.replacements, ["/"]);
  assert.equal(fixture.timers.size, 0);
});

test("welcome reduced motion finishes synchronously without timer or continue dependency", async (t) => {
  const fixture = welcomeFixture(t, { reduced: true, withContinue: false });
  await importUi("welcome.js");
  assert.equal(fixture.page.classList.contains("assembling"), false);
  assert.deepEqual(fixture.replacements, ["/"]);
  fixture.document.dispatchEvent(event("DOMContentLoaded"));
  assert.equal(fixture.timers.size, 0);
});

test("welcome missing continue fails closed without a console exception", async (t) => {
  const fixture = welcomeFixture(t, { withContinue: false });
  await importUi("welcome.js");
  fixture.document.dispatchEvent(event("DOMContentLoaded"));
  assert.equal(fixture.page.classList.contains("assembling"), false);
  assert.deepEqual(fixture.replacements, ["/"]);
  assert.equal(fixture.timers.size, 0);
});

function loginFixture(t) {
  const page = { classList: new Classes() };
  const reducedMotion = new Media(false);
  const document = new Events();
  document.hidden = false;
  document.documentElement = page;
  const message = { hidden: true, textContent: "" };
  const button = { disabled: false };
  const password = { value: "secret", focus() {}, select() {} };
  const form = new Events();
  form.action = "https://audit.invalid/login";
  form.elements = { password };
  form.querySelector = () => button;
  form.setAttribute = () => {};
  form.removeAttribute = () => {};

  let releaseCollapse;
  const collapseFinished = new Promise((resolve) => { releaseCollapse = resolve; });
  const animation = {
    animationName: "supernova-collapse",
    finished: collapseFinished,
    effect: { getComputedTiming: () => ({ progress: 0 }) },
  };
  const canvas = new Events();
  const remnant = { getAnimations: () => [animation] };
  const star = {
    classList: new Classes(),
    dataset: {},
    style: new Styles(),
    querySelector: (selector) => selector === ".portal-canvas" ? canvas : remnant,
    closest: () => null,
  };
  document.querySelectorAll = (selector) => selector === "[data-supernova]" ? [star] : [];
  document.querySelector = (selector) => selector === ".login form" ? form : null;
  document.getElementById = (id) => id === "login-message" ? message : null;

  const replacements = [];
  const window = new Events();
  window.matchMedia = () => reducedMotion;
  window.location = { replace: (url) => replacements.push(url) };
  const raf = animationFrames();
  window.requestAnimationFrame = raf.request;
  window.cancelAnimationFrame = raf.cancel;
  const localStorage = { getItem: () => "0" };
  const fetch = async (resource) => {
    if (String(resource).includes("supernova.wasm")) return { ok: false };
    assert.equal(String(resource), form.action);
    return { ok: true, json: async () => ({ location: "/welcome" }) };
  };
  class FormData {
    constructor(value) { assert.equal(value, form); }
  }
  expose(t, {
    window,
    document,
    localStorage,
    matchMedia: window.matchMedia,
    requestAnimationFrame: raf.request,
    cancelAnimationFrame: raf.cancel,
    fetch,
    FormData,
  });
  t.after(() => releaseCollapse());
  return { form, page, password, replacements, releaseCollapse };
}

const flushPromises = () => new Promise((resolve) => setImmediate(resolve));

test("successful login awaits the existing collapse before navigating to welcome", async (t) => {
  const fixture = loginFixture(t);
  await importUi("login.js");
  fixture.form.dispatchEvent(event("submit"));
  await flushPromises();
  assert.deepEqual(fixture.replacements, []);
  assert.equal(fixture.password.value, "");
  assert.ok(fixture.page.classList.contains("login-success"));
  fixture.releaseCollapse();
  await flushPromises();
  await flushPromises();
});

test("collapse completion navigates exactly once to welcome", async (t) => {
  const fixture = loginFixture(t);
  await importUi("login.js");
  fixture.form.dispatchEvent(event("submit"));
  await flushPromises();
  assert.deepEqual(fixture.replacements, []);
  fixture.releaseCollapse();
  await flushPromises();
  await flushPromises();
  assert.deepEqual(fixture.replacements, ["/welcome"]);
  assert.equal(fixture.password.value, "");
});
