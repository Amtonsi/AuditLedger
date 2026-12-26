const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const root = path.resolve(__dirname, "../auditledger");
const source = fs.readFileSync(path.join(root, "static/form-validation.js"), "utf8");

test("the browser can focus invalid fields inside nested details on all pages", () => {
  const base = fs.readFileSync(path.join(root, "templates/base.html"), "utf8");
  const style = base.indexOf("{% block navigation_styles %}");
  const script = base.indexOf(`<script src="{{ url_for('static', path='/form-validation.js') }}"></script>`);
  assert.ok(style >= 0 && script > style && script < base.indexOf("/app.css"));
  const handlers = {};
  const document = {
    addEventListener(name, fn, capture) { handlers[name] = {fn, capture}; },
  };
  vm.runInNewContext(source, {document});
  const form = {localName: "form"};
  // The invalid event does not bubble. Keep the browser's built-in validation.
  assert.equal(handlers.invalid?.capture, true);
  const outer = {localName: "details", open: false, parentElement: form};
  const inner = {localName: "details", open: false, parentElement: outer};
  const group = {localName: "div", parentElement: inner};
  const field = {localName: "input", parentElement: group};
  handlers.invalid.fn({target: field});
  assert.equal(inner.open, true);
  assert.equal(outer.open, true);
  assert.equal(group.open, undefined);
  outer.open = false;
  const wrapped = {localName: "form", parentElement: outer};
  handlers.invalid.fn({target: {parentElement: wrapped}});
  assert.equal(outer.open, true);
  outer.open = false;
  handlers.invalid.fn({target: {parentElement: form}});
  assert.equal(outer.open, false);
});

test("task and profile editors keep the default while accepting positive 32-bit values", () => {
  for (const page of ["tasks", "assessment_profiles"]) {
    const template = fs.readFileSync(path.join(root, "templates", page + ".html"), "utf8");
    const inputs = template.match(/<input\b[^>]*name="parallelism"[^>]*>/g);
    assert.equal(inputs.length, 1);
    assert.match(inputs[0], /min="1"/);
    assert.match(inputs[0], /max="2147483647"/);
    assert.match(inputs[0], /draft\.get\('parallelism', 4\)/);
  }
});
