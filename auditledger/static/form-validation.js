// The invalid event does not bubble. Open every enclosing section
// before the browser focuses the field and shows its validation message.
document.addEventListener("invalid", (event) => {
  for (let node = event.target.parentElement; node; node = node.parentElement) {
    if (node.localName === "details") node.open = true;
  }
}, true);

// Keep every field visible until this control is operational. The container
// query controls the layout, including when a resized window becomes wide.
document.addEventListener("DOMContentLoaded", () => {
  const optionsToggle = document.getElementById("snapshot-filter-toggle");
  if (optionsToggle) {
    const options = document.getElementById(optionsToggle.getAttribute("aria-controls"));
    const subnet = options.querySelector("#snapshot-subnet");
    const order = options.querySelector("#snapshot-sort");
    const expand = (open) => {
      optionsToggle.setAttribute("aria-expanded", String(open));
      optionsToggle.textContent = open ? "Скрыть фильтры" : "Ещё фильтры";
    };
    const showActive = () => {
      if (subnet.value || order.value !== "recent" || subnet.hasAttribute("aria-invalid")) expand(true);
    };
    expand(false);
    showActive();
    optionsToggle.hidden = false;
    optionsToggle.addEventListener("click", () => expand(optionsToggle.getAttribute("aria-expanded") !== "true"));
    options.addEventListener("input", showActive);
    options.addEventListener("invalid", () => expand(true), true);
    window.addEventListener("pageshow", showActive);
  }
}, { once: true });
