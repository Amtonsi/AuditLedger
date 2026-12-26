// The invalid event does not bubble. Open every enclosing section
// before the browser focuses the field and shows its validation message.
document.addEventListener("invalid", (event) => {
  for (let node = event.target.parentElement; node; node = node.parentElement) {
    if (node.localName === "details") node.open = true;
  }
}, true);
