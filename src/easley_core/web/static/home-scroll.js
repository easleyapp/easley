(() => {
  const link = document.querySelector("[data-home-demo-link]");
  const section = link && document.getElementById(link.hash.slice(1));
  if (!section) return;

  link.addEventListener("click", (event) => {
    if (event.defaultPrevented || event.button !== 0 || event.altKey ||
        event.ctrlKey || event.metaKey || event.shiftKey ||
        window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

    event.preventDefault();
    if (window.location.hash !== link.hash) window.history.pushState(null, "", link.hash);
    section.focus({ preventScroll: true });
    section.scrollIntoView({ behavior: "smooth", block: "start" });
  });
})();
