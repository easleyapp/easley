(() => {
  const page = document.querySelector("[data-domain-progress]");
  if (!page) return;
  const message = page.querySelector("[data-domain-progress-message]");
  const checked = page.querySelector("[data-domain-last-check]");
  let dirty = false;
  let stopped = false;
  let changed = false;

  page.addEventListener("input", () => { dirty = true; });
  page.addEventListener("change", () => { dirty = true; });
  page.addEventListener("submit", () => { stopped = true; });

  function offerRefresh(text) {
    if (!message) return;
    const link = document.createElement("a");
    const url = new URL(window.location.href);
    url.search = "";
    link.href = url.href;
    link.textContent = "Refresh progress";
    link.className = "underline underline-offset-4";
    message.replaceChildren(document.createTextNode(text + " "), link);
  }

  async function check() {
    if (stopped) return;
    if (!document.hidden) {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 15000);
      try {
        const response = await fetch(page.dataset.domainProgress, {
          credentials: "same-origin",
          cache: "no-store",
          redirect: "error",
          headers: { Accept: "application/json" },
          signal: controller.signal
        });
        if (stopped) return;
        if ([401, 403, 404].includes(response.status)) {
          stopped = true;
          offerRefresh("Sign in again or refresh to check access to this domain.");
          return;
        }
        if (!response.ok) throw new Error("Progress unavailable");
        const progress = await response.json();
        if (stopped) return;
        if (typeof progress.version !== "string") throw new Error("Invalid progress");
        if (checked && typeof progress.checked === "string" && progress.checked) {
          checked.textContent = "Last checked " + progress.checked;
        }
        if (progress.version !== page.dataset.domainVersion) {
          changed = true;
          const focused = document.activeElement;
          const editing = focused && focused.matches("input, select, textarea, button");
          const selecting = window.getSelection()?.toString();
          if (!dirty && !editing && !selecting) {
            stopped = true;
            const url = new URL(window.location.href);
            url.search = "";
            window.location.replace(url.href);
            return;
          }
          offerRefresh("Setup has changed. Your current form has been left untouched.");
        } else if (!changed && message) {
          message.textContent = "Progress is up to date. Easley keeps checking if you close this page.";
        }
      } catch {
        if (!stopped && !changed) offerRefresh("Progress updates are temporarily unavailable.");
      } finally {
        clearTimeout(timeout);
      }
    }
    if (!stopped) setTimeout(check, 8000);
  }
  setTimeout(check, 8000);
})();
