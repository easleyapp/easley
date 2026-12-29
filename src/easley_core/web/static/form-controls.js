(() => {
  for (const button of document.querySelectorAll("[data-password-toggle]")) {
    const field = document.getElementById(button.getAttribute("aria-controls"));
    const label = field.labels[0].textContent.toLowerCase();
    button.addEventListener("click", () => {
      const reveal = field.type === "password";
      field.type = reveal ? "text" : "password";
      button.textContent = reveal ? "Hide" : "Show";
      button.setAttribute("aria-label", `${button.textContent} ${label}`);
    });
    field.classList.add("pr-18");
    button.setAttribute("aria-label", `Show ${label}`);
    button.hidden = false;
  }

  for (const control of document.querySelectorAll("[data-code-field]")) {
    const fallback = control.querySelector("[data-code-fallback]");
    const field = fallback.querySelector("input");
    const form = field.form;
    const autoSubmit = control.hasAttribute("data-code-auto-submit");
    if (autoSubmit && !form.requestSubmit) continue;

    const group = control.querySelector("template").content.cloneNode(true);
    const cells = [...group.querySelectorAll("input")];

    function fillCode(raw, index) {
      const digits = raw.replace(/[^0-9]/g, "").slice(0, cells.length);
      const start = digits.length === cells.length ? 0 : index;
      const end = Math.min(start + digits.length, cells.length);
      for (let position = start; position < end; position++) {
        cells[position].value = digits[position - start];
        cells[position].removeAttribute("aria-invalid");
      }
      if (autoSubmit && digits && cells.every((cell) => cell.value)) {
        form.requestSubmit();
      } else if (end > start) {
        cells[end < cells.length ? end : end - 1].focus();
      }
    }

    cells.forEach((cell, index) => {
      cell.value = field.value[index] || "";
      cell.addEventListener("focus", () => cell.select());
      cell.addEventListener("input", () => {
        const value = cell.value;
        cell.value = "";
        fillCode(value, index);
      });
      cell.addEventListener("paste", (event) => {
        event.preventDefault();
        fillCode(event.clipboardData.getData("text"), index);
      });
      cell.addEventListener("keydown", (event) => {
        if (event.key === "Backspace" && !cell.value && index > 0) {
          event.preventDefault();
          cells[index - 1].value = "";
          cells[index - 1].focus();
        }
      });
    });

    form.addEventListener("submit", () => {
      field.value = cells.map((cell) => cell.value).join("");
    });
    field.type = "hidden";
    fallback.hidden = true;
    control.append(group);
  }
})();
