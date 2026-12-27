// SPDX-License-Identifier: Apache-2.0
"use strict";
document.querySelectorAll("[data-copy]").forEach((button) => {
  const label = button.textContent;
  button.addEventListener("click", async () => {
    const source = document.getElementById(button.dataset.copy);
    const status = document.getElementById("copy-status");
    if (!source || !status) return;
    try {
      await navigator.clipboard.writeText(source.textContent.trim());
      button.textContent = "Copied";
      status.textContent = "Command copied to clipboard.";
    } catch (_) {
      const selection = window.getSelection();
      const range = document.createRange();
      range.selectNodeContents(source);
      selection.removeAllRanges();
      selection.addRange(range);
      button.textContent = "Command selected";
      status.textContent = "Use your system copy shortcut to copy the selected command.";
    }
    window.setTimeout(() => { button.textContent = label; }, 2500);
  });
});
