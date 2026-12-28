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

// The preview stores a color preference only. It is independent of the installed app.
const schemes = {
  light: "Light with violet", dark: "Dark blue and purple", crimson: "Black and red",
  neon: "Green and cyan", retro: "Parchment and rust", orbit: "Ice blue on navy"
};
const os = window.matchMedia("(prefers-color-scheme: dark)");
const swatches = document.querySelector(".swatches");
const viewer = document.getElementById("viewer");
const chat = document.getElementById("theme-preview");
const choice = "connect-site-theme";
let selected = "system";

function mark(buttons, key, value) {
  buttons.forEach((button) => button.setAttribute("aria-pressed", String(button.dataset[key] === value)));
}
function changePicture(image, url) {
  if (image.getAttribute("src") === url) return;
  image.classList.remove("show");
  image.onload = () => image.classList.add("show");
  image.src = url;
}
function drawTheme() {
  const id = selected === "system" ? (os.matches ? "dark" : "light") : selected;
  document.documentElement.dataset.theme = id;
  document.querySelector('meta[name="theme-color"]').content =
    getComputedStyle(document.documentElement).getPropertyValue("--paper").trim();
  mark(swatches.querySelectorAll("button"), "palette", selected);
  changePicture(chat, "assets/themes/" + id + ".jpg");
  document.getElementById("theme-caption").textContent = schemes[id] +
    (selected === "system" ? ". Follows your system." : ". This changes the preview only.");
}
if (swatches && chat) {
  try {
    const saved = localStorage.getItem(choice);
    if (Object.prototype.hasOwnProperty.call(schemes, saved)) selected = saved;
  } catch (_) { /* Storage can be disabled. */ }
  swatches.hidden = false;
  swatches.querySelectorAll("button").forEach((button) => button.addEventListener("click", () => {
    selected = button.dataset.palette;
    try { localStorage.setItem(choice, selected); } catch (_) {}
    drawTheme();
  }));
  drawTheme();
  os.addEventListener("change", () => { if (selected === "system") drawTheme(); });
}
if (viewer) {
  const buttons = document.querySelectorAll("[data-view]");
  document.querySelector("#desktop .picker").hidden = false;
  buttons.forEach((button) => button.addEventListener("click", () => {
    const view = button.dataset.view;
    mark(buttons, "view", view);
    const full = view === "full";
    changePicture(viewer, "assets/viewer-" + view + ".png");
    viewer.alt = full ? "Local Rally fills the display with the Connect controls hidden." :
      "A window showing Captain Cache's Local Rally with zoom, full screen and leave controls.";
    document.getElementById("view-caption").textContent = full ?
      "Full screen hides the Connect toolbar. Different screen shapes can leave black bars." :
      "The viewer opens in a window with zoom and fit controls.";
  }));
}

const accessPreview = document.querySelector("#agents .picker");
if (accessPreview) {
  const caption = document.getElementById("access-caption");
  const examples = {
    none: caption.textContent,
    view: "Your friend can ask how many laps to race, read the rules and download the track files. They can keep copies.",
    edit: "Your friend can also change the start time, update the rules and add a new track. They cannot delete items.",
    admin: "Your friend can also delete shared items, including ones you added. They cannot grant access or change the model."
  };
  const buttons = accessPreview.querySelectorAll("[data-access]");
  buttons.forEach((button) => button.addEventListener("click", () => {
    mark(buttons, "access", button.dataset.access);
    caption.textContent = examples[button.dataset.access];
  }));
  accessPreview.hidden = false;
}
