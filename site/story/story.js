// SPDX-License-Identifier: Apache-2.0
"use strict";
const film = document.getElementById("film"), chapters = document.getElementById("chapters");
const chapterNames = ["The idea", "Your host", "Invite", "Open the app", "Play", "Stay together", "Access", "Connect"];
fetch("scenes.json").then(response => { if (!response.ok) throw new Error("Chapter data unavailable"); return response.json(); }).then(scenes => {
  let start = 0;
  const entries = scenes.map((scene, index) => {
    const time = start; start += scene.seconds;
    const button = document.createElement("button"); button.type = "button";
    button.textContent = String(index + 1).padStart(2, "0") + " / " + chapterNames[index];
    button.setAttribute("aria-label", "Play chapter " + (index + 1) + ": " + chapterNames[index]);
    button.addEventListener("click", () => { film.currentTime = time; film.play().catch(() => {}); });
    chapters.append(button); return {time,button};
  });
  const update = () => {
    let active = 0; entries.forEach((entry,index) => { if (film.currentTime >= entry.time) active = index; });
    entries.forEach((entry,index) => entry.button.setAttribute("aria-current", index === active ? "true" : "false"));
  };
  film.addEventListener("timeupdate",update); update();
}).catch(() => { chapters.textContent = "Use the video controls to watch the complete story."; });
const direct = document.getElementById("direct"), relay = document.getElementById("relay");
function showPath(useRelay) {
  direct.setAttribute("aria-pressed",useRelay ? "false" : "true"); relay.setAttribute("aria-pressed",useRelay ? "true" : "false");
  document.getElementById("diagram").classList.toggle("relay",useRelay);
  document.getElementById("path-title").textContent = useRelay ? "Encrypted relay path" : "Direct peer path";
  document.getElementById("path-copy").textContent = useRelay ? "Fallback when a compatible direct route is unavailable. Metadata may be visible." : "Used when the endpoints can reach each other.";
}
direct.addEventListener("click",() => showPath(false)); relay.addEventListener("click",() => showPath(true));
