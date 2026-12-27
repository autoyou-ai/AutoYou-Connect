// SPDX-License-Identifier: Apache-2.0
"use strict";
const film = document.getElementById("film"), chapters = document.getElementById("chapters");
const chapterNames = ["Start", "Your computer", "Invite", "Open the app", "Play", "Chat", "Access", "Finish"];
const explanation = document.getElementById("explanation");
const descriptions = [
  "Two people want to try a game. Each opens Connect on their computer.",
  "The host runs the game locally and shares its web address in Connect.",
  "Choose Invite someone. Send the single-use link privately within ten minutes.",
  "The guest joins, chooses the host and clicks Open in Apps.",
  "Local Rally opens in a browser. Each player gets a separate round.",
  "The players can chat or exchange files while they try the game.",
  "The host can change permissions or remove a paired device in Devices.",
  "Keep the host running while your friend plays. Choose Stop sharing when you finish."
];
let localVideo, latest = 0;
async function playAt(time) {
  const request = ++latest;
  try {
    // Simple local HTTP servers may ignore Range requests. In that case,
    // seek in a local copy of the short video after the first chapter click.
    if (time && (!film.seekable.length || film.seekable.end(0) < time)) {
      localVideo ??= (async () => {
        const response = await fetch(film.querySelector("source").src);
        if (!response.ok) throw new Error("Video unavailable");
        const url = URL.createObjectURL(await response.blob());
        film.src = url;
        await new Promise((resolve, reject) => {
          film.addEventListener("loadedmetadata", resolve, {once:true});
          film.addEventListener("error", reject, {once:true});
        });
      })();
      await localVideo;
    }
    if (request !== latest) return;
    film.currentTime = time;
    await film.play();
  } catch (error) {
    if (request === latest && error.name !== "AbortError") explanation.textContent = "Use the video controls to play this chapter, or save the video below.";
  }
}
fetch("scenes.json").then(response => { if (!response.ok) throw new Error("Chapter data unavailable"); return response.json(); }).then(scenes => {
  let start = 0;
  const entries = scenes.map((scene, index) => {
    const time = start; start += scene.seconds;
    const button = document.createElement("button"); button.type = "button";
    button.textContent = String(index + 1).padStart(2, "0") + " / " + chapterNames[index];
    button.setAttribute("aria-label", "Play chapter " + (index + 1) + ": " + chapterNames[index]);
    button.addEventListener("click", () => playAt(time));
    chapters.append(button); return {time,button};
  });
  let previous = -1;
  const update = () => {
    let active = 0; entries.forEach((entry,index) => { if (film.currentTime >= entry.time) active = index; });
    if (active === previous) return;
    previous = active;
    explanation.textContent = descriptions[active];
    entries.forEach((entry,index) => entry.button.setAttribute("aria-current", index === active ? "true" : "false"));
  };
  film.addEventListener("timeupdate",update); update();
}).catch(() => { chapters.textContent = "Use the video controls to watch the complete story."; });
const direct = document.getElementById("direct"), relay = document.getElementById("relay");
function showPath(useRelay) {
  direct.setAttribute("aria-pressed",useRelay ? "false" : "true"); relay.setAttribute("aria-pressed",useRelay ? "true" : "false");
  document.getElementById("diagram").classList.toggle("relay",useRelay);
  document.getElementById("path-title").textContent = useRelay ? "Encrypted relay path" : "Direct path";
  document.getElementById("path-copy").textContent = useRelay ? "A relay carries the traffic when a direct path is unavailable." : "The two devices can reach each other directly.";
}
direct.addEventListener("click",() => showPath(false)); relay.addEventListener("click",() => showPath(true));
