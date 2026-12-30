// Development preview only (not shipped): renders sample view models without the Rust host.
"use strict";
(() => {
  // preview.html#light,erase picks what to show.
  const wanted = decodeURIComponent(location.hash).slice(1).split(",");
  let theme = wanted.includes("light") ? "light" : "dark";
  // Made by the test `the_samples_of_the_preview_are_written` in src/drives.rs.
  const { drives, dialogs, settings, diskImages, footer } = window.apfsSamples;
  let tips = !wanted.includes("notips");
  let dialog = dialogs[wanted[1]] || null;
  let step = 0;
  let toastId = 0;
  let toast = null;

  function model() {
    const reconnecting = step % 2 === 1;
    return {
      theme,
      summary: reconnecting ? "2 APFS volumes mounted · Reconnecting after sleep…" : "2 APFS volumes mounted",
      busy: reconnecting,
      busyText: reconnecting ? "Reconnecting after sleep…" : "",
      rescanEnabled: true,
      update: wanted.includes("update") ? { label: "Relaunch to update", hint: "APFS Access 2.1 is ready.", enabled: true } : null,
      diskImages, settings, tips, footer,
      drives: wanted.includes("empty") ? [] : drives, isLooking: false, dialog,
      toast, toastId,
    };
  }

  window.apfsPreview = (message) => {
    if (message.type !== "action") { dialog = null; return; }
    if (message.id === "theme-light") theme = "light";
    else if (message.id === "theme-dark" || message.id === "theme-system") theme = "dark";
    else if (message.id === "show-tips") tips = !tips;
    else if (message.id === "rescan") step += 1;
    toast = `Action: ${message.id}`;
    toastId += 1;
    apfs.render(model());
  };
  apfs.render(model());
  // What to select, by name, and what to do then.
  if (wanted[2]) setTimeout(() => [...document.querySelectorAll(".line")].find((l) => l.textContent.trim() === wanted[2]).click(), 50);
})();
