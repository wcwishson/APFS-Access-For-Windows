// Development preview only (not shipped): renders sample view models without the Rust host.
"use strict";
(() => {
  const settings = (theme) => [
    { id: "set:startup", label: "Start with Windows", checked: true },
    { id: "set:minimized", label: "Start minimized to the tray", checked: false },
    { label: "Theme", items: [
      { id: "theme:system", label: "Follow Windows", checked: false },
      { id: "theme:light", label: "Light", checked: theme === "light" },
      { id: "theme:dark", label: "Dark", checked: theme === "dark" },
    ] },
    { separator: true },
    { id: "set:update", label: "Check for updates" },
    { id: "set:report", label: "Copy GitHub report" },
    { id: "set:json", label: "Copy technical details (JSON)" },
    { id: "set:github", label: "Open GitHub page" },
  ];
  // preview.html#light,erase picks what to show.
  const wanted = decodeURIComponent(location.hash).slice(1).split(",");
  let theme = wanted.includes("light") ? "light" : "dark";
  // Made by the test `the_samples_of_the_preview_are_written` in src/drives.rs.
  const { drives, dialogs } = window.apfsSamples;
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
      diskImages: [
        { id: "img:encrypted", label: "Open encrypted disk image…" },
        { id: "img:fusion", label: "Open Fusion image pair…" },
        { id: "img:system", label: "Browse macOS System/Data image…" },
        { label: "Image encryption", items: [
          { id: "img:password", label: "Change password…" },
          { id: "img:rotate", label: "Rotate encryption key…" },
        ] },
      ],
      settings: settings(theme),
      drives: wanted.includes("empty") ? [] : drives, isLooking: false, dialog,
      footer: "APFS Access 2.0",
      toast, toastId,
    };
  }

  window.apfsPreview = (message) => {
    if (message.type !== "action") { dialog = null; return; }
    if (message.id === "theme:light") theme = "light";
    else if (message.id === "theme:dark" || message.id === "theme:system") theme = "dark";
    else if (message.id === "rescan") step += 1;
    toast = `Action: ${message.id}`;
    toastId += 1;
    apfs.render(model());
  };
  apfs.render(model());
  // What to select, by name, and what to do then.
  if (wanted[2]) setTimeout(() => [...document.querySelectorAll(".line")].find((l) => l.textContent.trim() === wanted[2]).click(), 50);
})();
