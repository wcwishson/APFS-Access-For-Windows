// APFS Access dashboard renderer.
//
// The host (Rust, WebView2) owns all state and logic. It calls `apfs.render(viewModel)` with the whole
// view model whenever something changes; this file only draws it. Elements are reconciled in place by
// key, so an update never rebuilds the page: no flicker, scroll position, focus and open expanders kept.
// User actions go back as `{type: "action", id}` through window.ipc.postMessage (wry) - the host maps the
// id to an operation. Nothing here talks to the service.
//
// View model:
//   { theme: "dark"|"light", summary, busy, busyText, rescanEnabled, update: {label, hint, enabled}|null, diskImages: Menu|null, settings: Menu,
//     drives: [Node], isLooking, footer, toast: string|null, toastId: number, dialog: Dialog|null }
//   Node      a drive, container or volume of the tree, see drives.js
//   Card      { key, title, letter|null, letterId|null, palette: "Green"|"Blue"|"Yellow"|"Orange"|"Red"|"Gray",
//               stateText, summary, reconnecting, space: {text, fraction}|null,
//               primary: Action|null, openId|null, ejectId|null, locks (an encrypted image is locked, not ejected),
//               menu: Menu|null } - a volume and its everyday buttons
//   Action    { id, label, accent?, tooltip?, disabled? }
//   Dialog    { id, title, text, rows?: [{title, time: ms|null, actions: [Action]}],
//               fields: [{key, label, value, options?: [[value, label]], check? (a box to tick),
//               secret? (a password), must? (the exact text it needs), list? (several names, one per line),
//               units? (a number and its unit), resize? (see drives.js)}], facts?: [[label, value]], icon?, confirm: string|null,
//               danger, close, stays? (the next sheet takes its place) }
//               - answered once with {type: "dialog", id, values: {key: value}|null}
//             | { id, title, icon, progress } - follows work, see drives.js
//   Menu      [ {id, label, checked?, disabled?, items?: Menu} | {separator: true} ]
"use strict";

const apfs = (() => {
  const $ = (id) => document.getElementById(id);
  let model = null;
  let toastTimer = 0;
  let lastToastId = -1;

  function post(message) {
    const text = JSON.stringify(message);
    if (window.ipc && window.ipc.postMessage) window.ipc.postMessage(text);
    else if (window.apfsPreview) window.apfsPreview(message);
  }

  function action(id) {
    if (id) post({ type: "action", id });
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function setText(node, text) {
    const value = text == null ? "" : String(text);
    if (node.textContent !== value) node.textContent = value;
  }

  function setAttr(node, name, value) {
    if (value == null || value === false) {
      if (node.hasAttribute(name)) node.removeAttribute(name);
    } else {
      const text = value === true ? "" : String(value);
      if (node.getAttribute(name) !== text) node.setAttribute(name, text);
    }
  }

  // Keeps `parent`'s keyed children in the order of `items`, reusing existing elements.
  function sync(parent, items, create, update, selector) {
    const existing = new Map();
    for (const child of Array.from(parent.children)) {
      if (!selector || child.matches(selector)) existing.set(child.dataset.key, child);
    }
    let cursor = selector ? null : parent.firstElementChild;
    const wanted = new Set();
    for (const item of items) {
      wanted.add(item.key);
      let node = existing.get(item.key);
      if (!node) {
        node = create(item);
        node.dataset.key = item.key;
      }
      update(node, item);
      if (selector) {
        parent.appendChild(node);
      } else if (node !== cursor) {
        parent.insertBefore(node, cursor);
      } else {
        cursor = cursor.nextElementSibling;
      }
    }
    for (const [key, node] of existing) if (!wanted.has(key)) node.remove();
  }

  function setButton(button, act, fallbackLabel) {
    button.hidden = !act;
    if (!act) return;
    setText(button, act.label || fallbackLabel);
    setAttr(button, "title", act.tooltip || null);
    button.disabled = !!act.disabled || !!(model && model.busy);
    button.classList.toggle("accent", !!act.accent);
    button.dataset.action = act.id;
  }

  function onClickAction(button) {
    button.addEventListener("click", () => action(button.dataset.action));
  }

  // ----- menus -----
  const menu = $("menu");
  let menuOwner = null;
  let menuStack = [];

  function hasItems(items) {
    return Array.isArray(items) && items.some((i) => !i.separator);
  }

  function trimSeparators(items) {
    const out = [];
    for (const item of items || []) {
      if (item.separator && (out.length === 0 || out[out.length - 1].separator)) continue;
      out.push(item);
    }
    while (out.length && out[out.length - 1].separator) out.pop();
    return out;
  }

  function openMenu(owner, items, level = 0) {
    if (!hasItems(items)) return;
    if (level === 0) {
      menuStack = [];
      menuOwner = owner;
      owner.setAttribute("aria-expanded", "true");
    }
    menuStack = menuStack.slice(0, level);
    menuStack.push(items);
    drawMenu(owner);
  }

  function drawMenu(anchor) {
    const items = trimSeparators(menuStack[menuStack.length - 1]);
    menu.textContent = "";
    if (menuStack.length > 1) {
      const back = el("button", "item");
      back.append(el("span", "check", ""), el("span", "label", "Back"));
      back.addEventListener("click", () => { menuStack.pop(); drawMenu(anchor); });
      menu.append(back, el("div", "sep"));
    }
    for (const item of items) {
      if (item.separator) { menu.append(el("div", "sep")); continue; }
      const row = el("button", "item");
      row.setAttribute("role", item.checked == null ? "menuitem" : "menuitemcheckbox");
      if (item.checked != null) row.setAttribute("aria-checked", item.checked ? "true" : "false");
      row.disabled = !!item.disabled;
      row.append(el("span", "check", item.checked ? "" : ""), el("span", "label", item.label));
      if (item.items) {
        row.append(el("span", "sub", ""));
        row.addEventListener("click", () => { menuStack.push(item.items); drawMenu(anchor); });
      } else {
        row.addEventListener("click", () => { closeMenu(); action(item.id); });
      }
      menu.append(row);
    }
    menu.hidden = false;
    const rect = anchor.getBoundingClientRect();
    const width = menu.offsetWidth;
    const height = menu.offsetHeight;
    let left = Math.min(rect.right - width, window.innerWidth - width - 8);
    left = Math.max(8, left);
    let top = rect.bottom + 4;
    if (top + height > window.innerHeight - 8) top = Math.max(8, rect.top - height - 4);
    menu.style.left = `${left}px`;
    menu.style.top = `${top}px`;
    const first = menu.querySelector(".item:not(:disabled)");
    if (first) first.focus();
  }

  function closeMenu() {
    if (menu.hidden) return;
    menu.hidden = true;
    menu.textContent = "";
    if (menuOwner) {
      menuOwner.setAttribute("aria-expanded", "false");
      if (document.activeElement === document.body) menuOwner.focus();
    }
    menuOwner = null;
    menuStack = [];
  }

  document.addEventListener("mousedown", (e) => {
    if (!menu.hidden && !menu.contains(e.target) && e.target !== menuOwner) closeMenu();
  });
  window.addEventListener("blur", closeMenu);
  window.addEventListener("resize", closeMenu);
  $("disk-detail").addEventListener("scroll", closeMenu, { passive: true });
  document.addEventListener("keydown", (e) => {
    if (menu.hidden) return;
    const rows = Array.from(menu.querySelectorAll(".item:not(:disabled)"));
    const index = rows.indexOf(document.activeElement);
    if (e.key === "Escape") { e.preventDefault(); closeMenu(); }
    else if (e.key === "ArrowDown") { e.preventDefault(); (rows[index + 1] || rows[0])?.focus(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); (rows[index - 1] || rows[rows.length - 1])?.focus(); }
    else if (e.key === "Tab") closeMenu();
  });

  function menuButton(className, glyph, label) {
    const button = el("button", className, glyph);
    button.setAttribute("aria-haspopup", "menu");
    button.setAttribute("aria-label", label);
    button.title = label;
    button.addEventListener("click", () => {
      if (menuOwner === button) closeMenu();
      else openMenu(button, button._menu);
    });
    return button;
  }

  function setMenu(button, items) {
    button._menu = items;
    button.hidden = !hasItems(items);
    button.disabled = !!(model && model.busy);
  }

  // ----- volumes -----
  function createVolume() {
    const row = el("div", "volume");
    const dot = el("div", "dot");
    const main = el("div", "main");
    const line1 = el("div", "line1");
    const name = el("div", "name");
    const letter = el("button", "chip");
    letter.title = "Change drive letter";
    onClickAction(letter);
    const pill = el("span", "pill");
    line1.append(name, letter, pill);
    const summary = el("div", "summary");
    const space = el("div", "space");
    const bar = el("div", "bar");
    const fill = el("span");
    bar.append(fill);
    const spaceText = el("span");
    space.append(bar, spaceText);
    main.append(line1, summary, space);

    const actions = el("div", "actions");
    const primary = el("button");
    onClickAction(primary);
    const open = el("button", null, "Open");
    open.title = "Open in File Explorer";
    onClickAction(open);
    const eject = el("button");
    onClickAction(eject);
    const more = menuButton("icon", "", "More actions for this volume");
    actions.append(primary, open, eject, more);

    row.append(dot, main, actions);
    Object.assign(row, { _name: name, _letter: letter, _pill: pill, _summary: summary, _fill: fill,
      _spaceText: spaceText, _primary: primary, _open: open, _eject: eject, _more: more });
    return row;
  }

  function updateVolume(row, v) {
    setAttr(row, "data-palette", v.palette || "Gray");
    setAttr(row, "data-reconnecting", !!v.reconnecting);
    setAttr(row, "data-hidden-space", !v.space);
    setText(row._name, v.title);
    row._letter.hidden = !v.letter;
    setText(row._letter, v.letter ? `${v.letter}:` : "");
    row._letter.dataset.action = v.letterId || "";
    row._letter.disabled = !v.letterId || !!model.busy;
    setText(row._pill, v.stateText);
    setText(row._summary, v.summary);
    if (v.space) {
      const percent = Math.max(0, Math.min(1, v.space.fraction || 0)) * 100;
      row._fill.style.width = `${percent.toFixed(1)}%`;
      setText(row._spaceText, v.space.text);
    }
    setButton(row._primary, v.primary);
    setButton(row._open, v.openId ? { id: v.openId, label: "Open", tooltip: "Open in File Explorer" } : null);
    const [eject, tooltip] = v.locks ? ["Lock", "Finish saving and lock this image"] : ["Eject", "Finish saving and disconnect this volume"];
    setButton(row._eject, v.ejectId ? { id: v.ejectId, label: eject, tooltip } : null);
    setMenu(row._more, v.menu);
  }

  // Draws rows that have no identity of their own: the first stays the first.
  function syncRows(parent, rows, create, update) {
    sync(parent, rows.map((row, i) => ({ key: String(i), row })), create, (node, item) => update(node, item.row));
  }

  function row(className, ...children) {
    const node = el("div", className);
    node.append(...children.map(([tag, name]) => el(tag, name)));
    return node;
  }

  // ----- dialog -----
  const dialog = $("dialog");
  let dialogId = null;
  let answeredId = null;

  function answer(values) {
    if (dialogId === null) return;
    post({ type: "dialog", id: dialogId, values });
    // The host may still send a frame or two with the dialog that was just answered.
    answeredId = dialogId;
    dialogId = null;
    if (values && dialog._stays) dialog.querySelectorAll("button, input, select").forEach((node) => { node.disabled = true; });
    else dialog.close();
  }

  // The start of every sheet: an icon beside the title and the text.
  function sheetHead(next) {
    const head = el("div", "sheet-head");
    const words = el("div");
    words.append(el("h2", null, next.title));
    if (next.text) words.append(el("p", null, next.text));
    if (next.icon) head.append(apfs.drives.icon(next.icon));
    head.append(words);
    return head;
  }

  // A name from a Mac may hold its accents as extra characters, or several spaces that show as one.
  const plain = (text) => text.normalize().replace(/\s+/g, " ").trim();

  function showDialog(next) {
    if (!next) {
      dialogId = null;
      if (dialog.open) dialog.close();
      return;
    }
    if (next.progress) {
      dialogId = null;
      apfs.drives.showProgress(dialog, next, sheetHead);
      if (!dialog.open) {
        dialog.showModal();
        dialog._work.buttons.firstChild?.focus();
      }
      return;
    }
    if (next.id === dialogId || next.id === answeredId) return;
    dialogId = next.id;
    dialog._stays = !!next.stays;
    dialog._work = null;
    closeMenu();
    const form = el("form");
    form.append(sheetHead(next));
    if (next.facts) form.append(factList(next.facts));
    if (next.rows) {
      const list = el("div", "rows");
      syncRows(list, next.rows, () => row("row", ["span", "name"], ["span", "time"], ["div", "actions"]), (line, r) => {
        setText(line.children[0], r.title);
        setText(line.children[1], r.time ? new Date(r.time).toLocaleString() : "");
        for (const { id, label, harms } of r.actions) {
          const button = el("button", harms ? "harms" : null, label);
          button.type = "button";
          button.addEventListener("click", () => { answer(null); action(id); });
          line.children[2].append(button);
        }
      });
      form.append(list);
    }
    const inputs = {};
    const checks = [];
    for (const field of next.fields || []) {
      const special = apfs.drives.field(field);
      if (special) {
        inputs[field.key] = special.input;
        if (special.isReady) checks.push(special.isReady);
        form.append(special.node);
        continue;
      }
      const label = el("label", field.check ? "check" : null, field.label);
      const input = el(field.options ? "select" : "input");
      if (field.check || field.secret) input.type = field.check ? "checkbox" : "password";
      if (field.must) checks.push(() => plain(input.value) === plain(field.must));
      else if (!field.check && !field.options) checks.push(() => field.secret ? input.value : input.value.trim());
      input.spellcheck = false;
      for (const [value, text] of field.options || []) {
        const option = el("option", null, text);
        option.value = value;
        input.append(option);
      }
      input.value = field.value;
      inputs[field.key] = field.must ? { value: field.must } : input;
      if (field.check) label.prepend(input);
      else label.append(input);
      form.append(label);
    }
    const bar = el("div", "buttons");
    if (next.confirm) {
      const confirm = el("button", next.danger ? "danger" : "accent", next.confirm);
      confirm.type = "submit";
      const allow = () => { confirm.disabled = !checks.every((isReady) => isReady()); };
      form.addEventListener("input", allow);
      allow();
      bar.append(confirm);
    }
    const close = el("button", null, next.close);
    close.type = "button";
    close.addEventListener("click", () => answer(null));
    bar.prepend(close);
    form.append(bar);
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      answer(Object.fromEntries(Object.entries(inputs).map(([key, input]) =>
        [key, input.type === "checkbox" ? (input.checked ? "on" : "") : input.value])));
    });
    dialog.replaceChildren(form);
    if (!dialog.open) dialog.showModal();
    const first = form.querySelector("input, select") || form.querySelector("button");
    first?.focus();
    first?.select?.();
  }

  function factList(facts) {
    const list = el("dl", "facts");
    for (const [label, value] of facts) list.append(el("dt", null, label), el("dd", null, value));
    return list;
  }

  dialog.addEventListener("cancel", (e) => {
    e.preventDefault();
    // Esc while work runs only puts the sheet away; the first button does that.
    if (dialogId === null) dialog._work?.buttons.firstChild?.click();
    else answer(null);
  });

  // ----- page -----
  function render(next) {
    model = next;
    document.documentElement.dataset.theme = next.theme === "light" ? "light" : "dark";
    setText($("summary"), next.summary);
    $("busy").classList.toggle("on", !!next.busy);
    setText($("busy-text"), next.busy ? next.busyText : "");
    $("rescan").disabled = !next.rescanEnabled || !!next.busy;
    const update = $("update");
    update.hidden = !next.update;
    if (next.update) {
      setText(update, next.update.label);
      update.title = next.update.hint;
      update.disabled = !next.update.enabled;
    }
    const diskImages = $("disk-images");
    setMenu(diskImages, next.diskImages);
    setMenu($("settings"), next.settings);
    $("settings").hidden = false;
    apfs.drives.render(next.drives || [], next.isLooking, !!next.busy);
    setText($("footer"), next.footer);
    if (next.toast && next.toastId !== lastToastId) {
      lastToastId = next.toastId;
      const toast = $("toast");
      toast.textContent = next.toast;
      toast.classList.add("on");
      clearTimeout(toastTimer);
      toastTimer = setTimeout(() => toast.classList.remove("on"), Math.max(1800, 60 * next.toast.length));
    }
    if (menuOwner && !document.body.contains(menuOwner)) closeMenu();
    showDialog(next.dialog);
  }

  $("update").addEventListener("click", () => action("install-update"));
  $("rescan").addEventListener("click", () => action("rescan"));
  $("disk-images").addEventListener("click", (e) => {
    const b = e.currentTarget;
    if (menuOwner === b) closeMenu(); else openMenu(b, b._menu);
  });
  $("settings").addEventListener("click", (e) => {
    const b = e.currentTarget;
    if (menuOwner === b) closeMenu(); else openMenu(b, b._menu);
  });
  document.addEventListener("contextmenu", (e) => {
    if (!e.target.closest(".facts")) e.preventDefault();
  });
  window.addEventListener("load", () => post({ type: "ready" }));

  return { render, action, el, row, setText, setAttr, setButton, onClickAction, createVolume, updateVolume, sync, syncRows };
})();
