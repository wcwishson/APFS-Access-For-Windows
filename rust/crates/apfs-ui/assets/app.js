// APFS Access dashboard renderer.
//
// The host (Rust, WebView2) owns all state and logic. It calls `apfs.render(viewModel)` with the whole
// view model whenever something changes; this file only draws it. Elements are reconciled in place by
// key, so an update never rebuilds the page: no flicker, scroll position, focus and open expanders kept.
// User actions go back as `{type: "action", id}` through window.ipc.postMessage (wry) - the host maps the
// id to an operation. Nothing here talks to the service.
//
// View model:
//   { theme: "dark"|"light", language: "en"|"fr"|... (the texts come in English, words.js translates them), tips: whether explanations are shown, summary, busy, busyText, rescanEnabled, update: {label, hint, enabled}|null, diskImages: Menu|null, settings: Menu,
//     drives: [Node], isLooking, problem: string|null, version, toast: string|null, toastId: number, dialog: Dialog|null }
//   Node      a drive, container or volume of the tree, see drives.js
//   Card      { key, title, letter|null, letterId|null, palette: "Green"|"Blue"|"Yellow"|"Orange"|"Red"|"Gray",
//               stateText, summary, reconnecting, space: {text, fraction}|null,
//               primary: Action|null, openId|null, ejectId|null, locks (an encrypted image is locked, not ejected),
//               menu: Menu|null } - a volume and its everyday buttons
//   Action    { id, label, accent?, tooltip?, disabled? }
//   Dialog    { id, title, text, rows?: [{title, time: ms|null, actions: [Action]}],
//               fields: [{key, label, value, options?: [[value, label]], check? (a box to tick),
//               secret? (a password), must? (the exact text it needs), list? (several names, one per line),
//               units? (a number and its unit), resize? (see drives.js), hint? (a faint line below)}], facts?: [[label, value]],
//               report? (a text to read before it is copied), icon?, confirm: string|null,
//               danger, close, stays? (the next sheet takes its place) }
//               - answered once with {type: "dialog", id, values: {key: value}|null}
//             | { id, title, icon, progress } - follows work, see drives.js
//   Menu      [ {id, label, checked?, disabled?, tip?, reason? (why it is disabled), items?: Menu} | {separator: true} ]
"use strict";

const apfs = (() => {
  const { say } = apfsWords;
  const $ = (id) => document.getElementById(id);
  let model = null;
  let latest = null;
  let isLoading = false;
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
    setTip(button, act.tooltip);
    button.disabled = !!act.disabled || !!(model && model.busy);
    button.classList.toggle("accent", !!act.accent);
    button.dataset.action = act.id;
  }

  function onClickAction(button) {
    button.addEventListener("click", () => action(button.dataset.action));
  }

  // ----- tips -----
  // One quiet label for the whole page. `data-tip` explains and can be turned off in the settings;
  // `data-why` says why something is gray or shows a text that is cut off, so it always appears.
  const tip = $("tip");
  const TIP_DELAY = 500;
  let tipTimer = 0;
  let tipFor = null;

  function hideTip() {
    clearTimeout(tipTimer);
    tipFor?.removeAttribute("aria-describedby");
    tipFor = null;
    if (tip.matches(":popover-open")) tip.hidePopover();
  }

  // `data-full` is the whole of a text and only needed where it is cut off.
  const TIPPED = "[data-tip], [data-why], [data-full]";

  function tipText(node) {
    const isCut = node.dataset.full && node.scrollWidth > node.clientWidth;
    return node.dataset.why || (isCut && node.dataset.full) || (model?.tips !== false && node.dataset.tip) || "";
  }

  function showTip(node) {
    const text = node.isConnected && tipText(node);
    if (!text) return;
    tip.textContent = text;
    tip.style.left = tip.style.top = "0";
    // It lies above everything else, also above an open sheet.
    tip.showPopover();
    node.setAttribute("aria-describedby", "tip");
    const at = node.getBoundingClientRect();
    const [width, height] = [tip.offsetWidth, tip.offsetHeight];
    const panel = node.closest(".menu");
    let left = at.left + at.width / 2 - width / 2;
    let top = at.bottom + 8;
    if (panel) {
      // Beside the menu, so that it hides none of its rows.
      const box = panel.getBoundingClientRect();
      left = box.left - width - 8;
      if (left < 8) left = box.right + 8;
      top = at.top;
    } else if (top + height > window.innerHeight - 8) top = at.top - height - 8;
    tip.style.left = `${Math.max(8, Math.min(left, window.innerWidth - width - 8))}px`;
    tip.style.top = `${Math.max(8, Math.min(top, window.innerHeight - height - 8))}px`;
  }

  function planTip(target) {
    let node = target?.closest?.(TIPPED) || null;
    while (node && !tipText(node)) node = node.parentElement?.closest(TIPPED) || null;
    if (node === tipFor) return;
    hideTip();
    tipFor = node;
    if (node) tipTimer = setTimeout(() => showTip(node), TIP_DELAY);
  }

  document.addEventListener("mouseover", (e) => planTip(e.target));
  document.addEventListener("mouseleave", hideTip);
  document.addEventListener("focusin", (e) => { if (e.target.matches(":focus-visible")) planTip(e.target); });
  // The mouse moves the focus from row to row of a menu; the tip of the new row has begun by then.
  document.addEventListener("focusout", (e) => { if (tipFor?.contains(e.target)) hideTip(); });
  for (const type of ["mousedown", "wheel", "keydown"]) document.addEventListener(type, hideTip, { capture: true, passive: true });
  window.addEventListener("blur", hideTip);

  // `why` wins: a gray button tells its reason, not what it would do.
  function setTip(node, text, why) {
    setAttr(node, "data-tip", text || null);
    setAttr(node, "data-why", why || null);
    if (node === tipFor && tip.matches(":popover-open") && tip.textContent !== tipText(node)) hideTip();
  }

  // The arrow key that leads further in, or back out.
  const onward = (isBack = false) => (apfsWords.isRtl() === isBack ? "ArrowRight" : "ArrowLeft");

  // ----- menus -----
  // As in Windows: one row is marked, the one under the mouse or the one the keys went to. A row with
  // more behind it opens a second panel beside it.
  const HOVER = 200;
  // Time to reach the second panel on a slanted way across other rows.
  const GRACE = 250;
  let menuOwner = null;
  let panels = [];
  let hoverTimer = 0;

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

  const rowsOf = (panel) => Array.from(panel.querySelectorAll(".item"));

  function openMenu(owner, items, byKey) {
    closeMenu();
    if (!hasItems(items)) return;
    menuOwner = owner;
    owner.setAttribute("aria-expanded", "true");
    const panel = addPanel(items, null);
    const at = owner.getBoundingClientRect();
    const [width, height] = [panel.offsetWidth, panel.offsetHeight];
    const below = at.bottom + 4;
    const top = below + height > window.innerHeight - 8 ? at.top - height - 4 : below;
    place(panel, Math.min(apfsWords.isRtl() ? at.left : at.right - width, window.innerWidth - width - 8), top);
    (byKey ? rowsOf(panel)[0] : panel).focus();
  }

  function place(panel, left, top) {
    panel.style.left = `${Math.max(8, left)}px`;
    panel.style.top = `${Math.max(8, Math.min(top, window.innerHeight - panel.offsetHeight - 8))}px`;
  }

  function addPanel(items, parentRow) {
    const panel = el("div", "menu");
    panel.setAttribute("role", "menu");
    panel.tabIndex = -1;
    panel._row = parentRow;
    for (const item of trimSeparators(items)) {
      if (item.separator) { panel.append(el("div", "sep")); continue; }
      const row = el("button", "item");
      row.tabIndex = -1;
      row._item = item;
      row.setAttribute("role", item.checked == null ? "menuitem" : "menuitemcheckbox");
      if (item.checked != null) row.setAttribute("aria-checked", item.checked ? "true" : "false");
      if (item.disabled) row.setAttribute("aria-disabled", "true");
      setTip(row, item.tip, item.disabled && item.reason);
      row.append(el("span", "check", item.checked ? "\uE73E" : ""), el("span", "label", item.label));
      if (item.items) {
        row.append(el("span", "sub", "\uE76C"));
        row.setAttribute("aria-haspopup", "menu");
        row.setAttribute("aria-expanded", "false");
      }
      row.addEventListener("click", (e) => use(row, e.detail === 0));
      row.addEventListener("mousemove", () => mark(row));
      panel.append(row);
    }
    panel.addEventListener("mouseleave", () => {
      // Without the mouse no row is marked, except the one whose panel is open.
      clearTimeout(hoverTimer);
      if (panels.at(-1) === panel) panel.focus();
    });
    document.body.append(panel);
    panels.push(panel);
    return panel;
  }

  // The mouse is on a row: it becomes the marked one, and its panel opens after a moment.
  function mark(row) {
    if (document.activeElement === row) return;
    const level = panels.indexOf(row.parentElement);
    const open = panels[level + 1];
    clearTimeout(hoverTimer);
    row.focus();
    if (open && open._row === row) return;
    hoverTimer = setTimeout(() => {
      if (document.activeElement !== row) return;
      closePanels(level + 1);
      if (row._item.items) openSide(row, false);
    }, open ? GRACE : HOVER);
  }

  function use(row, byKey) {
    const item = row._item;
    if (item.disabled) return;
    if (item.items) return openSide(row, byKey);
    closeMenu();
    action(item.id);
  }

  function openSide(row, byKey) {
    clearTimeout(hoverTimer);
    const level = panels.indexOf(row.parentElement);
    if (panels[level + 1]?._row !== row) {
      closePanels(level + 1);
      row.setAttribute("aria-expanded", "true");
      const panel = addPanel(row._item.items, row);
      const at = row.parentElement.getBoundingClientRect();
      const width = panel.offsetWidth;
      const [right, left] = [at.right - 2, at.left - width + 2];
      // The settings are at the right edge of the window, so it often opens to the left.
      const [fitsRight, fitsLeft] = [right + width <= window.innerWidth - 8, left >= 8];
      const goesLeft = fitsLeft && (apfsWords.isRtl() || !fitsRight);
      place(panel, goesLeft ? left : fitsRight ? right : window.innerWidth - width - 8, row.getBoundingClientRect().top - 5);
    }
    if (byKey) rowsOf(panels[level + 1])[0].focus();
  }

  function closePanels(level) {
    while (panels.length > level) {
      const panel = panels.pop();
      panel._row?.setAttribute("aria-expanded", "false");
      panel.remove();
    }
  }

  function closeMenu() {
    if (!menuOwner) return;
    clearTimeout(hoverTimer);
    hideTip();
    const hadFocus = panels.some((panel) => panel.contains(document.activeElement));
    closePanels(0);
    menuOwner.setAttribute("aria-expanded", "false");
    if (hadFocus) menuOwner.focus();
    menuOwner = null;
  }

  document.addEventListener("mousedown", (e) => {
    if (menuOwner && !e.target.closest(".menu") && !menuOwner.contains(e.target)) closeMenu();
  });
  window.addEventListener("blur", closeMenu);
  window.addEventListener("resize", closeMenu);
  $("disk-detail").addEventListener("scroll", closeMenu, { passive: true });
  document.addEventListener("keydown", (e) => {
    if (!menuOwner) return;
    const marked = document.activeElement?.closest(".item");
    const panel = document.activeElement?.closest(".menu") || panels.at(-1);
    const rows = rowsOf(panel);
    const index = rows.indexOf(marked);
    const parentRow = panel._row;
    const back = () => { closePanels(panels.indexOf(panel)); parentRow.focus(); };
    if (e.key === "Escape") parentRow ? back() : closeMenu();
    else if (e.key === "ArrowDown") (rows[index + 1] || rows[0]).focus();
    else if (e.key === "ArrowUp") (rows[index - 1] || rows.at(-1)).focus();
    else if (e.key === "Home") rows[0].focus();
    else if (e.key === "End") rows.at(-1).focus();
    else if (e.key === onward()) { if (marked?._item.items) openSide(marked, true); }
    else if (e.key === onward(true)) { if (parentRow) back(); }
    else if (e.key === "Tab") closeMenu();
    else return;
    e.preventDefault();
    e.stopPropagation();
  }, true);

  // A click without the mouse, from the keyboard or a screen reader, has no `detail`.
  function opensMenu(button) {
    button.addEventListener("click", (e) => {
      if (menuOwner === button) closeMenu();
      else openMenu(button, button._menu, e.detail === 0);
    });
  }

  function menuButton(className, glyph) {
    const button = el("button", className, glyph);
    button.setAttribute("aria-haspopup", "menu");
    opensMenu(button);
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
    name.dir = "auto";
    const letter = el("button", "chip");
    letter.dir = "ltr";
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
    const open = el("button");
    onClickAction(open);
    const eject = el("button");
    onClickAction(eject);
    const more = menuButton("icon", "");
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
    setTip(row._letter, say("Changes the letter this volume has in File Explorer"));
    setAttr(row._more, "aria-label", say("More actions for this volume"));
    setTip(row._more, say("More actions for this volume"));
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
    setButton(row._open, v.openId ? { id: v.openId, label: say("Open"), tooltip: say("Shows the files in File Explorer") } : null);
    const [eject, tooltip] = v.locks ? ["Lock", "Finishes saving and locks it. The password opens it again."] : ["Eject", "Finishes saving and disconnects this volume. Mount brings it back."];
    setButton(row._eject, v.ejectId ? { id: v.ejectId, label: say(eject), tooltip: say(tooltip) } : null);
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
        setText(line.children[1], r.time ? apfsWords.time(r.time) : "");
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
        // Below the boxes, but above the link that adds one more.
        if (field.hint) special.node.insertBefore(hint(field, special.node), special.node.querySelector(":scope > .link"));
        form.append(special.node);
        continue;
      }
      const label = el("label", field.check ? "check" : null, field.label);
      const input = el(field.options ? "select" : "input");
      if (field.check || field.secret) input.type = field.check ? "checkbox" : "password";
      if (field.must) checks.push(() => plain(input.value) === plain(field.must));
      else if (!field.check && !field.options) checks.push(() => field.secret ? input.value : input.value.trim());
      input.spellcheck = false;
      if (!field.options) input.dir = "auto";
      for (const [value, text] of field.options || []) {
        const option = el("option", null, text);
        option.value = value;
        input.append(option);
      }
      input.value = field.value;
      inputs[field.key] = field.must ? { value: field.must } : input;
      if (field.check) label.prepend(input);
      else label.append(input);
      if (field.hint) label.append(hint(field, label));
      form.append(label);
    }
    if (next.report) {
      const text = el("textarea", "report");
      text.readOnly = true;
      text.value = next.report;
      text.dir = "ltr";
      text.setAttribute("aria-label", say("What is copied"));
      form.append(text);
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

  // The faint line below a box; it goes away with the tips.
  function hint(field, node) {
    const line = el("small", "hint", field.hint);
    line.id = `hint-${field.key}`;
    node.querySelector("input, select")?.setAttribute("aria-describedby", line.id);
    return line;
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
  // The parts of index.html that never change otherwise.
  function setLanguage() {
    const root = document.documentElement;
    [root.lang, root.dir] = [apfsWords.language, apfsWords.isRtl() ? "rtl" : "ltr"];
    setText($("rescan"), say("Rescan"));
    setTip($("rescan"), say("Looks for connected APFS drives again"));
    setTip($("settings"), say("Settings, updates and help"));
    for (const [id, label] of [["settings", "Settings"], ["busy", "Working"], ["disk-tools", "What to do with the selection"], ["disk-tree", "Drives"]]) {
      setAttr($(id), "aria-label", say(label));
    }
  }

  async function render(next) {
    latest = next;
    const wanted = next.language || "en";
    if (isLoading) return;
    if (wanted !== apfsWords.language) {
      isLoading = true;
      // Without its list the window stays readable, in the language it had.
      await apfsWords.load(wanted).catch(() => { latest = { ...latest, language: apfsWords.language }; });
      isLoading = false;
      setLanguage();
      return render(latest);
    }
    draw(apfsWords.localize(next));
  }

  function draw(next) {
    model = next;
    document.documentElement.dataset.theme = next.theme === "light" ? "light" : "dark";
    setAttr(document.documentElement, "data-no-tips", next.tips === false);
    setText($("summary"), next.summary);
    $("busy").classList.toggle("on", !!next.busy);
    setText($("busy-text"), next.busy ? next.busyText : "");
    $("rescan").disabled = !next.rescanEnabled || !!next.busy;
    const update = $("update");
    update.hidden = !next.update;
    if (next.update) {
      setText(update, next.update.label);
      setTip(update, next.update.hint);
      update.disabled = !next.update.enabled;
    }
    // One thing to do needs no menu.
    const [image] = next.diskImages, openImage = $("open-image");
    setText(openImage, say(image.label));
    setTip(openImage, say(image.tip));
    openImage.disabled = !!image.disabled;
    openImage.hidden = false;
    setMenu($("settings"), next.settings);
    $("settings").hidden = false;
    apfs.drives.render(next.drives || [], next.isLooking, !!next.busy);
    setText($("problem"), next.problem || "");
    setText($("version"), next.version);
    if (next.toast && next.toastId !== lastToastId) {
      lastToastId = next.toastId;
      const toast = $("toast");
      toast.textContent = next.toast;
      toast.classList.add("on");
      clearTimeout(toastTimer);
      toastTimer = setTimeout(() => toast.classList.remove("on"), Math.max(1800, 60 * next.toast.length));
    }
    if (menuOwner && (!document.body.contains(menuOwner) || menuOwner.disabled || menuOwner.hidden)) closeMenu();
    if (tipFor && !tipFor.isConnected) hideTip();
    showDialog(next.dialog);
  }

  $("update").addEventListener("click", () => action("install-update"));
  $("rescan").addEventListener("click", () => action("rescan"));
  $("open-image").addEventListener("click", () => action("open-image"));
  opensMenu($("settings"));
  document.addEventListener("contextmenu", (e) => {
    if (!e.target.closest(".facts")) e.preventDefault();
  });
  window.addEventListener("load", () => post({ type: "ready" }));

  return { render, action, onward, el, row, setText, setAttr, setTip, setButton, onClickAction, createVolume, updateVolume, sync, syncRows };
})();
