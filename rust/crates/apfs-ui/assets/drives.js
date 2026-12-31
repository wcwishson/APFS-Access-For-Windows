// The page: a toolbar, the tree of drives on the left, the selected one with its volumes on the right,
// and the sheets that slide over it. It draws what the host sends and keeps only what is selected and folded.
//
//   Node     { key, drive, heading? ("External"), icon, name, isGrey, isMounted?, openId?, ejectId?, subtitle, note|null,
//              capacity, holds, tools: [{icon, label, id, tip} | {icon, label, reason}], bar: [[color, name, size, fraction]],
//              cards: [Card], actions: [Action], facts: [[label, value]], job: {text, palette, id}|null, children: [Node] }
//   progress { running, palette, text, percent|null, log: [text], findings: [[palette, place, text]], more|null, buttons: [Action] }
//   resize   { total, start, now, least, most, first, others: [[start, size]], name, volumes } - bytes; `first` is the size to begin with
"use strict";

apfs.drives = (() => {
  const { say, unit: unitName } = apfsWords;
  const { action, onward, el, row, setText, setAttr, setTip, setButton, onClickAction, createVolume, updateVolume, sync, syncRows } = apfs;
  const $ = (id) => document.getElementById(id);

  // ----- icons -----
  // Line drawings on a 24 grid; the ones of the tree are filled shapes that also look right when large.
  const LINES = {
    add: "M4 7h16v12H4zM12 10v6M9 13h6",
    delete: "M4 7h16v12H4zM9 13h6",
    snapshot: "M4 8h3.5l1.5-2.5h6L16.5 8H20v11H4zM12 16.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z",
    erase: "M3.5 6.5h17v11h-17zM9.7 9.7l4.6 4.6M14.3 9.7l-4.6 4.6",
    resize: "M12 3.5a8.5 8.5 0 1 0 8.5 8.5H12zM15 3.6A8.5 8.5 0 0 1 20.4 9H15z",
    rename: "M4 20l1-4.2L16 4.8l3.2 3.2L8.2 19zM13.7 7.1l3.2 3.2",
    limit: "M4 17a8.5 8.5 0 1 1 16 0M12 16l4-5.5M4 17h2M18 17h2M12 7.5V6",
    check: "M10.5 17a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13zM15.3 15.3L20.5 20.5M7.7 10.7l2 2 3.7-4",
    unmount: "M12 5l7 8H5zM5 16.5h14V19H5z",
    info: "M12 20.5a8.5 8.5 0 1 0 0-17 8.5 8.5 0 0 0 0 17zM12 11v5.5M12 7.5v.5",
  };
  const SHAPES = {
    external: '<rect class="body" x="3" y="6" width="18" height="11" rx="2.2"/><path class="edge" d="M3 13.5h18M12 17v4"/><circle class="light" cx="17.8" cy="15.3" r=".8"/>',
    internal: '<rect class="body" x="5" y="2.5" width="14" height="19" rx="2.2"/><circle class="edge" cx="12" cy="9.5" r="4.2"/><path class="edge" d="M12 9.5l3 5.5"/><circle class="light" cx="16.6" cy="19" r=".8"/>',
    image: '<path class="body" d="M5 4a1.7 1.7 0 0 1 1.7-1.7H14L19 7.3V20a1.7 1.7 0 0 1-1.7 1.7H6.7A1.7 1.7 0 0 1 5 20z"/><path class="edge" d="M14 2.3v5h5"/><circle class="edge" cx="12" cy="14.5" r="3.5"/><circle class="light" cx="12" cy="14.5" r=".9"/>',
    container: '<path class="body" d="M12 2.5l8.5 4.5v10L12 21.5 3.5 17V7z"/><path class="edge" d="M3.5 7l8.5 4.5L20.5 7M12 11.5v10"/>',
    volume: '<path class="body" d="M6 6h12l3 7v4.5A1.5 1.5 0 0 1 19.5 19h-15A1.5 1.5 0 0 1 3 17.5V13z"/><path class="edge" d="M3 13h18"/><circle class="light" cx="17.8" cy="16" r=".9"/>',
  };

  function icon(name) {
    const holder = el("span", `drawing ${SHAPES[name] ? "shape" : "lines"}`);
    holder.setAttribute("aria-hidden", "true");
    // Only the constants above end up here, never anything from a drive.
    holder.innerHTML = `<svg viewBox="0 0 24 24">${SHAPES[name] || `<path d="${LINES[name] || LINES.info}"/>`}</svg>`;
    holder.dataset.icon = name;
    return holder;
  }

  function setIcon(holder, name) {
    if (holder.firstChild?.dataset.icon !== name) holder.replaceChildren(icon(name));
  }

  // ----- the tree -----
  const tree = $("disk-tree");
  const tools = $("disk-tools");
  const detail = $("disk-detail");
  const folded = new Set();
  let roots = [];
  let isBusy = false;
  let selected = null;
  let selectedDrive = null;
  let isChosen = false;

  function* walk(nodes, level = 1, parent = null) {
    for (const node of nodes) {
      yield { node, level, parent };
      if (!folded.has(node.key)) yield* walk(node.children, level + 1, node);
    }
  }

  function find(key, nodes = roots) {
    for (const node of nodes) {
      const found = node.key === key ? node : find(key, node.children);
      if (found) return found;
    }
    return null;
  }

  function select(key, focus) {
    isChosen = true;
    selected = key;
    draw();
    const line = tree.querySelector('[aria-selected="true"]');
    line?.scrollIntoView({ block: "nearest" });
    if (focus) line?.focus();
  }

  function fold(key, isFolded) {
    if (isFolded) folded.add(key);
    else folded.delete(key);
    // What is selected must stay in sight.
    const inside = isFolded && find(selected, find(key)?.children || []);
    if (inside) select(key, true);
    else draw();
  }

  function createLine(item) {
    if (item.heading) return el("div", "heading");
    const line = el("div", "line");
    line.setAttribute("role", "treeitem");
    const triangle = el("span", "triangle");
    triangle.setAttribute("aria-hidden", "true");
    const eject = el("button", "eject");
    eject.append(icon("unmount"));
    eject.tabIndex = -1;
    const name = el("span", "name");
    name.dir = "auto";
    line.append(triangle, el("span", "place"), name, eject);
    line.addEventListener("click", (e) => {
      if (e.target === triangle) fold(line.dataset.key, !folded.has(line.dataset.key));
      else if (eject.contains(e.target)) action(eject.dataset.action);
      else select(line.dataset.key, true);
    });
    line.addEventListener("dblclick", (e) => {
      const node = find(line.dataset.key);
      if (!node || e.target === triangle || eject.contains(e.target)) return;
      if (node.children.length) fold(node.key, !folded.has(node.key));
      else action(node.openId);
    });
    return line;
  }

  function updateLine(line, item) {
    if (item.heading) return setText(line, say(item.heading));
    const { node, level } = item;
    const [triangle, place, name, eject] = line.children;
    const isSelected = node.key === selected;
    setAttr(line, "aria-level", level);
    setAttr(line, "aria-selected", isSelected ? "true" : "false");
    setAttr(line, "aria-expanded", node.children.length ? (folded.has(node.key) ? "false" : "true") : null);
    setAttr(line, "tabindex", isSelected ? "0" : "-1");
    setAttr(line, "data-grey", !!node.isGrey || (node.icon === "volume" && !node.isMounted));
    setTip(line, null, node.note);
    setAttr(name, "data-full", node.name);
    line.style.setProperty("--level", level - 1);
    setAttr(triangle, "data-empty", !node.children.length);
    setIcon(place, node.icon);
    setText(name, node.name);
    eject.hidden = !node.ejectId;
    eject.dataset.action = node.ejectId || "";
    setAttr(eject, "aria-label", say(`Eject ${node.name}`));
    setTip(eject, say(`Ejects ${node.name}`));
  }

  tree.addEventListener("keydown", (e) => {
    const lines = [...walk(roots)];
    const at = lines.findIndex(({ node }) => node.key === selected);
    if (at < 0) return;
    const { node, parent } = lines[at];
    const isOpen = node.children.length > 0 && !folded.has(node.key);
    const to = { ArrowDown: lines[at + 1]?.node, ArrowUp: lines[at - 1]?.node, Home: lines[0].node, End: lines.at(-1).node }[e.key];
    if (to) select(to.key, true);
    else if (e.key === "Enter") action(node.openId);
    else if (e.key === onward() && node.children.length) isOpen ? select(node.children[0].key, true) : fold(node.key, false);
    else if (e.key === onward(true)) isOpen ? fold(node.key, true) : parent && select(parent.key, true);
    else if (!["ArrowDown", "ArrowUp"].includes(e.key)) return;
    e.preventDefault();
  });

  // ----- the width of the drives -----
  const divider = document.getElementById("divider"), side = divider.parentElement;
  const widen = (width) => {
    if (width) side.parentElement.style.setProperty("--side", `${Math.round(width)}px`);
    else side.parentElement.style.removeProperty("--side");
  };
  const keep = () => localStorage.setItem("side", side.parentElement.style.getPropertyValue("--side"));
  widen(parseInt(localStorage.getItem("side"), 10));
  divider.addEventListener("pointerdown", (e) => {
    if (e.button) return;
    e.preventDefault();
    divider.setPointerCapture(e.pointerId);
    divider.classList.add("moves");
  });
  divider.addEventListener("pointermove", (e) => {
    if (!divider.hasPointerCapture(e.pointerId)) return;
    const box = side.getBoundingClientRect();
    widen(Math.max(1, apfsWords.isRtl() ? box.right - e.clientX : e.clientX - box.left));
  });
  divider.addEventListener("lostpointercapture", () => {
    divider.classList.remove("moves");
    // What the window allowed, so that the next move starts there.
    if (side.parentElement.style.getPropertyValue("--side")) widen(side.offsetWidth);
    keep();
  });
  divider.addEventListener("dblclick", () => { widen(0); keep(); });
  divider.addEventListener("keydown", (e) => {
    const step = { [onward()]: 16, [onward(true)]: -16 }[e.key];
    if (!step) return;
    e.preventDefault();
    widen(side.offsetWidth + step);
    widen(side.offsetWidth);
    keep();
  });

  // ----- the selected one -----
  const big = el("div", "big");
  const titles = row("titles", ["h2"], ["div", "subtitle"]);
  const capacity = row("capacity", ["div", "amount"], ["div", "holds"]);
  const head = el("div", "head");
  head.append(big, titles, capacity);
  const note = el("div", "note");
  const work = el("div", "work");
  const workShow = el("button");
  workShow.addEventListener("click", () => action(workShow.dataset.action));
  work.append(el("span", "dot"), el("span", "text"), workShow);
  const together = row("together", ["h3"], ["div", "actions"]);
  const cards = el("div", "cards");
  const usage = el("div", "usage");
  usage.setAttribute("aria-hidden", "true");
  const legend = el("div", "legend");
  const facts = el("dl", "table");
  const none = row("none", ["div", "glyph"], ["div", "title"], ["div"]);
  setText(none.children[0], "\uEDA2");
  detail.append(head, work, note, together, cards, usage, legend, facts, none);

  function drawTools(node) {
    tools.hidden = !node;
    syncRows(tools, node?.tools || [], () => {
      const button = el("button", "tool");
      button.append(el("span"), el("span", "label"));
      button.addEventListener("click", () => { if (button.dataset.action) action(button.dataset.action); });
      return button;
    }, (button, tool) => {
      setIcon(button.children[0], tool.icon);
      setText(button.children[1], tool.label);
      button.classList.toggle("harms", tool.icon === "delete" || tool.icon === "erase");
      const id = !isBusy && tool.id;
      button.dataset.action = id || "";
      // Not `disabled`: that would hide the reason from the keyboard and from screen readers.
      setAttr(button, "aria-disabled", id ? null : "true");
      setTip(button, tool.tip, tool.reason || (isBusy && say("Wait until the present work is done.")));
    });
  }

  function draw() {
    let last = null;
    const lines = [];
    for (const item of walk(roots)) {
      if (item.level === 1 && item.node.heading !== last) {
        last = item.node.heading;
        lines.push({ key: `heading ${last}`, heading: last });
      }
      lines.push({ key: item.node.key, ...item });
    }
    sync(tree, lines, createLine, updateLine);
    const node = find(selected);
    drawTools(node);
    for (const part of detail.children) part.hidden = part === none ? !!node : !node;
    if (!node) return;
    selectedDrive = node.drive;
    setIcon(big, node.icon);
    setAttr(detail, "data-grey", !!node.isGrey);
    setText(titles.children[0], node.name);
    setText(titles.children[1], node.subtitle);
    setText(capacity.children[0], node.capacity);
    setText(capacity.children[1], node.holds);
    note.hidden = !node.note;
    setText(note, node.note);
    const isAlone = node.icon === "volume";
    together.hidden = isAlone || !node.cards.length;
    setText(together.children[0], say("Volumes"));
    syncRows(together.children[1], node.actions, () => {
      const button = el("button");
      onClickAction(button);
      return button;
    }, (button, act) => setButton(button, act));
    cards.hidden = !node.cards.length;
    setAttr(cards, "data-alone", isAlone);
    sync(cards, node.cards, createVolume, updateVolume);
    work.hidden = !node.job;
    if (node.job) {
      setAttr(work, "data-palette", node.job.palette);
      setText(work.children[1], node.job.text);
      setText(workShow, say("Show"));
      workShow.dataset.action = node.job.id;
    }
    usage.hidden = !node.bar.length;
    syncRows(usage, node.bar, () => el("span"), (part, [color, name, size, fraction]) => {
      setAttr(part, "data-color", color);
      setTip(part, `${name}: ${size}`);
      part.style.flexGrow = fraction;
    });
    syncRows(legend, node.bar, () => row("entry", ["span", "key"], ["span", "name"], ["span", "amount"]), (entry, [color, name, size]) => {
      setAttr(entry.children[0], "data-color", color);
      setText(entry.children[1], name);
      setText(entry.children[2], size);
    });
    syncRows(facts, node.facts, () => {
      const line = row("fact", ["dt"], ["dd"]);
      line.children[1].dir = "auto";
      return line;
    }, (line, [label, value]) => {
      setText(line.children[0], label);
      setText(line.children[1], value);
      setAttr(line.children[1], "data-full", value);
    });
  }

  function render(drives, isLooking, busy) {
    isBusy = busy;
    const order = ["External", "Internal", "Disk images"];
    roots = [...drives].sort((a, b) => order.indexOf(a.heading) - order.indexOf(b.heading));
    // The selection stays; when it is gone, its drive takes over. Until somebody chose, it is the first that can be used.
    const usable = () => roots.find((node) => node.cards.length) || roots.find((node) => !node.isGrey);
    if (!isChosen || !find(selected)) selected = ((isChosen && find(selectedDrive)) || usable())?.key ?? null;
    setText(none.children[1], say(isLooking ? "Looking for drives…" : "No APFS drive connected"));
    setText(none.children[2], isLooking ? "" : say("Plug in an APFS drive. It will appear here and in File Explorer under This PC."));
    draw();
  }

  // ----- sizes -----
  const UNITS = [["TB", 2 ** 40], ["GB", 2 ** 30], ["MB", 2 ** 20], ["KB", 2 ** 10]];

  function sizeText(bytes) {
    const [unit, one] = UNITS.find(([, one]) => bytes >= one) || ["bytes", 1];
    return `${(bytes / one).toFixed(unit === "TB" ? 2 : unit === "bytes" ? 0 : 1)} ${unit}`;
  }

  // A number and its unit; `bytes()` is null when the number is none.
  function sizeField(label, units, bytes) {
    const node = el("label", null, label);
    const pair = el("span", "pair");
    const number = el("input");
    number.inputMode = "decimal";
    const unit = el("select");
    unit.setAttribute("aria-label", say("Unit"));
    for (const name of units) {
      const option = el("option", null, unitName(name));
      option.value = name;
      unit.append(option);
    }
    pair.append(number, unit);
    node.append(pair);
    const show = (bytes) => {
      const [name, one] = UNITS.find(([name, one]) => bytes >= one && units.includes(name)) || UNITS.find(([name]) => name === units[0]);
      number.value = apfsWords.decimal(String(+(bytes / one).toFixed(2)));
      unit.value = name;
    };
    const read = () => {
      // "1,5" is one and a half, "1,000" is a thousand.
      const text = number.value.trim();
      const value = Number(/^[1-9]\d{0,2}([.,]\d{3})+$/.test(text) ? text.replace(/[.,]/g, "") : text.replace(",", "."));
      return text && value >= 0 ? Math.floor(value * UNITS.find(([name]) => name === unit.value)[1]) : null;
    };
    unit.value = units.includes("GB") ? "GB" : units[0];
    if (bytes) show(bytes);
    return { node, number, unit, show, read };
  }

  function limitField(field) {
    const [number, unit] = field.value.split(" ");
    const size = sizeField(field.label, field.units);
    if (number) [size.number.value, size.unit.value] = [apfsWords.decimal(String(+number)), unit];
    // The field rounds, so a limit nobody touched goes back as it came.
    let isTouched = false;
    size.node.addEventListener("input", () => { isTouched = true; });
    const input = { get value() { return isTouched ? size.number.value.trim() && `${size.number.value.trim()} ${size.unit.value}` : field.value; } };
    return { node: size.node, input, isReady: () => !size.number.value.trim() || size.read() > 0 };
  }

  // ----- several names -----
  function listField(field) {
    const node = el("div", "list");
    const more = el("button", "link", `+ ${field.list}`);
    more.type = "button";
    const names = () => [...node.querySelectorAll("input")];
    const add = (value) => {
      const label = el("label", null, names().length ? say("Another volume") : field.label);
      const pair = el("span", "pair");
      const input = el("input");
      input.value = value;
      input.dir = "auto";
      input.spellcheck = false;
      pair.append(input);
      if (names().length) {
        const remove = el("button", "icon", "\uE738");
        remove.type = "button";
        remove.setAttribute("aria-label", say("Remove this volume"));
        remove.addEventListener("click", () => { label.remove(); more.focus(); node.dispatchEvent(new Event("input", { bubbles: true })); });
        pair.append(remove);
      }
      label.append(pair);
      node.insertBefore(label, node.querySelector(".hint") || more);
      node.dispatchEvent(new Event("input", { bubbles: true }));
      return input;
    };
    node.append(more);
    add(field.value);
    more.addEventListener("click", () => add(`Untitled ${names().length + 1}`).select());
    const input = { get value() { return names().map((name) => name.value.trim()).join("\n"); } };
    return { node, input, isReady: () => names().every((name) => name.value.trim()) };
  }

  // ----- resize -----
  const SVG = "http://www.w3.org/2000/svg";
  const MIB = 2 ** 20;

  function resizeField({ label, resize: r }) {
    const node = el("div", "resize");
    const pie = document.createElementNS(SVG, "svg");
    pie.setAttribute("viewBox", "-100 -100 200 200");
    const shape = (tag, name) => {
      const made = document.createElementNS(SVG, tag);
      made.setAttribute("class", name);
      pie.append(made);
      return made;
    };
    const point = (bytes, radius) => {
      const angle = (bytes / r.total) * 2 * Math.PI - Math.PI / 2;
      return [Math.cos(angle) * radius, Math.sin(angle) * radius];
    };
    const slice = (made, from, to) => {
      const until = to - from >= r.total ? from + r.total * 0.99999 : to;
      const [a, b] = [point(from, 88), point(until, 88)];
      made.setAttribute("d", until > from ? `M0 0L${a}A88 88 0 ${until - from > r.total / 2 ? 1 : 0} 1 ${b}Z` : "");
    };
    shape("circle", "rest").setAttribute("r", 88);
    for (const [start, bytes] of r.others) slice(shape("path", "other"), start, start + bytes);
    const grown = shape("path", "grown");
    const now = shape("path", "now");
    const handle = shape("circle", "handle");
    handle.setAttribute("r", 9);
    for (const [name, value] of [["tabindex", "0"], ["role", "slider"], ["aria-label", say("Size")], ["aria-valuemin", r.least], ["aria-valuemax", r.most]]) handle.setAttribute(name, value);

    const size = sizeField(label, ["MB", "GB", "TB"]);
    const all = el("button", null, say("Use all available space"));
    all.type = "button";
    const preview = el("p", "preview");
    preview.setAttribute("aria-live", "polite");
    const side = el("div", "side");
    side.append(size.node, all, preview);
    node.append(pie, side);

    let bytes = null;
    const isGood = () => bytes !== null && bytes !== r.now && bytes >= r.least && bytes <= r.most;
    const show = (next, isTyped) => {
      bytes = next;
      const end = Math.min(Math.max(bytes ?? r.now, r.least), r.most, r.total - r.start);
      slice(now, r.start, r.start + Math.min(r.now, end));
      slice(grown, r.start + r.now, r.start + end);
      const [x, y] = point(r.start + end, 88);
      handle.setAttribute("cx", x);
      handle.setAttribute("cy", y);
      handle.setAttribute("aria-valuenow", end);
      handle.setAttribute("aria-valuetext", say(sizeText(end)));
      if (!isTyped) size.show(bytes);
      all.disabled = bytes === r.most;
      const names = r.volumes ? ` for ${r.volumes}` : "";
      setText(preview, say(isGood()
        ? bytes < r.now ? `${r.name} shrinks from ${sizeText(r.now)} to ${sizeText(bytes)}. All files stay as they are.`
        : `${r.name} grows from ${sizeText(r.now)} to ${sizeText(bytes)}. That is ${sizeText(bytes - r.now)} more${names}. All files stay as they are.`
        : bytes === null ? "Enter a size."
        : bytes === r.now ? "This is the size it has now."
        : bytes > r.most ? `There is only room for ${sizeText(r.most)}.`
        : r.least < r.now ? `It has ${sizeText(r.now)} now and needs at least ${sizeText(r.least)}.`
        : `It has ${sizeText(r.now)} now and can only get larger, because it is full.`));
      node.dispatchEvent(new Event("input", { bubbles: true }));
    };
    const snap = (wanted) => show(Math.min(r.most, Math.max(r.least, wanted >= Math.min(r.most, r.total - r.start) ? r.most : Math.round(wanted / MIB) * MIB)));

    let before = 0;
    const at = (e) => {
      const box = pie.getBoundingClientRect();
      const angle = Math.atan2(e.clientY - box.top - box.height / 2, e.clientX - box.left - box.width / 2) + Math.PI / 2;
      return ((angle + 2 * Math.PI) % (2 * Math.PI)) / (2 * Math.PI) * r.total;
    };
    handle.addEventListener("pointerdown", (e) => {
      handle.setPointerCapture(e.pointerId);
      before = r.start + Math.min(bytes ?? r.now, r.total - r.start);
    });
    handle.addEventListener("pointermove", (e) => {
      if (!handle.hasPointerCapture(e.pointerId)) return;
      let place = at(e);
      // Past the top the angle starts again; the handle stops there instead of jumping.
      if (place - before > r.total / 2) place -= r.total;
      else if (before - place > r.total / 2) place += r.total;
      before = place;
      snap(place - r.start);
    });
    handle.addEventListener("keydown", (e) => {
      const step = Math.max(MIB, (Math.min(r.most, r.total) - r.least) / 50);
      const to = { ArrowRight: bytes + step, ArrowUp: bytes + step, ArrowLeft: bytes - step, ArrowDown: bytes - step, Home: r.least, End: r.most }[e.key];
      if (to === undefined) return;
      e.preventDefault();
      snap(to);
    });
    const typed = () => {
      const wanted = size.read();
      // The field rounds; the size it shows for all space or for the present size means exactly that.
      const [value, unit] = [size.number.value, size.unit.value];
      const exact = [r.most, r.now].find((bytes) => {
        size.show(bytes);
        return value.trim() && Number(value.replace(",", ".")) === Number(size.number.value.replace(",", ".")) && unit === size.unit.value;
      });
      [size.number.value, size.unit.value] = [value, unit];
      show(exact ?? wanted, true);
    };
    size.number.addEventListener("input", (e) => { e.stopPropagation(); typed(); });
    size.unit.addEventListener("change", typed);
    size.unit.addEventListener("input", (e) => e.stopPropagation());
    all.addEventListener("click", () => show(r.most));
    show(r.first);
    return { node, input: { get value() { return `${bytes} bytes`; } }, isReady: isGood };
  }

  function field(field) {
    if (field.resize) return resizeField(field);
    if (field.units) return limitField(field);
    return field.list ? listField(field) : null;
  }

  // ----- work in a sheet -----
  // The sheet is built once for each piece of work; every later frame only changes what moved on.
  function showProgress(dialog, next, sheetHead) {
    const p = next.progress;
    if (dialog._work?.id !== next.id) {
      const sheet = el("div");
      const status = row("status", ["span", "mark"], ["span", "text"]);
      status.setAttribute("role", "status");
      const bar = el("div", "bar");
      bar.append(el("span"));
      const more = el("details");
      const summary = el("summary", null, say("Show Details"));
      more.append(summary, el("div", "log"));
      more.addEventListener("toggle", () => setText(summary, say(more.open ? "Hide Details" : "Show Details")));
      sheet.append(sheetHead(next), bar, status, el("div", "findings"), more, el("div", "buttons"));
      dialog.replaceChildren(sheet);
      dialog._work = { id: next.id, title: sheet.querySelector("h2"), bar, status, findings: sheet.children[3], more, buttons: sheet.children[5] };
    }
    const work = dialog._work;
    setText(work.title, next.title);
    setAttr(work.status, "data-palette", p.palette);
    setAttr(work.status, "data-running", p.running);
    setText(work.status.children[0], p.running ? "" : p.palette === "Green" ? "\uE73E" : "\uE711");
    setText(work.status.children[1], p.text);
    work.bar.hidden = !p.running;
    setAttr(work.bar, "data-unknown", p.percent == null);
    work.bar.firstChild.style.width = p.percent == null ? "" : `${p.percent}%`;
    const found = p.more ? [...p.findings, ["Gray", "", p.more]] : p.findings;
    syncRows(work.findings, found, () => row("finding", ["div", "dot"], ["div", "place"], ["div", "text"]), (line, [palette, place, text]) => {
      setAttr(line, "data-palette", palette);
      setText(line.children[1], place);
      setText(line.children[2], text);
    });
    work.more.hidden = !p.log.length;
    const log = work.more.children[1];
    const isAtEnd = log.scrollTop + log.clientHeight >= log.scrollHeight - 4;
    syncRows(log, p.log, () => el("div"), setText);
    if (isAtEnd) log.scrollTop = log.scrollHeight;
    const count = work.buttons.children.length;
    syncRows(work.buttons, p.buttons, () => {
      const button = el("button");
      button.addEventListener("click", () => action(button.dataset.action));
      return button;
    }, (button, act) => {
      setText(button, act.label);
      button.classList.toggle("accent", !!act.accent);
      button.dataset.action = act.id;
    });
    if (count !== p.buttons.length || document.activeElement === document.body) work.buttons.firstChild?.focus();
  }

  return { render, icon, field, showProgress };
})();
