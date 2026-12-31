// The languages of the window. The host sends English; everything a person reads is translated here, in one
// place. `words/en.txt` and the file of each language say the same on the same line. In a line, {0} is taken over
// as it is (a name), {0!} is translated itself, {0#} is a number. What is not listed stays English.
"use strict";

const apfsWords = (() => {
  const LOCALES = { ar: "ar-u-nu-latn", es: "es", fr: "fr", ru: "ru", zh: "zh-CN" };
  const UNITS = {
    fr: { TB: "To", GB: "Go", MB: "Mo", KB: "Ko", bytes: "octets" },
    ru: { TB: "ТБ", GB: "ГБ", MB: "МБ", KB: "КБ", bytes: "байт" },
    zh: { bytes: "字节" },
    ar: { bytes: "بايت" },
  };
  const SIZE = /^(\d+(?:\.\d+)?) (TB|GB|MB|KB|bytes)$/;
  let language = "en";
  let exact = new Map();
  let templates = [];
  let known = new Map();

  const files = {};
  async function read(name) {
    const text = await (await fetch(`words/${name}.txt`)).text();
    return text.split(/\r?\n/).filter((line) => line && !line.startsWith("#"));
  }

  // Loads what `wanted` needs. Until then, and if it fails, the texts stay as they were.
  async function load(wanted) {
    if (wanted !== "en" && !files[wanted]) {
      files.en ||= await read("en");
      files[wanted] = await read(wanted);
    }
    language = wanted;
    exact = new Map();
    templates = [];
    known = new Map();
    if (wanted === "en") return;
    files.en.forEach((from, i) => {
      const to = files[wanted][i];
      if (!/\{\d/.test(from)) return exact.set(from, to);
      const parts = from.split(/(\{\d[!#]?\})/);
      const slots = parts.filter((_, n) => n % 2).map((slot) => [slot[1], slot[2]]);
      // A gap ends with its sentence, except at the very end. The loose way is only the last resort.
      const pattern = (isLoose) => new RegExp(`^${parts.map((part, n) => (n % 2 === 0 ? part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
        : isLoose || (n === parts.length - 2 && !parts[n + 1]) ? "(.+?)" : "((?:(?![.?!] \\p{Lu}).)+?)")).join("")}$`, "u");
      templates.push({ to, slots, strict: pattern(false), loose: pattern(true), weight: from.replace(/\{\d[!#]?\}/g, "").length });
    });
    templates.sort((a, b) => b.weight - a.weight);
  }

  const isRtl = () => language === "ar";

  // In a text from right to left, a name or a size keeps its own direction.
  function raw(text) {
    return isRtl() && text && !/^[\u2066-\u2068]/.test(text) ? `\u2068${text}\u2069` : text;
  }

  const decimal = (text) => (["es", "fr", "ru"].includes(language) ? text.replace(".", ",") : text);
  const unit = (name) => UNITS[language]?.[name] || name;
  const number = (text) => (/^\d{1,3}(,\d{3})+$|^\d{5,}$/.test(text) ? Number(text.replaceAll(",", "")).toLocaleString(LOCALES[language]) : text);

  function fill({ to, slots }, found) {
    const values = {};
    slots.forEach(([slot, kind], i) => { values[slot] = kind === "!" ? say(found[i + 1]) : kind === "#" ? number(found[i + 1]) : raw(found[i + 1]); });
    return to.replace(/\{(\d)\}/g, (_, slot) => values[slot]);
  }

  function whole(text, way) {
    if (exact.has(text)) return exact.get(text);
    const size = SIZE.exec(text);
    if (size) return raw(`${decimal(size[1])} ${unit(size[2])}`);
    if (text.includes("\n")) return null;
    for (const template of templates) {
      const found = template[way].exec(text);
      if (found) return fill(template, found);
    }
    return null;
  }

  // Several sentences in one text: always the longest beginning that is known.
  function bySentence(line) {
    const parts = line.split(/(?<=[.?!:…]) (?=[\p{Lu}\p{N}“"'‘])/u);
    const done = [];
    let isKnown = false;
    while (parts.length) {
      let length = parts.length;
      let found = null;
      for (; length; length -= 1) if ((found = whole(parts.slice(0, length).join(" "), "strict")) !== null) break;
      isKnown ||= found !== null;
      done.push(found ?? parts[0]);
      parts.splice(0, length || 1);
    }
    return isKnown ? done.join(language === "zh" ? "" : " ") : whole(line, "loose") ?? line;
  }

  function say(text) {
    if (language === "en" || typeof text !== "string" || !text) return text;
    let said = known.get(text);
    if (said === undefined) {
      if (known.size > 5000) known.clear();
      said = whole(text, "strict") ?? text.split("\n").map(bySentence).join("\n");
      if (isRtl()) said = said.replace(/(?<![\u2066\u2068\d.])\d+(?:\.\d+)? (?:TB|GB|MB|KB)\b(?!\u2069)/g, "\u2066$&\u2069");
      known.set(text, said);
    }
    return said;
  }

  // ----- the page -----
  const SHOWN = new Set(["summary", "busyText", "label", "hint", "tip", "reason", "tooltip", "stateText", "text", "subtitle", "note", "holds",
    "capacity", "problem", "toast", "confirm", "close", "more", "list"]);
  // Facts that are names, and entries of the bar that are volumes.
  const NAMES = new Set(["Volume", "Drive", "File", "Serial number", "Device", "Device ID", "Volume ID", "Volume UUID", "Container UUID", "Mount point", "Mount Point"]);
  // What the app itself puts where a name goes.
  const NAMELESS = /^(Encrypted APFS Volume|Encrypted Disk Image|Container( \d+)?|Disk \d+|none|None|Not mounted)$/;
  const name = (text) => (NAMELESS.test(text) ? say(text) : raw(text));

  const PAIRS = {
    facts: ([label, text]) => [say(label), NAMES.has(label) ? name(text) : say(text)],
    bar: ([color, title, size, fraction]) => [color, /^v\d/.test(color) ? name(title) : say(title), say(size), fraction],
    findings: ([palette, place, text]) => [palette, raw(place), say(text)],
    log: say,
  };

  // A copy of what the host sent, with every text that is shown in the chosen language. Names stay as they are.
  function localize(value) {
    if (language === "en" || !value || typeof value !== "object") return value;
    if (Array.isArray(value)) return value.map(localize);
    const copy = {};
    for (const [key, inner] of Object.entries(value)) {
      if (PAIRS[key] && Array.isArray(inner)) copy[key] = inner.map(PAIRS[key]);
      else if (key === "options") copy[key] = inner.map(([id, text]) => [id, value.key === "volume" && !/^Password \d+$/.test(text) ? raw(text) : say(text)]);
      else if (typeof inner !== "string") copy[key] = localize(inner);
      else if (SHOWN.has(key)) copy[key] = say(inner);
      else if (key === "title") copy[key] = "close" in value || "progress" in value ? say(inner) : name(inner);
      else if (key === "name") copy[key] = value.icon === "container" || "least" in value ? say(inner) : name(inner);
      else if (key === "volumes") copy[key] = raw(inner);
      else copy[key] = inner;
    }
    return copy;
  }

  const time = (ms) => new Date(ms).toLocaleString(LOCALES[language]);

  return { load, say, raw, localize, unit, decimal, time, isRtl, get language() { return language; } };
})();
