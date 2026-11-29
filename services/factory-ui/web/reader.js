// The output reader: a wide dialog on Runs that shows step outputs for a person. JSON, also
// inside a fenced block of a model's reply, is laid out by its shape; any other text reads as
// prose. Nothing of the output is left out: the raw object stays one click away in Blobstore.

const ReaderLogic = (() => {
  // structured returns text parsed as a JSON object or list, and undefined for anything else.
  function structured(text) {
    try {
      const value = JSON.parse(text);
      return value && typeof value === "object" ? value : undefined;
    } catch { return undefined; }
  }

  // segments splits an output into [{ json }] and [{ text }] parts, in order. A whole JSON
  // document is one part; otherwise every fenced block that holds a JSON object or list is one.
  // Every other fenced block stays in its text. A block marked as JSON that cannot be laid out
  // is never repaired: its text part says why in warning.
  function segments(output) {
    const source = String(output).replace(/\r\n?/g, "\n").replace(/^(\s*\n)+/, "").trimEnd();
    const whole = structured(source);
    if (whole !== undefined) return [{ json: whole }];
    const lines = source.split("\n"), parts = [];
    let prose = [], warning = "";
    const flush = () => {
      const text = prose.join("\n").replace(/^(\s*\n)+/, "").trimEnd();
      if (text) parts.push(warning ? { text, warning } : { text });
      prose = [];
      warning = "";
    };
    for (let i = 0; i < lines.length; i++) {
      const fence = lines[i].match(/^\s*(```|~~~)([\w-]*)\s*$/);
      if (!fence) { prose.push(lines[i]); continue; }
      const end = new RegExp(`^\\s*${fence[1]}\\s*$`);
      let close = i + 1;
      while (close < lines.length && !end.test(lines[close])) close++;
      const json = close < lines.length && ["", "json"].includes(fence[2].toLowerCase()) ? structured(lines.slice(i + 1, close).join("\n")) : undefined;
      if (json === undefined) {
        if (fence[2].toLowerCase() === "json") warning = `A JSON block is ${close < lines.length ? "not a valid object or list" : "not closed"}, so it is shown as written.`;
        prose.push(...lines.slice(i, close + 1));
      } else { flush(); parts.push({ json }); }
      i = close;
    }
    flush();
    return parts;
  }

  const WORDS = { id: "ID", cwe: "CWE", owasp: "OWASP", url: "URL", api: "API" };
  // label names a key in words: "cwe_id" is "CWE ID", "quality_score" is "Quality score".
  function label(key) {
    const words = String(key).split(/[_\s]+/).filter(Boolean).map((w) => WORDS[w.toLowerCase()] || w);
    const text = words.join(" ");
    return text ? text[0].toUpperCase() + text.slice(1) : String(key);
  }

  const word = (v) => (typeof v === "string" && v.trim()) || (typeof v === "number" ? String(v) : "");

  // BADGES are the short ratings an item shows beside its heading.
  const BADGES = ["severity", "priority", "effort_estimate"];

  // CODE names the keys whose text is code or program output.
  const CODE = /(^|_)(code|snippet|patch|diff|command|stdout|stderr)(_|$)/i;

  // kind says how one value is shown: "empty", "code", "short" (beside its label), "text"
  // (under its label), "list" or "object".
  function kind(key, value) {
    if (value === null || value === "") return "empty";
    if (Array.isArray(value)) return value.length ? "list" : "empty";
    if (typeof value === "object") return Object.keys(value).length ? "object" : "empty";
    if (typeof value !== "string") return "short";
    if (CODE.test(key)) return "code";
    return value.length > 60 || value.includes("\n") ? "text" : "short";
  }

  // item reads the heading of one entry of a list: its title or name, where it points (file and
  // line or line range), and its ratings. rest holds every other field, in the stored order.
  function item(object, index) {
    const used = new Set();
    const take = (key) => { const v = word(object[key]); if (v) used.add(key); return v; };
    const title = take("title") || take("name");
    let where = take("file");
    if (where) {
      const range = object.line_range;
      if (word(object.line)) where += `:${take("line")}`;
      else if (Array.isArray(range) && range.length === 2 && range.every(Number.isInteger)) {
        where += range[0] === range[1] ? `:${range[0]}` : `:${range[0]}–${range[1]}`;
        used.add("line_range");
      }
    }
    const badges = BADGES.map((key) => { const v = take(key); return v ? { key, text: `${label(key.replace(/_estimate$/, ""))}: ${v}` } : null; }).filter(Boolean);
    return {
      title: title || where || `Item ${index + 1}`, where: title ? where : "", badges,
      rest: Object.entries(object).filter(([key]) => !used.has(key)),
    };
  }

  // visible lists the entries the dialog offers: the results alone when they are asked for and
  // the run has any, else every output.
  function visible(entries, resultsOnly) {
    const results = entries.filter((e) => e.result);
    return resultsOnly && results.length ? results : entries;
  }

  return { segments, label, kind, item, visible };
})();

// Which outputs the reader offers, the results alone or all, is one persisted preference.
const READER_SCOPE_KEY = "factory.reader-scope";
let readerScope = (() => {
  try { return localStorage.getItem(READER_SCOPE_KEY) === "all" ? "all" : "results"; }
  catch { return "results"; }
})();

// openReader shows the outputs of a run in one dialog. entries are [{ label, artifact, result }]
// in the order of the steps; start is the artifact shown first. onClose runs after the dialog
// closed.
function openReader({ trace, entries, start, onClose }) {
  const L = ReaderLogic;
  const empty = () => h("span", { className: "muted" }, "None");
  const scalar = (v) => (typeof v === "boolean" ? (v ? "Yes" : "No") : String(v));

  // fields lays out [key, value] pairs: short values in a two-column list, the others under
  // their label.
  function fields(pairs, depth) {
    const out = [];
    let list = null;
    for (const [key, value] of pairs) {
      const kind = L.kind(key, value);
      if (kind === "short" || kind === "empty") {
        if (!list) { list = h("dl", { className: "reader-pairs" }); out.push(list); }
        list.append(h("dt", {}, L.label(key)), h("dd", {}, kind === "empty" ? empty() : scalar(value)));
        continue;
      }
      list = null;
      const heading = h(`h${Math.min(3 + depth, 6)}`, { className: "reader-label" }, L.label(key));
      const body = kind === "code" ? h("pre", { className: "file-block code source" }, value)
        : kind === "text" ? h("p", { className: "reader-text" }, value)
          : kind === "list" ? listOf(value, depth + 1) : h("div", { className: "reader-nested" }, ...fields(Object.entries(value), depth + 1));
      out.push(h("section", { className: "reader-field" }, heading, body));
    }
    return out;
  }

  // listOf shows a list: objects as one block each under their heading, other values as bullets.
  function listOf(values, depth) {
    if (!values.length) return empty();
    const isObject = (v) => v && typeof v === "object" && !Array.isArray(v);
    if (!values.every(isObject)) {
      return h("ul", { className: "reader-list" }, ...values.map((v) => h("li", {},
        v === null || v === "" ? empty() : Array.isArray(v) ? listOf(v, depth + 1) : typeof v === "object" ? fields(Object.entries(v), depth + 1) : scalar(v))));
    }
    return h("div", { className: "reader-items" }, ...values.map((value, i) => {
      const entry = L.item(value, i);
      return h("article", { className: "reader-item" },
        h("div", { className: "reader-item-head" },
          h(`h${Math.min(3 + depth, 6)}`, { className: "reader-item-title" }, entry.title),
          ...entry.badges.map((b) => h("span", { className: "reader-badge" }, b.text))),
        entry.where ? h("p", { className: "reader-where mono" }, entry.where) : null,
        ...fields(entry.rest, depth + 1));
    }));
  }

  const content = h("div", { className: "reader-content", tabIndex: 0 });
  let parts = [];
  // The MD/TXT preference of every text view also governs the prose of an output.
  const format = textView("", { detectJSON: false });
  format.body.hidden = true;
  const draw = () => {
    content.replaceChildren(...(parts.length ? parts.map((part) => {
      if ("text" in part) {
        const prose = textViewMode === "markdown" ? h("div", { className: "file-block markdown reader-prose" }, renderMarkdown(part.text))
          : h("div", { className: "file-block prose reader-prose" }, part.text);
        return part.warning ? h("div", {}, h("p", { className: "tool-warning" }, h("strong", {}, "Warning"), " ", part.warning), prose) : prose;
      }
      const value = part.json;
      return h("div", { className: "reader-json" }, ...(Array.isArray(value) ? [listOf(value, 0)] : Object.keys(value).length ? fields(Object.entries(value), 0) : [empty()]));
    }) : [h("p", { className: "muted" }, "The output is empty.")]));
  };
  format.onMode(() => { if (parts.length) draw(); });

  const raw = h("a", { className: "reader-raw", title: "Opens the stored output as it is in Blobstore" }, "View in Blobstore");
  let shown = "";
  async function show(artifact) {
    shown = artifact;
    for (const tab of tabs) tab.setAttribute("aria-pressed", String(tab.dataset.artifact === artifact));
    raw.href = `#artifacts?trace=${encodeURIComponent(trace)}&object=${encodeURIComponent(artifact)}`;
    parts = [];
    format.toggle.hidden = true;
    content.replaceChildren(h("p", { className: "muted", role: "status" }, "Loading…"));
    try {
      const blob = await loadBlob(artifact);
      if (shown !== artifact) return;
      parts = L.segments(blob.text);
      format.toggle.hidden = !parts.some((part) => "text" in part);
      draw();
      content.scrollTop = 0;
    } catch (e) {
      if (shown === artifact) content.replaceChildren(errorPanel(`Cannot load ${artifact}: ${e.message}`));
    }
  }

  const tabs = entries.map((entry) => h("button", { type: "button", dataset: { artifact: entry.artifact }, onclick: () => show(entry.artifact) }, entry.label));
  const bar = h("div", { className: "reader-tabs", role: "group", "aria-label": "Step outputs" }, ...tabs);
  // The arrow keys move between the outputs.
  bar.addEventListener("keydown", (ev) => {
    const step = ev.key === "ArrowRight" ? 1 : ev.key === "ArrowLeft" ? -1 : 0;
    const offered = tabs.filter((tab) => !tab.hidden);
    const at = offered.indexOf(document.activeElement);
    if (!step || at < 0) return;
    ev.preventDefault();
    const next = offered[(at + step + offered.length) % offered.length];
    next.focus();
    next.click();
  });

  // offer shows the buttons of one scope. An output that is shown stays offered: opening at an
  // output that is no result shows all of them, without changing the preference.
  const hasResults = entries.some((e) => e.result);
  function offer(scope) {
    const offered = new Set(L.visible(entries, scope === "results").map((e) => e.artifact));
    for (const tab of tabs) tab.hidden = !offered.has(tab.dataset.artifact);
    for (const button of scopes) button.setAttribute("aria-pressed", String(button.dataset.scope === scope));
  }
  const choose = (scope) => {
    readerScope = scope;
    try { localStorage.setItem(READER_SCOPE_KEY, scope); } catch { /* storage unavailable */ }
    offer(scope);
    const offered = L.visible(entries, scope === "results");
    if (!offered.some((e) => e.artifact === shown)) show(offered.at(-1).artifact);
  };
  const scopes = hasResults ? [["results", "Results"], ["all", "All outputs"]].map(([scope, text]) =>
    h("button", { type: "button", dataset: { scope }, onclick: () => choose(scope) }, text)) : [];
  const scopeBar = hasResults ? h("div", { className: "reader-scope", role: "group", "aria-label": "Outputs to show" }, ...scopes) : null;

  const dialog = openDialog({
    title: "Read output", width: 880, onClose,
    body: [scopeBar, bar, h("div", { className: "reader-actions" }, raw, format.toggle), content],
  });
  dialog.box.classList.add("reader-dialog");
  dialog.box.parentElement.classList.add("reader-backdrop");
  offer(readerScope === "results" && entries.some((e) => e.artifact === start && e.result) ? "results" : "all");
  show(start);
  requestAnimationFrame(() => tabs.find((tab) => tab.dataset.artifact === start)?.focus()); // after the dialog's own first focus
}
