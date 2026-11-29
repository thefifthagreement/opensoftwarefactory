import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = fs.readFileSync(new URL("web/reader.js", import.meta.url), "utf8");
const context = {};
vm.runInNewContext(`${source}\nglobalThis.logic = ReaderLogic;`, context);
const L = context.logic;
// Values made inside the context have its own prototypes; compare them as plain data.
const plain = (value) => JSON.parse(JSON.stringify(value));

test("a JSON document is one part", () => {
  assert.deepEqual(plain(L.segments('\n\n{"issues": []}\n')), [{ json: { issues: [] } }]);
  assert.deepEqual(plain(L.segments("[1, 2]")), [{ json: [1, 2] }]);
});

test("fenced JSON in a reply is laid out, and the text around it stays in order", () => {
  const reply = 'Here is the report:\n\n```json\n{"a": 1}\n```\n\nAgain:\n~~~\n{"a": 1}\n~~~\nDone.';
  assert.deepEqual(plain(L.segments(reply)), [
    { text: "Here is the report:" }, { json: { a: 1 } }, { text: "Again:" }, { json: { a: 1 } }, { text: "Done." },
  ]);
});

test("anything that is not a JSON object or list stays text", () => {
  for (const text of ["Plain answer.", "42", '"quoted"', "```js\n{\"a\": 1}\n```"]) assert.deepEqual(plain(L.segments(text)), [{ text }]);
  assert.deepEqual(plain(L.segments(" \n\n")), []);
});

test("a JSON block that cannot be laid out is shown as written, with a warning", () => {
  for (const [text, why] of [
    ["```json\n{broken\n```", "not a valid object or list"],
    ["Report:\n```json\n{\"a\": 1}\"", "not closed"], // a stray quote where the closing fence belongs
  ]) assert.deepEqual(plain(L.segments(text)), [{ text, warning: `A JSON block is ${why}, so it is shown as written.` }]);
});

test("keys read as words and values are shown by their shape", () => {
  assert.equal(L.label("cwe_id"), "CWE ID");
  assert.equal(L.label("quality_score"), "Quality score");
  assert.equal(L.kind("severity", "high"), "short");
  assert.equal(L.kind("count", 0), "short");
  assert.equal(L.kind("ok", false), "short");
  assert.equal(L.kind("message", "x".repeat(61)), "text");
  assert.equal(L.kind("example_code", "a()"), "code");
  assert.equal(L.kind("stdout", "one\ntwo"), "code");
  assert.equal(L.kind("exit_code", 1), "short");
  assert.equal(L.kind("items", []), "empty");
  assert.equal(L.kind("context", {}), "empty");
  assert.equal(L.kind("note", null), "empty");
  assert.equal(L.kind("items", [1]), "list");
  assert.equal(L.kind("summary", { total: 1 }), "object");
});

test("a list entry is headed by where it points, and no field is lost", () => {
  const issue = L.item({ file: "app.py", line: 142, severity: "high", message: "Broken" }, 0);
  assert.equal(issue.title, "app.py:142");
  assert.deepEqual(plain(issue.badges), [{ key: "severity", text: "Severity: high" }]);
  assert.deepEqual(plain(issue.rest), [["message", "Broken"]]);

  const change = L.item({ file: "app.py", line_range: [10, 25], effort_estimate: "low" }, 0);
  assert.equal(change.title, "app.py:10–25");
  assert.equal(change.badges[0].text, "Effort: low");
  assert.deepEqual(plain(change.rest), []);

  const finding = L.item({ title: "SQL injection", file: "auth.py", line: 15 }, 0);
  assert.equal(finding.title, "SQL injection");
  assert.equal(finding.where, "auth.py:15");

  // What a heading cannot show stays a field: a range that is not two numbers, a line without a file.
  assert.deepEqual(plain(L.item({ file: "a.py", line_range: [1] }, 0).rest), [["line_range", [1]]]);
  const bare = L.item({ line: 3, severity: { level: "high" } }, 1);
  assert.equal(bare.title, "Item 2");
  assert.deepEqual(plain(bare.rest), [["line", 3], ["severity", { level: "high" }]]);
});

test("results alone are offered only when asked for and the run has any", () => {
  const entries = [{ artifact: "a" }, { artifact: "b", result: true }];
  assert.deepEqual(plain(L.visible(entries, true)), [entries[1]]);
  assert.deepEqual(plain(L.visible(entries, false)), entries);
  assert.deepEqual(plain(L.visible([entries[0]], true)), [entries[0]]);
});
