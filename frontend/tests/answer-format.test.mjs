import assert from "node:assert/strict";
import test from "node:test";
import { formatAnswer } from "../src/lib/answer-format.mjs";

test("bold markers and list markers are formatted", () => {
  assert.deepEqual(formatAnswer("Found:\n* **CVE-2022-1388** (F5)"), [
    { text: "Found:\n• ", bold: false },
    { text: "CVE-2022-1388", bold: true },
    { text: " (F5)", bold: false },
  ]);
});

test("a list item that starts with bold text keeps its bold marker", () => {
  assert.deepEqual(formatAnswer("**Summary** ok"), [{ text: "Summary", bold: true }, { text: " ok", bold: false }]);
});

test("plain text, unmatched markers and HTML stay as plain text", () => {
  for (const text of ["CVE-2021-44228 is known.", "2 ** 3 is 8", "<b>not markup</b>"])
    assert.deepEqual(formatAnswer(text), [{ text, bold: false }]);
});
