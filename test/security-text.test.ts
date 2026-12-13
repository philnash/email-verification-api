import assert from "node:assert/strict";
import { it } from "node:test";
import { containsAsciiWhitespaceOrControl } from "../src/security-text.js";

void it("recognizes ASCII control boundaries without rejecting Unicode", () => {
  for (const code of [0, 9, 10, 13, 31, 32, 127]) {
    assert.equal(
      containsAsciiWhitespaceOrControl(`a${String.fromCodePoint(code)}b`),
      true,
    );
  }
  for (const text of ["", "!", "~", "é", "😀", "a\u00a0b"]) {
    assert.equal(containsAsciiWhitespaceOrControl(text), false);
  }
});

void it("does not classify supplementary or lone surrogate code units as ASCII", () => {
  for (const text of [
    "\ud83d\ude00",
    "\ud800",
    "\udc00",
    "a\ud83d\ude00b",
    "a\ud800b",
    "a\udc00b",
  ]) {
    assert.equal(containsAsciiWhitespaceOrControl(text), false);
  }
});
