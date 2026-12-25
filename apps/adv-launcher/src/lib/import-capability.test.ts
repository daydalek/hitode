import assert from "node:assert/strict";
import test from "node:test";
import { initialProgram, selectableProgram, win64Only } from "./import-capability.ts";

const x86 = { arch: "x86" } as const;
const x64 = { arch: "x64" } as const;
const other = { arch: "other" } as const;

// spec: HOST-LIB-2
test("a recognized AMD64-only folder is not an empty folder or a selectable game", () => {
  assert.equal(win64Only([]), false);
  assert.equal(win64Only([x64, x64]), true);
  assert.equal(initialProgram([], null), -1);
  assert.equal(initialProgram([x64, x64], 0), -1);
  assert.equal(selectableProgram(x64), false);
});

// spec: HOST-LIB-2
test("mixed imports keep eligible suggestions and skip unavailable or stale ones", () => {
  const mixed = [x64, other, x86];
  assert.equal(win64Only(mixed), false);
  assert.equal(initialProgram(mixed, 2), 2);
  for (const hint of [null, 0, -1, 99]) assert.equal(initialProgram(mixed, hint), 1);
  assert.equal(selectableProgram(other), true);
  assert.equal(initialProgram([x64, x86], null), 1);
});
