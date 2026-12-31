import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

test("a new process recovers the approved file after the working directory disappears", t => {
  const volume = mkdtempSync(join(tmpdir(), "hourglass-owned-"));
  t.after(() => rmSync(volume, { recursive: true, force: true }));
  function run(args, input) {
    const cwd = mkdtempSync(join(tmpdir(), "hourglass-scratch-"));
    try {
      return spawnSync(process.execPath, [fileURLToPath(new URL("./review.mjs", import.meta.url)), volume, ...args],
        { cwd, input, encoding: "utf8", env: { HOME: cwd, NODE_NO_WARNINGS: "1" } });
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
  }
  const text = "Score review — keep the opening.\n";
  const saved = run(["save", "0"], text);
  assert.equal(saved.status, 0, saved.stderr);
  assert.equal(JSON.parse(saved.stderr).revision, 1);
  assert.equal(saved.stdout, "");
  const stale = run(["save", "0"], "old retry");
  assert.equal(stale.status, 1);
  assert.match(stale.stderr, /conflict/);
  const restored = run(["read"]);
  assert.equal(restored.status, 0, restored.stderr);
  assert.equal(restored.stderr, saved.stderr);
  assert.equal(restored.stdout, text);
});
