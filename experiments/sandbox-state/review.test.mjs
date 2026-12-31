import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

function reviewProcesses(t) {
  const volume = mkdtempSync(join(tmpdir(), "hourglass-owned-"));
  t.after(() => rmSync(volume, { recursive: true, force: true }));
  return async (args, input) => {
    const cwd = mkdtempSync(join(tmpdir(), "hourglass-scratch-"));
    try {
      const script = fileURLToPath(new URL("./review.mjs", import.meta.url));
      return await new Promise((resolve, reject) => {
        const child = execFile(process.execPath, [script, volume, ...args],
          { cwd, timeout: 15_000, encoding: "utf8", env: { HOME: cwd, NODE_NO_WARNINGS: "1" } },
          (error, stdout, stderr) => {
            if (error && error.code !== 1) return reject(error);
            resolve({ status: error?.code ?? 0, stdout, stderr });
          });
        child.stdin.on("error", reject);
        child.stdin.end(input);
      });
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
  };
}

test("a new process recovers the approved file after the working directory disappears", async t => {
  const run = reviewProcesses(t);
  const text = "Score review — keep the opening.\n";
  const saved = await run(["save", "0"], text);
  assert.equal(saved.status, 0, saved.stderr);
  assert.equal(JSON.parse(saved.stderr).revision, 1);
  assert.equal(saved.stdout, "");
  const stale = await run(["save", "0"], "old retry");
  assert.equal(stale.status, 1);
  assert.match(stale.stderr, /conflict/);
  const restored = await run(["read"]);
  assert.equal(restored.status, 0, restored.stderr);
  assert.equal(restored.stderr, saved.stderr);
  assert.equal(restored.stdout, text);
});

test("independent processes competing for one revision see a single winner and explicit conflicts", async t => {
  const run = reviewProcesses(t);
  assert.equal((await run(["save", "0"], "Initial review")).status, 0);
  const results = await Promise.all(Array.from({ length: 6 }, async (_, i) => {
    const text = "Review from writer " + i;
    return { text, ...await run(["save", "1"], text) };
  }));
  const winners = results.filter(r => r.status === 0);
  assert.equal(winners.length, 1);
  for (const result of results) {
    if (result.status !== 0) assert.equal(result.stderr.trim(), "conflict");
  }
  const restored = await run(["read"]);
  assert.equal(restored.status, 0, restored.stderr);
  assert.equal(JSON.parse(restored.stderr).revision, 2);
  assert.equal(restored.stderr, winners[0].stderr);
  assert.equal(restored.stdout, winners[0].text);
});
