// Trusted local owner demo, outside the shipping CLI. Text enters on stdin.
// Try save and read from two unrelated shells with the same private directory.
import { openLocal } from "./local.mjs";
import { channelFor } from "./policy.mjs";
import { MAX_BYTES } from "./broker.mjs";

async function main() {
  const [root, op, parent, ...extra] = process.argv.slice(2);
  const save = op === "save";
  if (!root || extra.length || !(save ? /^(0|[1-9]\d*)$/.test(parent) : op === "read" && parent === undefined)) {
    throw new Error("usage: node review.mjs <absolute-private-dir> save <base-revision> | read");
  }
  const peer = {
    tenant: "local", volume: "score", issuer: "local-owner", subject: String(process.getuid()),
    run: crypto.randomUUID(), attempt: crypto.randomUUID(), audience: "review-broker", egress: "none",
  };
  const { broker, close } = openLocal({ root, tenant: peer.tenant, volume: peer.volume, placement: "local" });
  try {
    const file = "review.md";
    const access = { read: save ? [] : [file], publish: save ? [file] : [], operations: [] };
    if (!broker.grant(peer, { ...access, egress: "none" }, {
      ...access, placement: "local", issuer: peer.issuer, subject: peer.subject, until: Date.now() + 60_000,
    })) throw new Error("denied");
    let message = { op: "read", file };
    if (save) {
      const chunks = [];
      let bytes = 0;
      for await (const chunk of process.stdin) {
        bytes += chunk.length;
        if (bytes > MAX_BYTES) throw new Error("too large");
        chunks.push(chunk);
      }
      const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(Buffer.concat(chunks));
      message = { op: "publish", file, base: Number(parent), request: "save", text };
    }
    const { error, text, ...receipt } = await channelFor(broker, peer)(message);
    if (error) throw new Error(error);
    console.error(JSON.stringify(receipt));
    if (!save) process.stdout.write(text);
  } finally {
    broker.revoke(peer.run, peer.attempt);
    close();
  }
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
