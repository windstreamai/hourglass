import { DatabaseSync } from "node:sqlite";
import { lstatSync, mkdirSync, realpathSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { Operator } from "opendal";
import { Broker } from "./broker.mjs";

// The trusted host supplies a private application data directory per volume.
// Never derive this directory from a guest filename or a recipe.
export function openLocal({ root, tenant, volume, placement, credential, check }) {
  if (placement !== "local" || !isAbsolute(root)) throw new Error("local persistence forbidden");
  mkdirSync(root, { recursive: true, mode: 0o700 });
  const stat = lstatSync(root);
  if (!stat.isDirectory() || stat.uid !== process.getuid() || (stat.mode & 0o077) !== 0) {
    throw new Error("expected a private, owner-controlled state directory");
  }
  const path = join(realpathSync(root), "objects");
  const op = new Operator("fs", { root: path });
  const db = new DatabaseSync(join(root, "index.sqlite"));
  try {
    // Even setting synchronous can need the database lock during a concurrent open.
    db.exec("PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON");
    const broker = new Broker({
      placement, store: path,
      async check(text) {
        const key = await credential();
        return typeof key === "string" && key.length > 0 && await check(key, text);
      },
      sql: (statement, ...args) => db.prepare(statement).all(...args),
      atomic(fn) {
        db.exec("BEGIN IMMEDIATE");
        try {
          const result = fn();
          db.exec("COMMIT");
          return result;
        } catch (error) {
          db.exec("ROLLBACK");
          throw error;
        }
      },
      objects: {
        put: (key, bytes) => op.write(key, Buffer.from(bytes)),
        async get(key, length) {
          const size = BigInt(length);
          if ((await op.stat(key)).contentLength !== size) return null;
          return op.read(key, { size });
        },
      },
    });
    broker.bind(tenant, volume);
    return { broker, close: () => db.close() };
  } catch (error) {
    db.close();
    throw error;
  }
}
