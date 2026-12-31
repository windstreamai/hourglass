import { allowed, exact, file, id, identity, version } from "./policy.mjs";

export const MAX_BYTES = 64 * 1024;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

async function digest(bytes) {
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, "0")).join("");
}

class Refusal extends Error {}
function requireThat(condition, code = "denied") {
  if (!condition) throw new Refusal(code);
}

const receipt = row => ({ file: row.file, revision: row.revision, bytes: row.bytes, sha256: row.sha256 });

// One SQLite database per owner-selected volume. Objects contain the bytes.
// Transactions never span asynchronous object, credential or service calls.
export class Broker {
  constructor({ sql, atomic, placement, store, objects, check }) {
    this.sql = sql;
    this.atomic = atomic;
    this.objects = objects;
    this.check = check;
    this.placement = placement;
    this.store = store;
    sql(`CREATE TABLE IF NOT EXISTS scope (
      singleton INTEGER PRIMARY KEY CHECK(singleton=1), tenant TEXT, volume TEXT, placement TEXT, store TEXT)`);
    sql(`CREATE TABLE IF NOT EXISTS grants (
      run TEXT, attempt TEXT, peer TEXT, rights TEXT, until_ms INTEGER, revoked INTEGER DEFAULT 0,
      PRIMARY KEY(run, attempt))`);
    sql(`CREATE TABLE IF NOT EXISTS versions (
      file TEXT, revision INTEGER, object_id TEXT UNIQUE, bytes INTEGER, sha256 TEXT,
      run TEXT, attempt TEXT, request_id TEXT,
      PRIMARY KEY(file, revision), UNIQUE(run, attempt, request_id))`);
    sql(`CREATE TABLE IF NOT EXISTS memory (
      pin TEXT PRIMARY KEY, file TEXT, revision INTEGER,
      FOREIGN KEY(file, revision) REFERENCES versions(file, revision))`);
  }

  // Trusted management methods. The guest never receives this object.
  bind(tenant, volume) {
    requireThat(id(tenant) && id(volume));
    this.sql("INSERT OR IGNORE INTO scope VALUES (1,?,?,?,?)", tenant, volume, this.placement, this.store);
    const bound = this.scope();
    requireThat(tenant === bound.tenant && volume === bound.volume);
  }

  scope() {
    const [row] = this.sql("SELECT * FROM scope WHERE singleton=1");
    requireThat(row && row.placement === this.placement && row.store === this.store);
    return row;
  }

  grant(peer, recipe, policy) {
    if (!allowed(this.scope(), peer, recipe, policy)) return false;
    // A read-only input can be pinned by its owner. Never resolve a missing
    // pin to "latest" or allow a guessed future revision.
    const inputs = policy.inputs ?? {};
    for (const [name, revision] of Object.entries(inputs)) {
      if (!recipe.read.includes(name) || recipe.publish.includes(name) || !version(revision)
          || !this.sql("SELECT 1 FROM versions WHERE file=? AND revision=?", name, revision).length) return false;
    }
    if (recipe.operations.includes("memory.read")
        && !this.sql("SELECT 1 FROM memory WHERE pin=?", policy.pin).length) return false;
    const rights = JSON.stringify({ ...recipe, inputs, pin: policy.pin });
    // A retry cannot renew, change or resurrect an existing attempt.
    return this.sql(`INSERT INTO grants(run,attempt,peer,rights,until_ms) VALUES (?,?,?,?,?)
      ON CONFLICT(run,attempt) DO NOTHING RETURNING attempt`,
      peer.run, peer.attempt, identity(peer), rights, policy.until).length === 1;
  }

  revoke(run, attempt) {
    this.sql("UPDATE grants SET revoked=1 WHERE run=? AND attempt=?", run, attempt);
  }

  promote(name, revision) {
    const pin = crypto.randomUUID();
    const rows = this.sql(`INSERT INTO memory SELECT ?,file,revision FROM versions
      WHERE file=? AND revision=? RETURNING pin`, pin, name, revision);
    return rows[0]?.pin ?? null;
  }

  withdraw(pin) {
    this.sql("DELETE FROM memory WHERE pin=?", pin);
  }

  // Each check reads durable authority, including after a broker restart.
  authorize(peer) {
    const scope = this.scope();
    requireThat(peer.tenant === scope.tenant && peer.volume === scope.volume && peer.egress === "none");
    const [grant] = this.sql(`SELECT rights FROM grants WHERE run=? AND attempt=?
      AND peer=? AND revoked=0 AND until_ms>?`, peer.run, peer.attempt, identity(peer), Date.now());
    requireThat(grant);
    return JSON.parse(grant.rights);
  }

  // A delegated operation can see only the input that a direct read would return.
  resolveInput(rights, name) {
    requireThat(file(name) && rights.read.includes(name));
    const pin = Object.hasOwn(rights.inputs, name) ? rights.inputs[name] : null;
    const [row] = this.sql(`SELECT * FROM versions WHERE file=? AND (? IS NULL OR revision=?)
      ORDER BY revision DESC LIMIT 1`, name, pin, pin);
    return row;
  }

  async request(peer, message) {
    try {
      // Freeze the transport snapshot across awaits, including in the local adapter.
      peer = structuredClone(peer);
      message = structuredClone(message);
      const rights = this.authorize(peer);
      if (message?.op === "publish" && exact(message, ["op", "file", "base", "request", "text"])) {
        requireThat(file(message.file) && rights.publish.includes(message.file));
        return await this.publish(peer, message);
      }
      if (message?.op === "read" && exact(message, ["op", "file"])) {
        return await this.read(peer, this.resolveInput(rights, message.file));
      }
      if (message?.op === "memory.read" && exact(message, ["op"])) {
        requireThat(rights.operations.includes("memory.read"));
        const [row] = this.sql(`SELECT v.* FROM memory m JOIN versions v USING(file,revision)
          WHERE m.pin=?`, rights.pin);
        requireThat(row);
        return await this.read(peer, row, rights.pin);
      }
      if (message?.op === "review.check" && exact(message, ["op", "revision"])) {
        requireThat(rights.operations.includes("review.check") && version(message.revision));
        const row = this.resolveInput(rights, "review.md");
        requireThat(row?.revision === message.revision, "conflict");
        const { text } = await this.read(peer, row);
        // The owner-selected connector accepts one operation. The broker has
        // no method to read its key, select a destination or forward headers.
        this.authorize(peer);
        const result = await this.check(text);
        this.authorize(peer);
        requireThat(result === true, "unavailable");
        return { checked: row.revision };
      }
      return { error: "denied" };
    } catch (error) {
      return { error: error instanceof Refusal ? error.message : "unavailable" };
    }
  }

  async publish(peer, { file: name, base, request, text }) {
    requireThat((base === 0 || version(base)) && id(request) && typeof text === "string"
      && text.length <= MAX_BYTES, "invalid");
    const bytes = encoder.encode(text);
    requireThat(bytes.length <= MAX_BYTES && decoder.decode(bytes) === text, "invalid");
    const sha256 = await digest(bytes);
    const check = () => {
      this.authorize(peer);
      const [prior] = this.sql("SELECT * FROM versions WHERE run=? AND attempt=? AND request_id=?",
        peer.run, peer.attempt, request);
      if (prior) {
        requireThat(prior.file === name && prior.revision === base + 1 && prior.sha256 === sha256, "conflict");
        return receipt(prior);
      }
      const [head] = this.sql("SELECT coalesce(max(revision),0) AS n FROM versions WHERE file=?", name);
      requireThat(base === head.n, "conflict");
    };
    const existing = this.atomic(check);
    if (existing) return existing;

    const object = crypto.randomUUID();
    await this.objects.put(object, bytes);
    // A race or revocation may leave an orphan. Only this insert publishes it.
    return this.atomic(() => {
      const replay = check();
      if (replay) return replay;
      this.sql("INSERT INTO versions VALUES (?,?,?,?,?,?,?,?)",
        name, base + 1, object, bytes.length, sha256, peer.run, peer.attempt, request);
      return { file: name, revision: base + 1, bytes: bytes.length, sha256 };
    });
  }

  async read(peer, row, pin) {
    requireThat(row, "missing");
    const bytes = await this.objects.get(row.object_id, row.bytes);
    requireThat(bytes && bytes.byteLength === row.bytes && await digest(bytes) === row.sha256, "integrity");
    this.authorize(peer);
    if (pin) requireThat(this.sql("SELECT 1 FROM memory WHERE pin=?", pin).length === 1);
    return { ...receipt(row), text: decoder.decode(bytes) };
  }
}
