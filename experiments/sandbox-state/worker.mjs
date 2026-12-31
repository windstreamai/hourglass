// Miniflare fixture. The namespace belongs to a trusted controller. Neither
// the management RPCs nor the storage/credential bindings go to the sandbox.
import { DurableObject } from "cloudflare:workers";
import { Broker } from "./broker.mjs";

export class Volume extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.broker = new Broker({
      placement: "remote", store: env.STORE_ID,
      sql: (statement, ...args) => ctx.storage.sql.exec(statement, ...args).toArray(),
      atomic: fn => ctx.storage.transactionSync(fn),
      objects: {
        async put(key, bytes) {
          if (!await env.FILES.put(key, bytes, { onlyIf: { etagDoesNotMatch: "*" } })) {
            throw new Error("object already exists");
          }
        },
        async get(key, length) {
          const object = await env.FILES.get(key);
          if (!object || object.size !== length) {
            await object?.body.cancel();
            return null;
          }
          return object.arrayBuffer();
        },
      },
      check: text => env.CUSTOMER.check(text),
    });
  }

  bind(tenant, volume) {
    const id = this.env.VOLUMES.idFromName(JSON.stringify([tenant, volume]));
    if (tenant !== this.env.OWNER || !id.equals(this.ctx.id)) throw new Error("wrong scope");
    this.broker.bind(tenant, volume);
  }

  grant(peer, recipe, policy) { return this.broker.grant(peer, recipe, policy); }
  revoke(run, attempt) { this.broker.revoke(run, attempt); }
  promote(file, revision) { return this.broker.promote(file, revision); }
  withdraw(pin) { this.broker.withdraw(pin); }
  request(peer, message) { return this.broker.request(peer, message); }
}

// There is no unauthenticated HTTP route to the broker.
export default { fetch() { return new Response(null, { status: 404 }); } };
