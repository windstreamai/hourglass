// Represents a customer-controlled service. Its interface distributes the
// permission to perform one operation without distributing the credential.
import { WorkerEntrypoint } from "cloudflare:workers";

export default class Customer extends WorkerEntrypoint {
  async check(text) {
    if (typeof text !== "string" || new TextEncoder().encode(text).length > 64 * 1024) return false;
    try {
      const key = await this.env.CHECK_TOKEN.get();
      if (!key) return false;
      const result = await this.env.CHECKER.fetch("https://checker.invalid/review", {
        method: "POST", redirect: "manual", headers: { authorization: "Bearer " + key }, body: text,
      });
      await result.body?.cancel();
      return result.status === 204;
    } catch {
      // A missing secret or a transport error must not expose upstream diagnostics.
      return false;
    }
  }
}
