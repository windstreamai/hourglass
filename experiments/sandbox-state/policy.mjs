// The recipe can ask for logical files and operations. Only the owner selects
// the backing volume, policy, identity verifier and service bindings.
const name = /^[a-z][a-z0-9_-]{0,47}(?:\.[a-z0-9_-]{1,12})?$/;
const token = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}$/;
const principal = value => typeof value === "string" && /^[!-~]{1,256}$/.test(value);

export function exact(value, fields) {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    && Object.keys(value).length === fields.length
    && fields.every(key => Object.hasOwn(value, key));
}

export const id = value => typeof value === "string" && token.test(value);
export const file = value => typeof value === "string" && name.test(value);
export const version = value => Number.isSafeInteger(value) && value > 0;

// The adapter derives these attributes from an authenticated channel. The
// guest only controls the message passed to request(), never this argument.
export function identity(peer) {
  return JSON.stringify([peer.tenant, peer.volume, peer.issuer, peer.subject,
    peer.audience, peer.run, peer.attempt]);
}

export function allowed(scope, peer, recipe, policy) {
  if (peer.tenant !== scope.tenant || peer.volume !== scope.volume
      || peer.issuer !== policy.issuer || peer.audience !== "review-broker"
      || peer.subject !== policy.subject || peer.egress !== "none"
      || !principal(peer.issuer) || !principal(peer.subject) || !id(peer.run) || !id(peer.attempt)
      || !Number.isSafeInteger(policy.until) || policy.until <= Date.now()
      || policy.placement !== scope.placement) return false;

  if (!exact(recipe, ["egress", "read", "publish", "operations"])
      || recipe.egress !== "none") return false;
  for (const key of ["read", "publish", "operations"]) {
    if (!Array.isArray(recipe[key]) || !Array.isArray(policy[key])
        || !recipe[key].every(item => policy[key].includes(item))) return false;
  }
  return recipe.read.every(file) && recipe.publish.every(file)
    && recipe.operations.every(op =>
      (op === "review.check" && recipe.read.includes("review.md"))
      || (op === "memory.read" && id(policy.pin)));
}

// Only the trusted controller constructs a channel. The guest-facing
// function accepts a message, never a principal or a management method.
export function channelFor(broker, verifiedPeer) {
  const peer = structuredClone(verifiedPeer);
  return async message => {
    // Some RPC transports replace unpaired surrogates before the receiver
    // sees them. Refuse lossy text before crossing that boundary.
    if (typeof message?.text === "string" && !message.text.isWellFormed()) {
      return { error: "invalid" };
    }
    try {
      return await broker.request(peer, message);
    } catch {
      return { error: "unavailable" };
    }
  };
}
