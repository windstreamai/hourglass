const textEncoder = new TextEncoder();

interface SubtleWithTimingSafeEqual extends SubtleCrypto {
  timingSafeEqual?(a: ArrayBuffer | ArrayBufferView, b: ArrayBuffer | ArrayBufferView): boolean;
}

function constantTimeEqual32(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== 32 || b.byteLength !== 32) {
    return false;
  }
  const subtle = crypto.subtle as SubtleWithTimingSafeEqual;
  if (typeof subtle.timingSafeEqual === "function") {
    return subtle.timingSafeEqual(a, b);
  }
  let diff = 0;
  for (let i = 0; i < 32; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

/**
 * Verifies `Authorization: Bearer <SANDBOX_API_KEY>` in constant time.
 *
 * Hashes both candidate and expected secret to fixed 32-byte SHA-256 digests
 * and compares all 32 bytes + UTF-8 byte lengths without early exit so neither
 * secret prefix nor secret length leaks via timing side-channels.
 */
export async function verifyBearerAuth(
  authorizationHeader: string | null,
  expectedApiKey: string | undefined,
): Promise<boolean> {
  const configured = typeof expectedApiKey === "string" && expectedApiKey.length > 0;
  const safeExpected = configured ? expectedApiKey : "";

  const hasBearerScheme =
    typeof authorizationHeader === "string" && authorizationHeader.startsWith("Bearer ");
  const candidate = hasBearerScheme ? authorizationHeader.slice("Bearer ".length) : "";
  const nonEmptyCandidate = candidate.length > 0;

  const candidateBytes = textEncoder.encode(candidate);
  const expectedBytes = textEncoder.encode(safeExpected);

  const [candidateDigest, expectedDigest] = await Promise.all([
    crypto.subtle.digest("SHA-256", candidateBytes),
    crypto.subtle.digest("SHA-256", expectedBytes),
  ]);

  const digestsMatch = constantTimeEqual32(
    new Uint8Array(candidateDigest),
    new Uint8Array(expectedDigest),
  );
  const lengthsMatch = (candidateBytes.byteLength ^ expectedBytes.byteLength) === 0;

  return configured && hasBearerScheme && nonEmptyCandidate && digestsMatch && lengthsMatch;
}
