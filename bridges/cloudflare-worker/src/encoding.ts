const CHUNK_SIZE = 0x8000;

/**
 * Binary-safe `Uint8Array` -> standard Base64 encoder using Web-standard `btoa`
 * without stack-overflowing on large payloads or requiring Node `Buffer`.
 */
export function bytesToBase64(bytes: Uint8Array): string {
  if (bytes.byteLength === 0) {
    return "";
  }
  const parts: string[] = [];
  for (let offset = 0; offset < bytes.byteLength; offset += CHUNK_SIZE) {
    const slice = bytes.subarray(offset, Math.min(offset + CHUNK_SIZE, bytes.byteLength));
    let binary = "";
    for (let i = 0; i < slice.byteLength; i++) {
      binary += String.fromCharCode(slice[i]!);
    }
    parts.push(binary);
  }
  return btoa(parts.join(""));
}

/**
 * Binary-safe Base64 -> `Uint8Array` decoder using Web-standard `atob`.
 */
export function base64ToBytes(b64: string): Uint8Array {
  if (b64.length === 0) {
    return new Uint8Array(0);
  }
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}
