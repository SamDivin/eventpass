export interface PassTokenClaims {
  readonly passId: string;
  readonly eventId: string;
  readonly tier: 'GENERAL' | 'SPEAKER' | 'ORGANIZER' | 'VIP';
  readonly holderHash: string;
  readonly keyId: string;
  readonly iat: number; // epoch seconds
  readonly exp: number; // epoch seconds
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

/**
 * Mints a compact signed QR token using the W3C Web Crypto API (`crypto.subtle.sign`).
 * Format: EP1.<base64url(payloadJson)>.<base64url(hmacSha256)>
 */
export async function mintSignedEventPassToken(
  claims: PassTokenClaims,
  secret: string
): Promise<string> {
  const enc = new TextEncoder();
  const payloadJson = JSON.stringify(claims);
  const payloadB64 = bytesToBase64Url(enc.encode(payloadJson));
  const signingInput = `EP1.${payloadB64}`;

  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );

  const sigBuf = await globalThis.crypto.subtle.sign(
    'HMAC',
    cryptoKey,
    enc.encode(signingInput)
  );

  const sigB64 = bytesToBase64Url(new Uint8Array(sigBuf));
  return `${signingInput}.${sigB64}`;
}

export async function sha256ShortHex(text: string): Promise<string> {
  const enc = new TextEncoder();
  const digest = await globalThis.crypto.subtle.digest(
    'SHA-256',
    enc.encode(text.trim().toLowerCase())
  );
  return Buffer.from(digest).toString('hex').slice(0, 16);
}
