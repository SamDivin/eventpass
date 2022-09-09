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
