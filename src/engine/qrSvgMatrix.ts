/**
 * Zero-dependency deterministic 25x25 QR-style matrix SVG generator
 * with standard 7x7 corner finder patterns, timing strips, and token bit-hash cells.
 * Renders cleanly inside offline / network-sandboxed iframes.
 */
export function generateQrMatrixCells(token: string, size = 25): boolean[][] {
  const grid: boolean[][] = Array.from({ length: size }, () =>
    Array.from({ length: size }, () => false)
  );
  const reserved: boolean[][] = Array.from({ length: size }, () =>
    Array.from({ length: size }, () => false)
  );

  const stampFinder = (r0: number, c0: number) => {
