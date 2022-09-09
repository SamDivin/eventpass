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
    for (let dr = -1; dr <= 7; dr += 1) {
      for (let dc = -1; dc <= 7; dc += 1) {
        const r = r0 + dr;
        const c = c0 + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        reserved[r]![c] = true;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const onRing = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inCore = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        grid[r]![c] = inOuter && (onRing || inCore);
      }
    }
  };

  stampFinder(0, 0);
  stampFinder(0, size - 7);
  stampFinder(size - 7, 0);

  // Timing strips on row 6 and col 6
  for (let i = 8; i < size - 8; i += 1) {
    reserved[6]![i] = true;
    reserved[i]![6] = true;
    grid[6]![i] = i % 2 === 0;
    grid[i]![6] = i % 2 === 0;
  }

  // Deterministic bit stream from token bytes (FNV-1a cascade)
  let h = 2166136261 >>> 0;
  let cursor = 0;
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (reserved[r]![c]) continue;
      const ch = token.charCodeAt(cursor % token.length) || 65;
      cursor += 1;
      h ^= ch + r * 31 + c * 17;
      h = Math.imul(h, 16777619) >>> 0;
      grid[r]![c] = ((h >>> ((r + c) % 16)) & 1) === 1;
    }
  }

  return grid;
}
