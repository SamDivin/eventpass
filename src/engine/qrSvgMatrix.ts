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

