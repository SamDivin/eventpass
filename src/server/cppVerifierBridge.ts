import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { PassTokenClaims } from '../engine/webCryptoPass.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');
const VERIFIER_BIN = path.resolve(REPO_ROOT, 'native_bin/gate_hmac_verifier');

export function ensureCpp20VerifierCompiled(): void {
  if (!fs.existsSync(VERIFIER_BIN)) {
    execFileSync('make', ['-C', path.resolve(REPO_ROOT, 'native'), 'all'], {
      stdio: 'pipe',
    });
  }
}

export interface Cpp20VerifyOutcome {
  readonly valid: boolean;
  readonly reason: string;
  readonly claims?: PassTokenClaims;
}

