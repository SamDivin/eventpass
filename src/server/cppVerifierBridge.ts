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

export function verifyTokenViaCpp20(
  signedToken: string,
  secret: string,
  timeoutMs = 1_500
): Promise<Cpp20VerifyOutcome> {
  ensureCpp20VerifierCompiled();

  if (/[\t\r\n]/.test(signedToken) || /[\t\r\n]/.test(secret)) {
    return Promise.resolve({ valid: false, reason: 'ILLEGAL_CONTROL_CHARS' });
  }

  return new Promise((resolve, reject) => {
    const child = spawn(VERIFIER_BIN, [], {
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    let stdout = '';
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill('SIGKILL');
        reject(new Error('ERR_CPP20_VERIFIER_TIMEOUT'));
      }
    }, timeoutMs);

    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
      if (stdout.length > 32_768 && !settled) {
        settled = true;
        clearTimeout(timer);
        child.kill('SIGKILL');
        reject(new Error('ERR_CPP20_STDOUT_OVERFLOW'));
      }
    });

    child.on('error', (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(err);
      }
    });

    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (code !== 0) {
        resolve({ valid: false, reason: `CPP20_EXIT_${code}` });
        return;
      }
      try {
        const parsed = JSON.parse(stdout) as {
          valid: boolean;
          reason?: string;
          payloadJson?: string;
        };
        if (!parsed.valid || !parsed.payloadJson) {
          resolve({ valid: false, reason: parsed.reason ?? 'INVALID_SIGNATURE' });
          return;
        }
        const claims = JSON.parse(parsed.payloadJson) as PassTokenClaims;
        resolve({ valid: true, reason: 'OK', claims });
      } catch {
        resolve({ valid: false, reason: 'MALFORMED_CLAIMS_JSON' });
      }
    });

    child.stdin.write(`${secret}\t${signedToken}\n`);
    child.stdin.end();
  });
}
