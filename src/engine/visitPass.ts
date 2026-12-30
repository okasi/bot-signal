import {
  checkChallengeSolution,
  checkClaims,
  createChallenge,
  signClaims,
  type Challenge,
  type ChallengeFailure,
  type ConsumeOnce,
  type TokenFailure,
} from "./challenge.js";
import { assertSecret, deriveSecret } from "./crypto.js";

export interface VisitPassOptions {
  /** Private, stable secret of at least 32 characters. */
  secret: string;
  /** How long a pass stays valid. Default 30 minutes. */
  ttlMs?: number;
  /** How long a visitor has to solve the puzzle. Default 2 minutes. */
  challengeTtlMs?: number;
  /** Leading zero bits required, 12–24. Default 16. */
  difficulty?: number;
  /**
   * Records solutions so each one buys a single pass. The default remembers
   * them in this process only; share one across instances (Redis `SET NX`).
   */
  consumeOnce?: ConsumeOnce;
  now?: () => number;
}

export interface VisitPassClaims {
  action: string;
  /** `true` when the visitor solved a puzzle for this pass. */
  challengePassed: boolean;
  issuedAt: number;
  expiresAt: number;
}

export type VisitPassRedemption =
  | { valid: true; reason: null; pass: string }
  | { valid: false; reason: ChallengeFailure; pass: null };

export type VisitPassVerification =
  | { valid: true; reason: null; claims: VisitPassClaims }
  | { valid: false; reason: Exclude<TokenFailure, "replayed">; claims: null };

export interface VisitPass {
  /** Creates a puzzle for the browser's `solveChallenge`. */
  createChallenge(action?: string): Promise<Challenge>;
  /** Exchanges `{ challenge, nonce }` for a pass, once per puzzle. */
  redeem(solution: unknown): Promise<VisitPassRedemption>;
  /** Issues a pass without a puzzle, for requests you already trust. */
  issue(action?: string): Promise<string>;
  /** Checks a pass. It can be used repeatedly until it expires. */
  verify(pass: unknown, options?: { action?: string }): Promise<VisitPassVerification>;
}

function createMemoryConsumeOnce(now: () => number): ConsumeOnce {
  const used = new Map<string, number>();
  return (key, expiresAt) => {
    // Every puzzle has the same lifetime, so insertion order tracks expiry closely enough.
    for (const [oldKey, oldExpiry] of used) {
      if (oldExpiry >= now()) break;
      used.delete(oldKey);
    }
    if (used.has(key)) return false;
    used.set(key, expiresAt);
    return true;
  };
}

/**
 * A signed, expiring pass for one visit. It holds an action and timestamps, with
 * no fingerprint, visitor ID or IP, so anyone who holds it can use it.
 */
export function createVisitPass(options: VisitPassOptions): VisitPass {
  assertSecret(options.secret);
  const now = options.now ?? Date.now;
  const ttlMs = options.ttlMs ?? 30 * 60_000;
  const challengeTtlMs = options.challengeTtlMs ?? 2 * 60_000;
  const difficulty = options.difficulty ?? 16;
  const consumeOnce = options.consumeOnce ?? createMemoryConsumeOnce(now);
  const passSecret = deriveSecret(options.secret, "visit-pass");
  const challengeSecret = deriveSecret(options.secret, "visit-challenge");

  async function sign(action: string, challengePassed: boolean): Promise<string> {
    const issuedAt = now();
    const claims: VisitPassClaims = { action, challengePassed, issuedAt, expiresAt: issuedAt + ttlMs };
    return signClaims("bsp1", await passSecret, claims);
  }

  return {
    async createChallenge(action = "default") {
      return createChallenge(await challengeSecret, {
        eventId: "visit",
        action,
        difficulty,
        ttlMs: challengeTtlMs,
        now: now(),
      });
    },
    async redeem(solution) {
      const checked = await checkChallengeSolution(await challengeSecret, solution, now(), { consumeOnce });
      return checked.ok
        ? { valid: true, reason: null, pass: await sign(checked.challenge.action, true) }
        : { valid: false, reason: checked.reason, pass: null };
    },
    issue: (action = "default") => sign(action, false),
    async verify(pass, verifyOptions = {}) {
      const checked = await checkClaims<VisitPassClaims>("bsp1", await passSecret, pass, verifyOptions.action, now());
      return checked.ok
        ? { valid: true, reason: null, claims: checked.claims }
        : { valid: false, reason: checked.reason, claims: null };
    },
  };
}
