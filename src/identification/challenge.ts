import { createSha256, leadingZeroBits, sha256Words } from "./sha256.js";

/** Mirrors the server's `Challenge`; kept structural so the browser bundle stays server-free. */
export interface ChallengeLike {
  algorithm: "sha256-leading-zero-bits";
  salt: string;
  difficulty: number;
  expiresAt: number;
  eventId: string;
  action: string;
  signature: string;
}

export interface SolveOptions {
  /**
   * Solve in a Web Worker when the page allows one. Default `true`. Set `false`
   * if your CSP has no `worker-src blob:` and you want to avoid its violation report.
   */
  worker?: boolean;
  /** Main-thread fallback only: hashes between yields to the event loop. Default 2 000. */
  batchSize?: number;
  /** Give up after this long. Default 30 s. */
  timeoutMs?: number;
}

export interface SolvedChallenge {
  nonce: number;
  hashes: number;
  durationMs: number;
}

const yieldToEventLoop = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 0));
const timeoutError = () => new Error("bot-signal challenge timed out");

const workerSource = () => `
  const { sha256Words, leadingZeroBits } = (${createSha256.toString()})();
  self.onmessage = ({ data: { salt, difficulty } }) => {
    let nonce = 0;
    while (leadingZeroBits(sha256Words(salt + nonce)) < difficulty) nonce += 1;
    self.postMessage(nonce);
  };
`;

/** Resolves to `null` when no worker can run here, such as in Node or under a strict CSP. */
function solveInWorker(challenge: ChallengeLike, deadline: number): Promise<number | null> {
  if (typeof Worker !== "function" || typeof URL.createObjectURL !== "function") {
    return Promise.resolve(null);
  }
  let url = "";
  let worker: Worker | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;

  return new Promise<number | null>((resolve, reject) => {
    url = URL.createObjectURL(new Blob([workerSource()], { type: "text/javascript" }));
    // A blocked worker either throws here or fires `error` later, depending on the browser.
    worker = new Worker(url);
    worker.onmessage = (event: MessageEvent<number>) => resolve(event.data);
    worker.onerror = (event) => {
      event.preventDefault();
      resolve(null);
    };
    timer = setTimeout(() => reject(timeoutError()), deadline - Date.now());
    worker.postMessage({ salt: challenge.salt, difficulty: challenge.difficulty });
  })
    .catch((error: unknown) => {
      if (timer === undefined) return null;
      throw error;
    })
    .finally(() => {
      clearTimeout(timer);
      worker?.terminate();
      URL.revokeObjectURL(url);
    });
}

async function solveInBatches(challenge: ChallengeLike, deadline: number, batchSize: number): Promise<number> {
  let nonce = 0;
  while (leadingZeroBits(sha256Words(`${challenge.salt}${nonce}`)) < challenge.difficulty) {
    nonce += 1;
    if (nonce % batchSize === 0) {
      if (Date.now() > deadline) {
        throw timeoutError();
      }
      await yieldToEventLoop();
    }
  }
  return nonce;
}

/**
 * Finds a nonce so that `sha256(salt + nonce)` has `difficulty` leading zero
 * bits. Runs in a Web Worker, or on the main thread in small batches when no
 * worker is available. No UI, no interaction.
 */
export async function solveChallenge(
  challenge: ChallengeLike,
  options: SolveOptions = {},
): Promise<SolvedChallenge> {
  const startedAt = Date.now();
  const deadline = startedAt + (options.timeoutMs ?? 30_000);
  const nonce =
    (options.worker === false ? null : await solveInWorker(challenge, deadline)) ??
    (await solveInBatches(challenge, deadline, options.batchSize ?? 2_000));
  return { nonce, hashes: nonce + 1, durationMs: Date.now() - startedAt };
}
