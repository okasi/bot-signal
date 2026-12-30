/**
 * `bot-signal/challenge` — only the proof-of-work puzzle and its signed passes,
 * for the browser and the server. WebCrypto only, no detection code or IP data.
 */
export {
  checkChallengeSolution,
  checkToken,
  createChallenge,
  MAX_DIFFICULTY,
  MIN_DIFFICULTY,
  signToken,
} from "./engine/challenge.js";
export type {
  Challenge,
  ChallengeFailure,
  ChallengeSolution,
  ConsumeOnce,
  TokenClaims,
  TokenFailure,
} from "./engine/challenge.js";
export { createVisitPass } from "./engine/visitPass.js";
export type {
  VisitPass,
  VisitPassClaims,
  VisitPassOptions,
  VisitPassRedemption,
  VisitPassVerification,
} from "./engine/visitPass.js";
export { solveChallenge } from "./identification/challenge.js";
export type { ChallengeLike, SolvedChallenge, SolveOptions } from "./identification/challenge.js";
export { VERSION } from "./version.js";
