import type {
  BehavioralSamples,
  BehavioralSignal,
  ClickSample,
  ConfidenceLevel,
  KeySample,
  MouseSample,
  ScrollSample,
  TouchSample,
} from "./types.js";

/**
 * Behavioral heuristic tuning constants.
 *
 * These thresholds are empirical and chosen to balance detection of obvious
 * automation against common false positives (touch devices, high-DPI mice,
 * human variance, window re-entry, OS key repeat, etc.).
 *
 * They are intentionally not exposed as runtime options for the main API to
 * keep the surface small and the behavior predictable. Power users can copy
 * the analysis functions if they need to tune.
 */

/** How far back a mouse move or touch still explains a click */
const CLICK_ORIGIN_WINDOW_MS = 2_000;

/** Cursor jumps only count as teleports when they happen quickly — a large
 * gap means the pointer likely left and re-entered the window. */
const TELEPORT_MAX_ELAPSED_MS = 100;

/** Very fast teleport (implausible human reaction + distance). */
const TELEPORT_FAST_ELAPSED_MS = 20;
const TELEPORT_FAST_DISTANCE_PX = 200;
const TELEPORT_ANY_DISTANCE_PX = 600;

// Linearity is checked over every sliding sub-window as well as the whole
// trace, so a scripted burst can't hide inside replayed human noise by sitting
// at an off-grid offset.
const MOUSE_LINEAR_WINDOW = 14;
const SCROLL_LINEAR_WINDOW = 8;

/** Minimum samples required before we consider a trace for linearity. */
const MIN_MOUSE_FOR_LINEAR = 6;
const MIN_TOUCH_MOVES_FOR_LINEAR = 6;
const MIN_TAPS_FOR_LINEAR = 5;
const MIN_MOUSE_FOR_ZERO_DELTAS = 51;
const MIN_SCROLL_FOR_LINEAR = 4;
const MIN_KEYS_FOR_LINEAR = 5;

/** Coefficient of variation cutoffs for "too uniform". Lower = more robotic. */
const MOUSE_CV_SPEED_MAX = 0.08;
const SCROLL_CV_DELTA_MAX = 0.1;
const SCROLL_CV_INTERVAL_MAX = 0.12;
const TYPING_CV_INTERVAL_MAX = 0.08;

/** Max perpendicular deviation (pixels) allowed for a "straight" mouse line. */
const MOUSE_MAX_LINE_DEVIATION = 4;

/** Typing faster than this average interval (ms) is considered superhuman. */
const TYPING_SUPERHUMAN_INTERVAL_MS = 25;

/** Tap rhythm cutoffs, mirroring the typing ones — a finger is no steadier. */
const TAP_CV_INTERVAL_MAX = 0.08;
const TAP_SUPERHUMAN_INTERVAL_MS = 25;

function meanRange(values: ArrayLike<number>, start: number, end: number): number {
  let sum = 0;
  for (let i = start; i < end; i += 1) {
    sum += values[i];
  }
  return sum / (end - start);
}

function mean(values: number[]): number {
  return meanRange(values, 0, values.length);
}

function coefficientOfVariationRange(
  values: ArrayLike<number>,
  start: number,
  end: number,
): number {
  const count = end - start;
  const average = meanRange(values, start, end);
  if (average === 0) {
    return 0;
  }

  let varianceSum = 0;
  for (let i = start; i < end; i += 1) {
    const diff = values[i] - average;
    varianceSum += diff * diff;
  }

  return Math.sqrt(varianceSum / count) / Math.abs(average);
}

function coefficientOfVariation(values: number[]): number {
  return coefficientOfVariationRange(values, 0, values.length);
}

/** Anything with a position and a timestamp — a mouse move or a touch move. */
interface PointSample {
  x: number;
  y: number;
  t: number;
}

function maxLineDeviationRange(
  points: PointSample[],
  startIdx: number,
  endIdx: number,
): number {
  const start = points[startIdx];
  let end = points[endIdx - 1];
  const dx0 = end.x - start.x;
  const dy0 = end.y - start.y;
  let lineLength = Math.hypot(dx0, dy0);

  // A closed path still needs a baseline; use its farthest point from the start.
  if (lineLength === 0) {
    for (let i = startIdx; i < endIdx; i += 1) {
      const point = points[i];
      const distance = Math.hypot(point.x - start.x, point.y - start.y);
      if (distance > lineLength) {
        end = point;
        lineLength = distance;
      }
    }
  }

  if (lineLength === 0) {
    return 0;
  }

  const dx = end.x - start.x;
  const dy = end.y - start.y;
  let maxDeviation = 0;

  for (let i = startIdx; i < endIdx; i += 1) {
    const point = points[i];
    const area = Math.abs(dx * (start.y - point.y) - (start.x - point.x) * dy);
    const deviation = area / lineLength;
    if (deviation > maxDeviation) {
      maxDeviation = deviation;
    }
  }

  return maxDeviation;
}

function createSignal(
  id: string,
  description: string,
  triggered: boolean,
  weight: number,
  confidence: ConfidenceLevel,
): BehavioralSignal {
  return {
    id,
    description,
    triggered,
    weight,
    confidence,
    score: triggered ? weight : 0,
  };
}

/**
 * Checks whether the whole point trace or any contiguous `MOUSE_LINEAR_WINDOW`
 * slice is near-linear at near-constant speed. Precomputes valid speeds once
 * with a prefix-count array so sliding windows allocate zero slices.
 */
function hasLinearPointerTrace(points: PointSample[]): boolean {
  const total = points.length;
  if (total < MIN_MOUSE_FOR_LINEAR) {
    return false;
  }

  // speeds[i] corresponds to the segment from points[i] to points[i + 1], or -1 when elapsed <= 0.
  const segmentCount = total - 1;
  const speeds = new Float64Array(segmentCount);
  let validTotal = 0;

  for (let i = 0; i < segmentCount; i += 1) {
    const previous = points[i];
    const current = points[i + 1];
    const elapsed = current.t - previous.t;
    if (elapsed > 0) {
      const dx = current.x - previous.x;
      const dy = current.y - previous.y;
      speeds[i] = Math.sqrt(dx * dx + dy * dy) / elapsed;
      validTotal += 1;
    } else {
      speeds[i] = -1;
    }
  }

  if (validTotal < 5) {
    return false;
  }

  // Slide a running sum/sum-of-squares across the segments so non-linear
  // windows skip inner CV and line-deviation passes in O(1).
  const windowSize = total <= MOUSE_LINEAR_WINDOW ? total : MOUSE_LINEAR_WINDOW;
  const windowSegments = windowSize - 1;
  let sum = 0;
  let sumSq = 0;
  let validCount = 0;

  for (let i = 0; i < windowSegments; i += 1) {
    const s = speeds[i];
    if (s >= 0) {
      sum += s;
      sumSq += s * s;
      validCount += 1;
    }
  }

  const maxStart = total - windowSize;
  const windowSpeeds: number[] = [];
  for (let start = 0; start <= maxStart; start += 1) {
    if (validCount >= 5) {
      const average = sum / validCount;
      const variance = sumSq / validCount - average * average;
      // Add a generous tolerance to guard against floating-point cancellation
      // in sumSq - mean^2; confirm candidates with the exact two-pass CV.
      const approxCv = average === 0 ? 0 : Math.sqrt(Math.max(0, variance)) / Math.abs(average);
      if (approxCv < MOUSE_CV_SPEED_MAX * 1.25 + 1e-6) {
        const end = start + windowSize;
        windowSpeeds.length = 0;
        for (let i = start; i < end - 1; i += 1) {
          const s = speeds[i];
          if (s >= 0) windowSpeeds.push(s);
        }
        if (
          coefficientOfVariationRange(windowSpeeds, 0, windowSpeeds.length) < MOUSE_CV_SPEED_MAX &&
          maxLineDeviationRange(points, start, end) < MOUSE_MAX_LINE_DEVIATION
        ) {
          return true;
        }
      }
    }

    if (start < maxStart) {
      const outgoing = speeds[start];
      if (outgoing >= 0) {
        sum -= outgoing;
        sumSq -= outgoing * outgoing;
        validCount -= 1;
      }
      const incoming = speeds[start + windowSegments];
      if (incoming >= 0) {
        sum += incoming;
        sumSq += incoming * incoming;
        validCount += 1;
      }
    }
  }

  return false;
}

/**
 * Mouse path is a near-perfect line traversed at near-constant speed.
 * @internal
 */
export function hasLinearMouseMovement(mouseMoves: MouseSample[]): boolean {
  return hasLinearPointerTrace(mouseMoves);
}

/** More than 50 mouse events all report zero browser-provided movement deltas. */
export function hasZeroMouseMovementDeltas(mouseMoves: MouseSample[]): boolean {
  return mouseMoves.length >= MIN_MOUSE_FOR_ZERO_DELTAS &&
    mouseMoves.every(
      (event) => event.movementX === 0 && event.movementY === 0,
    );
}

/**
 * Cursor covered an implausible distance between closely-spaced events.
 * @internal
 */
const TELEPORT_FAST_DISTANCE_SQ = TELEPORT_FAST_DISTANCE_PX * TELEPORT_FAST_DISTANCE_PX;
const TELEPORT_ANY_DISTANCE_SQ = TELEPORT_ANY_DISTANCE_PX * TELEPORT_ANY_DISTANCE_PX;

function hasTeleport(points: PointSample[]): boolean {
  for (let index = 1; index < points.length; index += 1) {
    const previous = points[index - 1];
    const current = points[index];
    const elapsed = current.t - previous.t;

    if (elapsed > TELEPORT_MAX_ELAPSED_MS) {
      continue;
    }

    const dx = current.x - previous.x;
    const dy = current.y - previous.y;
    const distanceSq = dx * dx + dy * dy;

    if (elapsed <= TELEPORT_FAST_ELAPSED_MS && distanceSq > TELEPORT_FAST_DISTANCE_SQ) {
      return true;
    }

    if (distanceSq > TELEPORT_ANY_DISTANCE_SQ) {
      return true;
    }
  }

  return false;
}

export function hasTeleportMouse(mouseMoves: MouseSample[]): boolean {
  return hasTeleport(mouseMoves);
}

/**
 * Trusted clicks with `detail === 0` come from keyboard activation
 * (Enter/Space on a control) — not from a pointer. Untrusted clicks never
 * get this exemption: synthetic events also default to `detail: 0`.
 */
function isPointerClick(click: ClickSample): boolean {
  return !(click.isTrusted && click.detail === 0);
}

interface InputCoordinateSample {
  pageX?: number;
  pageY?: number;
  screenX?: number;
  screenY?: number;
  isFullscreen?: boolean;
  isTrusted: boolean;
}

function hasLeakedInputCoordinates(sample: InputCoordinateSample): boolean {
  return (
    sample.isTrusted &&
    sample.isFullscreen === false &&
    typeof sample.pageX === "number" &&
    typeof sample.pageY === "number" &&
    typeof sample.screenX === "number" &&
    typeof sample.screenY === "number" &&
    sample.pageX === sample.screenX &&
    sample.pageY === sample.screenY
  );
}

/**
 * Repeated trusted pointer events expose CDP Input's page/screen coordinate
 * equality. Fullscreen and keyboard-activated clicks are excluded.
 * @internal
 */
export function hasCdpInputCoordinateLeak(
  mouseMoves: MouseSample[],
  clicks: ClickSample[],
): boolean {
  let hasFirst = false;
  let firstX = 0;
  let firstY = 0;

  for (let i = 0; i < mouseMoves.length; i += 1) {
    const sample = mouseMoves[i];
    if (!hasLeakedInputCoordinates(sample)) continue;
    if (!hasFirst) {
      hasFirst = true;
      firstX = sample.pageX!;
      firstY = sample.pageY!;
    } else if (sample.pageX !== firstX || sample.pageY !== firstY) {
      return true;
    }
  }

  for (let i = 0; i < clicks.length; i += 1) {
    const sample = clicks[i];
    if (!isPointerClick(sample) || !hasLeakedInputCoordinates(sample)) continue;
    if (!hasFirst) {
      hasFirst = true;
      firstX = sample.pageX!;
      firstY = sample.pageY!;
    } else if (sample.pageX !== firstX || sample.pageY !== firstY) {
      return true;
    }
  }

  return false;
}

function isTimeSorted(samples: Array<{ t: number }>): boolean {
  for (let i = 1; i < samples.length; i += 1) {
    if (samples[i].t < samples[i - 1].t) {
      return false;
    }
  }
  return true;
}

function hasRecentSample(
  samples: Array<{ t: number }>,
  at: number,
  windowMs: number,
  sorted: boolean,
): boolean {
  const minTime = at - windowMs;
  if (!sorted) {
    for (let i = 0; i < samples.length; i += 1) {
      const t = samples[i].t;
      if (t >= minTime && t <= at) return true;
    }
    return false;
  }

  let low = 0;
  let high = samples.length - 1;
  while (low <= high) {
    const mid = (low + high) >>> 1;
    const t = samples[mid].t;
    if (t < minTime) {
      low = mid + 1;
    } else if (t > at) {
      high = mid - 1;
    } else {
      return true;
    }
  }
  return false;
}

/**
 * A pointer click landed with no mouse or touch activity in the preceding 2s.
 * @internal
 */
export function hasClickWithoutMouseMovement(
  mouseMoves: MouseSample[],
  clicks: ClickSample[],
  touches: TouchSample[] = [],
): boolean {
  if (clicks.length === 0) {
    return false;
  }
  const mouseSorted = isTimeSorted(mouseMoves);
  const touchSorted = isTimeSorted(touches);
  for (let i = 0; i < clicks.length; i += 1) {
    const click = clicks[i];
    if (
      isPointerClick(click) &&
      !hasRecentSample(mouseMoves, click.t, CLICK_ORIGIN_WINDOW_MS, mouseSorted) &&
      !hasRecentSample(touches, click.t, CLICK_ORIGIN_WINDOW_MS, touchSorted)
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Pointer clicks were recorded in a session with zero mouse or touch events.
 * @internal
 */
export function hasNoMouseActivity(
  mouseMoves: MouseSample[],
  clicks: ClickSample[],
  touches: TouchSample[] = [],
): boolean {
  return (
    clicks.some(isPointerClick) &&
    mouseMoves.length === 0 &&
    touches.length === 0
  );
}

/**
 * Scroll deltas and inter-event timing are too uniform to be a human hand.
 * @internal
 */
export function hasLinearScroll(scrollEvents: ScrollSample[]): boolean {
  const total = scrollEvents.length;
  if (total < MIN_SCROLL_FOR_LINEAR) {
    return false;
  }

  const deltas = new Float64Array(total);
  const intervals = new Float64Array(total - 1);
  deltas[0] = Math.abs(scrollEvents[0].deltaY);
  for (let i = 1; i < total; i += 1) {
    deltas[i] = Math.abs(scrollEvents[i].deltaY);
    intervals[i - 1] = scrollEvents[i].t - scrollEvents[i - 1].t;
  }

  const windowSize = total <= SCROLL_LINEAR_WINDOW ? total : SCROLL_LINEAR_WINDOW;
  const intervalWindow = windowSize - 1;
  let dSum = 0;
  let dSumSq = 0;
  for (let i = 0; i < windowSize; i += 1) {
    const d = deltas[i];
    dSum += d;
    dSumSq += d * d;
  }
  let iSum = 0;
  let iSumSq = 0;
  for (let i = 0; i < intervalWindow; i += 1) {
    const v = intervals[i];
    iSum += v;
    iSumSq += v * v;
  }

  const maxStart = total - windowSize;
  for (let start = 0; start <= maxStart; start += 1) {
    const dAvg = dSum / windowSize;
    const dVar = dSumSq / windowSize - dAvg * dAvg;
    const approxDCv = dAvg === 0 ? 0 : Math.sqrt(Math.max(0, dVar)) / Math.abs(dAvg);
    if (approxDCv < SCROLL_CV_DELTA_MAX * 1.25 + 1e-6) {
      const iAvg = iSum / intervalWindow;
      const iVar = iSumSq / intervalWindow - iAvg * iAvg;
      const approxICv = iAvg === 0 ? 0 : Math.sqrt(Math.max(0, iVar)) / Math.abs(iAvg);
      const end = start + windowSize;
      if (
        approxICv < SCROLL_CV_INTERVAL_MAX * 1.25 + 1e-6 &&
        coefficientOfVariationRange(deltas, start, end) < SCROLL_CV_DELTA_MAX &&
        coefficientOfVariationRange(intervals, start, end - 1) < SCROLL_CV_INTERVAL_MAX
      ) {
        return true;
      }
    }

    if (start < maxStart) {
      const dOut = deltas[start];
      const dIn = deltas[start + windowSize];
      dSum += dIn - dOut;
      dSumSq += dIn * dIn - dOut * dOut;

      const iOut = intervals[start];
      const iIn = intervals[start + intervalWindow];
      iSum += iIn - iOut;
      iSumSq += iIn * iIn - iOut * iOut;
    }
  }

  return false;
}

/**
 * Keystroke rhythm is metronome-uniform or faster than humanly possible.
 * @internal
 */
export function hasLinearTyping(keyPresses: KeySample[]): boolean {
  // OS key auto-repeat is perfectly uniform and fast — only analyze
  // deliberate keystrokes.
  const deliberate = keyPresses.filter((key) => !key.repeat);

  if (deliberate.length < MIN_KEYS_FOR_LINEAR) {
    return false;
  }

  const intervals: number[] = [];

  for (let index = 1; index < deliberate.length; index += 1) {
    intervals.push(deliberate[index].t - deliberate[index - 1].t);
  }

  const intervalUniformity = coefficientOfVariation(intervals);
  const averageInterval = mean(intervals);

  return intervalUniformity < TYPING_CV_INTERVAL_MAX || averageInterval < TYPING_SUPERHUMAN_INTERVAL_MS;
}

/** Samples without `kind` predate gesture analysis and were all contacts. */
function isTouchContact(touch: TouchSample): boolean {
  return touch.kind !== "move";
}

function isLocatedTouch(
  touch: TouchSample,
): touch is TouchSample & PointSample {
  return typeof touch.x === "number" && typeof touch.y === "number";
}

/**
 * Splits a touch stream into individual gestures. Each new contact starts a
 * fresh one, so a finger lifting and landing elsewhere — or a second finger
 * joining — never reads as one continuous path.
 */
function splitTouchGestures(touches: TouchSample[]): PointSample[][] {
  const gestures: PointSample[][] = [];
  let current: PointSample[] = [];

  for (const touch of touches) {
    if (isTouchContact(touch)) {
      if (current.length > 0) {
        gestures.push(current);
      }
      current = [];
    }
    if (isLocatedTouch(touch)) {
      current.push(touch);
    }
  }

  if (current.length > 0) {
    gestures.push(current);
  }

  return gestures;
}

/**
 * A swipe traced a near-perfect line at near-constant speed. Real fingers
 * arc and vary; a dispatched touch sequence interpolates.
 * @internal
 */
export function hasLinearTouchMovement(touches: TouchSample[] = []): boolean {
  return splitTouchGestures(touches).some(
    (gesture) =>
      gesture.length >= MIN_TOUCH_MOVES_FOR_LINEAR &&
      hasLinearPointerTrace(gesture),
  );
}

/**
 * A contact point jumped an implausible distance mid-gesture.
 * @internal
 */
export function hasTeleportTouch(touches: TouchSample[] = []): boolean {
  return splitTouchGestures(touches).some(hasTeleport);
}

/**
 * Taps land on a metronome, or faster than a finger can lift and fall.
 * @internal
 */
export function hasLinearTapRhythm(touches: TouchSample[] = []): boolean {
  const contacts = touches.filter(isTouchContact);

  if (contacts.length < MIN_TAPS_FOR_LINEAR) {
    return false;
  }

  const intervals: number[] = [];
  for (let index = 1; index < contacts.length; index += 1) {
    intervals.push(contacts[index].t - contacts[index - 1].t);
  }

  return (
    coefficientOfVariation(intervals) < TAP_CV_INTERVAL_MAX ||
    mean(intervals) < TAP_SUPERHUMAN_INTERVAL_MS
  );
}

function hasUntrusted(events: Array<{ isTrusted: boolean }>): boolean {
  for (let i = 0; i < events.length; i += 1) {
    if (!events[i].isTrusted) {
      return true;
    }
  }
  return false;
}

/**
 * Any observed event was script-dispatched (`isTrusted === false`).
 * @internal
 */
export function hasSyntheticEvents(samples: BehavioralSamples): boolean {
  return (
    hasUntrusted(samples.mouseMoves) ||
    hasUntrusted(samples.scrolls) ||
    hasUntrusted(samples.keyPresses) ||
    hasUntrusted(samples.clicks) ||
    (samples.touches !== undefined && hasUntrusted(samples.touches))
  );
}

/**
 * Evaluates every behavioral heuristic and returns the weighted signal list.
 * @internal
 */
export function buildBehavioralSignals(samples: BehavioralSamples): BehavioralSignal[] {
  const touches = samples.touches ?? [];

  return [
    createSignal(
      "no-mouse-activity",
      "Clicks were recorded without any mouse or touch activity",
      hasNoMouseActivity(samples.mouseMoves, samples.clicks, touches),
      0.2,
      "low",
    ),
    createSignal(
      "click-without-mouse-movement",
      "At least one click had no recent mouse or touch activity",
      hasClickWithoutMouseMovement(samples.mouseMoves, samples.clicks, touches),
      0.35,
      "high",
    ),
    createSignal(
      "linear-mouse-movement",
      "Mouse path is unusually straight with uniform speed",
      hasLinearMouseMovement(samples.mouseMoves),
      0.25,
      "medium",
    ),
    createSignal(
      "zero-mouse-movement-deltas",
      "More than 50 mouse events all reported zero movement deltas",
      hasZeroMouseMovementDeltas(samples.mouseMoves),
      0.3,
      "medium",
    ),
    createSignal(
      "cdp-input-coordinate-leak",
      "Repeated trusted pointer events exposed identical page and screen coordinates",
      hasCdpInputCoordinateLeak(samples.mouseMoves, samples.clicks),
      0.2,
      "low",
    ),
    createSignal(
      "teleport-mouse",
      "Mouse position jumped implausibly between events",
      hasTeleportMouse(samples.mouseMoves),
      0.4,
      "high",
    ),
    createSignal(
      "linear-touch-movement",
      "Swipe path is unusually straight with uniform speed",
      hasLinearTouchMovement(touches),
      0.25,
      "medium",
    ),
    createSignal(
      "teleport-touch",
      "Touch point jumped implausibly mid-gesture",
      hasTeleportTouch(touches),
      0.4,
      "high",
    ),
    createSignal(
      "linear-tap-rhythm",
      "Tap intervals are robotic or superhuman",
      hasLinearTapRhythm(touches),
      0.3,
      "medium",
    ),
    createSignal(
      "linear-scroll",
      "Scroll deltas and timing are overly uniform",
      hasLinearScroll(samples.scrolls),
      0.3,
      "medium",
    ),
    createSignal(
      "linear-typing",
      "Typing intervals are robotic or superhuman",
      hasLinearTyping(samples.keyPresses),
      0.35,
      "high",
    ),
    createSignal(
      "synthetic-events",
      "Observed pointer or keyboard events were not trusted",
      hasSyntheticEvents(samples),
      0.5,
      "high",
    ),
  ];
}
