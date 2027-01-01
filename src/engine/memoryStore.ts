import { TimeIndex } from "./timeIndex.js";
import type {
  EventQuery,
  IdentificationEvent,
  VisitorRecord,
  VisitorStore,
} from "./types.js";

export interface MemoryVisitorStoreOptions {
  /** Drop events older than this. Default 30 days. */
  retentionMs?: number;
  /** Cap on stored events (oldest dropped first). Default 100 000. */
  maxEvents?: number;
  /** Inactivity window for matching a visitor. Defaults to retentionMs. */
  visitorRetentionMs?: number;
  /** Cap on visitors, least recently seen first. Default 100 000. */
  maxVisitors?: number;
  now?: () => number;
}

const DAY_MS = 24 * 60 * 60 * 1000;

function addToIndex(index: Map<string, Set<string>>, key: string, id: string): void {
  const ids = index.get(key) ?? new Set<string>();
  ids.add(id);
  index.set(key, ids);
}

function removeFromIndex(index: Map<string, Set<string>>, key: string, id: string): void {
  const ids = index.get(key);
  ids?.delete(id);
  if (ids?.size === 0) {
    index.delete(key);
  }
}

/**
 * Single-process store for development, tests and small deployments.
 * Use a shared database implementation of {@link VisitorStore} when you run
 * more than one server instance.
 */
export class MemoryVisitorStore implements VisitorStore {
  private readonly visitors = new Map<string, VisitorRecord>();
  private readonly keyIndex = new Map<string, Set<string>>();
  private readonly tokenIndex = new Map<string, string>();
  private readonly events = new Map<string, IdentificationEvent>();
  private readonly byVisitor = new Map<string, Set<string>>();
  private readonly byLinkedId = new Map<string, Set<string>>();
  private readonly byIp = new Map<string, Set<string>>();
  private readonly eventTimes = new TimeIndex();
  private readonly visitorTimes = new TimeIndex();
  private readonly replayExpiry = new TimeIndex();
  private readonly visitorRetentionMs: number;
  private readonly maxVisitors: number;
  private readonly retentionMs: number;
  private readonly maxEvents: number;
  private readonly now: () => number;

  constructor(options: MemoryVisitorStoreOptions = {}) {
    this.retentionMs = options.retentionMs ?? 30 * DAY_MS;
    this.maxEvents = options.maxEvents ?? 100_000;
    this.visitorRetentionMs = options.visitorRetentionMs ?? this.retentionMs;
    this.maxVisitors = options.maxVisitors ?? 100_000;
    this.now = options.now ?? Date.now;
  }

  async getVisitor(visitorId: string): Promise<VisitorRecord | undefined> {
    this.pruneVisitors();
    return this.visitors.get(visitorId);
  }

  async findVisitorByStorageToken(token: string): Promise<VisitorRecord | undefined> {
    this.pruneVisitors();
    const visitorId = this.tokenIndex.get(token);
    return visitorId === undefined ? undefined : this.visitors.get(visitorId);
  }

  async findCandidates(indexKeys: string[]): Promise<VisitorRecord[]> {
    this.pruneVisitors();
    const ids = new Set<string>();
    const results: VisitorRecord[] = [];
    for (let i = 0; i < indexKeys.length; i += 1) {
      const bucket = this.keyIndex.get(indexKeys[i]);
      if (!bucket) continue;
      for (const id of bucket) {
        if (!ids.has(id)) {
          ids.add(id);
          results.push(this.visitors.get(id)!);
        }
      }
    }
    return results;
  }

  async saveVisitor(record: VisitorRecord): Promise<void> {
    this.removeVisitor(record.visitorId);
    this.visitors.set(record.visitorId, record);
    this.visitorTimes.set(record.visitorId, record.lastSeenAt);
    record.indexKeys.forEach((key) => addToIndex(this.keyIndex, key, record.visitorId));
    record.storageTokens.forEach((token) => this.tokenIndex.set(token, record.visitorId));
    this.pruneVisitors();
  }

  async addEvent(event: IdentificationEvent): Promise<void> {
    const { eventId, visitorId, ip, timestamp } = event;
    if (this.events.has(eventId)) this.removeEvent(eventId);
    this.events.set(eventId, event);
    addToIndex(this.byVisitor, visitorId, eventId);
    if (event.linkedId !== null) addToIndex(this.byLinkedId, event.linkedId, eventId);
    if (ip !== null) addToIndex(this.byIp, ip, eventId);
    this.eventTimes.set(eventId, timestamp);
    this.pruneEvents();
  }

  async queryEvents(query: EventQuery): Promise<IdentificationEvent[]> {
    this.pruneEvents();
    const limit = query.limit ?? Infinity;
    if (limit <= 0) return [];
    let ids: Iterable<string> | undefined;
    if (query.visitorId !== undefined) ids = this.byVisitor.get(query.visitorId);
    else if (query.ip !== undefined) ids = this.byIp.get(query.ip);
    else if (query.linkedId !== undefined) ids = this.byLinkedId.get(query.linkedId);
    else ids = this.events.keys();
    const matches: IdentificationEvent[] = [];
    for (const id of ids ?? []) {
      const event = this.events.get(id)!;
      if (query.since !== undefined && event.timestamp < query.since) continue;
      if (query.ip !== undefined && event.ip !== query.ip) continue;
      if (query.linkedId !== undefined && event.linkedId !== query.linkedId) continue;
      matches.push(event);
    }
    // A slow request may finish after a newer one. Reverse to break ties by insertion.
    matches.reverse().sort((a, b) => b.timestamp - a.timestamp);
    return matches.length > limit ? matches.slice(0, limit) : matches;
  }

  async getEvent(eventId: string): Promise<IdentificationEvent | undefined> {
    this.pruneEvents();
    return this.events.get(eventId);
  }

  async deleteVisitor(visitorId: string): Promise<boolean> {
    this.pruneVisitors();
    for (const id of this.byVisitor.get(visitorId) ?? []) {
      this.eventTimes.delete(id);
      this.removeEvent(id);
    }
    this.visitorTimes.delete(visitorId);
    return this.removeVisitor(visitorId);
  }

  private removeVisitor(visitorId: string): boolean {
    const record = this.visitors.get(visitorId);
    if (!record) return false;
    record.indexKeys.forEach((key) => removeFromIndex(this.keyIndex, key, visitorId));
    record.storageTokens.forEach((token) => this.tokenIndex.delete(token));
    return this.visitors.delete(visitorId);
  }

  private removeEvent(id: string): void {
    const event = this.events.get(id)!;
    removeFromIndex(this.byVisitor, event.visitorId, id);
    if (event.linkedId !== null) removeFromIndex(this.byLinkedId, event.linkedId, id);
    if (event.ip !== null) removeFromIndex(this.byIp, event.ip, id);
    this.events.delete(id);
  }

  async consumeOnce(key: string, expiresAt: number): Promise<boolean> {
    this.replayExpiry.prune(this.now(), Infinity);
    if (this.replayExpiry.has(key)) return false;
    this.replayExpiry.set(key, expiresAt);
    return true;
  }

  private pruneVisitors(): void {
    this.visitorTimes.prune(this.now() - this.visitorRetentionMs, this.maxVisitors, (id) => this.removeVisitor(id));
  }

  private pruneEvents(): void {
    this.eventTimes.prune(this.now() - this.retentionMs, this.maxEvents, (id) => this.removeEvent(id));
  }
}
