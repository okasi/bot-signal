interface Entry {
  key: string;
  time: number;
  order: number;
  position: number;
}

function earlier(a: Entry, b: Entry): boolean {
  return a.time < b.time || (a.time === b.time && a.order < b.order);
}

/** Indexed min-heap. Updating or deleting a key never leaves a stale expiry behind. */
export class TimeIndex {
  private readonly heap: Entry[] = [];
  private readonly entries = new Map<string, Entry>();
  private sequence = 0;

  has(key: string): boolean {
    return this.entries.has(key);
  }

  set(key: string, time: number): void {
    this.delete(key);
    const entry = { key, time, order: this.sequence++, position: this.heap.length };
    this.entries.set(key, entry);
    this.heap.push(entry);
    this.moveUp(entry);
  }

  delete(key: string): void {
    const entry = this.entries.get(key);
    if (!entry) return;
    this.entries.delete(key);
    const last = this.heap.pop()!;
    if (entry === last) return;
    this.place(last, entry.position);
    this.moveUp(last);
    while (true) {
      const left = this.heap[2 * last.position + 1];
      if (!left) break;
      const right = this.heap[left.position + 1];
      const child = right && earlier(right, left) ? right : left;
      if (!earlier(child, last)) break;
      const position = child.position;
      this.place(child, last.position);
      this.place(last, position);
    }
  }

  private place(entry: Entry, position: number): void {
    entry.position = position;
    this.heap[position] = entry;
  }

  private moveUp(entry: Entry): void {
    while (entry.position > 0) {
      const parent = this.heap[(entry.position - 1) >> 1];
      if (!earlier(entry, parent)) break;
      const position = parent.position;
      this.place(parent, entry.position);
      this.place(entry, position);
    }
  }

  prune(cutoff: number, limit: number, remove?: (key: string) => void): void {
    while (this.heap.length && (this.heap[0].time < cutoff || this.heap.length > limit)) {
      const key = this.heap[0].key;
      this.delete(key);
      remove?.(key);
    }
  }
}
