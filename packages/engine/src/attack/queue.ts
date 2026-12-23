/** Binary min-heap. Ties are broken by insertion order, which keeps analysis results deterministic. */
export class MinQueue<T> {
  private readonly heap: { cost: number; order: number; item: T }[] = [];
  private inserted = 0;

  push(cost: number, item: T): void {
    const heap = this.heap;
    let i = heap.length;
    const entry = { cost, order: this.inserted++, item };
    heap.push(entry);
    while (i > 0) {
      const parent = (i - 1) >> 1;
      if (!before(entry, heap[parent]!)) break;
      heap[i] = heap[parent]!;
      i = parent;
    }
    heap[i] = entry;
  }

  pop(): { cost: number; item: T } | undefined {
    const heap = this.heap;
    const top = heap[0];
    const last = heap.pop();
    if (!top || !last || heap.length === 0) return top;
    let i = 0;
    for (;;) {
      let child = 2 * i + 1;
      if (child >= heap.length) break;
      if (child + 1 < heap.length && before(heap[child + 1]!, heap[child]!)) child++;
      if (!before(heap[child]!, last)) break;
      heap[i] = heap[child]!;
      i = child;
    }
    heap[i] = last;
    return top;
  }

  get size(): number {
    return this.heap.length;
  }
}

const before = (a: { cost: number; order: number }, b: { cost: number; order: number }): boolean =>
  a.cost < b.cost || (a.cost === b.cost && a.order < b.order);
