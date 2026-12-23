import type { Api, Method, Request, Response } from './protocol.ts';

const worker = new Worker(new URL('./worker.ts', import.meta.url), { type: 'module' });
interface Call { resolve(value: unknown): void; reject(error: Error): void; progress: ((label: string) => void) | undefined }
const pending = new Map<number, Call>();
let next = 1;

worker.onmessage = ({ data }: MessageEvent<Response>) => {
  const call = pending.get(data.id);
  if (!call) return;
  if (data.type === 'progress') return call.progress?.(data.label);
  pending.delete(data.id);
  if (data.type === 'result') call.resolve(data.value);
  else call.reject(new Error(data.message));
};
worker.onerror = (event) => {
  for (const call of pending.values()) call.reject(new Error(event.message || 'The analysis engine stopped unexpectedly. Reload the page.'));
  pending.clear();
};

/** Calls the engine. The page stays responsive, because the work happens on another thread. */
export function call<M extends Method>(method: M, args: Parameters<Api[M]>, progress?: (label: string) => void): Promise<ReturnType<Api[M]>> {
  return new Promise((resolve, reject) => {
    const id = next++;
    pending.set(id, { resolve: resolve as (value: unknown) => void, reject, progress });
    worker.postMessage({ id, method, args } satisfies Request);
  });
}
