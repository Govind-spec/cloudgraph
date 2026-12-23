/**
 * Builds packages/engine/src/catalog/catalog.generated.json from the AWS service
 * reference, the machine-readable form of the Service Authorization Reference:
 * https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html
 *
 * Usage: node scripts/build-catalog.ts
 */
import { writeFile } from 'node:fs/promises';

const INDEX = 'https://servicereference.us-east-1.amazonaws.com/';
const OUT = new URL('../packages/engine/src/catalog/catalog.generated.json', import.meta.url);
const CONCURRENCY = 24;

interface RawAction {
  Name: string;
  Annotations?: { Properties?: Record<string, boolean> };
  Resources?: { Name: string }[];
}
interface RawService {
  Name: string;
  Version: string;
  Actions?: RawAction[];
  Resources?: { Name: string; ARNFormats?: string[] }[];
}

/** R read, L list, W write, P permissions management, T tagging */
function level(p: Record<string, boolean> = {}): string {
  if (p['IsPermissionManagement']) return 'P';
  if (p['IsTaggingOnly']) return 'T';
  if (p['IsWrite']) return 'W';
  if (p['IsList']) return 'L';
  return 'R';
}

async function getJson<T>(url: string): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(20_000) });
      if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
      return (await res.json()) as T;
    } catch (error) {
      if (attempt >= 3) throw new Error(`${url}: ${String(error)}`);
      await new Promise((r) => setTimeout(r, 250 * 2 ** attempt));
    }
  }
}

const index = await getJson<{ service: string; serviceName?: string; url: string }[]>(INDEX);
const queue = [...index];
const services: Record<string, unknown> = {};
let actionCount = 0;

await Promise.all(
  Array.from({ length: CONCURRENCY }, async () => {
    for (let entry = queue.shift(); entry; entry = queue.shift()) {
      const raw = await getJson<RawService>(entry.url);
      const types = (raw.Resources ?? []).map((r) => r.Name);
      const actions: Record<string, string> = {};
      for (const a of raw.Actions ?? []) {
        const refs = (a.Resources ?? []).map((r) => types.indexOf(r.Name)).filter((i) => i >= 0);
        // "W" = write without resource-level support, "W:0,2" = write scoped to resource types 0 and 2
        actions[a.Name] = level(a.Annotations?.Properties) + (refs.length ? `:${refs.join(',')}` : '');
      }
      if (Object.keys(actions).length === 0) continue;
      actionCount += Object.keys(actions).length;
      services[entry.service] = {
        n: entry.serviceName ?? entry.service,
        a: actions,
        r: (raw.Resources ?? []).map((r) => [r.Name, r.ARNFormats?.[0] ?? '']),
      };
    }
  }),
);

const sorted = Object.fromEntries(Object.entries(services).sort(([a], [b]) => (a < b ? -1 : 1)));
await writeFile(OUT, JSON.stringify({ source: INDEX, retrieved: new Date().toISOString().slice(0, 10), services: sorted }));
console.log(`${Object.keys(sorted).length} services, ${actionCount} actions`);
