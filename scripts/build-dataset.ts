/** Writes the simulated organization and the scenarios to disk, in the snapshot format that CloudGraph reads. */
import { mkdirSync, writeFileSync } from 'node:fs';
import { larkspurPay, SCENARIOS } from '../packages/engine/src/index.ts';

const root = new URL('..', import.meta.url);
const write = (path: string, value: unknown): void => {
  writeFileSync(new URL(path, root), `${JSON.stringify(value, null, 2)}\n`);
  console.log(path);
};
mkdirSync(new URL('datasets', root), { recursive: true });
mkdirSync(new URL('scenarios', root), { recursive: true });
write('datasets/larkspur-pay.json', larkspurPay());
for (const s of SCENARIOS) write(`scenarios/${s.id}.json`, s);
