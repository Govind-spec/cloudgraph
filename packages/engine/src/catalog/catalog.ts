import data from './catalog.generated.json' with { type: 'json' };
import { covers, literalPattern, parsePattern, type Pattern } from '../policy/pattern.ts';

export type AccessLevel = 'List' | 'Read' | 'Write' | 'Permissions management' | 'Tagging';

const LEVELS: Record<string, AccessLevel> = { L: 'List', R: 'Read', W: 'Write', P: 'Permissions management', T: 'Tagging' };

export interface CatalogAction {
  /** `s3:GetObject`, in the casing AWS documents. */
  id: string;
  lower: string;
  service: string;
  level: AccessLevel;
  /** False when the action only accepts `Resource: "*"`. */
  resourceLevel: boolean;
}

interface Raw {
  source: string;
  retrieved: string;
  services: Record<string, { n: string; a: Record<string, string>; r: [string, string][] }>;
}

const raw = data as unknown as Raw;
const byService = new Map<string, CatalogAction[]>();
const byId = new Map<string, CatalogAction>();
for (const [service, entry] of Object.entries(raw.services)) {
  const actions = Object.entries(entry.a).map(([name, spec]): CatalogAction => {
    const id = `${service}:${name}`;
    return { id, lower: id.toLowerCase(), service, level: LEVELS[spec[0] as string] as AccessLevel, resourceLevel: spec.includes(':') };
  });
  byService.set(service, actions);
  for (const a of actions) byId.set(a.lower, a);
}

export const catalogInfo = { source: raw.source, retrieved: raw.retrieved, services: byService.size, actions: byId.size };

export const findAction = (id: string): CatalogAction | undefined => byId.get(id.toLowerCase());
export const serviceName = (service: string): string => raw.services[service]?.n ?? service;
export const allActions = (): Iterable<CatalogAction> => byId.values();

const expansions = new Map<string, readonly CatalogAction[]>();

/** Every documented action matched by an Action element such as `s3:Get*`. */
export function expandAction(pattern: string): readonly CatalogAction[] {
  const key = pattern.toLowerCase();
  let result = expansions.get(key);
  if (!result) {
    const compiled: Pattern = parsePattern(key, 'text');
    const service = key.slice(0, Math.max(0, key.indexOf(':')));
    const pool = service && !/[*?]/.test(service) ? (byService.get(service) ?? []) : [...byId.values()];
    result = pool.filter((a) => covers(compiled, literalPattern(a.lower)));
    expansions.set(key, result);
  }
  return result;
}
