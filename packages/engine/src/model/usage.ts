import { covers, literalPattern, parsePattern } from '../policy/pattern.ts';
import type { Usage } from './types.ts';

/** Whether the record leaves open if an action was used. Such an action must never be called unused. */
export function isUncertain(usage: Usage, action: string): boolean {
  if (!usage.uncertain.length) return false;
  const lower = literalPattern(action.toLowerCase());
  return usage.uncertain.some((u) => covers(parsePattern(u.toLowerCase(), 'text'), lower));
}
