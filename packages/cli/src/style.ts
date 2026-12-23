import type { Severity } from '@cloudgraph/engine';

const enabled = (): boolean => process.env['NO_COLOR'] === undefined && (process.stdout.isTTY || process.env['FORCE_COLOR'] !== undefined);
const wrap = (code: string) => (text: string): string => (enabled() ? `\u001b[${code}m${text}\u001b[0m` : text);

export const bold = wrap('1');
export const dim = wrap('2');
export const green = wrap('32');
export const red = wrap('31');
export const yellow = wrap('33');
export const cyan = wrap('36');

const SEVERITY: Record<Severity, (text: string) => string> = { critical: wrap('1;31'), high: red, medium: yellow, low: cyan, info: dim };
export const severity = (s: Severity, text: string = s): string => SEVERITY[s](text);

/** Names in a snapshot can contain anything. Control characters could rewrite what the terminal already shows, a line break could start a line of its own. */
// eslint-disable-next-line no-control-regex
export const clean = (text: string): string => text.replaceAll(/[\r\n\t\u2028\u2029]+/g, ' ').replaceAll(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, '\ufffd');
