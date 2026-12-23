/** Kleene's strong three-valued logic, ordered NO < MAYBE < YES so that AND is min and OR is max. */
export type Tri = 0 | 1 | 2;
export const NO: Tri = 0;
export const MAYBE: Tri = 1;
export const YES: Tri = 2;

export const and = (a: Tri, b: Tri): Tri => (a < b ? a : b);
export const or = (a: Tri, b: Tri): Tri => (a > b ? a : b);
export const not = (a: Tri): Tri => (2 - a) as Tri;
export const tri = (value: boolean): Tri => (value ? YES : NO);
