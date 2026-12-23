/** FNV-1a over the parts, in two passes, as a short stable identifier that does not depend on input order elsewhere. */
export function stableId(...parts: string[]): string {
  const text = parts.join('\u0000');
  const hash = (seed: number): number => {
    let h = seed;
    for (let i = 0; i < text.length; i++) h = Math.imul(h ^ text.charCodeAt(i), 0x01000193);
    return h >>> 0;
  };
  return (hash(0x811c9dc5).toString(36) + hash(0x1b873593).toString(36)).padEnd(10, '0').slice(0, 10);
}
