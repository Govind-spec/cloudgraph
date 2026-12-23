import type { Comparison } from '../diff/compare.ts';
import type { Severity } from '../findings/risk.ts';
import type { Analysis, Finding } from '../findings/types.ts';
import type { Plan, RiskLevel } from '../remediation/plan.ts';
import type { BrokenUse } from '../remediation/usage.ts';

const ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

/** Control characters, and those that make text run in the other direction, can make a report say something it does not. */
const plain = (text: string): string => text.replaceAll(/[\r\n\t\u2028\u2029]+/g, ' ').replaceAll(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, '\ufffd');

/** Names come from the environment and end up in pull request comments, so they must not turn into markup, links or mentions. */
export const escapeMarkdown = (text: string): string => plain(text).replaceAll(/[\\`*_~[\]<>|#&!]/g, '\\$&').replaceAll('@', '@\u200b').replaceAll('://', ':\u200b//').replaceAll(/www\./gi, (m) => `${m.slice(0, 3)}\u200b.`);
const code = (text: string): string => `\`${plain(text).replaceAll('`', "'").replaceAll('|', '¦')}\``;

export const describeLevel = (l: RiskLevel): string => {
  const parts = ORDER.filter((s) => l.counts[s] > 0).map((s) => `${l.counts[s]} ${s}`);
  return parts.length ? parts.join(', ') : 'no findings';
};

export function analysisMarkdown(a: Analysis): string {
  const open = a.findings.filter((f) => !f.coveredBy);
  const out = [`# CloudGraph report: ${escapeMarkdown(a.name)}`, '', `${a.stats.principals} identities, ${a.stats.resources} resources and ${a.stats.policies} policies in ${a.accounts.length} accounts, as of ${a.asOf.slice(0, 10)}.`, ''];
  out.push(...incomplete('Incomplete input', a.warnings));
  out.push('| Score | Severity | Rule | Finding |', '| ---: | --- | --- | --- |', ...open.map((f) => `| ${f.risk.score} | ${f.risk.severity} | ${f.rule} | ${escapeMarkdown(f.title)} |`), '');
  for (const f of open) out.push(...findingMarkdown(f));
  if (a.refutations.length) {
    out.push('## Contained', '', 'A permission scanner would report these. They do not work, and this is why.', '');
    for (const r of a.refutations) out.push(`- **${escapeMarkdown(r.claim)}** ${escapeMarkdown(r.reason)} (${r.layer})`);
    out.push('');
  }
  return out.join('\n');
}

function findingMarkdown(f: Finding): string[] {
  const out = [`## ${escapeMarkdown(f.title)}`, '', `**${f.risk.severity}, ${f.risk.score}/100** · ${f.rule}`, '', escapeMarkdown(f.summary), ''];
  f.steps.forEach((s, i) => {
    out.push(`${i + 1}. **${escapeMarkdown(s.actorName)}** → ${escapeMarkdown(s.name)} → **${escapeMarkdown(s.targetName)}**`, ...s.checks.map((c) => `   - ${code(c.action)} on ${code(c.resource)}: ${c.verdict}${c.grants.length ? `, granted by ${c.grants.map((g) => escapeMarkdown(g.policyName)).join(' and ')}` : ''}`));
  });
  if (f.steps.length) out.push('');
  out.push(`Score: ${f.risk.factors.map((x) => `${escapeMarkdown(x.label)} (${x.kind === 'impact' ? x.value : `×${Number(x.value.toFixed(2))}`})`).join(' · ')}`, '', `**Fix:** ${escapeMarkdown(f.recommendation)}`, '');
  return out;
}

const VERDICT: Record<Comparison['verdict'], string> = {
  safer: 'This change makes the environment safer.',
  riskier: 'This change makes the environment riskier.',
  mixed: 'This change removes some risk and adds some.',
  neutral: 'This change does not affect any known risk.',
  unclear: 'The second snapshot is incomplete, so there is no telling whether this change is safe.',
};

const incomplete = (title: string, warnings: readonly string[], max = Infinity): string[] =>
  (warnings.length ? [`> **${title}**`, '>', ...warnings.slice(0, max).map((w) => `> - ${escapeMarkdown(w)}`), ...(warnings.length > max ? [`> - and ${warnings.length - max} more`] : []), ''] : []);

/** What an identity would lose, in words that also fit when AWS does not record whether it is used. */
const lostUse = (b: BrokenUse): string => `${code(b.action)}${b.resource ? ` on ${code(b.resource)}` : ''} for ${code(b.principal)}, ${b.lastUsed ? `last used ${escapeMarkdown(b.lastUsed.slice(0, 10))}` : 'possibly in use'}`;

/** Short enough for a pull request comment. */
export function comparisonMarkdown(c: Comparison): string {
  const list = (title: string, items: string[], max = 15): string[] => (items.length ? [`**${title}**`, '', ...items.slice(0, max).map((i) => `- ${i}`), ...(items.length > max ? [`- and ${items.length - max} more`] : []), ''] : []);
  const finding = (f: Finding): string => `${f.risk.severity} (${f.risk.score}): ${escapeMarkdown(f.title)}`;
  const moved = ({ finding: f, before }: { finding: Finding; before: number }): string => `${finding(f)}${before === f.risk.score ? '' : `, ${before < f.risk.score ? 'up' : 'down'} from ${before}`}`;
  const goal = (r: Comparison['reach'][number]): string => `${escapeMarkdown(r.name)} → ${r.type === 'admin' ? 'administrator of ' : ''}${escapeMarkdown(r.goalName)}`;
  const more = c.permissions.filter((p) => p.added.length > 0);
  const actions = (p: Comparison['permissions'][number]): string => `${escapeMarkdown(p.name)}: ${p.before} → ${p.after}, new ${p.added.slice(0, 5).map(code).join(', ')}${p.added.length > 5 ? ' and more' : ''}`;
  return [
    `### CloudGraph: ${VERDICT[c.verdict]}`, '',
    ...incomplete('Missing from the second snapshot', c.incomplete, 15),
    ...incomplete('Not known in either snapshot', c.warnings.after.filter((w) => c.warnings.before.includes(w)), 5),
    ...incomplete('Missing from the first snapshot', c.warnings.before.filter((w) => !c.warnings.after.includes(w)), 5),
    '| | Before | After |', '| --- | --- | --- |',
    `| Findings | ${describeLevel(c.before)} | ${describeLevel(c.after)} |`,
    `| Total risk | ${c.before.total} | ${c.after.total} |`,
    `| Identities with an unintended path | ${c.before.exposed} | ${c.after.exposed} |`, '',
    ...list('New findings', c.findings.introduced.map(finding)),
    ...list('Would stop working', c.broken.filter((b) => b.certain).map(lostUse)),
    ...list('May stop working', c.broken.filter((b) => !b.certain).map(lostUse)),
    ...list('Newly reachable', c.reach.filter((r) => r.change === 'gained').map(goal)),
    ...list('Direct access to data', c.access.map((a) => `${escapeMarkdown(a.principalName)} → ${escapeMarkdown(a.resourceName)}: ${a.before} → ${a.after}`)),
    ...list('More permissions', more.map(actions)),
    ...list('Same goal, different route', c.findings.rerouted.map(moved)),
    ...list('Different score', c.findings.changed.map(moved)),
    ...list('Fixed', c.findings.fixed.map(finding)),
    ...list('No longer reachable', c.reach.filter((r) => r.change === 'lost').map(goal)),
    ...list('Changes', c.changes.map((x) => escapeMarkdown(x.title))),
  ].join('\n');
}

export function planMarkdown(p: Plan): string {
  const out = ['# Remediation plan', '', `Before: ${describeLevel(p.before)}. After: ${describeLevel(p.after)}.`, '', `${p.search.paths} attack paths and ${p.search.candidates} possible changes were considered. The result was checked by analyzing the changed environment again.`, '', ...incomplete('The snapshot is incomplete, so the plan may be too', p.warnings)];
  p.fixes.forEach((f, i) => {
    out.push(`## ${i + 1}. ${escapeMarkdown(f.title)}`, '', escapeMarkdown(f.rationale), '');
    if (f.unverified) out.push('> No usage data covers this change. Confirm it with the owner first.', '');
    if (f.breaks.length) out.push('Would stop working:', '', ...f.breaks.map((b) => `- ${lostUse(b)}`), '');
    if (f.mayBreak.length) out.push('May stop working, because the record does not tell whether or where it is used:', '', ...f.mayBreak.map((b) => `- ${lostUse(b)}`), '');
    if (f.resolves.length) out.push('Resolves:', '', ...f.resolves.map((r) => `- ${escapeMarkdown(r.title)} (${r.severity})`), '');
    for (const c of f.changes) {
      out.push(`${escapeMarkdown(c.title)}:`, '');
      if (c.commands.length) out.push(...fence('bash', c.commands.join('\n')));
      if (c.file) out.push(`${code(c.file.name)}:`, '', ...fence('json', JSON.stringify(c.file.content, null, 2)));
    }
  });
  if (p.remaining.length) out.push('## Left for a decision', '', ...p.remaining.map((r) => `- **${escapeMarkdown(r.title)}** (${r.severity}): ${escapeMarkdown(r.reason)}`), '');
  return out.join('\n');
}

/** The fence is longer than any run of backticks inside, so the content cannot close it. */
function fence(language: string, content: string): string[] {
  const longest = Math.max(2, ...[...content.matchAll(/`+/g)].map((m) => m[0].length));
  const marks = '`'.repeat(longest + 1);
  return [marks + language, content, marks, ''];
}
