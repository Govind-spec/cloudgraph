import { describeLevel, type Analysis, type Comparison, type Finding, type Part, type Plan, type Reply, type StepView } from '@cloudgraph/engine';
import { bold, clean, cyan, dim, green, red, severity, yellow } from './style.ts';

/** `clean` runs before colors are added, so styling survives and input cannot fake it. */
const c = clean;

export function analysisText(a: Analysis, options: { all: boolean; verbose: boolean }): string {
  const open = a.findings.filter((f) => options.all || !f.coveredBy);
  const hidden = a.findings.length - open.length;
  const out = [
    bold(c(a.name)),
    dim(`${a.stats.principals} identities · ${a.stats.resources} resources · ${a.stats.policies} policies · ${a.accounts.length} accounts · ${a.stats.evaluations} requests evaluated in ${a.stats.milliseconds} ms`),
    '',
  ];
  if (a.warnings.length) out.push(...incomplete('The snapshot is incomplete, so results may be too:', a.warnings), '');
  for (const f of open) {
    out.push(`${severity(f.risk.severity, f.risk.severity.toUpperCase().padEnd(8))} ${String(f.risk.score).padStart(3)}  ${f.rule}  ${bold(c(f.title))}`);
    if (options.verbose) out.push(...findingBody(f).map((l) => `              ${l}`), '');
  }
  if (hidden) out.push(dim(`${hidden} more describe identities that already are on a path to administrator. Show them with --all.`));
  if (a.refutations.length) {
    out.push('', bold(`${a.refutations.length} look-alikes that are contained`));
    for (const r of a.refutations) out.push(`${green('CONTAINED')}      ${c(r.claim)}`, dim(`               ${c(r.reason)}`));
  }
  return out.join('\n');
}

const incomplete = (title: string, warnings: readonly string[]): string[] => (warnings.length ? [yellow(title), ...warnings.map((w) => `  ${c(w)}`)] : []);

function findingBody(f: Finding): string[] {
  const out = [c(f.summary)];
  f.steps.forEach((s, i) => out.push(...stepText(s, i + 1)));
  if (f.alternatives.length) out.push(dim(`Also possible with: ${f.alternatives.map((x) => x.name).join(', ')}`));
  out.push(dim(`Score: ${f.risk.factors.map((x) => `${c(x.label)} ${x.kind === 'impact' ? x.value : `×${Number(x.value.toFixed(2))}`}`).join(' · ')}`), `${green('Fix:')} ${c(f.recommendation)}`);
  return out;
}

function stepText(s: StepView, n: number): string[] {
  return [
    `${n}. ${c(s.actorName)} ${cyan('→')} ${s.name} ${cyan('→')} ${c(s.targetName)}`,
    ...s.checks.map((x) => dim(`     ${c(x.action)} on ${c(x.resource)} · ${x.verdict}${x.grants.length ? ` · granted by ${x.grants.map((g) => c(`${g.policyName}${g.sid ? `/${g.sid}` : ''}`)).join(', ')}` : ''}`)),
  ];
}

export function explanationText({ verdict, requirements, request, decrypt }: Reply): string {
  const word = { allow: green('ALLOWED'), conditional: yellow('ALLOWED IF'), deny: red('DENIED') }[verdict];
  const out = [`${word}  ${bold(c(request.decision.action))} on ${c(request.decision.resource)}`];
  if (verdict !== 'deny') for (const r of requirements) out.push(`  ${c(r.key)} is ${r.value === null ? 'absent' : c(r.value)} ${dim(r.control === 'caller' ? '(the caller chooses this)' : r.control === 'secret' ? '(a value only some callers know)' : '(depends on the session or network)')}`);
  out.push('', ...partText(request));
  if (decrypt) out.push('', `The data is encrypted, so AWS also checks ${bold('kms:Decrypt')} on ${c(decrypt.key)}`, '', ...partText(decrypt));
  return out.join('\n');
}

function partText({ decision, layers }: Part): string[] {
  const out: string[] = [];
  for (const l of layers) {
    const mark = { pass: green('✓'), fail: red('✗'), conditional: yellow('?'), 'not-applicable': dim('–') }[l.outcome];
    out.push(`${mark} ${l.title.padEnd(26)} ${c(l.detail)}`);
    for (const s of l.statements) out.push(dim(`    ${s.statement.raw.Effect} in ${c(s.statement.policy.name)}${s.statement.sid ? `, statement ${c(s.statement.sid)}` : ''}${s.target ? ` (${c(s.target)})` : ''}`));
  }
  if (decision.code === 'CONDITIONS_CONFLICT') out.push('', 'Conditions along the way contradict each other. No request can satisfy all of them.');
  return out;
}

export function comparisonText(x: Comparison): string {
  const verdict = { safer: green('SAFER'), riskier: red('RISKIER'), mixed: yellow('MIXED'), neutral: dim('NO CHANGE IN RISK'), unclear: yellow('UNCLEAR') }[x.verdict];
  const out = [`${verdict}  total risk ${x.before.total} → ${x.after.total}`, dim(`before: ${describeLevel(x.before)}`), dim(`after:  ${describeLevel(x.after)}`)];
  const section = (title: string, items: string[]): void => {
    if (items.length) out.push('', bold(title), ...items.map((i) => `  ${i}`));
  };
  const line = (f: Finding): string => `${severity(f.risk.severity, String(f.risk.score).padStart(3))}  ${c(f.title)}`;
  const moved = ({ finding, before }: { finding: Finding; before: number }): string => `${line(finding)}${before === finding.risk.score ? '' : dim(`  was ${before}`)}`;
  const { before, after } = x.warnings;
  for (const [title, list] of [
    ['The second snapshot lacks something that the first one has. Whatever is missing may only look fixed:', x.incomplete],
    ['Missing from the first snapshot:', before.filter((w) => !after.includes(w))],
    ['Not known in either snapshot:', after.filter((w) => before.includes(w))],
  ] as const) if (list.length) out.push('', ...incomplete(title, list));
  section('Changes', x.changes.map((d) => c(d.title)));
  section('New findings', x.findings.introduced.map((f) => `${red('+')} ${line(f)}`));
  section('Fixed', x.findings.fixed.map((f) => `${green('-')} ${line(f)}`));
  section('Same goal, different route', x.findings.rerouted.map(moved));
  section('Different score', x.findings.changed.map(moved));
  section('Reachable by attack', x.reach.map((r) => `${r.change === 'gained' ? red('+') : green('-')} ${c(r.name)} → ${r.type === 'admin' ? 'administrator of ' : ''}${c(r.goalName)}`));
  section('Direct access to data', x.access.map((a) => `${c(a.principalName)} → ${c(a.resourceName)}: ${a.before} → ${a.after}`));
  section('Granted actions', x.permissions.map((p) => `${c(p.name)}: ${p.before} → ${p.after}`));
  section(red('Would stop working'), x.broken.filter((b) => b.certain).map(lostUse));
  section(yellow('May stop working, because the record does not tell whether or where it is used'), x.broken.filter((b) => !b.certain).map(lostUse));
  return out.join('\n');
}

const lostUse = (b: Comparison['broken'][number]): string => `${c(b.principal)}: ${c(b.action)}${b.resource ? ` on ${c(b.resource)}` : ''}${b.lastUsed ? `, last used ${c(b.lastUsed.slice(0, 10))}` : ''}`;

export function planText(p: Plan): string {
  const out = [
    bold(`${p.fixes.length} ${p.fixes.length === 1 ? 'change takes' : 'changes take'} total risk from ${p.before.total} to ${p.after.total}`),
    dim(`${describeLevel(p.before)} → ${describeLevel(p.after)}`),
    dim(`chosen from ${p.search.candidates} candidates for ${p.search.paths} attack paths, and checked by analyzing the result again`),
  ];
  if (p.warnings.length) out.push('', ...incomplete('The snapshot is incomplete, so the plan may be too:', p.warnings));
  p.fixes.forEach((f, i) => {
    out.push('', `${bold(`${i + 1}. ${c(f.title)}`)}${f.unverified ? yellow('  confirm with the owner: no usage data') : ''}`, `   ${c(f.rationale)}`);
    for (const r of f.resolves) out.push(`   ${green('resolves')} ${c(r.title)} ${dim(`(${r.severity})`)}`);
    for (const b of f.breaks) out.push(`   ${red('breaks')} ${lostUse(b)}`);
    for (const b of f.mayBreak) out.push(`   ${yellow('may break')} ${lostUse(b)}`);
    for (const change of f.changes) out.push(...change.commands.map((x) => dim(`   ${x.startsWith('#') ? '' : '$ '}${c(x)}`)));
  });
  if (p.remaining.length) out.push('', bold('Left for a decision'), ...p.remaining.map((r) => `  ${severity(r.severity, String(r.score).padStart(3))}  ${c(r.title)}. ${dim(c(r.reason))}`));
  return out.join('\n');
}

