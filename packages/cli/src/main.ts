#!/usr/bin/env node
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { parseArgs, type ParseArgsConfig } from 'node:util';
import {
  analysisMarkdown, answer, comparisonMarkdown, compare, findAction, generateOrganization, inspect, IngestError, larkspurPay,
  nameOf, parseEnvironment, plan, planMarkdown, SEVERITY_FLOOR, shortName, toSarif,
  type Environment, type Inspection, type Severity, type Subject,
} from '@cloudgraph/engine';
import { collect } from './collect.ts';
import { analysisText, comparisonText, explanationText, planText } from './output.ts';
import { clean } from './style.ts';

const HELP = `cloudgraph: explainable attack paths for AWS IAM

  cloudgraph analyze <snapshot>                 report findings
      --format text|json|markdown|sarif         default: text
      --fail-on critical|high|medium|low        exit with 1 if a finding is at least this severe
      --all                                     include findings that another finding covers
      --verbose                                 show paths, scores and fixes
  cloudgraph explain <snapshot> --as <who> --action <action> --on <arn>
      --context key=value                       request context, may be repeated
                                                answer "can they do this, and why", layer by layer
  cloudgraph diff <before> <after>              compare two snapshots
      --format text|json|markdown
      --fail-on-new critical|high|medium|low    exit with 1 if something new is at least this severe:
                                                a finding, or a known one that rose to this level;
                                                a goal within reach of an attack, or direct access to data, where
                                                administrator access counts as critical, restricted data as high
                                                and confidential data as medium.
                                                Also if <after> lacks something that <before> has
      --fail-on-breakage                        exit with 1 if recorded activity would be denied, or if a permission
                                                goes away that may be in use
  cloudgraph fix <snapshot>                     compute the cheapest set of changes that cuts every path
      --format text|json|markdown
      --out <directory>                         write changed policies and commands, nothing is applied
  cloudgraph collect --out <file>               take a snapshot with your own AWS CLI credentials, read-only
                                                (identities everywhere, resources in the region of the profile)
      --profile <name>                          may be repeated, one per account
      --usage                                   include last-accessed data (slow, but needed for right-sizing)
  cloudgraph demo --out <file>                  write the simulated organization
      --principals <n> --seed <n>               write a generated one of this size instead

A snapshot of "-" is read from standard input. Exit codes: 0 fine, 1 a --fail-on condition was met, 2 an error.`;

class UsageError extends Error {}

const FORMATS = ['text', 'json', 'markdown', 'sarif'] as const;
type Format = (typeof FORMATS)[number];

const read = (path: string | undefined): Environment => {
  if (!path) throw new UsageError('Which snapshot? Pass the path of a JSON file, or - for standard input.');
  return parseEnvironment(readFileSync(path === '-' ? 0 : path, 'utf8'));
};

const print = (text: string): void => void process.stdout.write(`${text}\n`);
const json = (value: unknown): string => JSON.stringify(value, null, 2);

function choice<T extends string>(value: string | undefined, allowed: readonly T[], option: string): T | undefined {
  if (value === undefined) return undefined;
  if (!(allowed as readonly string[]).includes(value)) throw new UsageError(`--${option} must be one of ${allowed.join(', ')}, not "${value}".`);
  return value as T;
}

const LEVELS = ['critical', 'high', 'medium', 'low'] as const satisfies readonly Severity[];

function run(argv: string[]): number {
  const [command, ...rest] = argv;
  /** `count` is how many snapshots the command takes. More would be ignored, which hides a mistake. */
  const options = <T extends NonNullable<ParseArgsConfig['options']>>(count: number, spec: T) => {
    const parse = () => {
      try {
        return parseArgs({ args: rest, options: spec, allowPositionals: true, strict: true });
      } catch (error) {
        throw new UsageError((error as Error).message);
      }
    };
    const parsed = parse();
    if (parsed.positionals.length > count) throw new UsageError(`"${parsed.positionals[count]}" is one argument too many.`);
    return parsed;
  };

  switch (command) {
    case 'analyze': {
      const { values, positionals } = options(1, { format: { type: 'string' }, 'fail-on': { type: 'string' }, all: { type: 'boolean' }, verbose: { type: 'boolean' } });
      const format: Format = choice(values.format, FORMATS, 'format') ?? 'text';
      const failOn = choice(values['fail-on'], LEVELS, 'fail-on');
      const { analysis } = inspect(read(positionals[0]));
      if (format === 'json') print(json(analysis));
      else if (format === 'sarif') print(json(toSarif(analysis, positionals[0] === '-' ? 'snapshot.json' : (positionals[0] as string))));
      else if (format === 'markdown') print(analysisMarkdown(analysis));
      else print(analysisText(analysis, { all: values.all ?? false, verbose: values.verbose ?? false }));
      return failOn && analysis.findings.some((f) => f.risk.score >= SEVERITY_FLOOR[failOn]) ? 1 : 0;
    }

    case 'explain': {
      const { values, positionals } = options(1, { as: { type: 'string' }, action: { type: 'string' }, on: { type: 'string' }, context: { type: 'string', multiple: true } });
      const start = inspect(read(positionals[0]));
      if (!values.as || !values.action || !values.on) throw new UsageError('explain needs --as, --action and --on.');
      if (!findAction(values.action)) process.stderr.write(`Note: ${clean(values.action)} is not in the AWS action catalog. Is it spelled correctly?\n`);
      const context = Object.fromEntries((values.context ?? []).map((pair) => {
        const at = pair.indexOf('=');
        if (at < 1) throw new UsageError(`--context expects key=value, not "${pair}".`);
        return [pair.slice(0, at), pair.slice(at + 1)];
      }));
      print(explanationText(answer(start, { subject: subject(start, values.as), action: values.action, resource: resourceArn(start.env, values.on), context })));
      return 0;
    }

    case 'diff': {
      const { values, positionals } = options(2, { format: { type: 'string' }, 'fail-on-new': { type: 'string' }, 'fail-on-breakage': { type: 'boolean' } });
      const format = choice(values.format, ['text', 'json', 'markdown'], 'format') ?? 'text';
      const failOn = choice(values['fail-on-new'], LEVELS, 'fail-on-new');
      if (positionals.length !== 2) throw new UsageError('diff needs two snapshots: before and after.');
      const result = compare(inspect(read(positionals[0])), inspect(read(positionals[1])));
      print(format === 'json' ? json(result) : format === 'markdown' ? comparisonMarkdown(result) : comparisonText(result));
      const worse = failOn && (result.incomplete.length > 0 || (result.worst !== null && SEVERITY_FLOOR[result.worst] >= SEVERITY_FLOOR[failOn]));
      return worse || (values['fail-on-breakage'] && result.broken.length > 0) ? 1 : 0;
    }

    case 'fix': {
      const { values, positionals } = options(1, { format: { type: 'string' }, out: { type: 'string' } });
      const format = choice(values.format, ['text', 'json', 'markdown'], 'format') ?? 'text';
      const result = plan(inspect(read(positionals[0])), (_, __, label) => {
        if (process.stderr.isTTY) process.stderr.write(`\r\u001b[K${label}`);
      });
      if (process.stderr.isTTY) process.stderr.write('\r\u001b[K');
      print(format === 'json' ? json(result) : format === 'markdown' ? planMarkdown(result) : planText(result));
      if (values.out) writePlan(result, values.out);
      return 0;
    }

    case 'collect': {
      const { values } = options(0, { out: { type: 'string' }, profile: { type: 'string', multiple: true }, usage: { type: 'boolean' }, name: { type: 'string' } });
      if (!values.out) throw new UsageError('collect needs --out <file>.');
      mkdirSync(dirname(values.out), { recursive: true }); // before a long run, not after it
      const bundle = collect({ profiles: values.profile ?? [null], usage: values.usage ?? false, name: values.name ?? 'AWS snapshot', log: (line) => process.stderr.write(`${clean(line)}\n`) });
      // A snapshot describes every weakness of an account, so only its owner may read the file.
      // The mode only applies to a new file, so an existing one is closed to others before anything is written.
      writeFileSync(values.out, '', { mode: 0o600 });
      chmodSync(values.out, 0o600);
      writeFileSync(values.out, `${json(bundle)}\n`);
      process.stderr.write(`Wrote ${clean(values.out)}. It describes your permissions in detail, so treat it as confidential.\n`);
      if (bundle.warnings?.length) process.stderr.write(`It is incomplete: ${bundle.warnings.length} ${bundle.warnings.length === 1 ? 'thing' : 'things'} could not be read. Reports will say so.\n`);
      return 0;
    }

    case 'demo': {
      const { values } = options(0, { out: { type: 'string' }, principals: { type: 'string' }, seed: { type: 'string' } });
      const number = (text: string | undefined, name: string): number | undefined => {
        if (text === undefined) return undefined;
        if (!/^\d{1,5}$/.test(text)) throw new UsageError(`--${name} must be a whole number, not "${text}".`);
        return Number(text);
      };
      const principals = number(values.principals, 'principals');
      const seed = number(values.seed, 'seed');
      const bundle = principals === undefined ? larkspurPay() : generateOrganization({ principals, ...(seed === undefined ? {} : { seed }) });
      if (values.out) writeFileSync(values.out, `${json(bundle)}\n`);
      else print(json(bundle));
      return 0;
    }

    case undefined:
    case 'help':
    case '--help':
    case '-h':
      print(HELP);
      return command === undefined ? 2 : 0;
    case '--version':
      print('0.1.0');
      return 0;
    default:
      throw new UsageError(`There is no command "${command}".`);
  }
}

/** Accepts an ARN or a name, as long as the name is unambiguous. */
function subject({ env, engine }: Inspection, who: string): Subject {
  if (who === 'anonymous') return { type: 'anonymous' };
  if (/^\d{12}$/.test(who) && !env.accounts.has(who)) return { type: 'external', accountId: who };
  const exact = env.principals.get(who);
  const matches = exact ? [exact] : [...env.principals.values()].filter((p) => p.name === who || nameOf(env, p.arn) === who);
  if (matches.length > 1) throw new UsageError(`"${who}" could be any of these. Pass the ARN:\n${matches.map((p) => `  ${p.arn}`).join('\n')}`);
  const [principal] = matches;
  if (!principal) throw new UsageError(`There is no identity "${who}" in the snapshot.`);
  return { type: 'principal', state: engine.initialState(principal) };
}

function resourceArn(env: Environment, text: string): string {
  if (text.startsWith('arn:') || text === '*') return text;
  const matches = [...env.resources.values(), ...env.principals.values()].filter((r) => r.name === text || shortName(r.arn) === text);
  if (matches.length !== 1) throw new UsageError(matches.length ? `"${text}" is ambiguous. Pass the ARN.` : `There is no resource "${text}" in the snapshot. Pass an ARN.`);
  return (matches[0] as { arn: string }).arn;
}

function writePlan(result: ReturnType<typeof plan>, directory: string): void {
  mkdirSync(directory, { recursive: true });
  writeFileSync(join(directory, 'plan.md'), planMarkdown(result));
  result.fixes.forEach((f, i) => {
    f.changes.forEach((change, j) => {
      // The commands look for their document by name, so every change gets a directory of its own.
      const folder = join(directory, `${String(i + 1).padStart(2, '0')}-${f.title.toLowerCase().replaceAll(/[^a-z0-9]+/g, '-').slice(0, 48).replace(/-$/, '')}`, String(j + 1));
      mkdirSync(folder, { recursive: true });
      const notes = [change.title, ...(f.unverified ? ['Confirm with the owner first: no usage data covers this change.'] : [])];
      writeFileSync(join(folder, 'commands.sh'), `#!/bin/sh\n${notes.map((n) => `# ${clean(n)}\n`).join('')}# Review before running. CloudGraph never applies changes itself.\nset -eu\ncd "$(dirname "$0")"\n${change.commands.join('\n')}\n`);
      if (change.file) writeFileSync(join(folder, change.file.name), `${json(change.file.content)}\n`);
      if (change.before) writeFileSync(join(folder, 'rollback.json'), `${json(change.before)}\n`);
    });
  });
  process.stderr.write(`Wrote ${result.fixes.length} changes to ${clean(directory)}. Nothing has been applied.\n`);
}

// Whoever reads the output may stop early, as in `cloudgraph analyze x.json | head`. That is not an error.
process.stdout.on('error', (error: NodeJS.ErrnoException) => {
  // Between Node processes a pipe is a socket, and macOS then has other names for a reader that is gone.
  if (!['EPIPE', 'ENOTCONN', 'ECONNRESET'].includes(error.code ?? '')) throw error;
  process.exit();
});

try {
  process.exitCode = run(process.argv.slice(2));
} catch (error) {
  if (error instanceof UsageError) process.stderr.write(`${error.message.split('\n').map(clean).join('\n')}\nRun "cloudgraph help" for usage.\n`);
  else if (error instanceof IngestError) process.stderr.write(`The snapshot cannot be read: ${clean(error.message)}\n`);
  else process.stderr.write(`${((error as NodeJS.ErrnoException).code ? (error as Error).message : ((error as Error).stack ?? String(error))).split('\n').map(clean).join('\n')}\n`);
  process.exitCode = 2;
}
