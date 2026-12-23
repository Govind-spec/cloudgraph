import { patternToString, type Pattern } from './pattern.ts';

export interface Arn {
  partition: string;
  service: string;
  region: string;
  account: string;
  resource: string;
}

/** The same few thousand ARNs are parsed over and over during an analysis. */
const parsed = new Map<string, Readonly<Arn> | null>();
const MAX_PARSED = 50_000;

export function parseArn(value: string): Readonly<Arn> | null {
  let arn = parsed.get(value);
  if (arn === undefined) {
    if (parsed.size >= MAX_PARSED) parsed.clear();
    parsed.set(value, (arn = split(value)));
  }
  return arn;
}

function split(value: string): Arn | null {
  if (!value.startsWith('arn:')) return null;
  const parts = value.split(':');
  if (parts.length < 6) return null;
  return {
    partition: parts[1] as string,
    service: parts[2] as string,
    region: parts[3] as string,
    account: parts[4] as string,
    resource: parts.slice(5).join(':'),
  };
}

export const accountOf = (arn: string): string => parseArn(arn)?.account ?? '';

/** `arn:aws:iam::1:role/ci/deploy` → `deploy` */
export function shortName(arn: string): string {
  const resource = parseArn(arn)?.resource ?? arn;
  return resource.slice(Math.max(resource.lastIndexOf('/'), resource.lastIndexOf(':')) + 1) || resource;
}

/** IAM Identity Center generates role names. `AWSReservedSSO_DataScientist_1234567890abcdef` → `DataScientist (SSO)` */
export const displayName = (name: string): string => name.replace(/^AWSReservedSSO_(.+)_[0-9a-f]{16}$/, '$1 (SSO)');

/**
 * Turns an ARN pattern into a concrete ARN. Wildcards in the region and account
 * segments become a real region and account so that the probe looks like a request
 * AWS could actually receive.
 */
export function concreteArn(pattern: Pattern, region: string, account: string, fill: string): string {
  const text = patternToString(pattern);
  if (!text.includes('*') && !text.includes('?')) return text;
  if (text === '*') return '*';
  const parts = text.split(':');
  const replace = (s: string, by: string): string => s.replaceAll('*', by).replaceAll('?', 'x');
  return parts
    .map((part, i) => {
      if (i === 3 && part === '*') return region;
      if (i === 4 && part === '*') return account;
      return replace(part, fill);
    })
    .join(':');
}
