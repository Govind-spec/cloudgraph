import type { Environment } from '../model/types.ts';
import { displayName, shortName } from '../policy/arn.ts';
import { ANY_ACCOUNT, providerHost, PUBLIC_PROVIDERS } from './outsiders.ts';

/** How identities and resources are called in text. */
export function nameOf(env: Environment, id: string): string {
  const principal = env.principals.get(id);
  if (principal) return displayName(principal.name);
  const known = env.resources.get(id)?.name ?? env.groups.get(id)?.name ?? env.managedPolicies.get(id)?.name;
  if (known) return known;
  if (id === 'external:anonymous') return 'Anyone on the internet';
  if (id === `external:account:${ANY_ACCOUNT}`) return 'Any AWS account';
  if (id.startsWith('external:account:')) return `External account ${id.slice(17)}`;
  if (id.startsWith('external:federated:')) return `Any ${PUBLIC_PROVIDERS[providerHost(id)]?.name ?? providerHost(id)} user`;
  if (id.endsWith('-probe')) return id.includes(':user/') ? 'a new user' : 'a new role';
  return shortName(id);
}

/** "a, b and 3 more" */
export function list(names: readonly string[], max = 3): string {
  const unique = [...new Set(names)];
  if (unique.length <= max) return unique.length < 2 ? (unique[0] ?? '') : `${unique.slice(0, -1).join(', ')} and ${unique.at(-1)}`;
  return `${unique.slice(0, max - 1).join(', ')} and ${unique.length - max + 1} more`;
}
