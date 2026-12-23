import type { ManagedPolicy } from '../model/types.ts';
import type { PolicyDocument } from './document.ts';

/**
 * AWS managed policies that anyone who may attach policies can attach, whether or not the account uses them today.
 * An export lists only policies in use, so without these a rule against AdministratorAccess alone would look watertight.
 * Abridged to the statements that matter here.
 */
const policy = (name: string, document: PolicyDocument): [string, ManagedPolicy] => {
  const arn = `arn:aws:iam::aws:policy/${name}`;
  return [arn, { arn, name, awsManaged: true, defaultVersionId: 'v1', versions: [{ id: 'v1', document }] }];
};

export const AWS_POLICIES: ReadonlyMap<string, ManagedPolicy> = new Map([
  policy('AdministratorAccess', { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] }),
  policy('IAMFullAccess', { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: ['iam:*', 'organizations:Describe*', 'organizations:List*'], Resource: '*' }] }),
  policy('PowerUserAccess', { Version: '2012-10-17', Statement: [{ Effect: 'Allow', NotAction: ['iam:*', 'organizations:*', 'account:*'], Resource: '*' }] }),
]);
