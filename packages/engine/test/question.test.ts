import { describe, expect, it } from 'vitest';
import { answer, ingest, inspect, larkspurPay, SCENARIOS, type Bundle, type Inspection } from '../src/index.ts';

const at = (bundle: Bundle): Inspection => inspect(ingest(bundle));
const ask = (i: Inspection, who: string, action: string, resource: string) => {
  const principal = [...i.env.principals.values()].find((p) => p.name === who);
  if (!principal) throw new Error(who);
  return answer(i, { subject: { type: 'principal', state: i.engine.initialState(principal) }, action, resource });
};

describe('answering a single question', () => {
  const larkspur = at(larkspurPay());

  it('says no when the call is allowed but the data cannot be decrypted', () => {
    const reply = ask(larkspur, 'receipt-webhook', 's3:GetObject', 'arn:aws:s3:::larkspur-merchant-statements/*');
    expect(reply.request.decision.verdict).toBe('allow');
    expect(reply.decrypt?.decision.verdict).toBe('deny');
    expect(reply.verdict).toBe('deny');
  });

  it('does not ask for the key when nothing is read', () => {
    expect(ask(larkspur, 'receipt-webhook', 's3:ListBucket', 'arn:aws:s3:::larkspur-merchant-statements').decrypt).toBeNull();
  });

  it('never contradicts the analysis about who can read what', () => {
    // Everything the analysis calls out of reach because of encryption has to be a "no" here as well.
    for (const environment of [larkspur, ...SCENARIOS.flatMap((s) => [at(s.vulnerable), at(s.safe)])]) {
      for (const p of environment.env.principals.values()) {
        const subject = { type: 'principal', state: environment.engine.initialState(p) } as const;
        for (const r of environment.env.resources.values()) {
          if (r.type !== 's3:bucket' && r.type !== 'secretsmanager:secret') continue;
          const [action, resource] = r.type === 's3:bucket' ? ['s3:GetObject', `${r.arn}/*`] : ['secretsmanager:GetSecretValue', r.arn];
          const readable = environment.engine.readChecks(subject, r) !== null;
          expect(answer(environment, { subject, action, resource }).verdict !== 'deny', `${p.name} reads ${r.name}`).toBe(readable);
        }
      }
    }
  });
});
