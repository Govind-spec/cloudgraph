import type { Analysis, Finding } from '../findings/types.ts';
import { RULES } from '../findings/rules.ts';
import type { Severity } from '../findings/risk.ts';

const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };

/** The characters that a URI reference may contain as they are. The path separator stays. */
const uri = (file: string): string => file.replaceAll('\\', '/').split('/').map(encodeURIComponent).join('/').replace(/^([A-Za-z])%3A\//, 'file:///$1:/');

/** SARIF 2.1.0, the format that GitHub code scanning and most CI systems read. Covered findings are left out. */
export function toSarif(analysis: Analysis, file: string): object {
  const findings = analysis.findings.filter((f) => !f.coveredBy);
  const used = [...new Set(findings.map((f) => f.rule))].sort();
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'CloudGraph',
          semanticVersion: '0.1.0',
          rules: used.map((id): object => ({
            id, name: RULES[id].title.replaceAll(/[^a-z]+(.)?/gi, (_, c: string | undefined) => (c ?? '').toUpperCase()),
            shortDescription: { text: RULES[id].title }, fullDescription: { text: RULES[id].description },
            ...(RULES[id].references[0] ? { helpUri: RULES[id].references[0].url } : {}),
            // GitHub ranks results by this property of the rule, on a scale from 0 to 10. The worst finding decides.
            properties: { tags: ['security', 'iam', RULES[id].category], 'security-severity': (Math.max(1, ...findings.filter((f) => f.rule === id).map((f) => f.risk.score)) / 10).toFixed(1) },
          })),
        },
      },
      // Code scanning shows these next to the results. A snapshot with gaps must not look like a clean one.
      invocations: [{ executionSuccessful: true, toolExecutionNotifications: analysis.warnings.map((text) => ({ level: 'warning', message: { text: clean(text) }, descriptor: { id: 'incomplete-input' } })) }],
      results: findings.map((f) => ({
        ruleId: f.rule, ruleIndex: used.indexOf(f.rule), level: LEVEL[f.risk.severity],
        message: { text: clean(`${f.title}. ${f.summary}${path(f)} ${f.recommendation}`) },
        locations: [{
          physicalLocation: { artifactLocation: { uri: uri(file) }, region: { startLine: 1 } },
          logicalLocations: f.subjects.map((s) => ({ fullyQualifiedName: s, kind: 'resource' })),
        }],
        // All results are on line 1 of the same file. GitHub tells them apart by this fingerprint and ignores others.
        partialFingerprints: { primaryLocationLineHash: `${f.id}:1`, cloudgraphFinding: f.id },
        properties: { score: f.risk.score },
      })),
    }],
  };
}

/** SARIF messages may contain links in the form [text](target), and names from the snapshot must not turn into one. */
const clean = (text: string): string => text.replaceAll(/[\r\n\u2028\u2029]+/g, ' ').replaceAll(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, '\ufffd').replaceAll(/[\\[\]]/g, '\\$&');

const path = (f: Finding): string => (f.steps.length ? ` Path: ${f.steps.map((s) => `${s.actorName} → ${s.name} → ${s.targetName}`).join('; ')}.` : '');
