import { readdirSync } from 'node:fs';
import { FINDING_SOURCES } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { TENANT_RULES } from '../detection-rules/tenant-rules.js';
import { catalogArtifactOf, catalogArtifactSchema } from './catalog-artifact.js';
import { catalogFromArtifact } from './catalog.js';
import { isPerCustomerScenario, routeCoveredBy, sourceStates } from './coverage.js';
import { buildCatalogArtifact, CATALOG_DIR } from './inventory/catalog-build.js';
import { REPO_ROOT } from './inventory/repository-rules.js';

describe('estado das fontes no cliente', () => {
  it('cada fonte fica com o melhor estado entre as contas; sem nada, não ligada', () => {
    const states = sourceStates({
      awsSources: [
        { kind: 'cloudtrail', state: 'stalled' },
        { kind: 'cloudtrail', state: 'collecting' },
        { kind: 'guardduty_export', state: 'waiting_events' },
        { kind: 'security_hub', state: 'permission_error' },
        { kind: 'inspector', state: 'available' },
        { kind: 'elb_logs', state: 'revoked' },
        { kind: 'config', state: 'collecting' },
        { kind: 'cloudwatch_log_group', state: 'authorized' },
      ],
      accounts: [
        { provider: 'gcp', connection: 'error' },
        { provider: 'cloudflare', connection: 'connected' },
      ],
      agents: [{ status: 'disconnected' }, { status: 'never_connected' }],
    });
    expect(Object.fromEntries(states)).toEqual({
      cloudtrail: 'collecting',
      guardduty: 'pending',
      waf: 'missing',
      security_hub: 'problem',
      inspector: 'missing',
      access_analyzer: 'missing',
      vpc_flow: 'missing',
      alb: 'missing',
      cloudwatch_logs: 'pending',
      gcp_audit: 'problem',
      cloudflare_audit: 'collecting',
      cloudflare_waf: 'collecting',
      wazuh_agent: 'pending',
    });
    expect([...states.keys()]).toEqual([...FINDING_SOURCES]);
  });
});

describe('rota coberta por uma regra de limite', () => {
  it('casa pelo caminho com curingas, como o motor do ALB', () => {
    const covered = routeCoveredBy(['/api/*/login', '/conta/**']);
    expect(covered('/api/v1/login')).toBe(true);
    expect(covered('/api/v1/v2/login')).toBe(false);
    expect(covered('/conta/entrar')).toBe(true);
    expect(covered('/conta')).toBe(true);
    expect(covered('/login')).toBe(false);
    expect(routeCoveredBy([])('/login')).toBe(false);
  });
});

describe('catálogo embutido na versão (UC-6)', () => {
  const artifact = buildCatalogArtifact();

  it('leva todos os cenários do repositório e a fingerprint de cada regra citada, e passa no próprio schema', () => {
    const files = readdirSync(new URL(CATALOG_DIR, REPO_ROOT)).filter((name) => name.endsWith('.json'));
    expect(artifact.scenarios.map((scenario) => `${scenario.id}.json`)).toEqual(files.sort());
    const cited = new Set(artifact.scenarios.flatMap((scenario) => scenario.rules));
    expect(new Set(Object.keys(artifact.fingerprints))).toEqual(cited);
    // Ida e volta pelo JSON, como no arquivo da imagem.
    expect(catalogArtifactSchema.parse(JSON.parse(JSON.stringify(artifact)))).toEqual(artifact);
  });

  it('o estado efetivo sai da fingerprint da versão: homologado sem evidência da fingerprint atual cai para em teste', () => {
    const [first] = artifact.scenarios;
    if (first === undefined) throw new Error('catálogo vazio');
    const rule = first.rules[0] ?? '';
    const fingerprint = artifact.fingerprints[rule] ?? '';
    const commit = 'c'.repeat(40);
    const evidence = (fires: boolean, print: string) => ({
      kind: 'ci' as const,
      ruleId: rule,
      fingerprint: print,
      event: `detections/evidence/${first.id}/${fires ? 'positivo' : 'negativo'}.json`,
      expected: { fires },
      result: 'pass' as const,
      date: '2026-12-04',
      approver: 'equipe-soc',
      commit,
    });
    const homologated = {
      ...first,
      rules: [rule],
      state: 'homologado' as const,
      evidence: [evidence(true, fingerprint), evidence(false, fingerprint)],
    };
    const current = catalogFromArtifact(catalogArtifactOf([homologated], new Map([[rule, fingerprint]])));
    expect(current.scenarios[0]?.effective).toEqual({ state: 'homologado', reasons: [] });
    const changed = catalogFromArtifact(
      catalogArtifactOf([homologated], new Map([[rule, `sha256:${'0'.repeat(64)}`]])),
    );
    expect(changed.scenarios[0]?.effective).toEqual({ state: 'em_teste', reasons: [`rule_changed:${rule}`] });
    const missing = catalogFromArtifact(catalogArtifactOf([homologated], new Map()));
    expect(missing.scenarios[0]?.effective.state).toBe('em_teste');
  });

  it('o detector das regras do cliente é o cenário só com as regras 990600 a 990602', () => {
    const detectors = artifact.scenarios.filter(isPerCustomerScenario);
    expect(detectors.flatMap((scenario) => scenario.rules).sort()).toEqual(Object.keys(TENANT_RULES).sort());
    expect(isPerCustomerScenario({ rules: [] })).toBe(false);
    expect(isPerCustomerScenario({ rules: ['990600', '100300'] })).toBe(false);
  });
});
