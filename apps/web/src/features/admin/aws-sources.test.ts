import {
  AWS_MAX_AUTHORIZED_LOG_GROUPS,
  AWS_ONBOARDING_STATES,
  type AwsLogGroupCategory,
  type AwsOnboardingState,
  type AwsSource,
} from '@verax/shared';
import { describe, expect, it } from 'vitest';
import {
  authorizedSourceFixture,
  checksFixture,
  legacySourceFixture,
  onboardingFixture,
  runFixture,
  sourceFixture,
} from '@/test/aws-onboarding-fixtures';
import {
  AWS_ONBOARDING_FAST_POLL_MS,
  AWS_ONBOARDING_SLOW_POLL_MS,
  awsOnboardingPollInterval,
} from './aws-onboarding-api';
import {
  attentionChecks,
  awsReadLimitReached,
  awsSourceGroup,
  awsSourceOutReason,
  groupAwsSources,
  isAuthorizableSource,
  isCoveredByGuardDutyApi,
  isFindingSource,
  isFirstOfKind,
  isHighVolumeSource,
  isRecommendedSource,
  lastVerifiedAt,
  matchesLogGroupSearch,
  repeatsHighVolumeNote,
} from './aws-sources';

const ACCOUNT = '018f2c1e-0000-7000-8000-0000000c0aaa';

describe('fontes da conta AWS: em que grupo cada uma aparece', () => {
  it('disponível, coberta pelo cadastro, sem permissão, não habilitada, não lida, ainda não coletada e sumida', () => {
    expect(awsSourceGroup(sourceFixture('cloudtrail'))).toBe('available');
    expect(awsSourceGroup(sourceFixture('cloudtrail', { notes: ['covered_by_legacy'] }))).toBe('covered');
    expect(
      awsSourceGroup(sourceFixture('waf', { permission: 'missing', permissionDetail: 'kms_denied' })),
    ).toBe('needs_permission');
    // A permissão que ainda não foi conferida também não deixa autorizar.
    expect(awsSourceGroup(sourceFixture('security_hub', { permission: 'unknown' }))).toBe('needs_permission');
    expect(awsSourceGroup(sourceFixture('inspector', { availability: 'not_enabled' }))).toBe('not_enabled');
    expect(awsSourceGroup(sourceFixture('waf', { availability: 'no_destination' }))).toBe('not_enabled');
    expect(awsSourceGroup(sourceFixture('waf', { availability: 'unsupported_destination' }))).toBe(
      'unsupported',
    );
    expect(awsSourceGroup(sourceFixture('vpc_flow_logs', { availability: 'unsupported_format' }))).toBe(
      'unsupported',
    );
    expect(awsSourceGroup(sourceFixture('config'))).toBe('not_collected');
    expect(awsSourceGroup(sourceFixture('elb_logs'))).toBe('not_collected');
    expect(awsSourceGroup(sourceFixture('waf', { missingSince: '2026-11-22T00:00:00.000Z' }))).toBe('gone');
  });

  it('só entra num pedido de autorização a fonte disponível que não é do cadastro manual', () => {
    expect(isAuthorizableSource(sourceFixture('guardduty'))).toBe(true);
    expect(isAuthorizableSource(sourceFixture('guardduty', { permission: 'missing' }))).toBe(false);
    expect(isAuthorizableSource(sourceFixture('config'))).toBe(false);
    expect(isAuthorizableSource(sourceFixture('cloudtrail', { notes: ['covered_by_legacy'] }))).toBe(false);
    expect(isAuthorizableSource(authorizedSourceFixture('guardduty', 'collecting'))).toBe(false);
    expect(isAuthorizableSource(legacySourceFixture('exemplo-trilha'))).toBe(false);
    // A autorização retirada pode voltar; a autorizada que sumiu e reapareceu, também.
    const revoked = sourceFixture('guardduty', {
      state: 'revoked',
      authorization: {
        authorizedAt: '2026-11-01T00:00:00.000Z',
        authorizedBy: 'demo-ana',
        revokedAt: '2026-11-10T00:00:00.000Z',
      },
    });
    expect(isAuthorizableSource(revoked)).toBe(true);
    expect(isAuthorizableSource(authorizedSourceFixture('guardduty', 'source_missing'))).toBe(true);
  });

  it('o balanceador num nó que o coleta: cada um no seu grupo, os da internet primeiro, e o disponível pode ser autorizado', () => {
    const alb = (name: string, overrides: Partial<AwsSource> = {}) =>
      sourceFixture('elb_logs', { name, collectable: true, notes: ['high_volume'], ...overrides });
    const facing = { details: { internetFacing: true } };
    expect(awsSourceGroup(alb('loja'))).toBe('available');
    expect(awsSourceGroup(alb('loja', { permission: 'missing' }))).toBe('needs_permission');
    expect(awsSourceGroup(alb('loja', { availability: 'no_destination' }))).toBe('not_enabled');
    expect(awsSourceGroup(alb('rede', { availability: 'unsupported_format' }))).toBe('unsupported');
    // Quem confere a estimativa é a lista (`usableEstimate`): aqui, o que existe e o Verax lê.
    expect(isAuthorizableSource(alb('loja'))).toBe(true);
    expect(isAuthorizableSource(alb('loja', { permission: 'missing' }))).toBe(false);
    expect(isAuthorizableSource(alb('loja', { availability: 'no_destination' }))).toBe(false);
    // Num nó com os ataques web desligados, o tipo não é coletado.
    expect(isAuthorizableSource(alb('loja', { collectable: false }))).toBe(false);
    expect(isHighVolumeSource(alb('loja'))).toBe(true);
    const { groups } = groupAwsSources([
      alb('a-interno', { details: { internetFacing: false } }),
      alb('z-loja', facing),
      alb('b-loja', facing),
      sourceFixture('guardduty', { region: 'us-east-1' }),
    ]);
    expect(groups.available.map((source) => source.name)).toEqual([
      'fonte-guardduty',
      'b-loja',
      'z-loja',
      'a-interno',
    ]);
  });

  it('as autorizadas vão para o acompanhamento; os grupos de logs, para a lista deles; o resto, por grupo e em ordem', () => {
    const sources = [
      sourceFixture('cloudwatch_log_group', { name: '/aws/lambda/b' }),
      sourceFixture('waf', { name: 'acl', availability: 'no_destination' }),
      sourceFixture('guardduty', { name: 'GuardDuty', region: 'us-east-1' }),
      sourceFixture('guardduty', { name: 'GuardDuty', region: 'sa-east-1' }),
      sourceFixture('cloudtrail', { name: 'trilha' }),
      authorizedSourceFixture('cloudwatch_log_group', 'collecting', { name: '/aws/lambda/a' }),
      legacySourceFixture('exemplo-trilha'),
    ];
    const { authorized, groups, logGroups } = groupAwsSources(sources);
    expect(authorized.map((source) => source.name)).toEqual(['exemplo-trilha', '/aws/lambda/a']);
    expect(logGroups.map((source) => source.name)).toEqual(['/aws/lambda/b']);
    // Na ordem dos tipos na tela (a trilha antes do GuardDuty), depois pela região.
    expect(groups.available.map((source) => `${source.kind}:${source.region}`)).toEqual([
      'cloudtrail:sa-east-1',
      'guardduty:sa-east-1',
      'guardduty:us-east-1',
    ]);
    expect(groups.not_enabled.map((source) => source.name)).toEqual(['acl']);
    expect(groups.needs_permission).toEqual([]);
    // A API do GuardDuty (a forma recomendada) vem antes do export dele.
    const guardDuty = groupAwsSources([sourceFixture('guardduty_export'), sourceFixture('guardduty')]);
    expect(guardDuty.groups.available.map((source) => source.kind)).toEqual([
      'guardduty',
      'guardduty_export',
    ]);
  });

  it('GuardDuty: com a API e o export na conta, a API é a recomendada e o export fica coberto por ela', () => {
    const api = sourceFixture('guardduty');
    const exported = sourceFixture('guardduty_export');
    expect(isRecommendedSource(api, [api, exported])).toBe(true);
    expect(isCoveredByGuardDutyApi(exported, [api, exported])).toBe(true);
    // Só o export (o GuardDuty desligado na API): nada a recomendar nem a cobrir.
    const off = sourceFixture('guardduty', { availability: 'not_enabled' });
    expect(isCoveredByGuardDutyApi(exported, [off, exported])).toBe(false);
    expect(isRecommendedSource(api, [api])).toBe(false);
    // A nota da descoberta vale sozinha.
    expect(
      isCoveredByGuardDutyApi(sourceFixture('guardduty_export', { notes: ['covered_by_api'] }), []),
    ).toBe(true);
    expect(isRecommendedSource(sourceFixture('guardduty', { notes: ['recommended'] }), [])).toBe(true);
    expect(isCoveredByGuardDutyApi(api, [api, exported])).toBe(false);
  });

  it('o aviso de volume vale para o WAF, os flow logs, os grupos de logs e a nota de volume alto', () => {
    expect(isHighVolumeSource(sourceFixture('vpc_flow_logs'))).toBe(true);
    expect(isHighVolumeSource(sourceFixture('cloudwatch_log_group'))).toBe(true);
    expect(isHighVolumeSource(sourceFixture('waf'))).toBe(true);
    expect(isHighVolumeSource(sourceFixture('cloudtrail', { notes: ['high_volume'] }))).toBe(true);
    expect(isHighVolumeSource(sourceFixture('cloudtrail'))).toBe(false);
    expect(isFindingSource(sourceFixture('security_hub'))).toBe(true);
    expect(isFindingSource(sourceFixture('guardduty_export'))).toBe(false);
  });

  it('o motivo de uma fonte disponível estar fora da leitura: a regra, ou o teto cheio do leitor dela', () => {
    const group = (category: AwsLogGroupCategory, overrides: Partial<AwsSource> = {}) =>
      sourceFixture('cloudwatch_log_group', { ...overrides, details: { logGroup: 'g', category } });
    const readBy = (category: AwsLogGroupCategory, count: number) =>
      Array.from({ length: count }, () =>
        authorizedSourceFixture('cloudwatch_log_group', 'collecting', {
          details: { logGroup: 'g', category },
        }),
      );
    const rds = group('rds');
    // A regra aceita, e há lugar: entra na próxima descoberta, sem motivo para mostrar.
    expect(awsSourceOutReason(rds, [rds])).toBeNull();
    expect(awsReadLimitReached(rds, readBy('rds', AWS_MAX_AUTHORIZED_LOG_GROUPS - 1))).toBe(false);
    // O teto do Wazuh cheio (os grupos que ele lê, de qualquer categoria standard).
    const full = readBy('cloudtrail', AWS_MAX_AUTHORIZED_LOG_GROUPS);
    expect(awsSourceOutReason(rds, [rds, ...full])).toBe('read_limit');
    // O teto dos buckets é outro: os grupos não o ocupam.
    expect(awsReadLimitReached(sourceFixture('cloudtrail'), full)).toBe(false);
    // A regra diz o motivo antes do teto.
    expect(awsSourceOutReason(group('lambda'), full)).toBe('no_passthrough_reader');
    expect(awsSourceOutReason(group('metrics'), [])).toBe('not_security_events');
    expect(awsSourceOutReason(group('cloudtrail', { notes: ['covered_by_trail'] }), [])).toBe(
      'repeats_other_reading',
    );
    expect(awsSourceOutReason(sourceFixture('waf'), [])).toBe('high_volume');
    // Sem motivo para dizer: já lida, tirada por alguém, sem permissão, do cadastro manual.
    expect(awsSourceOutReason(readBy('rds', 1)[0]!, full)).toBeNull();
    expect(
      awsSourceOutReason(
        group('rds', {
          authorization: { authorizedAt: null, authorizedBy: null, revokedAt: new Date().toISOString() },
        }),
        full,
      ),
    ).toBeNull();
    expect(awsSourceOutReason(group('rds', { permission: 'missing' }), full)).toBeNull();
    expect(awsSourceOutReason(sourceFixture('cloudtrail', { origin: 'legacy' }), [])).toBeNull();
  });

  it('a busca dos grupos de logs é pelo nome ou pela região, sem diferenciar maiúsculas', () => {
    const group = sourceFixture('cloudwatch_log_group', {
      name: '/aws/Lambda/loja-checkout',
      region: 'us-east-1',
    });
    expect(matchesLogGroupSearch(group, '')).toBe(true);
    expect(matchesLogGroupSearch(group, '  LAMBDA ')).toBe(true);
    expect(matchesLogGroupSearch(group, 'us-east')).toBe(true);
    expect(matchesLogGroupSearch(group, 'rds')).toBe(false);
  });
});

describe('o que impede dizer "tudo certo"', () => {
  it('a conferência que falhou sempre; a pendente, com a coleta andando; a que passou com ressalva', () => {
    const failed = onboardingFixture(ACCOUNT, 'awaiting_sources', {
      checks: checksFixture({
        assume_role: { status: 'ok' },
        template: { status: 'failed', code: 'template_outdated' },
        discovery: { status: 'pending', code: 'running' },
      }),
    });
    expect(attentionChecks(failed).map((check) => check.id)).toEqual(['template']);
    const collecting = onboardingFixture(ACCOUNT, 'collecting', {
      checks: checksFixture({
        assume_role: { status: 'ok', code: 'excess_permissions' },
        discovery: { status: 'ok', code: 'partial' },
        events: { status: 'ok' },
        lag: { status: 'pending', code: 'no_data' },
      }),
    });
    expect(attentionChecks(collecting).map((check) => check.id)).toEqual(['assume_role', 'discovery', 'lag']);
    expect(attentionChecks(onboardingFixture(ACCOUNT, 'collecting'))).toEqual([]);
  });

  it('a última verificação é a conferência mais recente da conexão (entrada, identidade ou modelo)', () => {
    expect(lastVerifiedAt(checksFixture())).toBeNull();
    expect(
      lastVerifiedAt(
        checksFixture({
          assume_role: { status: 'ok', checkedAt: '2026-11-23T10:00:00.000Z' },
          template: { status: 'ok', checkedAt: '2026-11-23T11:00:00.000Z' },
          // A descoberta tem o horário dela, e não é a verificação da conexão.
          discovery: { status: 'ok', checkedAt: '2026-11-23T11:30:00.000Z' },
        }),
      ),
    ).toBe('2026-11-23T11:00:00.000Z');
  });
});

describe('releitura do estado: só enquanto uma mudança é esperada', () => {
  const interval = (state: AwsOnboardingState, overrides = {}) =>
    awsOnboardingPollInterval(onboardingFixture(ACCOUNT, state, overrides));

  it('a cada 5 s na espera pelo papel, na descoberta e na configuração dos coletores', () => {
    expect(AWS_ONBOARDING_FAST_POLL_MS).toBe(5_000);
    for (const state of ['awaiting_authorization', 'discovering', 'configuring'] as const) {
      expect(interval(state), state).toBe(AWS_ONBOARDING_FAST_POLL_MS);
    }
    // Acabou de entrar (as etiquetas do papel lidas há pouco, ou o "Conectar" recente): a descoberta vem em seguida.
    const now = Date.parse('2026-11-23T12:00:00.000Z');
    const authenticated = (template: string | null, connect: string | null) =>
      awsOnboardingPollInterval(
        onboardingFixture(ACCOUNT, 'authenticated', {
          template: { version: 2, capabilities: ['discovery'], outdated: false, checkedAt: template },
          connect: { requestedAt: connect, waitingUntil: null, capabilities: null },
        }),
        now,
      );
    expect(authenticated('2026-11-23T11:59:00.000Z', null)).toBe(AWS_ONBOARDING_FAST_POLL_MS);
    expect(authenticated(null, '2026-11-23T11:58:00.000Z')).toBe(AWS_ONBOARDING_FAST_POLL_MS);
    // Autenticada há tempo e sem descoberta (um ambiente que não descobre sozinho): reler não traria nada.
    expect(authenticated('2026-11-23T09:00:00.000Z', '2026-11-20T09:00:00.000Z')).toBe(false);
    expect(authenticated(null, null)).toBe(false);
  });

  it('a cada 60 s com fontes autorizadas; a cada 5 s se a descoberta ou uma conferência estiver em curso', () => {
    expect(AWS_ONBOARDING_SLOW_POLL_MS).toBe(60_000);
    for (const state of ['collecting', 'partial', 'permission_error', 'ingestion_failure'] as const) {
      expect(interval(state), state).toBe(AWS_ONBOARDING_SLOW_POLL_MS);
    }
    const discovering = {
      discovery: {
        run: runFixture({ status: 'running', finishedAt: null }),
        lastCompletedAt: null,
        regions: [],
      },
    };
    expect(interval('collecting', discovering)).toBe(AWS_ONBOARDING_FAST_POLL_MS);
    const probing = { sources: [sourceFixture('waf', { probeRequestedAt: '2026-11-23T11:59:00.000Z' })] };
    expect(interval('partial', probing)).toBe(AWS_ONBOARDING_FAST_POLL_MS);
  });

  it('com parte coletando e uma fonte ainda sendo configurada, a releitura continua a cada 5 s', () => {
    const now = Date.parse('2026-11-23T12:00:00.000Z');
    const at = (state: 'authorized' | 'configuring' | 'waiting_events' | 'collecting', stateSince: string) =>
      awsOnboardingPollInterval(
        onboardingFixture(ACCOUNT, 'partial', {
          sources: [
            authorizedSourceFixture('guardduty', 'collecting'),
            authorizedSourceFixture('cloudtrail', state, { stateSince }),
          ],
        }),
        now,
      );
    expect(at('authorized', '2026-11-20T00:00:00.000Z')).toBe(AWS_ONBOARDING_FAST_POLL_MS);
    expect(at('configuring', '2026-11-20T00:00:00.000Z')).toBe(AWS_ONBOARDING_FAST_POLL_MS);
    // Configurada e sem evento: logo depois, ainda se espera o primeiro; passados uns minutos, a releitura é a lenta.
    expect(at('waiting_events', '2026-11-23T11:59:00.000Z')).toBe(AWS_ONBOARDING_FAST_POLL_MS);
    expect(at('waiting_events', '2026-11-23T11:00:00.000Z')).toBe(AWS_ONBOARDING_SLOW_POLL_MS);
    expect(at('collecting', '2026-11-23T11:59:30.000Z')).toBe(AWS_ONBOARDING_SLOW_POLL_MS);
    // A fonte que não está autorizada não conta.
    expect(
      awsOnboardingPollInterval(
        onboardingFixture(ACCOUNT, 'collecting', { sources: [sourceFixture('waf', { state: 'available' })] }),
        now,
      ),
    ).toBe(AWS_ONBOARDING_SLOW_POLL_MS);
  });

  it('para quando só o cliente pode mudar algo: antes de conectar, com o tempo esgotado, desconectada, escolhendo as fontes', () => {
    for (const state of [
      'not_started',
      'authorization_timeout',
      'disconnected',
      'awaiting_sources',
    ] as const) {
      expect(interval(state), state).toBe(false);
    }
    // A descoberta que falhou inteira não anda sozinha.
    const failed = {
      discovery: { run: runFixture({ status: 'failed' }), lastCompletedAt: null, regions: [] },
    };
    expect(interval('authenticated', failed)).toBe(false);
    // Uma conferência pedida numa fonte (ou a descoberta manual) volta a reler, mesmo esperando a escolha.
    const probing = { sources: [sourceFixture('waf', { probeRequestedAt: '2026-11-23T11:59:00.000Z' })] };
    expect(interval('awaiting_sources', probing)).toBe(AWS_ONBOARDING_FAST_POLL_MS);
    expect(awsOnboardingPollInterval(undefined)).toBe(false);
  });

  it('todo estado tem uma regra de releitura', () => {
    for (const state of AWS_ONBOARDING_STATES) {
      expect([false, AWS_ONBOARDING_FAST_POLL_MS, AWS_ONBOARDING_SLOW_POLL_MS]).toContain(interval(state));
    }
  });
});

describe('o que é igual para todo um tipo é dito uma vez (E-04)', () => {
  it('a primeira fonte de cada tipo, numa lista em ordem', () => {
    const list = [
      sourceFixture('cloudtrail'),
      sourceFixture('vpc_flow_logs', { notes: ['high_volume'] }),
      sourceFixture('vpc_flow_logs', { notes: ['high_volume'] }),
      sourceFixture('vpc_flow_logs'),
      sourceFixture('elb_logs'),
    ];
    expect(list.map((_, index) => isFirstOfKind(list, index))).toEqual([true, true, false, false, true]);
    // O aviso de volume alto da segunda linha vale para a terceira; a quarta não tem o aviso.
    expect(list.map((_, index) => repeatsHighVolumeNote(list, index))).toEqual([
      false,
      false,
      true,
      false,
      false,
    ]);
  });
});
