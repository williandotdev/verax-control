import {
  MATURITY_QUESTIONNAIRE_VERSION,
  MATURITY_QUESTIONS,
  type MaturityAssessment,
  maturityAssessmentCreateSchema,
  maturityScores,
  type Permission,
  type Risk,
  type RiskComment,
  riskCells,
  riskCommentCreateSchema,
  riskCreateSchema,
  riskLevel,
  type RiskReview,
  riskReviewChanges,
  riskReviewCreateSchema,
  riskReviewStatus,
  risksByLevel,
  type RiskSnapshot,
  type RiskSuggestion,
  riskUpdateSchema,
  suggestRiskFromPosture,
} from '@verax/shared';
import { http, HttpResponse } from 'msw';
import { API_URL } from '@/lib/env';
import { DEMO_TENANTS } from './fixtures';
import type { MockState } from './handlers';

const url = (path: string): string => `${API_URL}${path}`;
const DAY = 24 * 60 * 60 * 1000;
const problem = (status: number, message: string, code?: string) =>
  HttpResponse.json({ statusCode: status, message, ...(code ? { code } : {}) }, { status });

/** Quem fez, na demonstração (nomes fictícios). */
const VERAX_NAME = 'Analista Verax (demonstração)';
const CLIENT_NAME = 'Gerente de TI (demonstração)';

interface RiskWorld {
  risks: Risk[];
  comments: Map<string, RiskComment[]>;
  reviews: (RiskReview & { snapshot: RiskSnapshot[] })[];
  assessments: MaturityAssessment[];
  suggestions: RiskSuggestion[];
}

let sequence = 0x100;
const nextId = (): string => {
  sequence += 1;
  return `018f2c1e-0000-7000-8000-0000000e${sequence.toString(16).padStart(4, '0')}`;
};

function demoRisk(
  index: number,
  fields: Pick<
    Risk,
    'title' | 'description' | 'category' | 'probability' | 'impact' | 'owner' | 'treatment' | 'status'
  > &
    Partial<Pick<Risk, 'source'>>,
  daysAgo: number,
): Risk {
  const at = new Date(Date.now() - daysAgo * DAY).toISOString();
  return {
    id: `018f2c1e-0000-7000-8000-0000000e${index.toString(16).padStart(4, '0')}`,
    source: { kind: 'manual', ref: null },
    ...fields,
    score: fields.probability * fields.impact,
    level: riskLevel(fields.probability, fields.impact),
    commentCount: 0,
    createdAt: at,
    updatedAt: at,
  };
}

const snapshotOf = (risks: readonly Risk[]): RiskSnapshot[] =>
  risks.map(({ id, title, probability, impact, owner, treatment, status }) => ({
    id,
    title,
    probability,
    impact,
    owner,
    treatment,
    status,
  }));

function assessment(
  kind: MaturityAssessment['kind'],
  daysAgo: number,
  levelOf: (id: string) => number,
): MaturityAssessment {
  const answers = MATURITY_QUESTIONS.map((question) => ({
    questionId: question.id,
    level: levelOf(question.id),
    note: null,
  }));
  const { scores, overall } = maturityScores(answers);
  return {
    id: nextId(),
    kind,
    questionnaireVersion: MATURITY_QUESTIONNAIRE_VERSION,
    assessedAt: new Date(Date.now() - daysAgo * DAY).toISOString(),
    assessedBy: VERAX_NAME,
    answers,
    scores,
    overall,
    summary:
      kind === 'initial'
        ? 'Controles básicos na nuvem, sem processo formal de resposta nem de recuperação.'
        : 'MFA e monitoramento contínuo implantados; plano de resposta escrito e em teste.',
  };
}

/** O mapa da Alfa: oito riscos (um encerrado), comentários, uma revisão de 40 dias atrás e duas avaliações. */
function alfaWorld(): RiskWorld {
  const risks = [
    demoRisk(
      1,
      {
        title: 'Conta root sem MFA',
        description: 'A conta root da produção entra só com a senha.',
        category: 'access',
        probability: 4,
        impact: 5,
        owner: 'Gerente de TI',
        treatment: 'mitigate',
        status: 'in_treatment',
        source: { kind: 'posture', ref: 'iam_root_mfa_enabled' },
      },
      60,
    ),
    demoRisk(
      2,
      {
        title: 'Bucket com dados de clientes acessível pela internet',
        description: 'Um bucket de relatórios aceita leitura anônima.',
        category: 'data',
        probability: 3,
        impact: 5,
        owner: 'Time de dados',
        treatment: 'mitigate',
        status: 'open',
      },
      60,
    ),
    demoRisk(
      3,
      {
        title: 'Chaves de acesso antigas em contas de serviço',
        description: 'Chaves com mais de 180 dias, sem rodízio.',
        category: 'access',
        probability: 4,
        impact: 3,
        owner: 'DevOps',
        treatment: 'mitigate',
        status: 'in_treatment',
      },
      58,
    ),
    demoRisk(
      4,
      {
        title: 'Restauração dos backups nunca testada',
        description: 'As cópias existem, mas ninguém sabe quanto tempo leva para voltar.',
        category: 'continuity',
        probability: 3,
        impact: 4,
        owner: 'Infraestrutura',
        treatment: 'mitigate',
        status: 'open',
      },
      58,
    ),
    demoRisk(
      5,
      {
        title: 'Fornecedor de pagamentos sem avaliação de segurança',
        description: 'Contrato sem cláusula de segurança nem de aviso de incidente.',
        category: 'third_party',
        probability: 2,
        impact: 4,
        owner: 'Financeiro',
        treatment: 'transfer',
        status: 'monitoring',
      },
      55,
    ),
    demoRisk(
      6,
      {
        title: 'Phishing contra o time comercial',
        description: 'Tentativas frequentes de roubo de senha por e-mail.',
        category: 'people',
        probability: 4,
        impact: 2,
        owner: 'Recursos humanos',
        treatment: 'mitigate',
        status: 'monitoring',
      },
      50,
    ),
    demoRisk(
      7,
      {
        title: 'Sistema legado sem atualização de segurança',
        description: 'O sistema antigo de estoque sai de uso no próximo semestre.',
        category: 'application',
        probability: 2,
        impact: 3,
        owner: 'Diretor de operações',
        treatment: 'accept',
        status: 'monitoring',
      },
      50,
    ),
    demoRisk(
      8,
      {
        title: 'Ambiente de testes com dados reais',
        description: 'Os dados foram mascarados em outubro.',
        category: 'data',
        probability: 2,
        impact: 2,
        owner: 'Time de dados',
        treatment: 'avoid',
        status: 'closed',
      },
      70,
    ),
  ];
  const root = risks[0] as Risk;
  const comments = new Map<string, RiskComment[]>([
    [
      root.id,
      [
        {
          id: nextId(),
          body: 'O token de MFA da root chega na semana que vem.',
          author: CLIENT_NAME,
          authorSide: 'client',
          createdAt: new Date(Date.now() - 5 * DAY).toISOString(),
        },
        {
          id: nextId(),
          body: 'Combinado. Depois do cadastro, guardamos o token no cofre.',
          author: VERAX_NAME,
          authorSide: 'verax',
          createdAt: new Date(Date.now() - 4 * DAY).toISOString(),
        },
      ],
    ],
  ]);
  root.commentCount = 2;
  // A revisão de 40 dias atrás: o retrato de então, com a raiz ainda em aberto e o phishing mais provável.
  const then = snapshotOf(risks).map((risk) =>
    risk.id === root.id
      ? { ...risk, status: 'open' as const }
      : risk.title.startsWith('Phishing')
        ? { ...risk, probability: 5 }
        : risk,
  );
  const reviewedAt = new Date(Date.now() - 40 * DAY).toISOString();
  const reviews = [
    {
      id: nextId(),
      reviewedAt,
      reviewedBy: VERAX_NAME,
      note: 'Primeira revisão com a direção. O phishing caiu depois do treinamento.',
      riskCount: then.length,
      changes: riskReviewChanges([], then).slice(0, 3),
      snapshot: then,
    },
  ];
  const higher = new Set(['pr-1', 'de-1', 'de-2', 'id-1', 'gv-2']);
  const assessments = [
    assessment('reassessment', 10, (id) => (higher.has(id) ? 4 : id.startsWith('rc-') ? 2 : 3)),
    assessment('initial', 95, (id) => (id.startsWith('rc-') || id.startsWith('rs-') ? 1 : 2)),
  ];
  const suggestions = [
    suggestRiskFromPosture({
      checkId: 'cloudtrail_multi_region_enabled',
      title: 'Trilha do CloudTrail desligada em uma região',
      severity: 'critical',
      failures: 1,
      accounts: 1,
      risk: 'Sem a trilha, ações nessa região ficam sem registro.',
    }),
    suggestRiskFromPosture({
      checkId: 'ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22',
      title: 'Grupo de segurança com SSH aberto para a internet',
      severity: 'high',
      failures: 2,
      accounts: 1,
      risk: null,
    }),
  ];
  return { risks, comments, reviews, assessments, suggestions };
}

const emptyWorld = (): RiskWorld => ({
  risks: [],
  comments: new Map(),
  reviews: [],
  assessments: [],
  suggestions: [],
});

/**
 * O mapa de riscos, a revisão trimestral e o diagnóstico de maturidade na demonstração, com o mesmo contrato da API. A
 * Alfa tem o mapa preenchido, uma revisão e o histórico do diagnóstico; os outros clientes começam vazios.
 */
export function createRiskHandlers(state: MockState) {
  const alfa = DEMO_TENANTS[0]?.id ?? '';
  const worlds = new Map<string, RiskWorld>();
  const worldOf = (tenantId: string): RiskWorld => {
    let world = worlds.get(tenantId);
    if (!world) {
      world = tenantId === alfa ? alfaWorld() : emptyWorld();
      worlds.set(tenantId, world);
    }
    return world;
  };
  const scoped = (permission: Permission) => {
    if (!state.me) return { error: problem(401, 'Sessão expirada') } as const;
    if (!state.me.permissions.includes(permission)) return { error: problem(403, 'Acesso negado') } as const;
    const tenantId = state.me.scopeTenantId;
    if (!tenantId)
      return { error: problem(409, 'Selecione um cliente para continuar', 'TENANT_REQUIRED') } as const;
    return { world: worldOf(tenantId) } as const;
  };
  const invalid = () => problem(400, 'Dados inválidos');
  const sorted = (risks: readonly Risk[]) =>
    [...risks].sort((a, b) => {
      const closed = Number(a.status === 'closed') - Number(b.status === 'closed');
      return closed || b.score - a.score || b.impact - a.impact || a.createdAt.localeCompare(b.createdAt);
    });
  const reviewStatus = (world: RiskWorld) =>
    riskReviewStatus(
      world.reviews[0] ? new Date(world.reviews[0].reviewedAt) : null,
      world.risks.length > 0
        ? new Date(Math.min(...world.risks.map((risk) => Date.parse(risk.createdAt))))
        : null,
      new Date(),
    );
  const publicReview = ({ snapshot: _snapshot, ...review }: RiskWorld['reviews'][number]): RiskReview =>
    review;

  return [
    http.get(url('/v1/risks'), () => {
      const scope = scoped('posture:read');
      if ('error' in scope) return scope.error;
      return HttpResponse.json({ items: sorted(scope.world.risks) });
    }),
    http.get(url('/v1/risks/suggestions'), () => {
      const scope = scoped('tenants:write');
      if ('error' in scope) return scope.error;
      return HttpResponse.json({ items: scope.world.suggestions });
    }),
    http.get(url('/v1/risks/:id'), ({ params }) => {
      const scope = scoped('posture:read');
      if ('error' in scope) return scope.error;
      const risk = scope.world.risks.find((item) => item.id === params['id']);
      return risk ? HttpResponse.json(risk) : problem(404, 'Risco não encontrado');
    }),
    http.post(url('/v1/risks'), async ({ request }) => {
      const scope = scoped('tenants:write');
      if ('error' in scope) return scope.error;
      const parsed = riskCreateSchema.safeParse(await request.json());
      if (!parsed.success) return invalid();
      const { postureCheckId, ...fields } = parsed.data;
      const world = scope.world;
      if (postureCheckId && world.risks.some((risk) => risk.source.ref === postureCheckId)) {
        return problem(409, 'Este achado da postura já está no mapa');
      }
      const now = new Date().toISOString();
      const risk: Risk = {
        ...fields,
        id: nextId(),
        score: fields.probability * fields.impact,
        level: riskLevel(fields.probability, fields.impact),
        source: postureCheckId ? { kind: 'posture', ref: postureCheckId } : { kind: 'manual', ref: null },
        commentCount: 0,
        createdAt: now,
        updatedAt: now,
      };
      world.risks.push(risk);
      world.suggestions = world.suggestions.filter((item) => item.checkId !== postureCheckId);
      return HttpResponse.json(risk, { status: 201 });
    }),
    http.patch(url('/v1/risks/:id'), async ({ params, request }) => {
      const scope = scoped('tenants:write');
      if ('error' in scope) return scope.error;
      const parsed = riskUpdateSchema.safeParse(await request.json());
      if (!parsed.success) return invalid();
      const risk = scope.world.risks.find((item) => item.id === params['id']);
      if (!risk) return problem(404, 'Risco não encontrado');
      for (const [key, value] of Object.entries(parsed.data)) {
        if (value !== undefined) Object.assign(risk, { [key]: value });
      }
      risk.score = risk.probability * risk.impact;
      risk.level = riskLevel(risk.probability, risk.impact);
      risk.updatedAt = new Date().toISOString();
      return HttpResponse.json(risk);
    }),
    http.get(url('/v1/risks/:id/comments'), ({ params }) => {
      const scope = scoped('posture:read');
      if ('error' in scope) return scope.error;
      const id = String(params['id']);
      if (!scope.world.risks.some((risk) => risk.id === id)) return problem(404, 'Risco não encontrado');
      return HttpResponse.json({ items: scope.world.comments.get(id) ?? [] });
    }),
    http.post(url('/v1/risks/:id/comments'), async ({ params, request }) => {
      const scope = scoped('incidents:write');
      if ('error' in scope) return scope.error;
      const parsed = riskCommentCreateSchema.safeParse(await request.json());
      if (!parsed.success) return invalid();
      const id = String(params['id']);
      const risk = scope.world.risks.find((item) => item.id === id);
      if (!risk) return problem(404, 'Risco não encontrado');
      const verax = state.me?.role === 'admin_verax';
      const comment: RiskComment = {
        id: nextId(),
        body: parsed.data.body,
        author: verax ? VERAX_NAME : CLIENT_NAME,
        authorSide: verax ? 'verax' : 'client',
        createdAt: new Date().toISOString(),
      };
      scope.world.comments.set(id, [...(scope.world.comments.get(id) ?? []), comment]);
      risk.commentCount += 1;
      return HttpResponse.json(comment, { status: 201 });
    }),
    http.get(url('/v1/risk-reviews'), () => {
      const scope = scoped('posture:read');
      if ('error' in scope) return scope.error;
      return HttpResponse.json({
        items: scope.world.reviews.map(publicReview),
        status: reviewStatus(scope.world),
      });
    }),
    http.post(url('/v1/risk-reviews'), async ({ request }) => {
      const scope = scoped('tenants:write');
      if ('error' in scope) return scope.error;
      const parsed = riskReviewCreateSchema.safeParse(await request.json());
      if (!parsed.success) return invalid();
      const world = scope.world;
      const snapshot = snapshotOf(world.risks);
      const review = {
        id: nextId(),
        reviewedAt: new Date().toISOString(),
        reviewedBy: VERAX_NAME,
        note: parsed.data.note?.trim() ? parsed.data.note.trim() : null,
        riskCount: snapshot.length,
        changes: riskReviewChanges(world.reviews[0]?.snapshot ?? [], snapshot),
        snapshot,
      };
      world.reviews.unshift(review);
      return HttpResponse.json(publicReview(review), { status: 201 });
    }),
    http.get(url('/v1/risk-map/summary'), () => {
      const scope = scoped('posture:read');
      if ('error' in scope) return scope.error;
      const world = scope.world;
      const latest = world.assessments[0];
      const byLevel = risksByLevel(world.risks);
      return HttpResponse.json({
        maturity: latest
          ? {
              assessedAt: latest.assessedAt,
              kind: latest.kind,
              overall: latest.overall,
              scores: latest.scores,
            }
          : null,
        risks: {
          open: byLevel.low + byLevel.medium + byLevel.high + byLevel.critical,
          byLevel,
          cells: riskCells(world.risks),
        },
        review: reviewStatus(world),
      });
    }),
    http.get(url('/v1/maturity-assessments'), () => {
      const scope = scoped('posture:read');
      if ('error' in scope) return scope.error;
      return HttpResponse.json({ items: scope.world.assessments });
    }),
    http.post(url('/v1/maturity-assessments'), async ({ request }) => {
      const scope = scoped('tenants:write');
      if ('error' in scope) return scope.error;
      const parsed = maturityAssessmentCreateSchema.safeParse(await request.json());
      if (!parsed.success) return invalid();
      const answers = parsed.data.answers.map((answer) => ({ ...answer, note: answer.note ?? null }));
      const { scores, overall } = maturityScores(answers);
      const created: MaturityAssessment = {
        id: nextId(),
        kind: scope.world.assessments.length === 0 ? 'initial' : 'reassessment',
        questionnaireVersion: MATURITY_QUESTIONNAIRE_VERSION,
        assessedAt: new Date().toISOString(),
        assessedBy: VERAX_NAME,
        answers,
        scores,
        overall,
        summary: parsed.data.summary?.trim() ? parsed.data.summary.trim() : null,
      };
      scope.world.assessments.unshift(created);
      return HttpResponse.json(created, { status: 201 });
    }),
  ];
}
