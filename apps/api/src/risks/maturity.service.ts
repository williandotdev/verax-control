import { Injectable } from '@nestjs/common';
import {
  type MaturityAnswer,
  type MaturityAssessment,
  type MaturityAssessmentCreate,
  type MaturityAssessmentKind,
  type MaturityHistory,
  MATURITY_HISTORY_LIMIT,
  MATURITY_QUESTIONNAIRE_VERSION,
  maturityAnswerSchema,
  maturityScores,
} from '@verax/shared';
import { AuditContext } from '../common/audit/audit-context.service.js';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import type { Prisma } from '../generated/prisma/client.js';
import { jsonValue } from './json-value.js';

const assessmentSelect = {
  id: true,
  kind: true,
  questionnaireVersion: true,
  answers: true,
  summary: true,
  assessedAt: true,
  assessedBy: { select: { name: true } },
} as const satisfies Prisma.MaturityAssessmentSelect;

type AssessmentRow = Prisma.MaturityAssessmentGetPayload<{ select: typeof assessmentSelect }>;

/** As respostas gravadas, conferidas pelo contrato; a de uma pergunta que saiu do questionário fica de fora. */
function answersOf(value: Prisma.JsonValue): (Omit<MaturityAnswer, 'note'> & { note: string | null })[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item) => {
    const parsed = maturityAnswerSchema.safeParse(item);
    return parsed.success ? [{ ...parsed.data, note: parsed.data.note ?? null }] : [];
  });
}

export function toAssessment(row: AssessmentRow): MaturityAssessment {
  const answers = answersOf(row.answers);
  const { scores, overall } = maturityScores(answers);
  return {
    id: row.id,
    kind: row.kind === 'initial' ? 'initial' : 'reassessment',
    questionnaireVersion: row.questionnaireVersion,
    assessedAt: row.assessedAt.toISOString(),
    assessedBy: row.assessedBy.name,
    answers,
    scores,
    overall,
    summary: row.summary,
  };
}

/**
 * O diagnóstico de maturidade do cliente da sessão, pelas seis funções do NIST CSF 2.0. A equipe da Verax preenche; o
 * cliente vê. A primeira avaliação é o diagnóstico inicial; as seguintes, reavaliações. Nada é editado depois: uma
 * reavaliação nova guarda o histórico e permite comparar.
 */
@Injectable()
export class MaturityService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditContext,
  ) {}

  async list(): Promise<MaturityHistory> {
    const rows = await this.prisma.scoped().maturityAssessment.findMany({
      select: assessmentSelect,
      orderBy: [{ assessedAt: 'desc' }, { id: 'desc' }],
      take: MATURITY_HISTORY_LIMIT,
    });
    return { items: rows.map(toAssessment) };
  }

  async latest(): Promise<MaturityAssessment | null> {
    const row = await this.prisma.scoped().maturityAssessment.findFirst({
      select: assessmentSelect,
      orderBy: [{ assessedAt: 'desc' }, { id: 'desc' }],
    });
    return row ? toAssessment(row) : null;
  }

  async create(auth: RequestAuth, input: MaturityAssessmentCreate): Promise<MaturityAssessment> {
    const db = this.prisma.scoped();
    const kind: MaturityAssessmentKind =
      (await db.maturityAssessment.count()) === 0 ? 'initial' : 'reassessment';
    const answers = input.answers.map((answer) => ({
      questionId: answer.questionId,
      level: answer.level,
      ...(answer.note ? { note: answer.note } : {}),
    }));
    const row = await db.maturityAssessment.create({
      data: {
        kind,
        questionnaireVersion: MATURITY_QUESTIONNAIRE_VERSION,
        answers: jsonValue(answers),
        summary: input.summary?.trim() ? input.summary.trim() : null,
        // Quem avaliou vem da sessão, nunca do corpo.
        assessedById: auth.userId,
      } as Prisma.MaturityAssessmentUncheckedCreateInput,
      select: assessmentSelect,
    });
    const assessment = toAssessment(row);
    this.audit.describe({
      action: 'maturity_assessment.create',
      resourceType: 'maturity_assessment',
      resourceId: assessment.id,
      after: { kind, overall: assessment.overall, scores: assessment.scores },
    });
    return assessment;
  }
}
