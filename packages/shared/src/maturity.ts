import { z } from 'zod';

/**
 * Diagnóstico de maturidade (playbook do vCISO: "no início, diagnóstico de maturidade"). A avaliação segue as seis funções
 * do NIST CSF 2.0, com poucas perguntas objetivas por função e um nível de 0 ("inexistente") a 5 ("otimizado") em cada
 * uma. A equipe da Verax preenche; o cliente vê o diagnóstico inicial e as reavaliações, com a comparação entre eles.
 *
 * As perguntas ficam aqui, no código: mudar o texto de uma pergunta é mudar o diagnóstico de todos os clientes, então uma
 * mudança de sentido pede uma versão nova do questionário (`MATURITY_QUESTIONNAIRE_VERSION`), gravada em cada avaliação.
 */

export const CSF_FUNCTIONS = ['govern', 'identify', 'protect', 'detect', 'respond', 'recover'] as const;
export type CsfFunction = (typeof CSF_FUNCTIONS)[number];

export const CSF_FUNCTION_LABELS: Readonly<Record<CsfFunction, string>> = {
  govern: 'Governar',
  identify: 'Identificar',
  protect: 'Proteger',
  detect: 'Detectar',
  respond: 'Responder',
  recover: 'Recuperar',
};

/** A sigla de cada função no NIST CSF 2.0. */
export const CSF_FUNCTION_CODES: Readonly<Record<CsfFunction, string>> = {
  govern: 'GV',
  identify: 'ID',
  protect: 'PR',
  detect: 'DE',
  respond: 'RS',
  recover: 'RC',
};

export const MATURITY_LEVELS = [0, 1, 2, 3, 4, 5] as const;
export type MaturityLevel = (typeof MATURITY_LEVELS)[number];
export const MATURITY_MAX_LEVEL = 5;

export const MATURITY_LEVEL_LABELS: readonly string[] = [
  'Inexistente',
  'Inicial',
  'Repetível',
  'Definido',
  'Gerenciado',
  'Otimizado',
];

export const MATURITY_QUESTIONNAIRE_VERSION = 1;

/** Uma pergunta: o texto e o critério curto de cada nível, do 0 ao 5. */
export interface MaturityQuestion {
  id: string;
  function: CsfFunction;
  text: string;
  criteria: readonly [string, string, string, string, string, string];
}

export const MATURITY_QUESTIONS: readonly MaturityQuestion[] = [
  // Governar (GV)
  {
    id: 'gv-1',
    function: 'govern',
    text: 'Existe uma política de segurança aprovada pela direção?',
    criteria: [
      'Não há política escrita.',
      'Regras soltas, sem aprovação formal.',
      'Política escrita, mas desatualizada ou pouco conhecida.',
      'Política aprovada pela direção e divulgada.',
      'Política revisada todo ano, com adesão medida.',
      'Política ajustada por indicadores e mudanças do negócio.',
    ],
  },
  {
    id: 'gv-2',
    function: 'govern',
    text: 'Os papéis e os responsáveis por segurança estão definidos?',
    criteria: [
      'Ninguém responde por segurança.',
      'Alguém cuida quando sobra tempo.',
      'Responsável informal, sem atribuições escritas.',
      'Responsável nomeado, com atribuições escritas.',
      'Papéis definidos em todas as áreas, com metas.',
      'Papéis revistos pelos resultados e incidentes.',
    ],
  },
  {
    id: 'gv-3',
    function: 'govern',
    text: 'Os riscos de segurança são registrados e acompanhados?',
    criteria: [
      'Os riscos não são registrados.',
      'Riscos discutidos só depois de problemas.',
      'Lista de riscos sem dono nem prazo.',
      'Registro com dono, tratamento e prazo.',
      'Registro revisado a cada trimestre com a direção.',
      'Apetite a risco definido e decisões guiadas pelo registro.',
    ],
  },
  {
    id: 'gv-4',
    function: 'govern',
    text: 'Os fornecedores críticos são avaliados quanto à segurança?',
    criteria: [
      'Fornecedores não são avaliados.',
      'Avaliação só quando há problema.',
      'Avaliação informal na contratação.',
      'Requisitos de segurança em contrato e avaliação na contratação.',
      'Fornecedores críticos reavaliados periodicamente.',
      'Fornecedores críticos monitorados continuamente.',
    ],
  },
  // Identificar (ID)
  {
    id: 'id-1',
    function: 'identify',
    text: 'Existe inventário atualizado de contas, servidores, sistemas e dados?',
    criteria: [
      'Não há inventário.',
      'Inventário parcial, feito uma vez.',
      'Inventário mantido à mão, com atraso.',
      'Inventário completo, com dono por ativo.',
      'Inventário automático e conferido com frequência.',
      'Inventário automático ligado à gestão de mudanças.',
    ],
  },
  {
    id: 'id-2',
    function: 'identify',
    text: 'Os dados sensíveis estão identificados e classificados?',
    criteria: [
      'Não se sabe onde estão os dados sensíveis.',
      'Conhecimento informal de alguns locais.',
      'Lista dos principais repositórios, sem classificação.',
      'Dados classificados, com regras de tratamento.',
      'Classificação aplicada e conferida em auditoria.',
      'Descoberta automática e revisão contínua.',
    ],
  },
  {
    id: 'id-3',
    function: 'identify',
    text: 'As vulnerabilidades e as falhas de configuração são avaliadas?',
    criteria: [
      'Não há avaliação.',
      'Avaliação pontual, depois de incidentes.',
      'Varredura ocasional, sem prazo para corrigir.',
      'Varredura periódica, com prazo por gravidade.',
      'Varredura contínua, com prazos medidos e cumpridos.',
      'Priorização por risco e tendência acompanhada.',
    ],
  },
  // Proteger (PR)
  {
    id: 'pr-1',
    function: 'protect',
    text: 'O acesso é controlado com MFA e menor privilégio?',
    criteria: [
      'Sem MFA e com acessos amplos.',
      'MFA em poucas contas.',
      'MFA nos administradores; privilégios sem revisão.',
      'MFA em todos; perfis de acesso definidos.',
      'Acessos privilegiados revisados a cada trimestre.',
      'Acesso sob demanda e revisões automatizadas.',
    ],
  },
  {
    id: 'pr-2',
    function: 'protect',
    text: 'As configurações da nuvem seguem um padrão seguro?',
    criteria: [
      'Sem padrão de configuração.',
      'Ajustes caso a caso.',
      'Padrão conhecido, aplicado à mão.',
      'Padrão documentado e verificado.',
      'Desvios detectados e corrigidos no prazo.',
      'Padrão aplicado como código, com bloqueio de desvios.',
    ],
  },
  {
    id: 'pr-3',
    function: 'protect',
    text: 'Existem cópias de segurança protegidas e testadas?',
    criteria: [
      'Não há cópias de segurança.',
      'Cópias eventuais, sem rotina.',
      'Cópias com rotina, nunca testadas.',
      'Cópias isoladas, com rotina e teste anual.',
      'Restauração testada a cada trimestre.',
      'Cópias imutáveis e testes automáticos.',
    ],
  },
  {
    id: 'pr-4',
    function: 'protect',
    text: 'As pessoas recebem treinamento de segurança?',
    criteria: [
      'Sem treinamento.',
      'Orientações pontuais.',
      'Treinamento na entrada, sem reciclagem.',
      'Treinamento anual para todos.',
      'Treinamento por função e simulações de phishing.',
      'Programa contínuo guiado por indicadores.',
    ],
  },
  // Detectar (DE)
  {
    id: 'de-1',
    function: 'detect',
    text: 'Os logs das contas e dos sistemas críticos são coletados e analisados?',
    criteria: [
      'Os logs não são coletados.',
      'Logs ligados, sem análise.',
      'Análise manual quando há suspeita.',
      'Coleta central, com alertas definidos.',
      'Monitoramento contínuo, com cobertura medida.',
      'Detecções ajustadas às ameaças e testadas.',
    ],
  },
  {
    id: 'de-2',
    function: 'detect',
    text: 'Os alertas são analisados num prazo definido?',
    criteria: [
      'Ninguém olha os alertas.',
      'Alertas vistos quando dá.',
      'Responsável definido, sem prazo.',
      'Triagem com prazo por gravidade.',
      'Prazos medidos e cumpridos; críticos a qualquer hora.',
      'Triagem automatizada e melhorada continuamente.',
    ],
  },
  {
    id: 'de-3',
    function: 'detect',
    text: 'A cobertura de detecção é revisada frente às ameaças?',
    criteria: [
      'Não se sabe o que é detectado.',
      'Detecções padrão, sem revisão.',
      'Revisão eventual das detecções.',
      'Cobertura mapeada no MITRE ATT&CK.',
      'Lacunas tratadas com prazo e testes.',
      'Simulações de ataque regulares.',
    ],
  },
  // Responder (RS)
  {
    id: 'rs-1',
    function: 'respond',
    text: 'Existe um plano de resposta a incidentes?',
    criteria: [
      'Não há plano.',
      'Resposta improvisada.',
      'Passos conhecidos, não escritos.',
      'Plano escrito, com papéis e contatos.',
      'Plano testado em exercício anual.',
      'Plano melhorado depois de cada incidente e exercício.',
    ],
  },
  {
    id: 'rs-2',
    function: 'respond',
    text: 'Os incidentes são registrados, analisados e comunicados?',
    criteria: [
      'Incidentes não são registrados.',
      'Registro informal.',
      'Registro sem análise de causa.',
      'Registro, causa e comunicação definidos (inclusive à ANPD).',
      'Prazos de comunicação medidos e cumpridos.',
      'Lições aprendidas aplicadas de forma sistemática.',
    ],
  },
  {
    id: 'rs-3',
    function: 'respond',
    text: 'Um incidente consegue ser contido com rapidez?',
    criteria: [
      'Sem meios para conter.',
      'Contenção depende de uma pessoa.',
      'Passos manuais conhecidos.',
      'Roteiros de contenção para os cenários principais.',
      'Contenção num prazo medido.',
      'Contenção automatizada nos cenários principais.',
    ],
  },
  // Recuperar (RC)
  {
    id: 'rc-1',
    function: 'recover',
    text: 'Existe um plano de recuperação e continuidade?',
    criteria: [
      'Não há plano.',
      'Recuperação improvisada.',
      'Passos conhecidos, não escritos.',
      'Plano escrito, com prioridades e prazos (RTO e RPO).',
      'Plano testado ao menos uma vez por ano.',
      'Plano melhorado depois de testes e incidentes.',
    ],
  },
  {
    id: 'rc-2',
    function: 'recover',
    text: 'A restauração dos sistemas críticos é testada?',
    criteria: [
      'Nunca foi testada.',
      'Testada só em emergência.',
      'Testada sem periodicidade.',
      'Teste anual documentado.',
      'Testes periódicos, com prazos cumpridos.',
      'Testes automáticos e frequentes.',
    ],
  },
  {
    id: 'rc-3',
    function: 'recover',
    text: 'A comunicação durante a recuperação está definida?',
    criteria: [
      'Não há definição.',
      'Comunicação improvisada.',
      'Contatos conhecidos, sem roteiro.',
      'Roteiro com responsáveis e públicos.',
      'Roteiro praticado em exercícios.',
      'Roteiro revisado depois de cada evento.',
    ],
  },
];

const QUESTION_IDS = MATURITY_QUESTIONS.map((question) => question.id) as [string, ...string[]];

export function maturityQuestionsOf(fn: CsfFunction): MaturityQuestion[] {
  return MATURITY_QUESTIONS.filter((question) => question.function === fn);
}

export const maturityAnswerSchema = z.strictObject({
  questionId: z.enum(QUESTION_IDS),
  level: z.int().min(0).max(MATURITY_MAX_LEVEL),
  /** Evidência ou observação curta da Verax. */
  note: z.string().trim().max(500).optional(),
});
export type MaturityAnswer = z.infer<typeof maturityAnswerSchema>;

/** `POST /v1/maturity-assessments`: uma resposta para cada pergunta do questionário, sem repetir. */
export const maturityAssessmentCreateSchema = z.strictObject({
  answers: z
    .array(maturityAnswerSchema)
    .length(MATURITY_QUESTIONS.length, { error: 'Responda todas as perguntas' })
    .refine((answers) => new Set(answers.map((answer) => answer.questionId)).size === answers.length, {
      error: 'Pergunta repetida',
    }),
  summary: z.string().trim().max(1000).optional(),
});
export type MaturityAssessmentCreate = z.infer<typeof maturityAssessmentCreateSchema>;

export const MATURITY_ASSESSMENT_KINDS = ['initial', 'reassessment'] as const;
export type MaturityAssessmentKind = (typeof MATURITY_ASSESSMENT_KINDS)[number];
export const MATURITY_ASSESSMENT_KIND_LABELS: Readonly<Record<MaturityAssessmentKind, string>> = {
  initial: 'Diagnóstico inicial',
  reassessment: 'Reavaliação',
};

const scoreValue = z.number().min(0).max(MATURITY_MAX_LEVEL);

export const maturityFunctionScoreSchema = z.strictObject({
  function: z.enum(CSF_FUNCTIONS),
  score: scoreValue,
});
export type MaturityFunctionScore = z.infer<typeof maturityFunctionScoreSchema>;

export const maturityAssessmentSchema = z.strictObject({
  id: z.uuid(),
  kind: z.enum(MATURITY_ASSESSMENT_KINDS),
  questionnaireVersion: z.int().min(1),
  assessedAt: z.iso.datetime(),
  /** Quem da Verax preencheu. */
  assessedBy: z.string().max(120).nullable(),
  answers: z.array(maturityAnswerSchema.extend({ note: z.string().max(500).nullable() })),
  /** A nota de cada função, na ordem do NIST CSF 2.0. */
  scores: z.array(maturityFunctionScoreSchema).length(CSF_FUNCTIONS.length),
  overall: scoreValue,
  summary: z.string().max(1000).nullable(),
});
export type MaturityAssessment = z.infer<typeof maturityAssessmentSchema>;

/** Até quantas avaliações a lista devolve (da mais recente para a mais antiga). */
export const MATURITY_HISTORY_LIMIT = 40;

export const maturityHistorySchema = z.strictObject({
  items: z.array(maturityAssessmentSchema).max(MATURITY_HISTORY_LIMIT),
});
export type MaturityHistory = z.infer<typeof maturityHistorySchema>;

const oneDecimal = (value: number): number => Math.round(value * 10) / 10;

/**
 * A nota de cada função: a média dos níveis das perguntas dela, com uma casa. A pergunta sem resposta (de outra versão do
 * questionário) fica fora da média; a função sem nenhuma resposta fica com 0.
 */
export function maturityScores(answers: readonly Pick<MaturityAnswer, 'questionId' | 'level'>[]): {
  scores: MaturityFunctionScore[];
  overall: number;
} {
  const levelOf = new Map(answers.map((answer) => [answer.questionId, answer.level]));
  const scores = CSF_FUNCTIONS.map((fn) => {
    const levels = maturityQuestionsOf(fn).flatMap((question) => {
      const level = levelOf.get(question.id);
      return level === undefined ? [] : [level];
    });
    const score = levels.length === 0 ? 0 : levels.reduce((sum, level) => sum + level, 0) / levels.length;
    return { function: fn, score: oneDecimal(score) };
  });
  const overall = oneDecimal(scores.reduce((sum, item) => sum + item.score, 0) / scores.length);
  return { scores, overall };
}

/** O rótulo do nível mais próximo da nota (2,6 → "Definido"). */
export function maturityLevelLabel(score: number): string {
  const level = Math.min(MATURITY_MAX_LEVEL, Math.max(0, Math.round(score)));
  return MATURITY_LEVEL_LABELS[level] ?? '';
}

export interface MaturityComparison {
  function: CsfFunction;
  current: number;
  previous: number | null;
  /** Positivo quando melhorou; null sem a avaliação anterior. */
  delta: number | null;
}

/** A comparação, função por função, entre duas avaliações (a anterior pode faltar: o diagnóstico inicial). */
export function compareMaturity(
  current: Pick<MaturityAssessment, 'scores'>,
  previous: Pick<MaturityAssessment, 'scores'> | null,
): MaturityComparison[] {
  return CSF_FUNCTIONS.map((fn) => {
    const now = current.scores.find((item) => item.function === fn)?.score ?? 0;
    const before = previous?.scores.find((item) => item.function === fn)?.score ?? null;
    return {
      function: fn,
      current: now,
      previous: before,
      delta: before === null ? null : oneDecimal(now - before),
    };
  });
}

/** O que o produto já sabe e pode sugerir para uma pergunta (a Verax confirma). */
export interface MaturitySuggestion {
  questionId: string;
  level: MaturityLevel;
  /** De onde veio a sugestão, em poucas palavras. */
  basis: string;
}

/**
 * Um percentual em nível: até 4. O 5 ("otimizado") depende do processo em volta, que o produto não vê, então nunca é
 * sugerido.
 */
export function levelFromPercent(percent: number): MaturityLevel {
  if (!Number.isFinite(percent) || percent <= 0) return 0;
  if (percent < 25) return 1;
  if (percent < 50) return 2;
  if (percent < 75) return 3;
  return 4;
}

/**
 * As sugestões que saem do que o produto mede: a nota da postura cloud para o padrão de configuração (PR) e as táticas do
 * MITRE com detecção para a cobertura (DE). Sem o dado (sem varredura, sem catálogo), sem sugestão.
 */
export function maturitySuggestions(input: {
  postureScore: number | null;
  coveredTactics: number | null;
  totalTactics: number;
}): MaturitySuggestion[] {
  const suggestions: MaturitySuggestion[] = [];
  if (input.postureScore !== null) {
    suggestions.push({
      questionId: 'pr-2',
      level: levelFromPercent(input.postureScore),
      basis: `Postura cloud: ${Math.round(input.postureScore)} de 100`,
    });
  }
  if (input.coveredTactics !== null && input.totalTactics > 0) {
    const percent = (input.coveredTactics / input.totalTactics) * 100;
    suggestions.push({
      questionId: 'de-3',
      level: levelFromPercent(percent),
      basis: `Cobertura de detecção: ${input.coveredTactics} de ${input.totalTactics} táticas do MITRE`,
    });
  }
  return suggestions;
}
