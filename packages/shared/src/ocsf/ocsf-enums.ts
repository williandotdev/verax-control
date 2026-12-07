import type { CloseReason, FindingSeverity, FindingStatus } from '../findings.js';
import type { IncidentStatus } from '../incidents.js';

/**
 * As enumerações do OCSF que a exportação usa, e a tabela única que liga as da Verax a elas (decisão do responsável de
 * 04/12/2026: o OCSF é vocabulário e formato de saída, não modelo de armazenamento). Os números e os nomes são os do
 * esquema oficial da versão `OCSF_VERSION` (conferidos no servidor oficial em 04/12/2026; o teste confere de novo contra o
 * recorte do esquema em `schema/`). Mudar uma linha daqui muda o que o SIEM do cliente recebe: a tabela é o contrato.
 */

/** A versão estável do OCSF em que a exportação sai (publicada em 20/11/2026). */
export const OCSF_VERSION = '1.10.0';

/** A categoria das três classes: Findings. */
export const OCSF_FINDINGS_CATEGORY = { uid: 2, name: 'Findings' } as const;

/** As classes emitidas: o alerta, a vulnerabilidade e o incidente. */
export const OCSF_CLASSES = {
  vulnerability: { uid: 2002, name: 'Vulnerability Finding' },
  detection: { uid: 2004, name: 'Detection Finding' },
  incident: { uid: 2005, name: 'Incident Finding' },
} as const;
export type OcsfClassKey = keyof typeof OCSF_CLASSES;

/** Um valor de enumeração do OCSF: o número (`*_id`) e o nome (o atributo irmão, sem `_id`). */
export interface OcsfEnumValue {
  id: number;
  caption: string;
}

/** A atividade do registro (`activity_id`): criado, atualizado ou fechado. */
export const OCSF_ACTIVITIES = {
  create: { id: 1, caption: 'Create' },
  update: { id: 2, caption: 'Update' },
  close: { id: 3, caption: 'Close' },
} as const satisfies Record<string, OcsfEnumValue>;
export type OcsfActivity = keyof typeof OCSF_ACTIVITIES;

/** `type_uid` é, pela regra do OCSF, `class_uid * 100 + activity_id` (ex.: 200401, Detection Finding: Create). */
export function ocsfTypeUid(classUid: number, activityId: number): number {
  return classUid * 100 + activityId;
}

/**
 * Severidade (`severity_id`): a da Verax tem quatro níveis, todos com nome igual no OCSF. Informational (1), Fatal (6) e
 * Unknown (0) não saem: a Verax não grava achado sem severidade, e o informativo entra como baixo.
 */
export const OCSF_SEVERITY: Readonly<Record<FindingSeverity, OcsfEnumValue>> = {
  critical: { id: 5, caption: 'Critical' },
  high: { id: 4, caption: 'High' },
  medium: { id: 3, caption: 'Medium' },
  low: { id: 2, caption: 'Low' },
};

/**
 * Status do alerta → `status_id` do achado (Detection e Vulnerability Finding) e a atividade do registro. O legítimo
 * (comportamento esperado, falso positivo ou duplicado) é o `Suppressed` do OCSF ("reviewed, determined to be benign or
 * a false positive"); o resolvido (era ataque ou problema, e foi tratado) é o `Resolved` ("reviewed, remediated").
 *
 * A atividade `create` do novo vale só para o item que nunca mudou depois de gravado (`ocsfActivityOf`): o alerta
 * reaberto (pela pessoa, ou pelo sistema quando a versão nova passa da exceção ampla) ou com versão nova da origem sai
 * como `update`, para o SIEM não guardar um Create mais antigo que o Close que já recebeu.
 */
export const OCSF_FINDING_STATUS: Readonly<
  Record<FindingStatus, { status: OcsfEnumValue; activity: OcsfActivity }>
> = {
  new: { status: { id: 1, caption: 'New' }, activity: 'create' },
  investigating: { status: { id: 2, caption: 'In Progress' }, activity: 'update' },
  legitimate: { status: { id: 3, caption: 'Suppressed' }, activity: 'close' },
  resolved: { status: { id: 4, caption: 'Resolved' }, activity: 'close' },
};

/**
 * Status do incidente → `status_id` do Incident Finding (lista própria da classe: New, In Progress, On Hold, Resolved,
 * Closed) e a atividade. O incidente da Verax não tem "em espera" nem o "fechado" depois do resolvido. Como no alerta, o
 * `create` do aberto vale só para o incidente que nunca mudou; o reaberto sai como `update` (`ocsfActivityOf`).
 */
export const OCSF_INCIDENT_STATUS: Readonly<
  Record<IncidentStatus, { status: OcsfEnumValue; activity: OcsfActivity }>
> = {
  open: { status: { id: 1, caption: 'New' }, activity: 'create' },
  investigating: { status: { id: 2, caption: 'In Progress' }, activity: 'update' },
  resolved: { status: { id: 4, caption: 'Resolved' }, activity: 'close' },
};

/**
 * O desfecho (motivo do fechamento do alerta) no OCSF. O `status_id` já diz suprimido ou resolvido (pelo status); o
 * desfecho vai no código da origem (`status_code`, `legitimate/false_positive`), sem perda, e o texto em
 * `status_detail`. O veredito (`verdict_id`) é o do perfil `incident` do OCSF, que a exportação não liga nos achados:
 * fica aqui para a tabela ser uma só, ao lado do veredito do incidente confirmado (`OCSF_INCIDENT_VERDICT`).
 */
export const OCSF_CLOSE_REASON: Readonly<Record<CloseReason, { verdict: OcsfEnumValue; detail: string }>> = {
  false_positive: {
    verdict: { id: 1, caption: 'False Positive' },
    detail: 'Falso positivo: a regra errou',
  },
  expected: {
    verdict: { id: 5, caption: 'Benign' },
    detail: 'Esperado: a ação aconteceu e era permitida',
  },
  duplicate: {
    verdict: { id: 10, caption: 'Duplicate' },
    detail: 'Duplicado: o mesmo fato já está em outro alerta ou incidente',
  },
  true_positive: {
    verdict: { id: 2, caption: 'True Positive' },
    detail: 'Verdadeiro positivo, tratado',
  },
  contained: {
    verdict: { id: 2, caption: 'True Positive' },
    detail: 'Ataque contido antes de causar dano',
  },
};

/**
 * O veredito do incidente confirmado por uma pessoa (taxonomia de 17/11/2026: o incidente só nasce da confirmação). O
 * incidente sem quem confirmou registrado (os do agrupamento automático de antes de 17/11/2026, ou o de uma pessoa
 * excluída) sai sem veredito: ninguém o deu, e o atributo não é obrigatório na classe.
 */
export const OCSF_INCIDENT_VERDICT: OcsfEnumValue = { id: 2, caption: 'True Positive' };

/**
 * A atividade do registro: a da tabela, menos o `create` do item que já mudou depois de gravado (`updatedAt` depois do
 * `createdAt`, ou já triado), que vira `update`. A exportação é o retrato do estado atual: o reaberto não pode chegar ao
 * SIEM como criação, com hora anterior ao Close que ele já recebeu.
 */
export function ocsfActivityOf(
  activity: OcsfActivity,
  item: { createdAt: Date; updatedAt: Date; triagedAt?: Date | null },
): OcsfActivity {
  if (activity !== 'create') return activity;
  const changed =
    item.updatedAt.getTime() > item.createdAt.getTime() ||
    (item.triagedAt !== undefined && item.triagedAt !== null);
  return changed ? 'update' : 'create';
}

/** Analítica do tipo regra (`analytic.type_id`): todo alerta da Verax vem de uma regra. */
export const OCSF_ANALYTIC_RULE: OcsfEnumValue = { id: 1, caption: 'Rule' };

/** Tipos de conta (`account.type_id`) de cada provedor. O Cloudflare não tem tipo próprio: `Other`, com o nome. */
export const OCSF_ACCOUNT_TYPES = {
  aws: { id: 10, caption: 'AWS Account' },
  gcp: { id: 11, caption: 'GCP Project' },
  cloudflare: { id: 99, caption: 'Cloudflare Account' },
} as const satisfies Record<string, OcsfEnumValue>;

/** O tipo do usuário da origem (`IAMUser`, `AssumedRole`, `Root`...) não tem par no OCSF: `Other`, com o nome. */
export const OCSF_USER_TYPE_OTHER = 99;

/** Os tipos de observável (`observable.type_id`) que a exportação emite. */
export const OCSF_OBSERVABLE_TYPES = {
  ip: { id: 2, caption: 'IP Address' },
  userName: { id: 4, caption: 'User Name' },
  resource: { id: 10, caption: 'Resource UID' },
  cve: { id: 18, caption: 'CVE Object: uid' },
  credential: { id: 19, caption: 'User Credential ID' },
  account: { id: 35, caption: 'Account Object: uid' },
  advisory: { id: 44, caption: 'Advisory Object: uid' },
} as const satisfies Record<string, OcsfEnumValue>;
