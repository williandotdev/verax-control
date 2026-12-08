import { type TowerSummary } from '@verax/shared';
import { formatList, plural } from '@/lib/format';
import { allCollecting, collectionProof, proofSentence, stalledPhrase } from './tower-collection';

const NOTHING_OPEN = 'Nenhum incidente crítico ou alto aberto, e a postura está dentro do esperado.';

/** "24.321 alertas altos ou críticos para validar" (a frase da situação e o resumo do celular). */
export function validationPhrase(count: number): string {
  return `${plural(count, 'alerta alto ou crítico', 'alertas altos ou críticos')} para validar`;
}

const CASE_WORK = 'com alerta alto ou crítico para validar';

/** "12 casos com alerta alto ou crítico para validar". */
export const casePhrase = (count: number): string => `${plural(count, 'caso', 'casos')} ${CASE_WORK}`;

/** "840 casos de vulnerabilidade com alerta alto ou crítico para validar". */
export const vulnerabilityPhrase = (count: number): string =>
  `${plural(count, 'caso de vulnerabilidade', 'casos de vulnerabilidade')} ${CASE_WORK}`;

/** Com os casos, os alertas que nenhum deles cobre: à espera do agrupamento, ou dentro de um incidente. */
export const uncoveredPhrase = (count: number): string => `${validationPhrase(count)} fora dos casos`;

const countOf = (summary: TowerSummary, kind: TowerSummary['pendingDecisions'][number]['kind']): number =>
  summary.pendingDecisions.find((decision) => decision.kind === kind)?.count ?? 0;

/** As decisões deste resumo contam casos: o `untriaged_finding` é só o que ficou fora deles. */
export function countsByCase(summary: TowerSummary): boolean {
  return countOf(summary, 'untriaged_case') + countOf(summary, 'untriaged_vulnerability_case') > 0;
}

/**
 * O que ninguém validou ainda, pelas decisões pendentes, numa frase; null sem nada. Sai das decisões, e não da cor nem dos
 * motivos: um nó de antes diz "verde" e sem motivo com a fila cheia, mas já manda a contagem. Com os casos, conta os casos,
 * e os alertas só fora deles.
 */
function waitingSentence(summary: TowerSummary): string | null {
  const cases = countOf(summary, 'untriaged_case');
  const vulnerabilities = countOf(summary, 'untriaged_vulnerability_case');
  const findings = countOf(summary, 'untriaged_finding');
  if (cases + vulnerabilities === 0) return findings > 0 ? `${validationPhrase(findings)}.` : null;
  const subjects = [
    ...(cases > 0 ? [plural(cases, 'caso', 'casos')] : []),
    ...(vulnerabilities > 0
      ? [plural(vulnerabilities, 'caso de vulnerabilidade', 'casos de vulnerabilidade')]
      : []),
  ];
  const outside = findings > 0 ? `, e ${plural(findings, 'alerta', 'alertas')} fora dos casos` : '';
  return `${formatList(subjects)} ${CASE_WORK}${outside}.`;
}

/**
 * Nada do cliente esperando uma decisão. A fila de alertas sem dono é da equipe da Verax, e não deste cliente: não tira
 * o "Tudo calmo" dele.
 */
function nothingToDecide(summary: TowerSummary): boolean {
  return summary.pendingDecisions.every((decision) => decision.kind === 'unowned_alert');
}

/**
 * A frase da situação, no topo da tela Detecções: o que pede atenção, com os números. Alerta alto ou crítico sem
 * validação pede atenção sempre: um incidente só existe depois que uma pessoa promove um alerta, então "nenhum incidente
 * aberto" com a fila cheia não é calma. No verde, a prova de que a coleta anda (OP-02): "Tudo calmo" só quando todas as
 * fontes configuradas estão coletando e nada espera uma decisão do cliente; sem a prova (um nó de antes), só a frase.
 */
export function towerReason(summary: TowerSummary, now?: Date): string {
  const proof = collectionProof(summary);
  const waiting = waitingSentence(summary);
  if (summary.reasons.length === 0) {
    const situation = waiting ?? `${calmPrefix(summary, proof)}${NOTHING_OPEN}`;
    return proof === null ? situation : `${situation} ${proofSentence(proof, now)}`;
  }
  return [`${formatList(reasonParts(summary))}.`, waiting].filter((sentence) => sentence !== null).join(' ');
}

/** "Tudo calmo. " só com a prova de que tudo coleta e nada espera uma decisão do cliente. */
function calmPrefix(summary: TowerSummary, proof: ReturnType<typeof collectionProof>): string {
  return allCollecting(proof) && nothingToDecide(summary) ? 'Tudo calmo. ' : '';
}

/** Os motivos da situação, um trecho por motivo. */
function reasonParts(summary: TowerSummary): string[] {
  const proof = collectionProof(summary);
  return summary.reasons.map((reason) => {
    switch (reason) {
      case 'critical_incident':
        return plural(
          summary.openIncidents.critical,
          'incidente crítico aberto',
          'incidentes críticos abertos',
        );
      case 'high_incident':
        return plural(summary.openIncidents.high, 'incidente alto aberto', 'incidentes altos abertos');
      case 'low_posture':
        return `nota de postura ${summary.posture.score ?? '—'}, abaixo de ${summary.posture.warningBelow}`;
      case 'collection_stalled':
        return stalledPhrase(proof);
    }
  });
}
