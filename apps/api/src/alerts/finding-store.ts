import { higherSeverity, type ScopedExceptionSeverity, severityWithin } from '@verax/shared';
import { corroborate } from '../baseline/corroborate.js';
import { defaultIpNetwork, type IpNetworkLookup } from '../baseline/ip-network.js';
import { NO_BASELINE, TenantBaseline } from '../baseline/tenant-baseline.js';
import { boundedCaseGroup } from '../cases/case-key.js';
import { isVulnerabilityFinding } from '../cases/vulnerability-finding.js';
import type { PrismaService } from '../common/prisma/prisma.service.js';
import { scopeToTenant } from '../common/prisma/tenant-scope.js';
import {
  type CloudProvider,
  type FindingStatus,
  Prisma,
  type UnownedReason as DbUnownedReason,
} from '../generated/prisma/client.js';
import type { IocWatch } from '../detection-rules/ioc-findings.js';
import { AlertNotices } from '../notifications/finding-notices.js';
import { reputationSignals } from '../reputation/reputation-signals.js';
import { type ContainmentSource, containmentSignal } from './containment.js';
import type { ActiveException } from './exception-match.js';
import type { FindingDraft } from './finding-draft.js';
import { MAX_ALERT_EVENT_BYTES } from './alert-event.js';
import { evidenceBytes, type EvidenceOutcome, saveFindingEvidence } from './finding-evidence.js';
import {
  type ActiveScopedException,
  matchingScopedException,
  type ScopedExceptionSource,
} from './scoped-exception-match.js';
import {
  type AdjustedSeverity,
  adjustSeverity,
  CONSOLE_LOGIN_BURST_RULE,
  CONSOLE_LOGIN_FAILURE_RULE,
  isConsoleLoginSuccess,
  LOGIN_FAILURE_WINDOW_MS,
  loginAfterFailuresSignal,
  outcomeSignals,
  type SeveritySignal,
} from './severity-adjust.js';

/**
 * Gravação comum aos syncs de alertas (Wazuh e GCP): o achado (o alerta a validar), o uso da exceção, o aviso por e-mail,
 * a fila sem dono, o último evento de cada conta e a concessão que deixa um worker por vez. Cada sync só decide de onde vêm os eventos e
 * como cada um vira achado.
 */

/**
 * `created`: alerta novo, na fila de validação. Incidente só nasce quando uma pessoa confirma (decisão de 17/11/2026):
 * o sync nunca abre nem alimenta incidente.
 */
export type PersistOutcome = 'duplicate' | 'excepted' | 'created';

/** Cliente do banco já no escopo de um cliente, dentro da transação que grava o achado. */
type ScopedDb = Prisma.TransactionClient;

/**
 * Lock transacional dos achados de um cliente: a gravação dos coletores (`persist`) e o expurgo diário
 * (`retention/retention-job.ts`) nunca mexem nos achados e incidentes do mesmo cliente ao mesmo tempo. Só vale dentro
 * de uma transação.
 */
export async function lockTenantFindings(tx: Prisma.TransactionClient, tenantId: string): Promise<void> {
  await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`verax:findings:${tenantId}`}))`;
}

/**
 * Triado é todo status fora do inicial (`new`): investigando, legítimo e resolvido. É a mesma régua da triagem pela
 * API (`findings.service.ts`), que marca `triagedAt` na primeira saída de "novo"; o achado que já nasce legítimo pela
 * exceção também conta como triado, e a atividade nova dele vira outro achado esperado (a exceção conta o uso).
 */
const isTriaged = (status: FindingStatus): boolean => status !== 'new';

/** A ordem das severidades, para saber se a de um achado atualizado na origem subiu. */
const SEVERITY_RANK: Readonly<Record<FindingDraft['severity'], number>> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

/**
 * A exceção que marca o alerta novo como esperado: a de usuário, IP ou recurso (`exceptionId`) ou, sem ela, a ampla
 * (`scopedExceptionId`, casos, PR-9). Nunca as duas.
 *
 * `adjusted`: a severidade ajustada pelo desfecho (`severity-adjust.ts`). Com motivos, a linha leva a da regra
 * (`baseSeverity`) e os motivos; sem ela, a severidade é a do draft, como sempre.
 */
export function findingRow(
  draft: FindingDraft,
  exception: ActiveException | null,
  scoped: Pick<ActiveScopedException, 'id'> | null = null,
  adjusted: AdjustedSeverity | null = null,
) {
  const wide = exception === null ? scoped : null;
  const reasons = adjusted !== null && adjusted.reasons.length > 0 ? adjusted : null;
  return {
    tenantId: draft.tenantId,
    accountId: draft.accountId,
    source: draft.source,
    sourceEventId: draft.sourceEventId,
    rawEventId: draft.rawEventId ?? null,
    logSource: draft.logSource,
    occurredAt: new Date(draft.occurredAt),
    lastSeenAt: draft.recurrence
      ? new Date(draft.recurrence.lastSeenAt)
      : draft.revision
        ? new Date(draft.revision.lastSeenAt)
        : null,
    chainKey: draft.recurrence?.chainKey ?? null,
    severity: adjusted?.severity ?? draft.severity,
    // Só com motivo: sem ajuste nenhum, as colunas ficam nulas (e a severidade da regra é a do alerta).
    ...(reasons !== null && {
      baseSeverity: reasons.baseSeverity,
      severityReasons: reasons.reasons as unknown as Prisma.InputJsonArray,
    }),
    // A exceção marca o achado como esperado já na chegada: ele não entra na fila de triagem.
    status: exception || wide ? ('legitimate' as const) : ('new' as const),
    ruleId: draft.ruleId,
    ruleLevel: draft.ruleLevel,
    title: draft.title.slice(0, 500),
    eventName: draft.eventName?.slice(0, 256) ?? null,
    region: draft.region?.slice(0, 64) ?? null,
    resource: draft.resource?.slice(0, 2048) ?? null,
    actorUser: draft.actorUser?.slice(0, 512) ?? null,
    actorType: draft.actorType?.slice(0, 64) ?? null,
    accessKeyId: draft.accessKeyId?.slice(0, 128) ?? null,
    sourceIp: draft.sourceIp,
    mitreTactics: draft.mitreTactics,
    mitreTechniques: draft.mitreTechniques,
    exceptionId: exception?.id ?? null,
    // Só com a exceção ampla: a imagem anterior do nó, que não conhece a coluna, grava a mesma linha sem ela.
    ...(wide !== null && { scopedExceptionId: wide.id }),
    caseGroup: draft.group === undefined ? null : boundedCaseGroup(draft.group),
    // Só com a alteração: a imagem anterior do nó, que não conhece as colunas, grava a mesma linha sem elas.
    ...(draft.change && {
      change: draft.change.data as Prisma.InputJsonObject,
      changeSubject: draft.change.subject,
    }),
    // Só com o evento do alerta (lido do indexer). Acima do teto do CHECK, que derrubaria a transação e com ela o alerta,
    // o achado entra sem ele: o `alertEventExcerpt` nunca passa do teto, e isto é só a última barreira.
    ...(draft.alertEvent !== undefined &&
      evidenceBytes(draft.alertEvent) <= MAX_ALERT_EVENT_BYTES && {
        alertEvent: draft.alertEvent as Prisma.InputJsonObject,
      }),
  };
}

export interface UnownedRecord {
  source: string;
  sourceEventId: string;
  reason: DbUnownedReason;
  accounts: string[];
  occurredAt: Date | null;
  ruleId: string | null;
  ruleLevel: number | null;
  title: string | null;
}

/**
 * Último evento visto de cada conta numa execução, para a cobertura (conta silenciosa) da Torre.
 *
 * O evento recebido também conecta a conta: na AWS (lida pelo Wazuh) e na GCP (Pub/Sub), as fontes entregam por
 * evento, e só o evento prova que os logs chegam. A conta que recebeu evento passa de `waiting` para `connected`.
 * Nunca sai de `error` por aqui: quem tira a conta do erro é o sync da fonte, numa leitura que deu certo.
 */
export class LastEvents {
  private readonly events = new Map<string, { tenantId: string; accountId: string; at: Date }>();

  see(tenantId: string, accountId: string, at: Date): void {
    const key = `${tenantId}:${accountId}`;
    const known = this.events.get(key);
    if (!known || at > known.at) this.events.set(key, { tenantId, accountId, at });
  }

  async save(prisma: PrismaService, provider: CloudProvider): Promise<void> {
    for (const { tenantId, accountId, at } of this.events.values()) {
      const accounts = prisma.forTenant(tenantId).cloudAccount;
      await accounts.updateMany({
        where: { provider, accountId, OR: [{ lastEventAt: null }, { lastEventAt: { lt: at } }] },
        data: { lastEventAt: at },
      });
      // Conta desativada no meio da execução fica como a desativação deixou.
      await accounts.updateMany({
        where: { provider, accountId, status: 'active', connection: 'waiting' },
        data: { connection: 'connected', connectionError: null },
      });
    }
  }
}

export interface FindingStoreOptions {
  /** A evidência foi recusada (schema ou tamanho): o achado foi gravado sem ela. Recebe só o id da regra. */
  onEvidenceRefused?: (ruleId: string) => void;
  /**
   * As exceções amplas (casos, PR-9), só com `CASES_MODE=on`. Sem elas, o de sempre. Valem só para o alerta novo (e a
   * recorrência nova do GuardDuty): o alerta que já existe nunca é marcado por elas.
   */
  scopedExceptions?: ScopedExceptionSource;
  /**
   * As listas de IOCs das regras por cliente (`detection-rules/ioc-findings.ts`): depois de gravar o alerta, o endereço de
   * origem dele é procurado nelas, e o que casa vira o achado 990602. Sem elas, o de sempre.
   */
  iocs?: IocWatch;
  /**
   * O sinal de contenção ("o IP já está bloqueado no WAF do cliente", `containment.ts`), da frente "Bloqueios do WAF + XDR".
   * Sem ele, a severidade ajustada usa só o que o alerta traz e o banco sabe.
   */
  containment?: ContainmentSource;
  /**
   * O histórico do cliente (`baseline/`): "novo para este cliente" e o volume acima do normal, na severidade ajustada. Sem
   * informar, o padrão (no banco do nó); null desliga.
   */
  baseline?: TenantBaseline | null;
  /** A rede (ASN) do IP para o histórico padrão (a reputação de IP); sem ela, `defaultIpNetwork`. */
  ipNetwork?: IpNetworkLookup;
}

/** As opções do `FindingStore` que um coletor repassa: as exceções amplas e as listas de IOCs, quando existem. */
export function storeOptions(options: {
  scopedExceptions?: ScopedExceptionSource | undefined;
  iocs?: IocWatch | undefined;
  containment?: ContainmentSource | undefined;
}): FindingStoreOptions {
  return {
    ...(options.scopedExceptions !== undefined && { scopedExceptions: options.scopedExceptions }),
    ...(options.iocs !== undefined && { iocs: options.iocs }),
    ...(options.containment !== undefined && { containment: options.containment }),
  };
}

export class FindingStore {
  private readonly baseline: TenantBaseline | null;

  constructor(
    private readonly prisma: PrismaService,
    private readonly notices: AlertNotices = new AlertNotices(),
    private readonly options: FindingStoreOptions = {},
  ) {
    this.baseline =
      options.baseline === undefined
        ? new TenantBaseline(prisma, { ipNetwork: options.ipNetwork ?? defaultIpNetwork })
        : options.baseline;
  }

  /**
   * Achado, uso da exceção e aviso por e-mail na mesma transação: se algo falhar no meio, nada fica gravado, e a
   * releitura grava tudo de novo. Sem isso, o achado ficaria e voltaria como duplicado, sem nunca avisar.
   *
   * Os coletores rodam ao mesmo tempo (agendador do worker): os achados de um mesmo cliente entram um por vez, sob um
   * lock transacional por cliente, o mesmo que o expurgo e as mudanças de incidente pela API tomam (promover, anexar e
   * remover alertas). Clientes diferentes não esperam um pelo outro.
   *
   * O achado que traz a própria evidência (`draft.evidence`, só os ataques web pelos logs do ALB) a grava na mesma
   * transação. Sem ela, nenhuma consulta a mais.
   *
   * `authorize` (só deles) confere, na mesma transação e antes de qualquer gravação, se a fonte ainda pode ser lida, e lança
   * se não pode: nada é gravado. Sem ele, as consultas são as de sempre.
   *
   * Depois, com as listas de IOCs (`iocs`), o endereço de origem do alerta é procurado nelas, gravado ou não (a releitura do
   * alerta refaz o que uma falha deixou para trás): o que casa vira o achado 990602, na chave dele, com a mesma gravação.
   */
  async persist(
    draft: FindingDraft,
    exception: ActiveException | null,
    now: Date,
    authorize?: (tx: Prisma.TransactionClient) => Promise<void>,
  ): Promise<PersistOutcome> {
    const outcome = await this.persistOne(draft, exception, now, authorize);
    const iocs = this.options.iocs;
    if (iocs !== undefined && draft.sourceIp !== null) {
      const companions = await iocs.companions(draft, now);
      for (const companion of companions) {
        // Observando, só a contagem da regra.
        if (companion.alerting) await this.persistOne(companion.draft, companion.exception, now);
      }
      await iocs.count(draft.tenantId, companions);
    }
    return outcome;
  }

  private async persistOne(
    draft: FindingDraft,
    exception: ActiveException | null,
    now: Date,
    authorize?: (tx: Prisma.TransactionClient) => Promise<void>,
  ): Promise<PersistOutcome> {
    // Os sinais do desfecho que não pedem o banco do alerta: o que o próprio evento traz e, fora da transação (uma consulta
    // que pode demorar ou falhar), a contenção do IP.
    // E o histórico do cliente (novo para ele, volume acima do normal), também fora; ele aprende depois do alerta gravado.
    const baseline = (await this.baseline?.assess(draft, now)) ?? NO_BASELINE;
    // Sozinho, o histórico só informa; com outro sinal de ataque, confirma (`baseline/corroborate.ts`).
    const signals = corroborate([...(await this.outsideSignals(draft, now)), ...baseline.signals]);
    // A exceção ampla compara com a mais grave das duas severidades: o desfecho que rebaixa não faz caber nela um alerta
    // que, pela regra, ficaria de fora.
    const early = adjustSeverity(draft.severity, signals, { logSource: draft.logSource });
    // Fora da transação: a leitura das exceções amplas que falha não aborta a gravação do alerta, que entra na fila.
    const scoped =
      exception === null
        ? await this.scopedFor({ ...draft, severity: higherSeverity(draft.severity, early.severity) }, now)
        : null;
    const outcome = await this.prisma.$transaction(async (tx) => {
      await authorize?.(tx);
      await lockTenantFindings(tx, draft.tenantId);
      const db = scopeToTenant(tx, draft.tenantId);
      const adjusted = await this.adjust(db, draft, signals);
      // Daqui em diante, a severidade do alerta é a ajustada: o aviso e a reincidência a usam.
      const effective: FindingDraft = { ...draft, severity: adjusted.severity };
      const { count } = await db.finding.createMany({
        data: [findingRow(draft, exception, scoped, adjusted)],
        skipDuplicates: true,
      });
      if (count === 1) return this.settle(tx, db, effective, draft.sourceEventId, exception, now, scoped);
      // A chave já existe. Só o GuardDuty traz a versão do achado, que diz se é a mesma ou uma nova.
      if (draft.recurrence) {
        return this.recur(tx, db, effective, draft.recurrence, exception, now, scoped, adjusted, signals);
      }
      // Os achados de estado da API da AWS trazem a versão também, e ela só atualiza o que já existe.
      if (draft.revision) return this.revise(tx, db, draft, draft.revision, signals);
      return 'duplicate' as const;
    });
    await baseline.learn();
    return outcome;
  }

  /**
   * Os sinais que vêm do próprio alerta, da reputação do IP (listas embutidas, em memória: `reputation/`), da lista
   * gerenciada da inteligência compartilhada (pelas listas de IOCs, `iocs.sharedSignal`) e, se a fonte existe, da
   * contenção do IP. Nunca lança.
   */
  private async outsideSignals(draft: FindingDraft, now: Date): Promise<SeveritySignal[]> {
    const signals = [...outcomeSignals(draft), ...reputationSignals(draft, now)];
    const seenElsewhere = (await this.options.iocs?.sharedSignal(draft, now)) ?? null;
    if (seenElsewhere !== null) signals.push(seenElsewhere);
    const contained = await containmentSignal(this.options.containment, draft.tenantId, draft.sourceIp, now);
    return contained === null ? signals : [...signals, contained];
  }

  /**
   * A severidade ajustada, com os sinais de fora e o que só o banco do cliente sabe: o login no console que deu certo
   * depois de falhas do mesmo IP (as falhas que viraram alerta, na hora anterior ao login). A consulta só roda no alerta de
   * login com sucesso (raro) e lê pelo índice do cliente e do horário.
   */
  private async adjust(
    db: ScopedDb,
    draft: FindingDraft,
    signals: SeveritySignal[],
  ): Promise<AdjustedSeverity> {
    const all = [...signals];
    if (isConsoleLoginSuccess(draft) && draft.sourceIp !== null) {
      const at = new Date(draft.occurredAt);
      const window = { gte: new Date(at.getTime() - LOGIN_FAILURE_WINDOW_MS), lte: at };
      const [failures, bursts] = await Promise.all([
        db.finding.count({
          where: { sourceIp: draft.sourceIp, ruleId: CONSOLE_LOGIN_FAILURE_RULE, occurredAt: window },
        }),
        db.finding.count({
          where: { sourceIp: draft.sourceIp, ruleId: CONSOLE_LOGIN_BURST_RULE, occurredAt: window },
        }),
      ]);
      const signal = loginAfterFailuresSignal(failures, bursts);
      if (signal !== null) all.unshift(signal);
    }
    return adjustSeverity(draft.severity, corroborate(all), { logSource: draft.logSource });
  }

  /**
   * A exceção ampla do alerta, se houver uma que casa e ainda vale agora (conferida no banco: a revogação vale na hora).
   * Nunca lança.
   */
  private async scopedFor(draft: FindingDraft, now: Date): Promise<ActiveScopedException | null> {
    const source = this.options.scopedExceptions;
    if (source === undefined) return null;
    // O relógio de agora, e não o do começo da execução: uma que atravessa o vencimento não segue marcando alertas.
    const at = new Date(Math.max(now.getTime(), Date.now()));
    const matched = matchingScopedException(draft, await source.forTenant(draft.tenantId, at), at);
    if (matched === null) return null;
    return (await source.stillActive(draft.tenantId, matched.id, at)) ? matched : null;
  }

  /** A evidência do achado, se o draft a traz. O `findingId` é de um achado lido no escopo do cliente. */
  private async saveEvidence(
    tx: Prisma.TransactionClient,
    draft: FindingDraft,
    findingId: string,
  ): Promise<EvidenceOutcome | null> {
    if (draft.evidence === undefined) return null;
    const outcome = await saveFindingEvidence(tx, { tenantId: draft.tenantId, findingId }, draft.evidence);
    if (outcome === 'refused') this.options.onEvidenceRefused?.(draft.ruleId);
    return outcome;
  }

  /**
   * A chave já existe e o achado é de estado (Security Hub, Inspector, Access Analyzer): a origem o atualiza a cada
   * reavaliação, e a versão nova nunca vira outro achado. Versão igual ou mais antiga que a conhecida: nada muda. Mais
   * nova: o `lastSeenAt` avança e, se mudaram na origem, a severidade (com o nível), a regra e o título acompanham (o
   * acesso externo que virou público, a vulnerabilidade que o fornecedor reclassificou). O status, os
   * comentários e o incidente não mudam: quem fecha o achado é sempre uma pessoa. Se a severidade subiu para alta ou
   * crítica, o aviso por e-mail sai agora, uma vez só por achado (a chave do aviso é a do achado); o achado marcado
   * como legítimo (por uma pessoa ou por exceção) não avisa. A chave de um achado de outro cliente não é vista pelo
   * escopo, e nada é tocado.
   *
   * Com evidência (o resumo do dia dos ataques web), ela e o `eventName`, que traz as contagens, acompanham a versão; na
   * mesma versão, só se a evidência cresceu (o arquivo de outro nó do balanceador que chegou depois).
   */
  private async revise(
    tx: Prisma.TransactionClient,
    db: ScopedDb,
    revised: FindingDraft,
    revision: NonNullable<FindingDraft['revision']>,
    signals: readonly SeveritySignal[],
  ): Promise<PersistOutcome> {
    const current = await db.finding.findUnique({
      where: { source_sourceEventId: { source: revised.source, sourceEventId: revised.sourceEventId } },
      select: {
        id: true,
        lastSeenAt: true,
        severity: true,
        ruleId: true,
        title: true,
        status: true,
        incidentId: true,
        caseId: true,
        scopedExceptionId: true,
      },
    });
    if (!current) return 'duplicate' as const;
    // A severidade nova da origem, ajustada pelo desfecho; no alerta que já está num incidente, nunca para baixo.
    const adjusted = adjustSeverity(revised.severity, signals, {
      logSource: revised.logSource,
      inIncident: current.incidentId !== null,
    });
    const draft: FindingDraft = { ...revised, severity: adjusted.severity };
    const seenAt = new Date(revision.lastSeenAt);
    const eventName = draft.evidence && { eventName: draft.eventName?.slice(0, 256) ?? null };
    if (current.lastSeenAt !== null && seenAt <= current.lastSeenAt) {
      if (eventName === undefined || seenAt < current.lastSeenAt) return 'duplicate' as const;
      if ((await this.saveEvidence(tx, draft, current.id)) === 'stored') {
        await db.finding.update({ where: { id: current.id }, data: eventName, select: { id: true } });
      }
      return 'duplicate' as const;
    }
    const title = draft.title.slice(0, 500);
    const severityChanged = current.severity !== draft.severity;
    // Marcado por exceção ampla e a severidade passou da máxima dela (ou virou crítica): volta para a fila de validação.
    // A exceção só é lida no alerta marcado por ela: o caminho de sempre faz as mesmas consultas de antes.
    const reopened =
      severityChanged &&
      current.status === 'legitimate' &&
      current.scopedExceptionId !== null &&
      !(await this.stillWithin(db, current.scopedExceptionId, draft.severity));
    const status = reopened ? ('new' as const) : current.status;
    await db.finding.update({
      where: { id: current.id },
      data: {
        lastSeenAt: seenAt,
        ...(severityChanged && {
          severity: draft.severity,
          ruleLevel: draft.ruleLevel,
          baseSeverity: adjusted.reasons.length > 0 ? adjusted.baseSeverity : null,
          severityReasons:
            adjusted.reasons.length > 0
              ? (adjusted.reasons as unknown as Prisma.InputJsonArray)
              : Prisma.DbNull,
        }),
        ...(current.ruleId !== draft.ruleId && { ruleId: draft.ruleId }),
        ...(current.title !== title && { title }),
        ...(reopened && { status, scopedExceptionId: null }),
        ...eventName,
      },
      select: { id: true },
    });
    await this.saveEvidence(tx, draft, current.id);
    const rose = SEVERITY_RANK[draft.severity] > SEVERITY_RANK[current.severity];
    // A vulnerabilidade reclassificada pelo fornecedor não avisa: é risco mapeado, não ataque (`vulnerability-finding.ts`).
    if (rose && status !== 'legitimate' && !isVulnerabilityFinding(draft)) {
      const pending = status === 'new' || status === 'investigating';
      await this.notices.enqueue(db, {
        tenantId: draft.tenantId,
        id: current.id,
        severity: draft.severity,
        // Com os avisos por caso, quem avisa da subida é o caso do alerta; este não tem um que o faça.
        outsideCases: current.caseId === null || current.incidentId !== null || !pending,
      });
    }
    return 'duplicate' as const;
  }

  /** A severidade nova ainda cabe na exceção ampla que marcou o alerta? Apagada (só à mão), não cabe. */
  private async stillWithin(db: ScopedDb, id: string, severity: FindingDraft['severity']): Promise<boolean> {
    const exception = await db.scopedException.findUnique({ where: { id }, select: { maxSeverity: true } });
    return exception !== null && severityWithin(severity, exception.maxSeverity as ScopedExceptionSeverity);
  }

  /**
   * Depois de gravar o achado: o uso da exceção, ou o aviso por e-mail do alerta alto ou crítico, e a evidência, se o draft
   * a traz, na mesma transação.
   */
  private async settle(
    tx: Prisma.TransactionClient,
    db: ScopedDb,
    draft: FindingDraft,
    sourceEventId: string,
    exception: ActiveException | null,
    now: Date,
    scoped: ActiveScopedException | null = null,
  ): Promise<PersistOutcome> {
    if (exception === null && scoped !== null) {
      // A contagem da exceção ampla; revogada no meio, a linha continua, e a conta também.
      await db.scopedException.updateMany({
        where: { id: scoped.id },
        data: { matchedCount: { increment: 1 }, lastMatchedAt: now },
      });
      if (draft.evidence !== undefined) {
        await this.saveEvidence(tx, draft, await this.findingId(db, draft.source, sourceEventId));
      }
      return 'excepted' as const;
    }
    if (exception) {
      await db.alertException.update({
        where: { id: exception.id },
        data: { matchedCount: { increment: 1 }, lastMatchedAt: now },
      });
      // Esperado por exceção: já nasce legítimo, fora da fila de validação, e não avisa.
      if (draft.evidence !== undefined) {
        await this.saveEvidence(tx, draft, await this.findingId(db, draft.source, sourceEventId));
      }
      return 'excepted' as const;
    }
    const id = await this.findingId(db, draft.source, sourceEventId);
    // A vulnerabilidade não avisa alerta por alerta: é risco mapeado, não ataque (`vulnerability-finding.ts`). Com os
    // casos ligados, a fila de vulnerabilidades tem o resumo dela.
    if (!isVulnerabilityFinding(draft)) {
      await this.notices.enqueue(db, { tenantId: draft.tenantId, id, severity: draft.severity });
    }
    await this.saveEvidence(tx, draft, id);
    return 'created' as const;
  }

  private async findingId(db: ScopedDb, source: string, sourceEventId: string): Promise<string> {
    const { id } = await db.finding.findUniqueOrThrow({
      where: { source_sourceEventId: { source, sourceEventId } },
      select: { id: true },
    });
    return id;
  }

  /**
   * A chave já existe e o alerta traz a versão do achado: o GuardDuty soma a atividade nova ao mesmo achado (mesmo
   * `id`, `service.count` maior) e grava outra versão (`updatedAt` mais novo). Decisão de 2026-11-04:
   * - achado sem versão conhecida (gravado antes da coluna, ou com o `updatedAt` fora do formato na primeira versão):
   *   esta versão vira a base de comparação, seja qual for o status, e nada mais muda. Sem isso, reler a mesma versão
   *   de um achado triado viraria recorrência;
   * - versão igual ou mais antiga que a última conhecida: duplicada, nada muda;
   * - achado ainda não triado: ele absorve a versão nova, e só a versão conhecida avança. Assim a mesma versão,
   *   relida na sobreposição depois da triagem, não vira achado;
   * - achado já triado (investigando, legítimo ou resolvido) e versão estritamente mais nova: a versão vira um
   *   achado novo, com a chave do achado inteiro mais o horário (reler essa versão cai como duplicada), ligado ao
   *   original por `recurrenceOfId`. O original não muda: nem o status, nem os campos, nem o evento bruto.
   * Quem decide é o achado mais recente da cadeia (`chainKey`: o original, as recorrências e, na sondagem de porta,
   * o achado de cada IP): a versão que chega com uma recorrência ainda aberta entra nela, e não abre outra.
   * Na sondagem de porta, o wodle entrega a versão em vários alertas (um por IP), todos na mesma cadeia: a
   * recorrência é uma só por versão (os outros alertas caem como duplicados), e o alerta com exceção não a cria,
   * porque a exceção é do IP dele, e a recorrência fala pela versão inteira. Se todos os IPs têm exceção, a versão
   * não vira nada; o IP que aparece pela primeira vez é outro achado por IP, como sempre.
   * A chave é única no banco inteiro; se for de um achado de outro cliente (conta recadastrada), o escopo não o vê, e
   * nada é tocado.
   *
   * Com evidência (os ataques web), a do achado ainda não triado acompanha a atividade, também dentro da mesma versão (a
   * hora cheia). A do triado não muda: é o que a pessoa viu ao decidir, e a atividade nova ganha achado e evidência
   * próprios.
   */
  private async recur(
    tx: Prisma.TransactionClient,
    db: ScopedDb,
    draft: FindingDraft,
    recurrence: NonNullable<FindingDraft['recurrence']>,
    exception: ActiveException | null,
    now: Date,
    scoped: ActiveScopedException | null,
    adjusted: AdjustedSeverity,
    signals: readonly SeveritySignal[],
  ): Promise<PersistOutcome> {
    const original = await db.finding.findUnique({
      where: { source_sourceEventId: { source: draft.source, sourceEventId: draft.sourceEventId } },
      select: { id: true },
    });
    if (!original) return 'duplicate' as const;
    // O original entra pelo id também: gravado sem a chave da cadeia (antes da coluna), ele ainda decide.
    const latest = await db.finding.findFirstOrThrow({
      where: { OR: [{ id: original.id }, { chainKey: recurrence.chainKey }] },
      orderBy: [{ lastSeenAt: { sort: 'desc', nulls: 'last' } }, { createdAt: 'desc' }, { id: 'desc' }],
      select: {
        id: true,
        status: true,
        lastSeenAt: true,
        severity: true,
        baseSeverity: true,
        severityReasons: true,
        incidentId: true,
        caseId: true,
      },
    });
    const seenAt = new Date(recurrence.lastSeenAt);
    if (latest.lastSeenAt === null) {
      await db.finding.update({
        where: { id: latest.id },
        data: { lastSeenAt: seenAt, chainKey: recurrence.chainKey },
        select: { id: true },
      });
      if (!isTriaged(latest.status)) {
        await this.saveEvidence(tx, draft, latest.id);
        await this.reassess(db, draft, latest, signals);
      }
      return 'duplicate' as const;
    }
    if (seenAt <= latest.lastSeenAt) {
      const sameVersion = seenAt.getTime() === latest.lastSeenAt.getTime();
      if (sameVersion && !isTriaged(latest.status)) {
        await this.saveEvidence(tx, draft, latest.id);
        await this.reassess(db, draft, latest, signals);
      }
      return 'duplicate' as const;
    }
    if (!isTriaged(latest.status)) {
      await db.finding.update({
        where: { id: latest.id },
        data: { lastSeenAt: seenAt },
        select: { id: true },
      });
      await this.saveEvidence(tx, draft, latest.id);
      await this.reassess(db, draft, latest, signals);
      return 'duplicate' as const;
    }
    // Alerta de um item só da versão (a chave base leva o IP; a da cadeia, não) com exceção: não fala pela versão.
    if (exception && draft.sourceEventId !== recurrence.chainKey) return 'duplicate' as const;
    const { count } = await db.finding.createMany({
      data: [
        {
          ...findingRow(draft, exception, scoped, adjusted),
          sourceEventId: recurrence.sourceEventId,
          recurrenceOfId: original.id,
        },
      ],
      skipDuplicates: true,
    });
    if (count === 0) return 'duplicate' as const;
    return this.settle(tx, db, draft, recurrence.sourceEventId, exception, now, scoped);
  }

  /**
   * O alerta ainda não triado que absorveu a versão nova (GuardDuty, ALB, as correlações por hora) refaz o ajuste com os
   * sinais dela (a evidência nova pode ter um 2xx que antes não havia, ou um bloqueio que antes não havia), sobre a
   * severidade da regra que o alerta já tinha. No alerta que já está num incidente, a severidade nunca cai. Se subiu, o aviso sai
   * agora, como na versão nova de um achado de estado (`revise`). Sem mudança, nenhuma escrita.
   */
  private async reassess(
    db: ScopedDb,
    draft: FindingDraft,
    latest: {
      id: string;
      status: FindingStatus;
      severity: FindingDraft['severity'];
      baseSeverity: FindingDraft['severity'] | null;
      severityReasons: Prisma.JsonValue;
      incidentId: string | null;
      caseId: string | null;
    },
    signals: readonly SeveritySignal[],
  ): Promise<void> {
    const inIncident = latest.incidentId !== null;
    // A severidade da regra que o alerta já tinha (sem ajuste gravado, a dele): a versão nova muda os sinais, não a regra.
    const base = latest.baseSeverity ?? latest.severity;
    const next = adjustSeverity(base, signals, { logSource: draft.logSource, inIncident });
    const severity =
      inIncident && SEVERITY_RANK[next.severity] < SEVERITY_RANK[latest.severity]
        ? latest.severity
        : next.severity;
    const reasons = next.reasons.length > 0;
    const baseSeverity = reasons ? next.baseSeverity : null;
    const stored = reasons ? next.reasons : null;
    // Sem mudança (a mesma versão relida, ou os mesmos sinais), nenhuma escrita: a releitura não toca o alerta.
    if (
      severity === latest.severity &&
      baseSeverity === latest.baseSeverity &&
      reasonsKey(stored) === reasonsKey(latest.severityReasons)
    ) {
      return;
    }
    await db.finding.update({
      where: { id: latest.id },
      data: {
        severity,
        baseSeverity,
        severityReasons: stored === null ? Prisma.DbNull : (stored as unknown as Prisma.InputJsonArray),
      },
      select: { id: true },
    });
    const rose = SEVERITY_RANK[severity] > SEVERITY_RANK[latest.severity];
    if (rose && !isVulnerabilityFinding(draft)) {
      const pending = latest.status === 'new' || latest.status === 'investigating';
      await this.notices.enqueue(db, {
        tenantId: draft.tenantId,
        id: latest.id,
        severity,
        outsideCases: latest.caseId === null || inIncident || !pending,
      });
    }
  }

  /** Na dúvida, o evento não é de ninguém (T5.2): a fila guarda o motivo e o mínimo para a triagem. */
  async recordUnowned(record: UnownedRecord): Promise<void> {
    await this.prisma.unownedAlert.createMany({
      data: [{ ...record, title: record.title?.slice(0, 500) ?? null }],
      skipDuplicates: true,
    });
  }

  /** Exceções em vigor, por cliente, na ordem de criação. */
  async activeExceptions(now: Date): Promise<Map<string, ActiveException[]>> {
    const rows = await this.prisma.alertException.findMany({
      where: { OR: [{ expiresAt: null }, { expiresAt: { gt: now } }] },
      select: { id: true, tenantId: true, ruleId: true, field: true, value: true, expiresAt: true },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    });
    const byTenant = new Map<string, ActiveException[]>();
    for (const { tenantId, ...exception } of rows) {
      byTenant.set(tenantId, [...(byTenant.get(tenantId) ?? []), exception]);
    }
    return byTenant;
  }
}

/** Os motivos como texto comparável (o banco devolve o JSON com as chaves em outra ordem). */
function reasonsKey(value: unknown): string {
  if (!Array.isArray(value)) return '';
  return value
    .map((item) => {
      const reason = item as Partial<Record<'code' | 'direction' | 'text', unknown>>;
      return `${String(reason.code)}|${String(reason.direction)}|${String(reason.text)}`;
    })
    .join(';');
}

/** Concessão no banco: um worker por vez em cada sync. Vence sozinha se o worker morrer no meio. */
export class SyncLease {
  constructor(
    private readonly prisma: PrismaService,
    private readonly name: string,
    private readonly owner: string,
    private readonly leaseMs: number,
  ) {}

  async acquire(now: Date): Promise<boolean> {
    await this.prisma.syncState.createMany({ data: [{ name: this.name }], skipDuplicates: true });
    const { count } = await this.prisma.syncState.updateMany({
      where: {
        name: this.name,
        OR: [{ leaseUntil: null }, { leaseUntil: { lt: now } }, { leaseOwner: this.owner }],
      },
      data: { leaseOwner: this.owner, leaseUntil: new Date(now.getTime() + this.leaseMs) },
    });
    return count === 1;
  }

  /** Renova a concessão. False se ela não é mais deste worker (venceu e outra réplica a tomou). */
  async renew(): Promise<boolean> {
    return this.holdIn(this.prisma);
  }

  /**
   * Confere e renova a concessão no cliente dado. Numa transação, a linha fica presa até o fim dela: outra réplica não
   * toma a concessão entre a conferência e a gravação que vem depois (o inventário da AWS, PR-14'). False se ela não é
   * mais deste worker.
   */
  async holdIn(db: Pick<Prisma.TransactionClient, 'syncState'>): Promise<boolean> {
    const { count } = await db.syncState.updateMany({
      where: { name: this.name, leaseOwner: this.owner },
      data: { leaseUntil: new Date(Date.now() + this.leaseMs) },
    });
    return count === 1;
  }

  async release(): Promise<void> {
    await this.prisma.syncState.updateMany({
      where: { name: this.name, leaseOwner: this.owner },
      data: { leaseOwner: null, leaseUntil: null },
    });
  }
}
