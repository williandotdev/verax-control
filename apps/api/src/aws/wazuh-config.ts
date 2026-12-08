import { randomUUID } from 'node:crypto';
import { open, rename, rm, stat, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { AwsCollectionErrorCode } from '@verax/shared';
import { z } from 'zod';
import { CloudWatchOwnershipStore } from '../alerts/cloudwatch-ownership.js';
import { AuditService } from '../common/audit/audit.service.js';
import type { PrismaService } from '../common/prisma/prisma.service.js';
import { scopeToTenant } from '../common/prisma/tenant-scope.js';
import type { Prisma } from '../generated/prisma/client.js';
import {
  parseWazuhProgress,
  WAZUH_PROGRESS_MAX_BYTES,
  WAZUH_PROGRESS_STALE_AFTER_MS,
  type WazuhProgress,
} from './wazuh-progress.js';
import {
  type WazuhNodeState,
  WazuhSourceHealth,
  type WazuhSourceHealthLogger,
  type WazuhSourceHealthReport,
  type WazuhStallProbe,
} from './wazuh-source-health.js';
import {
  findWazuhSourceRows,
  plannedLogGroupOwners,
  planWazuhSources,
  serializeWazuhSources,
  wazuhSourcesGeneration,
} from './wazuh-sources.js';

/** A cada 30 s: uma conta nova ou um bucket novo chega ao manager em menos de um minuto. */
export const WAZUH_CONFIG_INTERVAL_MS = 30_000;
/**
 * Token do Google do host sem renovação há mais que isso: `aws_token_stale`. O timer do host o renova a cada 10 min e
 * ele vale 1 hora: passados 40 min, faltam menos de 20 para a coleta parar.
 */
export const AWS_TOKEN_STALE_AFTER_MS = 40 * 60 * 1000;

/**
 * Os arquivos da pasta de sinais (`/run/verax/wazuh-signal` no host, montada no worker em `WAZUH_SIGNAL_DIR`). O worker
 * só escreve a geração; os outros três são do host (`infra/node/bin/wazuh-apply.sh`, `aws-token.sh` e
 * `wazuh-progress.sh`), e o bit t da pasta impede que o worker os troque.
 */
export const WAZUH_SIGNAL_FILES = {
  generation: 'generation',
  applied: 'applied',
  awsToken: 'aws-token',
  /** Até onde o módulo do Wazuh já leu cada fonte (`wazuh-progress.ts`). */
  progress: 'progress',
} as const;
/** Um sinal do host tem menos de 200 bytes; maior que isso nem é lido. O `progress` tem o teto dele. */
const SIGNAL_MAX_BYTES = 4096;

const generationPattern = /^[0-9a-f]{64}$/;
/**
 * O número de sequência do sinal `applied`: quantas vezes o host trocou a configuração do manager
 * (`infra/node/bin/wazuh-apply.sh` o guarda em disco e só o aumenta). Opcional só para o sinal de um host de versão
 * anterior, durante a atualização do nó: os avisos da coleta seguem valendo com ele, e a prova do dono dos alertas do
 * CloudWatch Logs não (`alerts/cloudwatch-ownership.ts`).
 */
const appliedSeqSchema = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER).optional();
/**
 * O resultado da última tentativa do host: a geração da lista que ele aplicou (ou tentou aplicar), ou null só com erro,
 * quando a lista nem chegou ao gerador (o CLI `wazuh-sources` falhou no host).
 */
export const appliedSchema = z.union([
  z.strictObject({
    generation: z.string().regex(generationPattern),
    status: z.enum(['ok', 'error']),
    at: z.iso.datetime(),
    seq: appliedSeqSchema,
  }),
  z.strictObject({
    generation: z.null(),
    status: z.literal('error'),
    at: z.iso.datetime(),
    seq: appliedSeqSchema,
  }),
]);
export type AppliedSignal = z.infer<typeof appliedSchema>;
/** A última renovação do token do Google no host. Só a hora: o token nunca sai da pasta dele. */
const tokenSchema = z.strictObject({ tokenAt: z.iso.datetime() });

/** Contagens de uma execução (vão para o log do agendador; nenhum dado de cliente). */
export interface WazuhConfigReport {
  /** Contas AWS que o manager lê. */
  accounts: number;
  /** A geração foi gravada agora (a lista mudou) ou já estava lá. */
  generation: 'written' | 'unchanged';
  /** A coleta no nó: ok, aguardando a aplicação da lista de agora, ou o aviso do nó inteiro. */
  state: 'ok' | 'pending' | AwsCollectionErrorCode;
  /** Contas que passaram a mostrar um aviso da coleta (ou trocaram de aviso). */
  marked: number;
  /** Contas que ficaram sem aviso da coleta (o problema passou, ou a conta saiu da coleta). */
  cleared: number;
  /** Sinais do host fora do formato (ignorados). */
  invalidSignals: number;
  /** A saúde das fontes lidas pelo Wazuh; ausente no nó que não a grava (a célula). */
  sources?: WazuhSourceHealthReport;
  /**
   * A prova do dono dos alertas do CloudWatch Logs depois desta execução (`alerts/cloudwatch-ownership.ts`): provado
   * para um dono, provado sem grupo de logs nenhum, ou sem prova. Ausente no nó que não a grava (a célula).
   */
  cloudWatch?: 'owner' | 'empty' | 'unproven';
}

export interface WazuhConfigOptions {
  audit?: AuditService;
  now?: () => Date;
  /** Quando o worker subiu: sem nenhum sinal do token, o token só conta como parado depois do prazo, a partir daqui. */
  startedAt?: Date;
  staleAfterMs?: number;
  /** Só os testes, que dividem o banco: restringe a tarefa às contas destes clientes. */
  tenantIds?: readonly string[];
  /**
   * Grava o estado e os horários de cada fonte (`wazuh-source-health.ts`). Desligado na célula compartilhada, onde a
   * coleta da AWS ainda não existe por cliente: lá a tarefa segue só com a geração e os avisos das contas.
   */
  sourceHealth?: boolean;
  /** A conferência da origem das fontes paradas (a sessão de leitura das contas); sem ela, nenhuma é marcada. */
  stallProbe?: WazuhStallProbe | null;
  /** O aviso da fonte em que a leitura termina com erro a cada execução (o pino do worker). */
  logger?: WazuhSourceHealthLogger;
  progressStaleAfterMs?: number;
  /** Só os testes: a chave do registro da prova do dono dos alertas do CloudWatch Logs (a do nó, por padrão). */
  cloudWatchOwnershipKey?: string;
}

/**
 * O aviso da coleta que a conta deve mostrar: o do token parado (que vale mais) ou o da aplicação que deu erro. Enquanto
 * a lista de agora não foi aplicada, o aviso de aplicação de antes fica até o resultado chegar; o do token, não (ele só
 * depende do sinal do token).
 */
export function wantedCollectionError(
  state: WazuhConfigReport['state'],
  current: string | null,
): AwsCollectionErrorCode | null {
  if (state === 'aws_token_stale' || state === 'wazuh_apply_failed') return state;
  if (state === 'pending' && current === 'wazuh_apply_failed') return 'wazuh_apply_failed';
  return null;
}

/**
 * O resultado da aplicação da lista de agora, pelo último sinal `applied` do host (null: sem sinal, ou fora do formato).
 *
 * - O da geração de agora: ok ou error.
 * - Error sem geração: o host nem leu a lista (o CLI falhou). Não é o resultado de uma lista antiga, e sim a tentativa
 *   mais recente do host, que não leva lista nenhuma ao manager, nem a de agora: error, até a próxima tentativa dele
 *   (pela geração nova ou pelo timer de 15 min) trazer outro sinal.
 * - O de outra geração (uma lista antiga, aplicada antes de a de agora chegar ao host), ou nenhum: pending.
 */
export function applicationResult(
  applied: AppliedSignal | null,
  generation: string,
): 'ok' | 'error' | 'pending' {
  if (applied === null) return 'pending';
  if (applied.generation === null) return 'error';
  return applied.generation === generation ? applied.status : 'pending';
}

/** Um sinal do host fora do formato (grande demais, não é arquivo, não é JSON ou não segue o schema). */
const INVALID = Symbol('sinal inválido');

/** Um sinal do host: o texto, null sem o arquivo, ou INVALID. */
async function readSignal(
  path: string,
  maxBytes: number = SIGNAL_MAX_BYTES,
): Promise<string | null | typeof INVALID> {
  let handle;
  try {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- pasta da configuração do nó, não do request
    handle = await open(path, 'r');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw error;
  }
  try {
    const stats = await handle.stat();
    if (!stats.isFile() || stats.size > maxBytes) return INVALID;
    return await handle.readFile('utf8');
  } finally {
    await handle.close();
  }
}

function parseSignal<T>(
  raw: string | null | typeof INVALID,
  schema: z.ZodType<T>,
): T | null | typeof INVALID {
  if (raw === null || raw === INVALID) return raw;
  let json: unknown;
  try {
    json = JSON.parse(raw);
  } catch {
    return INVALID;
  }
  const parsed = schema.safeParse(json);
  return parsed.success ? parsed.data : INVALID;
}

/** O que a tarefa lê de cada conta para gravar o aviso. */
interface CollectionRow {
  id: string;
  tenantId: string;
  collectionError: string | null;
}

/**
 * Tarefa `wazuh-config` do worker (fase 2, PR-V4'; só no nó com o Wazuh, com `WAZUH_SIGNAL_DIR`): a ponte, sem segredo,
 * entre as contas AWS do banco e a configuração do manager, que só o host aplica.
 *
 * - Grava a geração (o SHA-256 da lista que o CLI `wazuh-sources` imprime: as contas, a região e as fontes autorizadas
 *   de cada uma, com o início da coleta) no arquivo `generation` da pasta de sinais, só quando ela muda: o
 *   `verax-wazuh-apply.path` do host reage e refaz a configuração do manager em segundos. Troca atômica (rename), como
 *   no host.
 * - Lê os dois sinais do host e grava, em cada conta que o manager lê, o aviso da coleta em `collectionError`, um campo
 *   só dela: `aws_token_stale` quando o token do Google não é renovado há mais de 40 min, e `wazuh_apply_failed` quando
 *   a aplicação da lista de agora deu erro, ou quando o host nem conseguiu ler a lista (o sinal com erro e sem geração;
 *   `applicationResult`). Resolvido o problema (token renovado; a lista de agora aplicada), o aviso sai. A conta que
 *   deixou a coleta (desativada) perde o aviso.
 * - Nunca toca na conexão (`connection` e `connectionError`), que só a tarefa `aws-check` grava (a conferência do papel,
 *   PR-V5'): os dois avisos são do nó inteiro, não da conta do cliente, e nenhuma das duas tarefas desfaz a outra.
 * - Cada mudança numa transação própria, pelo escopo do cliente da conta, só se o aviso ainda for o lido, com auditoria
 *   (`cloud_account.aws_collection`, ator sistema) na trilha do cliente. Sem mudança, nada é gravado.
 * - Com o sinal `progress` do host (até onde o módulo do Wazuh leu cada fonte), grava o estado e os horários de cada
 *   fonte autorizada lida pelo Wazuh (`wazuh-source-health.ts`): configurando, aguardando eventos, coletando, parada
 *   ou com erro. É o que a tela das fontes mostra. Na mesma gravação vai o ponto de retomada da fonte (`resumeFrom`)
 *   quando o módulo perdeu o marcador dela (a lista da execução seguinte já sai dele). Quando o manager vai subir ou
 *   reiniciar de qualquer jeito (sem o sinal `applied`, na partida do nó, ou com a lista de agora diferente da que o
 *   host tentou por último), o ponto de retomada é gravado antes da geração, e a lista que o manager lê já sai dele: a
 *   leitura de uma máquina nova, ou de um banco restaurado, não recomeça do início da coleta.
 * - Grava a prova do dono dos alertas do CloudWatch Logs (`alerts/cloudwatch-ownership.ts`): desde quando a lista que
 *   o manager de fato roda (o sinal `applied`) só tem grupos de logs de uma conta de um cliente. É a única tarefa que
 *   sabe os donos da lista planejada e o que o host aplicou; o sync desses alertas só atribui com essa prova. A prova
 *   cai nesta execução, antes de a geração nova ser gravada para o host, quando a lista planejada passa a ter grupos
 *   de mais de um dono; e cai quando o número de sequência do sinal (`seq`, as trocas da configuração do manager)
 *   salta, ou não vem.
 *
 * O worker só escreve esse sinal sem segredo: quem escreve a configuração do manager e os profiles da AWS é só o gerador
 * (decisão R1 do plano), e o token do Google fica com o host.
 */
export class WazuhConfig {
  private readonly audit: AuditService;
  private readonly now: () => Date;
  private readonly startedAt: Date;
  private readonly staleAfterMs: number;
  private readonly tenantIds: readonly string[] | undefined;
  private readonly health: WazuhSourceHealth | null;
  private readonly ownership: CloudWatchOwnershipStore | null;
  private readonly progressStaleAfterMs: number;
  /** O último sinal `progress` lido, pelo arquivo dele: o mesmo arquivo não é conferido de novo a cada 30 s. */
  private lastProgress: { key: string; progress: WazuhProgress | null } | null = null;

  constructor(
    private readonly prisma: PrismaService,
    private readonly signalDir: string,
    {
      audit = new AuditService(),
      now = () => new Date(),
      startedAt,
      staleAfterMs = AWS_TOKEN_STALE_AFTER_MS,
      tenantIds,
      sourceHealth = true,
      stallProbe = null,
      logger,
      progressStaleAfterMs = WAZUH_PROGRESS_STALE_AFTER_MS,
      cloudWatchOwnershipKey,
    }: WazuhConfigOptions = {},
  ) {
    this.audit = audit;
    this.now = now;
    this.startedAt = startedAt ?? now();
    this.staleAfterMs = staleAfterMs;
    this.tenantIds = tenantIds;
    this.health = sourceHealth ? new WazuhSourceHealth(prisma, { audit, logger, stallProbe }) : null;
    // Como a saúde das fontes, só no nó dedicado: na célula, o sync dos alertas do CloudWatch Logs nem existe.
    this.ownership = sourceHealth ? new CloudWatchOwnershipStore(prisma, cloudWatchOwnershipKey) : null;
    this.progressStaleAfterMs = progressStaleAfterMs;
  }

  async runOnce(signal: AbortSignal = new AbortController().signal): Promise<WazuhConfigReport> {
    let plan = planWazuhSources(await findWazuhSourceRows(this.prisma, this.tenantIds));
    const applied = parseSignal(await readSignal(this.path('applied')), appliedSchema);
    const token = parseSignal(await readSignal(this.path('awsToken')), tokenSchema);
    const invalidSignals = [applied, token].filter((value) => value === INVALID).length;

    // O manager vai subir, ou reiniciar, com a próxima lista de qualquer jeito: sem sinal `applied` nenhum (a pasta dos
    // sinais nasce vazia a cada partida do nó, e o host o escreve antes de subir o manager) ou com a lista de agora
    // diferente da última que o host tentou (uma fonte nova, o banco restaurado numa máquina nova). É quando o ponto de
    // retomada das fontes anda sem custar um reinício a mais; antes da geração, para a lista que o host aplica já sair
    // dele (`wazuh-source-health.ts`). Com a lista de agora já tentada pelo host, ou o sinal ilegível, nada anda aqui.
    const planned = wazuhSourcesGeneration(serializeWazuhSources(plan.list));
    const restartAhead = applied === null || (applied !== INVALID && applied.generation !== planned);
    const resumedBeforeRestart =
      this.health !== null && restartAhead
        ? await this.health.resumeBeforeRestart(plan.sources, this.now(), signal)
        : 0;
    if (resumedBeforeRestart > 0) {
      plan = planWazuhSources(await findWazuhSourceRows(this.prisma, this.tenantIds));
    }
    // As contas que o manager lê: as que têm ao menos uma fonte na lista.
    const rows = plan.accounts;
    const generation =
      resumedBeforeRestart > 0 ? wazuhSourcesGeneration(serializeWazuhSources(plan.list)) : planned;

    // A prova do dono dos alertas do CloudWatch Logs, antes de a geração ir para o host: a lista com grupos de mais de
    // um dono derruba a prova aqui, quando é planejada, e não quando o manager passa a rodá-la.
    const ownership =
      this.ownership === null
        ? undefined
        : await this.ownership.observe({
            now: this.now(),
            generation,
            owners: plannedLogGroupOwners(plan.sources),
            applied:
              applied === INVALID || applied === null
                ? null
                : {
                    generation: applied.generation,
                    status: applied.status,
                    at: applied.at,
                    seq: applied.seq ?? null,
                  },
          });
    const written = await this.writeGeneration(generation);

    // Sem o sinal do token (o host ainda não o renovou desde a partida), o prazo conta da partida do worker.
    const tokenAt = token !== null && token !== INVALID ? new Date(token.tokenAt) : this.startedAt;
    const stale = this.now().getTime() - tokenAt.getTime() > this.staleAfterMs;
    const result = applicationResult(applied === INVALID ? null : applied, generation);
    const state: WazuhNodeState = stale
      ? 'aws_token_stale'
      : result === 'error'
        ? 'wazuh_apply_failed'
        : result;

    const report: WazuhConfigReport = {
      accounts: rows.length,
      generation: written ? 'written' : 'unchanged',
      state,
      marked: 0,
      cleared: 0,
      invalidSignals,
      ...(ownership !== undefined && {
        cloudWatch: ownership === null ? 'unproven' : ownership.owner === null ? 'empty' : 'owner',
      }),
    };
    // A conta que deixou a coleta (desativada, ou sem bucket) não mostra mais aviso dela.
    const leftovers = await this.prisma.cloudAccount.findMany({
      where: {
        provider: 'aws',
        collectionError: { not: null },
        id: { notIn: rows.map((row) => row.id) },
        ...(this.tenantIds !== undefined && { tenantId: { in: [...this.tenantIds] } }),
      },
      select: { id: true, tenantId: true, collectionError: true },
    });
    const changes: { row: CollectionRow; next: AwsCollectionErrorCode | null }[] = [
      ...rows.map((row) => ({ row, next: wantedCollectionError(state, row.collectionError) })),
      ...leftovers.map((row) => ({ row, next: null })),
    ];
    for (const { row, next } of changes) {
      signal.throwIfAborted();
      if (row.collectionError === next || !(await this.record(row, next))) continue;
      if (next === null) report.cleared += 1;
      else report.marked += 1;
    }
    if (this.health !== null) {
      const progress = await this.readProgress();
      if (progress === INVALID) report.invalidSignals += 1;
      report.sources = await this.health.apply(
        plan.sources,
        { now: this.now(), node: state, progress: progress === INVALID ? null : progress },
        signal,
      );
      report.sources.resumed += resumedBeforeRestart;
    }
    return report;
  }

  /**
   * O sinal `progress` de agora: null sem o arquivo ou com ele velho demais (o timer do host parou), INVALID fora do
   * formato. O arquivo que não mudou desde a última leitura não é conferido de novo.
   */
  private async readProgress(): Promise<WazuhProgress | null | typeof INVALID> {
    const target = this.path('progress');
    let key: string;
    try {
      // eslint-disable-next-line security/detect-non-literal-fs-filename -- pasta da configuração do nó, não do request
      const stats = await stat(target);
      key = `${stats.mtimeMs}:${stats.size}:${stats.ino}`;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
      throw error;
    }
    if (this.lastProgress?.key !== key) {
      const raw = await readSignal(target, WAZUH_PROGRESS_MAX_BYTES);
      if (raw === null) return null;
      let progress: WazuhProgress | null = null;
      if (raw !== INVALID) {
        try {
          progress = parseWazuhProgress(JSON.parse(raw));
        } catch {
          progress = null;
        }
      }
      this.lastProgress = { key, progress };
    }
    const { progress } = this.lastProgress;
    if (progress === null) return INVALID;
    const age = this.now().getTime() - progress.at.getTime();
    // Um horário no futuro (o relógio do host adiantado em mais que a folga) também não serve.
    return age > this.progressStaleAfterMs || age < -this.progressStaleAfterMs ? null : progress;
  }

  private path(name: keyof typeof WAZUH_SIGNAL_FILES): string {
    return join(this.signalDir, WAZUH_SIGNAL_FILES[name]);
  }

  /** Grava a geração só quando ela muda: cada gravação faz o host refazer a configuração do manager. */
  private async writeGeneration(generation: string): Promise<boolean> {
    const target = this.path('generation');
    const content = `${generation}\n`;
    if ((await readSignal(target)) === content) return false;
    const temporary = join(this.signalDir, `.generation-${randomUUID()}`);
    try {
      // eslint-disable-next-line security/detect-non-literal-fs-filename -- pasta da configuração do nó, não do request
      await writeFile(temporary, content, { mode: 0o644, flag: 'wx' });
      // eslint-disable-next-line security/detect-non-literal-fs-filename -- idem
      await rename(temporary, target);
    } catch (error) {
      await rm(temporary, { force: true });
      throw error;
    }
    return true;
  }

  /**
   * Grava o aviso novo da coleta, se ainda for o lido (outra execução, ou a conta desativada no meio, descarta), com a
   * auditoria na trilha do cliente. Só o campo da coleta: a conexão fica como está.
   */
  private record(row: CollectionRow, next: AwsCollectionErrorCode | null): Promise<boolean> {
    return this.prisma.$transaction(async (tx) => {
      const db = scopeToTenant(tx, row.tenantId);
      const where: Prisma.CloudAccountWhereInput = {
        id: row.id,
        provider: 'aws',
        collectionError: row.collectionError,
        // Um aviso só vai para conta ativa; tirar um aviso vale também para a desativada.
        ...(next !== null && { status: 'active' }),
      };
      const { count } = await db.cloudAccount.updateMany({ where, data: { collectionError: next } });
      if (count === 0) return false;
      await this.audit.write(tx, {
        actor: { type: 'system', tenantId: row.tenantId },
        action: 'cloud_account.aws_collection',
        outcome: 'success',
        resourceType: 'cloud_account',
        resourceId: row.id,
        before: { collectionError: row.collectionError },
        after: { collectionError: next },
      });
      return true;
    });
  }
}
