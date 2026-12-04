import type { FindingDraft } from '../alerts/finding-draft.js';
import type { SeveritySignal } from '../alerts/severity-adjust.js';
import type { PrismaService } from '../common/prisma/prisma.service.js';
import {
  BASELINE_CAPS,
  BASELINE_TOUCH_MS,
  type BaselineKind,
  type CountryOf,
  learned,
  type Observation,
  observationsOf,
} from './baseline-kinds.js';
import type { IpNetworkLookup } from './ip-network.js';
import { expectedPerHour, readVolumeHistory, volumeQuestion, volumeSignal } from './volume-baseline.js';

/**
 * A linha de base de cada cliente no banco (`TenantBaselineTrack` e `TenantBaseline`), para o `FindingStore`: antes de gravar
 * o alerta, `assess` diz o que é novo (e o volume acima do normal); depois de gravado, `learn` guarda o que ele observou.
 *
 * **Nunca impede a gravação do alerta.** As duas rodam fora da transação do alerta e não lançam: a falha da leitura volta sem
 * sinal, e a da gravação só deixa de aprender (a releitura do alerta, se houver, aprende). Aprender só depois do alerta
 * gravado faz a releitura de um alerta que falhou no meio ainda o ver como novo.
 *
 * **Consultas leves.** Só nos alertas que observam algo (login no console, CloudTrail com usuário e IP externo, rota de login
 * do ALB, volume do ALB): os tipos e os valores pela chave primária, a contagem do teto só para o valor desconhecido, e a
 * última vez visto gravada no máximo uma vez por hora. Tudo pelo cliente do alerta (`tenantId` do coletor): leitura pelo
 * escopo dele, gravação pelo cliente base com o `tenantId` explícito (só o sistema grava, `SYSTEM_WRITTEN_MODELS`).
 */

export interface BaselineAssessment {
  signals: SeveritySignal[];
  /** Guarda o que o alerta observou. Nunca lança. */
  learn: () => Promise<void>;
}

export const NO_BASELINE: BaselineAssessment = { signals: [], learn: () => Promise.resolve() };

export interface TenantBaselineOptions {
  /** A rede do IP (a reputação de IP). Sem ela, o tipo `login_asn` não roda. */
  ipNetwork?: IpNetworkLookup | undefined;
  /** O país do IP. Sem informar, a tabela embutida (`geo/ip-country.ts`), aberta na primeira vez; null desliga o país. */
  countries?: CountryOf | null;
  /** Avisado de cada falha (a etapa e o erro), para o log de quem chama. Nada do alerta vai junto. */
  onError?: (stage: 'assess' | 'learn', error: unknown) => void;
}

interface Known {
  /** Desde quando o tipo aprende e a última vez visto; ausente se nunca. */
  tracks: Map<BaselineKind, { startedAt: Date; lastSeenAt: Date }>;
  /** A última vez de cada valor já visto (`tipo|valor`). */
  values: Map<string, Date>;
  /** Os tipos sem lugar para valor novo (o teto). */
  full: Set<BaselineKind>;
}

const keyOf = (kind: BaselineKind, value: string): string => `${kind}|${value}`;

export class TenantBaseline {
  private countries: CountryOf | null | undefined;

  constructor(
    private readonly prisma: PrismaService,
    private readonly options: TenantBaselineOptions = {},
  ) {
    this.countries = options.countries;
  }

  /** O que o alerta tem de novo para o cliente e, depois de gravado, o que aprender. Nunca lança. */
  async assess(draft: FindingDraft, now: Date): Promise<BaselineAssessment> {
    try {
      const observations = observationsOf(draft, {
        countryOf: await this.countryOf(draft),
        ipNetwork: this.options.ipNetwork,
      });
      const volume = await this.volume(draft);
      if (observations.length === 0)
        return volume === null ? NO_BASELINE : { ...NO_BASELINE, signals: [volume] };
      const known = await this.known(draft.tenantId, observations);
      const signals: SeveritySignal[] = [];
      for (const observation of observations) {
        const track = known.tracks.get(observation.kind);
        const isNew =
          track !== undefined &&
          learned(track.startedAt, now) &&
          !known.values.has(keyOf(observation.kind, observation.value)) &&
          !known.full.has(observation.kind);
        if (isNew) signals.push(observation.signal);
      }
      if (volume !== null) signals.push(volume);
      return {
        signals,
        learn: () => this.learn(draft.tenantId, observations, known, now),
      };
    } catch (error) {
      this.options.onError?.('assess', error);
      return NO_BASELINE;
    }
  }

  /** A tabela de países só é aberta para o alerta que pode precisar dela (o login no console com IP). */
  private async countryOf(draft: FindingDraft): Promise<CountryOf | null> {
    if (this.countries !== undefined || draft.logSource !== 'cloudtrail' || draft.sourceIp === null) {
      return this.countries ?? null;
    }
    try {
      const { loadIpCountry } = await import('../geo/ip-country.js');
      const table = loadIpCountry();
      this.countries = (ip) => table.countryOf(ip);
    } catch (error) {
      // Sem a tabela, sem o país (e não tenta de novo a cada alerta).
      this.countries = null;
      this.options.onError?.('assess', error);
    }
    return this.countries;
  }

  private async volume(draft: FindingDraft): Promise<SeveritySignal | null> {
    const question = volumeQuestion(draft);
    if (question === null) return null;
    const history = await readVolumeHistory(this.prisma, draft.tenantId, question);
    if (history === null) return null;
    return volumeSignal(question.perHour, expectedPerHour(history.daily), history.multiplier);
  }

  private async known(tenantId: string, observations: readonly Observation[]): Promise<Known> {
    const db = this.prisma.forTenant(tenantId);
    const kinds = [...new Set(observations.map((observation) => observation.kind))];
    const [tracks, values] = await Promise.all([
      db.tenantBaselineTrack.findMany({
        where: { kind: { in: kinds } },
        select: { kind: true, startedAt: true, lastSeenAt: true },
      }),
      db.tenantBaseline.findMany({
        where: { OR: observations.map(({ kind, value }) => ({ kind, value })) },
        select: { kind: true, value: true, lastSeenAt: true },
      }),
    ]);
    const known: Known = {
      tracks: new Map(
        tracks.map((row) => [
          row.kind as BaselineKind,
          { startedAt: row.startedAt, lastSeenAt: row.lastSeenAt },
        ]),
      ),
      values: new Map(values.map((row) => [keyOf(row.kind as BaselineKind, row.value), row.lastSeenAt])),
      full: new Set(),
    };
    // O teto só importa para o valor desconhecido.
    const unknownKinds = new Set(
      observations.filter(({ kind, value }) => !known.values.has(keyOf(kind, value))).map(({ kind }) => kind),
    );
    for (const kind of unknownKinds) {
      if ((await db.tenantBaseline.count({ where: { kind } })) >= BASELINE_CAPS[kind]) known.full.add(kind);
    }
    return known;
  }

  private async learn(
    tenantId: string,
    observations: readonly Observation[],
    known: Known,
    now: Date,
  ): Promise<void> {
    try {
      const stale = new Date(now.getTime() - BASELINE_TOUCH_MS);
      for (const kind of new Set(observations.map((observation) => observation.kind))) {
        const track = known.tracks.get(kind);
        if (track === undefined) {
          await this.prisma.tenantBaselineTrack.createMany({
            data: [{ tenantId, kind, startedAt: now, lastSeenAt: now }],
            skipDuplicates: true,
          });
        } else if (track.lastSeenAt < stale) {
          await this.prisma.tenantBaselineTrack.updateMany({
            where: { tenantId, kind, lastSeenAt: { lt: stale } },
            data: { lastSeenAt: now },
          });
        }
      }
      for (const { kind, value } of observations) {
        const seen = known.values.get(keyOf(kind, value));
        if (seen === undefined) {
          if (known.full.has(kind)) continue;
          await this.prisma.tenantBaseline.createMany({
            data: [{ tenantId, kind, value, firstSeenAt: now, lastSeenAt: now }],
            skipDuplicates: true,
          });
        } else if (seen < stale) {
          await this.prisma.tenantBaseline.updateMany({
            where: { tenantId, kind, value, lastSeenAt: { lt: stale } },
            data: { lastSeenAt: now, seenHours: { increment: 1 } },
          });
        }
      }
    } catch (error) {
      this.options.onError?.('learn', error);
    }
  }
}
