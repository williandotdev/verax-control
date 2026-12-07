import { BASELINE_CAPS, BASELINE_TOUCH_MS, baselineDigest } from '../baseline/baseline-kinds.js';
import type { PrismaService } from '../common/prisma/prisma.service.js';
import { JA4_FORGET_MS, type Ja4Knowledge, type Ja4Seen } from './detections.js';

/**
 * As impressões JA4 já vistas no log do WAF de cada cliente (o tipo `waf_ja4` da linha de base, `baseline/`): o que diz se
 * uma impressão é nova (990703, a multidão da 990704, a biblioteca de app móvel da 990700) ou já estabelecida (limites
 * maiores na 990702, a administração no navegador da 990701). Nunca cala o script de programa nem a ferramenta.
 *
 * - **Só o resumo:** o valor é o SHA-256 da impressão com o cliente e o tipo, cortado em 32 hexadecimais. O mesmo JA4 em
 *   dois clientes dá dois valores.
 * - **De passagem:** a consulta das impressões de cada janela traz as impressões vistas (só a contagem por impressão); a
 *   tarefa avalia a janela com o que a linha de base sabia antes dela, e só depois aprende, fora as impressões que geraram
 *   achado de ator na janela (o ataque que dura dias não vira impressão conhecida).
 * - **Aprendizado:** 7 dias desde a primeira janela do cliente; antes disso, nenhuma impressão é dita nova.
 * - **Horas vistas:** a última vez é gravada no máximo uma vez por hora, e cada gravação soma uma hora (`seenHours`). A
 *   impressão que some por 7 dias volta como nova: a primeira vez recomeça.
 * - **Teto:** 20 mil impressões por cliente; cheio, a impressão desconhecida não é gravada (e continua nova).
 *
 * Leitura pelo escopo do cliente; gravação pelo cliente base com o `tenantId` explícito (só o sistema grava).
 */
export const WAF_JA4_KIND = 'waf_ja4';
export const WAF_JA4_LEARNING_MS = 7 * 24 * 60 * 60 * 1000;

export interface Ja4BaselineView extends Ja4Knowledge {
  /** Guarda as impressões da janela. */
  learn(ja4s: readonly string[], now: Date): Promise<void>;
}

export class Ja4Baseline {
  constructor(private readonly prisma: PrismaService) {}

  /** O que a linha de base sabe das impressões de uma janela. */
  async view(tenantId: string, ja4s: readonly string[], now: Date): Promise<Ja4BaselineView> {
    const db = this.prisma.forTenant(tenantId);
    const digests = new Map(ja4s.map((ja4) => [ja4, baselineDigest(tenantId, WAF_JA4_KIND, ja4)]));
    const [track, rows] = await Promise.all([
      db.tenantBaselineTrack.findFirst({ where: { kind: WAF_JA4_KIND }, select: { startedAt: true } }),
      digests.size === 0
        ? Promise.resolve([])
        : db.tenantBaseline.findMany({
            where: { kind: WAF_JA4_KIND, value: { in: [...new Set(digests.values())] } },
            select: { value: true, firstSeenAt: true, lastSeenAt: true, seenHours: true },
          }),
    ]);
    const known = new Map<string, Ja4Seen>(
      rows.map((row) => [
        row.value,
        { firstSeenAt: row.firstSeenAt, lastSeenAt: row.lastSeenAt, seenHours: row.seenHours },
      ]),
    );
    const learning = track === null || now.getTime() - track.startedAt.getTime() < WAF_JA4_LEARNING_MS;
    return {
      learning,
      seen: (ja4) => {
        const digest = digests.get(ja4);
        return digest === undefined ? null : (known.get(digest) ?? null);
      },
      learn: (seenNow, at) => this.learn(tenantId, seenNow, known, at),
    };
  }

  private async learn(
    tenantId: string,
    ja4s: readonly string[],
    known: ReadonlyMap<string, Ja4Seen>,
    now: Date,
  ): Promise<void> {
    if (ja4s.length === 0) return;
    await this.prisma.tenantBaselineTrack.createMany({
      data: [{ tenantId, kind: WAF_JA4_KIND, startedAt: now, lastSeenAt: now }],
      skipDuplicates: true,
    });
    const stale = new Date(now.getTime() - BASELINE_TOUCH_MS);
    await this.prisma.tenantBaselineTrack.updateMany({
      where: { tenantId, kind: WAF_JA4_KIND, lastSeenAt: { lt: stale } },
      data: { lastSeenAt: now },
    });
    const values = [...new Set(ja4s.map((ja4) => baselineDigest(tenantId, WAF_JA4_KIND, ja4)))];
    const fresh = values.filter((value) => !known.has(value));
    if (fresh.length > 0) {
      const count = await this.prisma.tenantBaseline.count({ where: { tenantId, kind: WAF_JA4_KIND } });
      const room = Math.max(0, BASELINE_CAPS.waf_ja4 - count);
      if (room > 0) {
        await this.prisma.tenantBaseline.createMany({
          data: fresh
            .slice(0, room)
            .map((value) => ({ tenantId, kind: WAF_JA4_KIND, value, firstSeenAt: now, lastSeenAt: now })),
          skipDuplicates: true,
        });
      }
    }
    // A que sumiu por 7 dias recomeça (volta a ser nova); a que já é conhecida soma uma hora, no máximo uma vez por hora.
    const forgotten = new Date(now.getTime() - JA4_FORGET_MS);
    const old = values.filter((value) => known.has(value));
    if (old.length === 0) return;
    await this.prisma.tenantBaseline.updateMany({
      where: { tenantId, kind: WAF_JA4_KIND, value: { in: old }, lastSeenAt: { lt: forgotten } },
      data: { firstSeenAt: now, lastSeenAt: now, seenHours: 1 },
    });
    await this.prisma.tenantBaseline.updateMany({
      where: { tenantId, kind: WAF_JA4_KIND, value: { in: old }, lastSeenAt: { lt: stale } },
      data: { lastSeenAt: now, seenHours: { increment: 1 } },
    });
  }
}
