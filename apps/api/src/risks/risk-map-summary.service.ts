import { Injectable } from '@nestjs/common';
import { type RiskMapSummary, RISK_LIMIT, riskCells, risksByLevel } from '@verax/shared';
import { PrismaService } from '../common/prisma/prisma.service.js';
import { MaturityService } from './maturity.service.js';
import { RiskReviewsService } from './risk-reviews.service.js';

/**
 * O resumo do mapa de riscos e da maturidade para o relatório executivo mensal: a nota por função do diagnóstico mais
 * recente, os riscos em aberto por nível e por célula da matriz 5×5 e a situação da revisão trimestral. Lê pelo escopo
 * da sessão (o cliente escolhido); o relatório usa este service, e o painel, `GET /v1/risk-map/summary`.
 */
@Injectable()
export class RiskMapSummaryService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly maturity: MaturityService,
    private readonly reviews: RiskReviewsService,
  ) {}

  async summary(now = new Date()): Promise<RiskMapSummary> {
    const [latest, risks, review] = await Promise.all([
      this.maturity.latest(),
      this.prisma.scoped().risk.findMany({
        select: { probability: true, impact: true, status: true },
        take: RISK_LIMIT,
      }),
      this.reviews.status(now),
    ]);
    const typed = risks.map((risk) => ({
      probability: risk.probability,
      impact: risk.impact,
      status: risk.status === 'closed' ? ('closed' as const) : ('open' as const),
    }));
    const byLevel = risksByLevel(typed);
    return {
      maturity: latest
        ? { assessedAt: latest.assessedAt, kind: latest.kind, overall: latest.overall, scores: latest.scores }
        : null,
      risks: {
        open: byLevel.low + byLevel.medium + byLevel.high + byLevel.critical,
        byLevel,
        cells: riskCells(typed),
      },
      review,
    };
  }
}
