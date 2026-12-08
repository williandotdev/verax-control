import { Injectable } from '@nestjs/common';
import { type PostureAcceptances, postureFindingKey, REMEDIATION_PLAN_MAX_ACTIONS } from '@verax/shared';
import { PrismaService } from '../common/prisma/prisma.service.js';
import { PostureService } from '../posture/posture.service.js';
import { activeRiskAcceptances } from './risk-acceptance-view.js';

/**
 * Os achados da postura aceitos pelo cliente, na última varredura de cada conta (`GET /v1/risk-acceptances/posture`): por
 * conta, quantos reprovaram e quantos estão aceitos (saem das pendências), e o aceite de cada achado aceito (a tela
 * mostra "aceito até …"). O aceite de um achado que deixou de reprovar não conta.
 */
@Injectable()
export class PostureAcceptancesService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly posture: PostureService,
  ) {}

  async summary(now = new Date()): Promise<PostureAcceptances> {
    const { latest } = await this.posture.latestScans();
    const db = this.prisma.scoped();
    const active = await activeRiskAcceptances(db, 'posture_finding', now);
    const scans = [...latest.values()];
    const accountOf = new Map(scans.map((scan) => [scan.id, scan.accountId]));
    const failures =
      scans.length === 0
        ? []
        : await db.postureFailure.findMany({
            where: { scanId: { in: scans.map((scan) => scan.id) } },
            select: { scanId: true, checkId: true, region: true, resource: true },
          });
    const accounts = new Map<string, { failed: number; accepted: number }>(
      scans.map((scan) => [scan.accountId, { failed: 0, accepted: 0 }]),
    );
    const items: PostureAcceptances['items'] = [];
    for (const failure of failures) {
      const accountId = accountOf.get(failure.scanId) ?? '';
      const counts = accounts.get(accountId);
      if (!counts) continue;
      counts.failed += 1;
      const key = postureFindingKey({ accountId, ...failure });
      const acceptance = active.get(key);
      if (!acceptance) continue;
      counts.accepted += 1;
      if (items.length < REMEDIATION_PLAN_MAX_ACTIONS) items.push({ key, acceptance });
    }
    return {
      accounts: [...accounts].map(([accountId, counts]) => ({ accountId, ...counts })),
      items,
    };
  }
}
