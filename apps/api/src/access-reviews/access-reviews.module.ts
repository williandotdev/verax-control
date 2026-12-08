import { Module } from '@nestjs/common';
import { AccessReviewsController } from './access-reviews.controller.js';
import { AccessReviewsService } from './access-reviews.service.js';

/**
 * Revisão trimestral dos acessos privilegiados. O service fica exportado para o relatório executivo mensal
 * (`AccessReviewsService.statusForTenant`, ou a função `accessReviewStatus` com o cliente do job).
 */
@Module({
  controllers: [AccessReviewsController],
  providers: [AccessReviewsService],
  exports: [AccessReviewsService],
})
export class AccessReviewsModule {}
