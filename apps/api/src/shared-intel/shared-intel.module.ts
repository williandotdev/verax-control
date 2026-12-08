import { Module } from '@nestjs/common';
import { SharedIntelController } from './shared-intel.controller.js';
import { SharedIntelService } from './shared-intel.service.js';

/** A situação da proteção compartilhada para o painel (a lista em si é do worker: `managed-list.ts`). */
@Module({
  controllers: [SharedIntelController],
  providers: [SharedIntelService],
})
export class SharedIntelModule {}
