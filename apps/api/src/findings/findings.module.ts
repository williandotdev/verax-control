import { type DynamicModule, Module } from '@nestjs/common';
import { PlanModule } from '../plan/plan.module.js';
import { FindingsController } from './findings.controller.js';
import { FindingsService } from './findings.service.js';
import { NoRawEvents, RAW_EVENT_READER, type RawEventReader } from './raw-events.js';

@Module({})
export class FindingsModule {
  /**
   * Sem indexer configurado (desenvolvimento e testes), o detalhe sai sem o evento bruto.
   *
   * Global, com o `FindingsService` exportado: o leitor do evento é escolhido uma vez, na raiz (`AppModule`), e quem
   * detalha alertas em outro módulo (a exportação do incidente) usa o mesmo service, com o mesmo leitor. Importar
   * `register()` de novo em outro módulo criaria uma segunda cópia, sem o indexer.
   */
  static register(rawEvents: RawEventReader = new NoRawEvents()): DynamicModule {
    return {
      module: FindingsModule,
      global: true,
      // O período do filtro não passa do histórico do plano.
      imports: [PlanModule],
      controllers: [FindingsController],
      providers: [FindingsService, { provide: RAW_EVENT_READER, useValue: rawEvents }],
      exports: [FindingsService],
    };
  }
}
