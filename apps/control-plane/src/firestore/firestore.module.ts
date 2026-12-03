import { type DynamicModule, Global, Module } from '@nestjs/common';
import { CLOCK, type Clock, SystemClock } from '../common/clock.js';
import { DOCUMENT_STORE, type DocumentStore } from './document-store.js';

/** O pool do PostgreSQL (`CP_PLATFORM=aws`): o estado, a fila de passos e o relógio. `null` na GCP e nos testes. */
export const POSTGRES_POOL = Symbol('POSTGRES_POOL');

export interface FirestoreModuleOptions {
  /** `FirestoreDocumentStore` em produção; `MemoryDocumentStore` nos testes unitários. */
  store: DocumentStore;
  /** Relógio dos carimbos de tempo; os testes passam um relógio falso. */
  clock?: Clock;
  /** O pool do PostgreSQL na AWS (o mesmo do `PostgresDocumentStore`). */
  postgres?: unknown;
}

@Global()
@Module({})
export class FirestoreModule {
  static forRoot(options: FirestoreModuleOptions): DynamicModule {
    return {
      module: FirestoreModule,
      providers: [
        { provide: DOCUMENT_STORE, useValue: options.store },
        { provide: CLOCK, useValue: options.clock ?? new SystemClock() },
        { provide: POSTGRES_POOL, useValue: options.postgres ?? null },
      ],
      exports: [DOCUMENT_STORE, CLOCK, POSTGRES_POOL],
    };
  }
}
