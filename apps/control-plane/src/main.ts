import 'reflect-metadata';
import { NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { Logger } from 'nestjs-pino';
import { AppModule } from './app.module.js';
import { APP_CREATE_OPTIONS, configureApp } from './app.setup.js';
import { ConfigValidationError, loadConfig } from './common/config/load-config.js';
import { loadEnvFileForLocalDevelopment } from './common/config/load-env-file.js';
import type { DocumentStore } from './firestore/document-store.js';
import { createFirestore, FirestoreDocumentStore } from './firestore/firestore-document-store.js';
import { createPostgresPool, PostgresDocumentStore } from './firestore/postgres-document-store.js';
import { ensureStepQueueSchema } from './queue/postgres-step-queue.js';

async function bootstrap(): Promise<void> {
  loadEnvFileForLocalDevelopment();

  // Avisos da carga (variável do outro papel ignorada) esperam o logger subir, para sair com redaction e severidade.
  const warnings: string[] = [];
  let config;
  try {
    config = loadConfig(process.env, (message) => warnings.push(message));
  } catch (error) {
    if (error instanceof ConfigValidationError) {
      // Só nomes de variáveis e o problema; nenhum valor é impresso.
      console.error(error.message);
      process.exit(1);
    }
    throw error;
  }

  // O estado: o Firestore na GCP; na AWS, o PostgreSQL de DATABASE_URL, com as tabelas criadas na partida
  // (idempotente: o documento, a fila de passos e o relógio).
  let documentStore: DocumentStore;
  let postgres;
  if (config.CP_PLATFORM === 'aws' && config.DATABASE_URL !== undefined) {
    postgres = createPostgresPool(config.DATABASE_URL);
    const store = new PostgresDocumentStore(postgres);
    await store.ensureSchema();
    await ensureStepQueueSchema(postgres);
    documentStore = store;
  } else {
    documentStore = new FirestoreDocumentStore(createFirestore(config));
  }

  // Os logs do boot ficam retidos até o pino assumir, para que tudo saia pelo logger com redaction.
  const app = await NestFactory.create<NestExpressApplication>(
    AppModule.register(config, { documentStore, postgres }),
    APP_CREATE_OPTIONS,
  );
  configureApp(app, config);
  const logger = app.get(Logger);
  for (const warning of warnings) logger.warn(warning, 'Config');
  app.enableShutdownHooks();
  await app.listen(config.PORT);
  logger.log(`plano de controle no ar: papel ${config.ROLE}, porta ${config.PORT}`, 'Bootstrap');
}

void bootstrap();
