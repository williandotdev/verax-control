import type { IncomingMessage } from 'node:http';
import { type NestApplicationOptions, RequestMethod } from '@nestjs/common';
import type { NestExpressApplication } from '@nestjs/platform-express';
import {
  DETECTION_AI_CHAT_PATH,
  DETECTION_AI_MAX_REQUEST_BYTES,
  NODE_SYNC_PATH,
  NODE_SYNC_REQUEST_MAX_BYTES,
  TRIAGE_AI_CHAT_PATH,
  TRIAGE_AI_MAX_REQUEST_BYTES,
} from '@verax/shared';
import type { NextFunction, Request, Response } from 'express';
import helmet from 'helmet';
import { Logger } from 'nestjs-pino';
import { z } from 'zod';
import { consoleAssets, resolveConsoleRoot } from './admin/console-assets.js';
import type { AppConfig } from './common/config/config.module.js';
import { buildTrustProxy } from './common/http/client-ip.js';
import { buildCorsDelegate } from './common/http/cors.js';
import { rawBodyParser, WEBHOOK_BODY_LIMIT_BYTES, WEBHOOK_PATH } from './webhook/raw-body.js';

export const API_PREFIX = 'v1';

/** Teto do JSON das rotas públicas (plano §2.3). O webhook da Stripe tem o próprio leitor de corpo bruto (1 MB). */
export const JSON_BODY_LIMIT = '16kb';
/**
 * No console do responsável, uma tabela de preços ou um modelo de custos inteiro (com as fontes) cabe folgado, e um texto
 * legal no teto (`MAX_LEGAL_TEXT_BYTES`, 100 KB) também, com o escape das quebras de linha e das aspas no JSON.
 */
export const ADMIN_JSON_BODY_LIMIT = '256kb';

/**
 * A sincronização do nó dedicado (`node-sync/`) leva o relato de até 500 fontes e 200 usuários: 256 KB na rota pública
 * (`NODE_SYNC_REQUEST_MAX_BYTES`, o teto do protocolo) e, no cp-worker, o mesmo corpo mais a credencial do nó que o
 * cp-public acrescenta (um token de até 4 KB, ou a identidade da AWS, com o token da sessão de até 8 KB). Só nessas duas rotas: as outras seguem com `JSON_BODY_LIMIT`.
 */
export const NODE_SYNC_INTERNAL_PATHS = [
  '/internal/node-sync/managed',
  '/internal/node-sync/customer',
  '/internal/node-sync/aws',
] as const;
export const NODE_SYNC_INTERNAL_BODY_LIMIT_BYTES = NODE_SYNC_REQUEST_MAX_BYTES + 16 * 1024;

function pathOf(url: string | undefined): string {
  return (url ?? '').split('?', 1)[0] ?? '';
}

/** O leitor de JSON só de algumas rotas (`POST` nelas, com `Content-Type` JSON), com o limite delas. */
function routeJson(app: NestExpressApplication, paths: readonly string[], limit: number): void {
  app.useBodyParser('json', {
    limit,
    type: (req: IncomingMessage) =>
      req.method === 'POST' &&
      paths.includes(pathOf(req.url)) &&
      (req.headers['content-type'] ?? '').split(';', 1)[0]?.trim().toLowerCase() === 'application/json',
  });
}

/**
 * Opções de criação da aplicação, iguais em produção e nos testes. Sem body parser padrão: só JSON, registrado
 * em `configureApp`; formulário HTML não vira corpo.
 */
export const APP_CREATE_OPTIONS: NestApplicationOptions = { bufferLogs: true, bodyParser: false };

/**
 * Headers de segurança de um serviço que só devolve JSON (mesma política da API, plano §2.4): nada pode ser
 * carregado, embutido em frame ou enviado por formulário a partir das respostas.
 */
const HELMET_OPTIONS = {
  contentSecurityPolicy: {
    useDefaults: false,
    directives: {
      defaultSrc: ["'none'"],
      frameAncestors: ["'none'"],
      baseUri: ["'none'"],
      formAction: ["'none'"],
    },
  },
  crossOriginResourcePolicy: { policy: 'same-site' as const },
  referrerPolicy: { policy: 'no-referrer' as const },
};

/** As rotas internas do cp-worker (`/internal/...`), fora do prefixo `/v1`. */
const INTERNAL_ROUTES = [{ path: 'internal/*path', method: RequestMethod.POST }];

/** O provedor de identidade do SIEM no cp-admin (`admin/sso/`), fora do prefixo `/v1`, como no OpenID Connect. */
const SSO_ROUTES = [
  { path: 'sso/authorize', method: RequestMethod.GET },
  { path: 'sso/token', method: RequestMethod.POST },
  { path: 'sso/jwks', method: RequestMethod.GET },
];

function noStore(_req: Request, res: Response, next: NextFunction): void {
  res.setHeader('Cache-Control', 'private, no-store');
  next();
}

export interface ConfigureAppOptions {
  /**
   * Só com `ROLE=admin`: a pasta do build do console (`apps/console/dist`). Sem a opção, a da imagem ou do monorepo
   * (`resolveConsoleRoot`); `null` desliga as telas (a API continua). Os testes passam uma pasta própria ou `null`.
   */
  consoleRoot?: string | null;
}

/** Configuração HTTP aplicada igual no `main.ts` e nos testes. */
export function configureApp(
  app: NestExpressApplication,
  config: AppConfig,
  options: ConfigureAppOptions = {},
): void {
  z.config(z.locales.ptBR());
  app.useLogger(app.get(Logger));
  // `req.ip` pela regra de client-ip.ts (saltos confiáveis mais as saídas do Hosting); é o IP dos limites e dos logs.
  app.set('trust proxy', buildTrustProxy(config));
  // O webhook da Stripe (CP-04, só no cp-public) lê o corpo bruto até 1 MB: a assinatura vale sobre os bytes exatos.
  // Registrado antes do JSON, que encontra a requisição já lida e não a toca.
  if (config.ROLE === 'public') app.use(WEBHOOK_PATH, rawBodyParser(WEBHOOK_BODY_LIMIT_BYTES));
  // A sincronização do nó lê o corpo com o limite dela antes do leitor geral, que encontra a requisição já lida e não a
  // toca (como no webhook).
  if (config.ROLE === 'public') routeJson(app, [NODE_SYNC_PATH], NODE_SYNC_REQUEST_MAX_BYTES);
  if (config.ROLE === 'worker') routeJson(app, NODE_SYNC_INTERNAL_PATHS, NODE_SYNC_INTERNAL_BODY_LIMIT_BYTES);
  // A IA (`detection-ai/`): a conversa e o contexto do cliente, com teto próprio (o token do nó a mais no cp-worker); a
  // triagem dos casos leva os casos ativos, com um teto maior.
  if (config.ROLE === 'public') {
    routeJson(app, [DETECTION_AI_CHAT_PATH], DETECTION_AI_MAX_REQUEST_BYTES);
    routeJson(app, [TRIAGE_AI_CHAT_PATH], TRIAGE_AI_MAX_REQUEST_BYTES);
  }
  if (config.ROLE === 'worker') {
    routeJson(app, ['/internal/node-ai/chat'], DETECTION_AI_MAX_REQUEST_BYTES + 1024);
    routeJson(app, ['/internal/node-ai/triage'], TRIAGE_AI_MAX_REQUEST_BYTES + 1024);
  }
  app.useBodyParser('json', { limit: config.ROLE === 'admin' ? ADMIN_JSON_BODY_LIMIT : JSON_BODY_LIMIT });
  app.use(helmet(HELMET_OPTIONS));
  // Toda resposta é dinâmica: nem o cache do Hosting nem o do navegador guardam (plano §2.4).
  app.use(noStore);
  // CORS só para as origens do site, e só no cp-public (o worker é chamado por tasks e pelo Scheduler, nunca por um
  // navegador): sem cabeçalho nenhum para outra origem, `credentials` só nas rotas de status (cors.ts).
  if (config.ROLE === 'public') app.enableCors(buildCorsDelegate(config.SITE_ORIGINS ?? []));
  if (config.ROLE === 'admin') serveConsole(app, options.consoleRoot);
  app.setGlobalPrefix(API_PREFIX, {
    // O health check fica fora do prefixo versionado, e as rotas internas do cp-worker também: as tasks chamam
    // `<WORKER_URL>/internal/steps/<passo>` (cloud-tasks-step-queue.ts). O cp-public não tem rota interna nenhuma. No
    // cp-admin, o `/sso/...` da entrada única no SIEM.
    exclude: [
      { path: 'health', method: RequestMethod.GET },
      ...(config.ROLE === 'worker' ? INTERNAL_ROUTES : []),
      ...(config.ROLE === 'admin' ? SSO_ROUTES : []),
    ],
  });
}

/**
 * As telas do console do responsável no próprio `cp-admin` (`admin/console-assets.ts`): depois do helmet e do
 * `no-store` (o middleware troca a CSP e o cache só nos arquivos dele) e antes das rotas do Nest. As telas abrem sem
 * sessão (o login está nelas); os dados só pela API, atrás da guarda global.
 */
function serveConsole(app: NestExpressApplication, consoleRoot: string | null | undefined): void {
  const logger = app.get(Logger);
  const root = consoleRoot === undefined ? resolveConsoleRoot() : (consoleRoot ?? undefined);
  if (root === undefined) {
    if (consoleRoot === undefined) {
      logger.warn('arquivos do console não encontrados: só a API do console no ar', 'Console');
    }
    return;
  }
  app.use(consoleAssets({ root }));
}
