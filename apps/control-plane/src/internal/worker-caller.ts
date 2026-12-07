import {
  type CanActivate,
  type ExecutionContext,
  HttpStatus,
  Inject,
  Injectable,
  SetMetadata,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { Request } from 'express';
import { InjectPinoLogger, PinoLogger } from 'nestjs-pino';
import { APP_CONFIG, type AppConfig } from '../common/config/config.module.js';
import { ApiError } from '../common/http/api-error.js';
import { selectValidatedCredential } from './identity-token.js';
import { INTERNAL_IDENTITIES, WORKER_TOKEN_VERIFIER, type WorkerTokenVerifier } from './internal-token.js';

/**
 * Quem pode chamar cada rota interna do cp-worker (plano §2.1 e §2.5). O ingresso do serviço já exige um token de
 * identidade do Google com `run.invoker` (run.tf: a cp-invoker, o cp-public e o responsável); o app confere o token de
 * novo (`identity-token.ts`) e separa as rotas por quem chama, para que um token válido para uma não sirva na outra:
 * - `tasks`: as tasks e o Scheduler (`WORKER_SA_EMAIL` e `SCHEDULER_SA_EMAIL`, a cp-invoker) e o responsável
 *   (`OWNER_PRINCIPALS`): os passos, o `tick` e o `reconcile`;
 * - `public`: só a conta do cp-public (`PUBLIC_SA_EMAIL`): a revelação da senha. Um cp-public comprometido não
 *   dispara passo nenhum, e uma task não pede revelação;
 * - `owner`: só o responsável (`OWNER_PRINCIPALS`): as operações dele, como o `resume` do provisionamento (CP-07).
 *   Nem a cp-invoker nem o cp-public: uma task ou o Scheduler não retomam um cliente que falhou;
 * - `console`: só a conta do console do responsável (`ADMIN_SA_EMAIL`, o `cp-admin`), que chama as
 *   operações do responsável em nome de quem entrou no console (CP-11). O console nunca repassa o token de quem está
 *   no navegador: a credencial é o token da conta dele, e quem agiu vai no corpo (`actor`), conferido contra
 *   `OWNER_PRINCIPALS` (`ownerActorOf`);
 * - `cell-push`: só as contas das assinaturas push dos relatórios das células (`CELL_PUSH_SA_EMAILS`, uma por célula,
 *   `vxc-<célula>-push`, CE-06): a entrega dos relatórios (`POST /internal/cells/:cellId/reports`), onde a rota ainda
 *   confere que a conta é a da célula do caminho. Nem o responsável: um relatório só chega pelo Pub/Sub, e o token
 *   dessas contas não serve em nenhuma outra rota.
 */
export type WorkerCallerGroup = 'tasks' | 'public' | 'owner' | 'console' | 'cell-push';

/** O e-mail de quem chamou, em minúsculas, que a guarda deixa na requisição para a auditoria (`owner:<e-mail>`). */
export function workerCallerOf(request: Request): string | undefined {
  const caller = (request as Request & { workerCaller?: unknown }).workerCaller;
  return typeof caller === 'string' ? caller : undefined;
}

/**
 * Por que uma operação do responsável foi recusada (vai ao log, nunca o e-mail):
 * - `caller_unknown`: a requisição não passou pela guarda (sem quem chamou);
 * - `owner_principals_unconfigured`: `OWNER_PRINCIPALS` vazia no cp-worker (a partida já a exige; fica como defesa);
 * - `caller_not_console`: quem chamou não é responsável nem a conta do console;
 * - `actor_missing`: o console não disse quem agiu;
 * - `actor_not_owner`: o console disse alguém fora de `OWNER_PRINCIPALS` (a lista do cp-worker difere da do cp-admin).
 */
export type OwnerActorRefusal =
  | 'caller_unknown'
  | 'owner_principals_unconfigured'
  | 'caller_not_console'
  | 'actor_missing'
  | 'actor_not_owner';

/** O responsável que agiu (`owner:<e-mail>`), ou o motivo da recusa. */
export function resolveOwnerActor(
  request: Request,
  config: AppConfig,
  actor: string | undefined,
): { ok: true; actor: string } | { ok: false; reason: OwnerActorRefusal } {
  const caller = workerCallerOf(request);
  if (caller === undefined) return { ok: false, reason: 'caller_unknown' };
  const owners = new Set((config.OWNER_PRINCIPALS ?? []).map((email) => email.toLowerCase()));
  if (owners.size === 0) return { ok: false, reason: 'owner_principals_unconfigured' };
  if (owners.has(caller)) return { ok: true, actor: `owner:${caller}` };
  const consoleAccount = callerIdentities(config).admin?.toLowerCase();
  if (consoleAccount === undefined || caller !== consoleAccount)
    return { ok: false, reason: 'caller_not_console' };
  if (actor === undefined) return { ok: false, reason: 'actor_missing' };
  const who = actor.toLowerCase();
  return owners.has(who) ? { ok: true, actor: `owner:${who}` } : { ok: false, reason: 'actor_not_owner' };
}

/**
 * Quem agiu numa operação do responsável, para a auditoria: chamada direta de um responsável (`OWNER_PRINCIPALS`), o
 * próprio e-mail do token; chamada do console (`ADMIN_SA_EMAIL`), o `actor` do corpo, que tem de estar em
 * `OWNER_PRINCIPALS` (o console já conferiu a sessão dele). `undefined` quando o console não diz quem agiu, ou diz
 * alguém que não é responsável: a rota recusa (403, `requireOwnerActor`).
 */
export function ownerActorOf(
  request: Request,
  config: AppConfig,
  actor: string | undefined,
): string | undefined {
  const result = resolveOwnerActor(request, config, actor);
  return result.ok ? result.actor : undefined;
}

/**
 * Quem agiu (`ownerActorOf`), ou 403 `actor_not_owner`. A recusa vai ao log como as da guarda
 * (`worker_caller_refused`), só com a rota e o motivo, nunca o e-mail: é o que diz, no cp-worker, por que o console
 * mostrou "O cp-worker recusou o console".
 */
export function requireOwnerActor(
  request: Request,
  config: AppConfig,
  actor: string | undefined,
  logger: Pick<PinoLogger, 'warn'>,
): string {
  const result = resolveOwnerActor(request, config, actor);
  if (result.ok) return result.actor;
  logger.warn(
    { event: 'worker_caller_refused', route: request.path, reason: result.reason },
    'operação do responsável recusada',
  );
  throw new ApiError(HttpStatus.FORBIDDEN, 'Sem permissão', 'actor_not_owner');
}

const WORKER_CALLERS_KEY = 'verax:workerCallers';

/** Marca a rota (ou o controlador) com os grupos que podem chamá-la. Sem a marca, a guarda recusa. */
export const WorkerCallers = (...groups: WorkerCallerGroup[]): ReturnType<typeof SetMetadata> =>
  SetMetadata(WORKER_CALLERS_KEY, groups);

/**
 * As identidades de quem chama o cp-worker, por papel. Na GCP, as contas de serviço da configuração (o Terraform as
 * deriva); fora dela (`CP_PLATFORM=aws`), as identidades fixas dos tokens internos (`internal-token.ts`): a do
 * cp-worker faz o papel das tasks e do Scheduler (a fila de passos e o relógio rodam no próprio worker), e não há
 * célula com assinatura push.
 */
export function callerIdentities(config: AppConfig): {
  worker: string | undefined;
  scheduler: string | undefined;
  public: string | undefined;
  admin: string | undefined;
  cellPush: readonly string[];
} {
  if (config.CP_PLATFORM === 'aws') {
    return {
      worker: INTERNAL_IDENTITIES.worker,
      scheduler: undefined,
      public: INTERNAL_IDENTITIES.public,
      admin: INTERNAL_IDENTITIES.admin,
      cellPush: [],
    };
  }
  return {
    worker: config.WORKER_SA_EMAIL,
    scheduler: config.SCHEDULER_SA_EMAIL,
    public: config.PUBLIC_SA_EMAIL,
    admin: config.ADMIN_SA_EMAIL,
    cellPush: config.CELL_PUSH_SA_EMAILS ?? [],
  };
}

/** Os e-mails aceitos para um grupo, em minúsculas (vazio quando a configuração não os tem: a rota recusa tudo). */
export function allowedCallers(config: AppConfig, groups: readonly WorkerCallerGroup[]): Set<string> {
  const identities = callerIdentities(config);
  const emails: (string | undefined)[] = [];
  for (const group of groups) {
    if (group === 'tasks') {
      emails.push(identities.worker, identities.scheduler, ...(config.OWNER_PRINCIPALS ?? []));
    } else if (group === 'owner') {
      emails.push(...(config.OWNER_PRINCIPALS ?? []));
    } else if (group === 'console') {
      emails.push(identities.admin);
    } else if (group === 'cell-push') {
      emails.push(...identities.cellPush);
    } else {
      emails.push(identities.public);
    }
  }
  return new Set(emails.filter((email) => email !== undefined).map((email) => email.toLowerCase()));
}

/**
 * A guarda das rotas internas: a identidade sai do cabeçalho que o Cloud Run conferiu (os dois juntos são recusados),
 * o token é do Google, para este serviço (`aud == WORKER_URL`), no prazo, com e-mail verificado e assinatura conferida
 * (quando o Cloud Run não a removeu), e o e-mail é do grupo da rota. Sem `WORKER_URL`, nada passa (503). Recusas vão
 * ao log só com a rota e o motivo, nunca o token nem o e-mail.
 */
@Injectable()
export class WorkerCallerGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    @Inject(WORKER_TOKEN_VERIFIER) private readonly verifier: WorkerTokenVerifier,
    @InjectPinoLogger(WorkerCallerGuard.name) private readonly logger: PinoLogger,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const groups = this.reflector.getAllAndOverride<WorkerCallerGroup[] | undefined>(WORKER_CALLERS_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);
    const request = context.switchToHttp().getRequest<Request>();
    const route = request.path;
    const audience = this.config.WORKER_URL;
    if (audience === undefined) {
      this.logger.warn({ event: 'worker_caller_unconfigured', route }, 'rota interna sem WORKER_URL');
      throw new ApiError(HttpStatus.SERVICE_UNAVAILABLE, 'Indisponível', 'worker_unconfigured');
    }
    const credential = selectValidatedCredential(request.headers);
    if (credential.kind !== 'single') {
      const reason = credential.kind === 'missing' ? 'missing_token' : 'ambiguous_credentials';
      this.logger.warn({ event: 'worker_caller_refused', route, reason }, 'chamada recusada');
      throw new ApiError(HttpStatus.UNAUTHORIZED, 'Não autenticado', 'unauthenticated');
    }
    const verification = await this.verifier.verify(credential.header, credential.value, audience);
    if (!verification.ok) {
      this.logger.warn(
        { event: 'worker_caller_refused', route, reason: verification.reason, header: credential.header },
        'chamada recusada',
      );
      throw new ApiError(HttpStatus.UNAUTHORIZED, 'Não autenticado', 'unauthenticated');
    }
    const email = verification.claims.email.toLowerCase();
    if (groups === undefined || !allowedCallers(this.config, groups).has(email)) {
      this.logger.warn(
        { event: 'worker_caller_refused', route, reason: 'caller_not_allowed' },
        'chamada recusada',
      );
      throw new ApiError(HttpStatus.FORBIDDEN, 'Sem permissão', 'forbidden');
    }
    (request as Request & { workerCaller?: string }).workerCaller = email;
    return true;
  }
}
