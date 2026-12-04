import 'reflect-metadata';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import type { STSClient } from '@aws-sdk/client-sts';
import { isReaderExternalId, isAwsRegion } from '@verax/shared';
import { z } from 'zod';
import { AssumeRoleCredentials } from '../aws/assume-role-credentials.js';
import { findWazuhSourceRows } from '../aws/wazuh-sources.js';
import { AwsConnectionError, type AwsReaderCredentials, STS_FALLBACK_REGION } from '../aws/web-identity.js';
import { foreignAwsVariables, requiresVerifiedTls } from '../common/config/env.schema.js';
import { loadEnvFileForLocalDevelopment } from '../common/config/load-env-file.js';
import { errorKind } from '../common/logger/error-kind.js';
import { PrismaService } from '../common/prisma/prisma.service.js';
import { parsePrivateKeys, type VaultKeyring } from '../credentials/credential-keys.js';
import {
  AwsAccessKey,
  CredentialVaultError,
  credentialBinding,
  open,
} from '../credentials/credential-vault.js';
import type { Prisma } from '../generated/prisma/client.js';

/**
 * As sessões da AWS do Wazuh fora da GCP, na saída padrão: o arquivo `sessions` da pasta do manager, que o
 * `infra/node/bin/aws-token.sh` confere linha a linha e grava na pasta que o manager monta em `/root/.aws`. Para cada
 * conta AWS que o manager lê (a mesma lista do `wazuh-sources`), uma sessão de 1 hora, com a validade dela: o profile
 * da conta a pede ao `infra/wazuh/scripts/aws-session.py` (`credential_process`), e o botocore volta a pedir quando ela
 * está perto de vencer, no meio de uma execução longa do módulo. Só a sessão é impressa. Dois modos
 * (`docs/ARQUITETURA.md`, "Cofre de credenciais" e "Nó na AWS"):
 *
 * - **VM própria do cliente** (`NODE_PLATFORM=vm`, sem argumento): roda no job `aws-sessions` do
 *   `infra/node/compose.vault.yaml` (imagem da API, ambiente do worker, a rede do banco e o cofre de credenciais). A
 *   chave do usuário IAM de leitura de cada conta sai do cofre só aqui e é trocada por uma sessão (`GetSessionToken`, no
 *   STS de us-east-1): a chave de longo prazo nunca chega ao manager, e a sessão herda as permissões (e as negações) do
 *   usuário. A sessão do `GetSessionToken` não chama o IAM, e o Wazuh só lê o S3 (e o KMS por ele).
 * - **Nó na AWS** (`NODE_PLATFORM=aws`, com `--assume-role`): roda dentro do worker (`docker compose exec`), o único
 *   contêiner que alcança o metadata da EC2, com o ambiente dele. A sessão de cada conta sai do `AssumeRole` no papel de
 *   leitura, com o papel da instância e o ExternalId do nó (`AssumeRoleCredentials`), na sessão do Wazuh
 *   (`verax-control-wazuh`) e no STS da primeira região da conta (us-east-1, se ela o desligou). Nenhuma chave existe.
 *
 * Uma conta sem chave, com a entrada recusada ou com o STS fora fica de fora (o profile dela fica sem sessão, e a
 * conferência da conexão já mostra o problema); no erro padrão, só as contagens e os tipos dos erros, nunca a conta, a
 * chave nem a sessão. Um erro do banco ou do cofre sai com o código 1 e nada na saída padrão: o aws-token.sh então
 * mantém as sessões anteriores.
 */

/**
 * As sessões valem 1 hora (o mínimo do STS é 15 min, e 1 hora é o máximo de uma sessão de papel encadeado); o timer do
 * host as renova a cada 10 min.
 */
export const WAZUH_SESSION_SECONDS = 3600;
/**
 * A folga de relógio aceita na validade de uma sessão: a diferença que o S3 tolera numa requisição assinada (além dela,
 * nada funcionaria). O `aws-token.sh` e o `aws-session.py` conferem a validade com a mesma folga.
 */
export const WAZUH_SESSION_CLOCK_SKEW_SECONDS = 900;
/** O nome da sessão do Wazuh no CloudTrail do cliente: `assumed-role/verax-control-reader/verax-control-wazuh`. */
export const WAZUH_SESSION_NAME = 'verax-control-wazuh';
/** O argumento do modo do nó na AWS. */
export const ASSUME_ROLE_FLAG = '--assume-role';
const STS_REGION = 'us-east-1';

const cliEnvSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('production'),
    DATABASE_URL: z.string().regex(/^postgres(ql)?:\/\/.+/),
    CREDENTIALS_PRIVATE_KEYS_FILE: z.string().min(1),
    CREDENTIALS_KEY_CURRENT: z.coerce.number().int().min(1),
  })
  .refine((env) => env.NODE_ENV !== 'production' || requiresVerifiedTls(env.DATABASE_URL), {
    path: ['DATABASE_URL'],
    error: 'deve usar sslmode=verify-full em produção',
  });

/** O ambiente do modo do nó na AWS: o do worker, sem o cofre (a AWS não passa por ele). */
const assumeRoleEnvSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('production'),
    DATABASE_URL: z.string().regex(/^postgres(ql)?:\/\/.+/),
    NODE_PLATFORM: z.literal('aws'),
    AWS_READER_EXTERNAL_ID: z.string().max(64).refine(isReaderExternalId),
  })
  .refine((env) => env.NODE_ENV !== 'production' || requiresVerifiedTls(env.DATABASE_URL), {
    path: ['DATABASE_URL'],
    error: 'deve usar sslmode=verify-full em produção',
  });

/**
 * A sessão que o STS devolve, conferida antes de ir para o arquivo (o aws-token.sh confere de novo). A validade vai
 * junto: é por ela que o botocore do manager sabe quando pedir a sessão seguinte.
 */
const sessionSchema = z.object({
  AccessKeyId: z.string().regex(/^ASIA[A-Z0-9]{16}$/),
  SecretAccessKey: z.string().regex(/^[A-Za-z0-9/+]{40}$/),
  SessionToken: z.string().regex(/^[A-Za-z0-9/+=]{16,4096}$/),
  Expiration: z.date(),
});
type WazuhSession = z.infer<typeof sessionSchema>;

/**
 * A sessão conferida, ou por que ela fica de fora: `bad_response`, se alguma das quatro partes está fora do formato;
 * `bad_expiration`, se a validade não está no futuro, a no máximo 1 hora daqui (mais a folga de relógio). Uma validade
 * maior faria o botocore do manager não pedir outra sessão a tempo; uma menor que agora é o relógio do nó fora do lugar.
 */
function checkedSession(candidate: unknown, now: Date): WazuhSession | 'bad_response' | 'bad_expiration' {
  const session = sessionSchema.safeParse(candidate);
  if (!session.success) return 'bad_response';
  const seconds = (session.data.Expiration.getTime() - now.getTime()) / 1000;
  return seconds > 0 && seconds <= WAZUH_SESSION_SECONDS + WAZUH_SESSION_CLOCK_SKEW_SECONDS
    ? session.data
    : 'bad_expiration';
}

/** A validade no arquivo: UTC, sem a fração de segundo (`2026-12-04T15:00:00Z`). */
export function sessionExpiration(expiration: Date): string {
  return expiration.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** O STS com a chave de uma conta (os testes trocam por um falso). */
export type SessionSts = (key: AwsAccessKey) => Promise<Pick<STSClient, 'send'>>;

const sdkSts: SessionSts = async (key) => {
  const { STSClient } = await import('@aws-sdk/client-sts');
  return new STSClient({
    region: STS_REGION,
    maxAttempts: 2,
    requestHandler: { connectionTimeout: 3_000, requestTimeout: 10_000 },
    credentials: { accessKeyId: key.accessKeyId, secretAccessKey: key.secret() },
  });
};

export interface SessionsReport {
  /** O arquivo das sessões (vazio sem conta). */
  content: string;
  accounts: number;
  written: number;
  /** As contas que ficaram de fora, por tipo do erro (`key_missing`, `InvalidClientTokenId`, `trust_denied`...). */
  skipped: Record<string, number>;
}

/**
 * O bloco da sessão de uma conta no arquivo: o nome é o do profile do `config` que o gerador escreve, e as linhas, nesta
 * ordem, são as que o `aws-token.sh` e o `aws-session.py` conferem.
 */
function profileBlock(accountId: string, session: WazuhSession): string {
  return [
    `[verax-${accountId}]`,
    `aws_access_key_id = ${session.AccessKeyId}`,
    `aws_secret_access_key = ${session.SecretAccessKey}`,
    `aws_session_token = ${session.SessionToken}`,
    `expiration = ${sessionExpiration(session.Expiration)}`,
  ].join('\n');
}

/** O relatório a partir dos blocos e das contas de fora. */
function reportOf(blocks: string[], accounts: number, skipped: Record<string, number>): SessionsReport {
  return {
    content: blocks.length > 0 ? `${blocks.join('\n\n')}\n` : '',
    accounts,
    written: blocks.length,
    skipped,
  };
}

/** O arquivo das sessões, com uma por conta que o manager lê (VM própria: a chave do cofre). */
export async function awsSessions(
  db: Prisma.TransactionClient,
  keyring: VaultKeyring,
  sts: SessionSts = sdkSts,
  tenantIds?: readonly string[],
  now: () => Date = () => new Date(),
): Promise<SessionsReport> {
  const { GetSessionTokenCommand } = await import('@aws-sdk/client-sts');
  const rows = await findWazuhSourceRows(db, tenantIds);
  const blocks: string[] = [];
  const skipped: Record<string, number> = {};
  const skip = (kind: string) => {
    skipped[kind] = (skipped[kind] ?? 0) + 1;
  };
  for (const row of rows) {
    const account = await db.cloudAccount.findUnique({
      where: { id: row.id },
      select: {
        id: true,
        tenantId: true,
        accountId: true,
        credential: { select: { kind: true, ciphertext: true } },
      },
    });
    const credential = account?.credential;
    if (account == null || credential == null || credential.kind !== 'aws_access_key') {
      skip('key_missing');
      continue;
    }
    let key: AwsAccessKey;
    try {
      const opened = open(
        keyring,
        credentialBinding({ ...account, provider: 'aws' }, credential.kind),
        credential.ciphertext,
      );
      if (!(opened instanceof AwsAccessKey)) throw new CredentialVaultError('payload_invalid');
      key = opened;
    } catch (error) {
      if (!(error instanceof CredentialVaultError)) throw error;
      skip(`vault_${error.code}`);
      continue;
    }
    const client = await sts(key);
    try {
      const response = await client.send(
        new GetSessionTokenCommand({ DurationSeconds: WAZUH_SESSION_SECONDS }),
      );
      const session = checkedSession(response.Credentials, now());
      if (typeof session === 'string') {
        skip(session);
        continue;
      }
      blocks.push(profileBlock(account.accountId, session));
    } catch (error) {
      skip(errorKind(error));
    } finally {
      (client as { destroy?: () => void }).destroy?.();
    }
  }
  return reportOf(blocks, rows.length, skipped);
}

/**
 * O arquivo das sessões no nó na AWS: a sessão de cada conta que o manager lê sai do papel de leitura dela
 * (`credentials.session`, o `AssumeRole` com o papel da instância e o ExternalId), no STS da primeira região válida da
 * conta, a do profile (sem nenhuma, us-east-1). Uma conta com a entrada recusada fica de fora com o código da conexão
 * (`trust_denied`, `region_disabled`...), e nada mais dela.
 */
export async function awsAssumedRoleSessions(
  db: Prisma.TransactionClient,
  credentials: AwsReaderCredentials,
  tenantIds?: readonly string[],
  now: () => Date = () => new Date(),
): Promise<SessionsReport> {
  const rows = await findWazuhSourceRows(db, tenantIds);
  const blocks: string[] = [];
  const skipped: Record<string, number> = {};
  const skip = (kind: string) => {
    skipped[kind] = (skipped[kind] ?? 0) + 1;
  };
  for (const row of rows) {
    const region = row.regions.find(isAwsRegion) ?? STS_FALLBACK_REGION;
    try {
      const identity = (await credentials.session(row.accountId, region)).credentials.identity();
      const session = checkedSession(
        {
          AccessKeyId: identity.accessKeyId,
          SecretAccessKey: identity.secretAccessKey,
          SessionToken: identity.sessionToken,
          Expiration: identity.expiration,
        },
        now(),
      );
      if (typeof session === 'string') {
        skip(session);
        continue;
      }
      blocks.push(profileBlock(row.accountId, session));
    } catch (error) {
      skip(error instanceof AwsConnectionError ? error.code : errorKind(error));
    }
  }
  return reportOf(blocks, rows.length, skipped);
}

/** O resumo no erro padrão: só as contagens e os tipos dos erros. */
function printReport(report: SessionsReport): void {
  process.stdout.write(report.content);
  const skipped = Object.entries(report.skipped)
    .map(([kind, count]) => `${kind}=${count}`)
    .join(', ');
  console.error(
    `aws-sessions: ${report.written} de ${report.accounts} conta(s) AWS com sessão${skipped ? ` (de fora: ${skipped})` : ''}.`,
  );
}

/** VM própria: as chaves do cofre, lidas do arquivo do tmpfs. */
async function mainAccessKeys(): Promise<void> {
  const env = cliEnvSchema.safeParse(process.env);
  if (!env.success) {
    // Só os nomes das variáveis, nunca os valores (a URL do banco tem a senha).
    console.error('aws-sessions: DATABASE_URL ou as chaves do cofre ausentes ou fora do formato.');
    process.exit(1);
  }
  let keyring: VaultKeyring;
  try {
    const file = env.data.CREDENTIALS_PRIVATE_KEYS_FILE;
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- o arquivo do tmpfs que o start.sh escreve
    const content = readFileSync(file, 'utf8');
    keyring = parsePrivateKeys(content, env.data.CREDENTIALS_KEY_CURRENT);
  } catch (error) {
    console.error(`aws-sessions: as chaves do cofre não abriram (${errorKind(error)}).`);
    process.exit(1);
  }
  const prisma = new PrismaService(env.data);
  try {
    printReport(await awsSessions(prisma, keyring));
  } catch (error) {
    console.error(`aws-sessions: falha ao ler as contas AWS do banco (${errorKind(error)}).`);
    process.exitCode = 1;
  } finally {
    await prisma.$disconnect();
  }
}

/** Nó na AWS: o papel da instância (dentro do worker) e o ExternalId do ambiente dele. */
async function mainAssumeRole(): Promise<void> {
  const foreign = foreignAwsVariables(process.env);
  if (foreign.length > 0) {
    console.error(
      `aws-sessions: variáveis da AWS que não existem no nó na AWS (${foreign.join(', ')}): a credencial é só o papel da instância.`,
    );
    process.exit(1);
  }
  const env = assumeRoleEnvSchema.safeParse(process.env);
  if (!env.success) {
    // Só os nomes das variáveis, nunca os valores (a URL do banco tem a senha).
    console.error(
      'aws-sessions: DATABASE_URL, NODE_PLATFORM=aws ou AWS_READER_EXTERNAL_ID ausentes ou fora do formato.',
    );
    process.exit(1);
  }
  const credentials = new AssumeRoleCredentials({
    externalId: env.data.AWS_READER_EXTERNAL_ID,
    sessionName: WAZUH_SESSION_NAME,
    // Só a mensagem fixa (a região não é dado de cliente, mas o arquivo já basta).
    logger: { warn: (_fields, message) => console.error(`aws-sessions: ${message}`) },
  });
  const prisma = new PrismaService(env.data);
  try {
    printReport(await awsAssumedRoleSessions(prisma, credentials));
  } catch (error) {
    console.error(`aws-sessions: falha ao ler as contas AWS do banco (${errorKind(error)}).`);
    process.exitCode = 1;
  } finally {
    await prisma.$disconnect();
  }
}

async function main(): Promise<void> {
  loadEnvFileForLocalDevelopment();
  const args = process.argv.slice(2);
  if (args.length === 0) return mainAccessKeys();
  if (args.length === 1 && args[0] === ASSUME_ROLE_FLAG) return mainAssumeRole();
  console.error(`aws-sessions: uso: aws-sessions.js [${ASSUME_ROLE_FLAG}]`);
  process.exit(2);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  void main();
}
