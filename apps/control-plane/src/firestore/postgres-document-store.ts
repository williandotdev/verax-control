import { AsyncLocalStorage } from 'node:async_hooks';
import pg from 'pg';
import {
  assertCollectionPath,
  assertDocumentId,
  DocumentAlreadyExistsError,
  type DocumentData,
  type DocumentQuery,
  type DocumentStore,
  type DocumentTransaction,
  NestedTransactionError,
  ReadAfterWriteError,
  type StoredDocument,
} from './document-store.js';
import {
  assertSupportedQuery,
  cloneDocument,
  evaluateQuery,
  randomDocumentId,
} from './memory-document-store.js';

/**
 * `DocumentStore` sobre o PostgreSQL (plano de controle na AWS, `CP_PLATFORM=aws`): a mesma fronteira do Firestore,
 * numa tabela só, `cp_documents (collection, id, data jsonb)`. Os mesmos testes de contrato do dublê e do emulador
 * rodam contra um Postgres real (`test/postgres-document-store.test.ts`).
 *
 * - Consulta: lê a coleção inteira e filtra, ordena e limita em JS com a mesma lógica do dublê (`evaluateQuery`). O
 *   volume do plano de controle é pequeno (centenas de documentos); índice nenhum além da chave primária.
 * - Transação: `SERIALIZABLE`, com as escritas guardadas até o fim (todas as leituras antes de todas as escritas, como
 *   no Firestore). Conflito de serialização (40001) ou impasse (40P01) repete a função do zero, até 5 vezes, como o
 *   SDK do Firestore faz na contenção; erro lançado pela função desfaz e é repassado sem nova tentativa.
 * - `create` sobre documento existente falha no commit com `DocumentAlreadyExistsError`, sem gravar nada.
 * - Valores: os mesmos do dublê (objetos simples, arrays, primitivos e `Date`). O JSON guarda `Date` como
 *   `{"$date": "<ISO 8601>"}`; uma chave de objeto que comece com `$` ganha mais um `$` na gravação (e perde na
 *   leitura), então nenhum dado do domínio se confunde com uma data.
 */

/** A tabela, criada por `ensureSchema` (idempotente) na partida de cada papel e pela importação. */
export const DOCUMENTS_TABLE = 'cp_documents';

const SCHEMA_SQL = `CREATE TABLE IF NOT EXISTS ${DOCUMENTS_TABLE} (
  collection text NOT NULL,
  id text NOT NULL,
  data jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (collection, id)
)`;

/**
 * As instruções de criação rodam numa transação sob uma trava consultiva: os três papéis sobem juntos, e
 * `CREATE TABLE IF NOT EXISTS` concorrente falha no catálogo (`pg_type`) sem a trava. Tudo pela conexão, sem arquivo.
 */
const SCHEMA_LOCK = 7_461_001;

export async function runSchemaStatements(pool: pg.Pool, statements: readonly string[]): Promise<void> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock($1)', [SCHEMA_LOCK]);
    for (const statement of statements) await client.query(statement);
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

const MAX_ATTEMPTS = 5;
const RETRYABLE_CODES = new Set(['40001', '40P01']);
const DATE_KEY = '$date';

/** Codifica um valor do domínio para o JSON da coluna `data`. */
export function encodeValue(value: unknown): unknown {
  if (value instanceof Date) return { [DATE_KEY]: value.toISOString() };
  if (Array.isArray(value)) return value.map(encodeValue);
  if (value !== null && typeof value === 'object') {
    const result: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value)) {
      if (item === undefined) continue;
      result[key.startsWith('$') ? `$${key}` : key] = encodeValue(item);
    }
    return result;
  }
  return value;
}

/** O inverso de `encodeValue`. */
export function decodeValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(decodeValue);
  if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value);
    if (entries.length === 1 && entries[0]?.[0] === DATE_KEY && typeof entries[0][1] === 'string') {
      const date = new Date(entries[0][1]);
      if (Number.isNaN(date.getTime())) throw new TypeError('data inválida no documento');
      return date;
    }
    const result: Record<string, unknown> = {};
    for (const [key, item] of entries) result[key.startsWith('$$') ? key.slice(1) : key] = decodeValue(item);
    return result;
  }
  return value;
}

function decodeDocument(value: unknown): DocumentData {
  const decoded = decodeValue(value);
  if (decoded === null || typeof decoded !== 'object' || Array.isArray(decoded)) {
    throw new TypeError('documento fora do formato no Postgres');
  }
  return decoded as DocumentData;
}

/** O que precisa de uma conexão: o `Pool` fora da transação, o cliente dela dentro. */
type Queryable = Pick<pg.PoolClient, 'query'>;

async function readOne(db: Queryable, collection: string, id: string): Promise<DocumentData | undefined> {
  const result = await db.query<{ data: unknown }>(
    `SELECT data FROM ${DOCUMENTS_TABLE} WHERE collection = $1 AND id = $2`,
    [collection, id],
  );
  const row = result.rows[0];
  return row === undefined ? undefined : decodeDocument(row.data);
}

async function readCollection(
  db: Queryable,
  collection: string,
  query: DocumentQuery,
): Promise<StoredDocument[]> {
  const result = await db.query<{ id: string; data: unknown }>(
    `SELECT id, data FROM ${DOCUMENTS_TABLE} WHERE collection = $1`,
    [collection],
  );
  return evaluateQuery(
    result.rows.map((row) => [row.id, decodeDocument(row.data)] as const),
    query,
  );
}

function sqlStateOf(error: unknown): string | undefined {
  const code = typeof error === 'object' && error !== null ? (error as { code?: unknown }).code : undefined;
  return typeof code === 'string' ? code : undefined;
}

interface PendingWrite {
  kind: 'create' | 'set' | 'delete';
  collection: string;
  id: string;
  data?: DocumentData;
}

export class PostgresDocumentStore implements DocumentStore {
  private readonly insideTransaction = new AsyncLocalStorage<true>();

  constructor(private readonly pool: pg.Pool) {}

  /** Cria a tabela se não existir. Idempotente. */
  async ensureSchema(): Promise<void> {
    await runSchemaStatements(this.pool, [SCHEMA_SQL]);
  }

  get(collection: string, id: string): Promise<DocumentData | undefined> {
    assertCollectionPath(collection);
    assertDocumentId(id);
    return readOne(this.pool, collection, id);
  }

  query(collection: string, query: DocumentQuery = {}): Promise<StoredDocument[]> {
    assertCollectionPath(collection);
    try {
      assertSupportedQuery(collection, query, undefined);
    } catch (error) {
      return Promise.reject(error instanceof Error ? error : new Error(String(error)));
    }
    return readCollection(this.pool, collection, query);
  }

  async runTransaction<T>(fn: (tx: DocumentTransaction) => Promise<T>): Promise<T> {
    if (this.insideTransaction.getStore() === true) throw new NestedTransactionError();
    for (let attempt = 1; ; attempt += 1) {
      try {
        return await this.insideTransaction.run(true, () => this.attempt(fn));
      } catch (error) {
        const code = sqlStateOf(error);
        if (code === undefined || !RETRYABLE_CODES.has(code) || attempt >= MAX_ATTEMPTS) throw error;
      }
    }
  }

  newId(): string {
    return randomDocumentId();
  }

  /** Fecha o pool (fim do processo, fim dos testes). */
  async close(): Promise<void> {
    await this.pool.end();
  }

  private async attempt<T>(fn: (tx: DocumentTransaction) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    let open = false;
    try {
      await client.query('BEGIN ISOLATION LEVEL SERIALIZABLE');
      open = true;
      const tx = new PostgresTransaction(client);
      const result = await fn(tx);
      await this.commit(client, tx.writes);
      open = false;
      return result;
    } finally {
      if (open) await client.query('ROLLBACK').catch(() => undefined);
      client.release();
    }
  }

  /** Aplica as escritas e confirma; `create` repetido desfaz tudo e lança `DocumentAlreadyExistsError`. */
  private async commit(client: pg.PoolClient, writes: readonly PendingWrite[]): Promise<void> {
    const conflicts: string[] = [];
    for (const write of writes) {
      if (write.kind === 'delete') {
        await client.query(`DELETE FROM ${DOCUMENTS_TABLE} WHERE collection = $1 AND id = $2`, [
          write.collection,
          write.id,
        ]);
        continue;
      }
      const data = JSON.stringify(encodeValue(write.data ?? {}));
      if (write.kind === 'create') {
        const inserted = await client.query(
          `INSERT INTO ${DOCUMENTS_TABLE} (collection, id, data) VALUES ($1, $2, $3::jsonb)
           ON CONFLICT (collection, id) DO NOTHING RETURNING id`,
          [write.collection, write.id, data],
        );
        if (inserted.rowCount === 0) conflicts.push(`${write.collection}/${write.id}`);
        continue;
      }
      await client.query(
        `INSERT INTO ${DOCUMENTS_TABLE} (collection, id, data) VALUES ($1, $2, $3::jsonb)
         ON CONFLICT (collection, id) DO UPDATE SET data = EXCLUDED.data, updated_at = now()`,
        [write.collection, write.id, data],
      );
    }
    if (conflicts.length > 0) {
      await client.query('ROLLBACK');
      throw new DocumentAlreadyExistsError(conflicts);
    }
    await client.query('COMMIT');
  }
}

class PostgresTransaction implements DocumentTransaction {
  readonly writes: PendingWrite[] = [];

  constructor(private readonly client: pg.PoolClient) {}

  get(collection: string, id: string): Promise<DocumentData | undefined> {
    if (this.writes.length > 0) return Promise.reject(new ReadAfterWriteError());
    assertCollectionPath(collection);
    assertDocumentId(id);
    return readOne(this.client, collection, id);
  }

  query(collection: string, query: DocumentQuery = {}): Promise<StoredDocument[]> {
    if (this.writes.length > 0) return Promise.reject(new ReadAfterWriteError());
    assertCollectionPath(collection);
    try {
      assertSupportedQuery(collection, query, undefined);
    } catch (error) {
      return Promise.reject(error instanceof Error ? error : new Error(String(error)));
    }
    return readCollection(this.client, collection, query);
  }

  create(collection: string, id: string, data: DocumentData): void {
    this.push({ kind: 'create', collection, id, data: cloneDocument(data) });
  }

  set(collection: string, id: string, data: DocumentData): void {
    this.push({ kind: 'set', collection, id, data: cloneDocument(data) });
  }

  delete(collection: string, id: string): void {
    this.push({ kind: 'delete', collection, id });
  }

  private push(write: PendingWrite): void {
    assertCollectionPath(write.collection);
    assertDocumentId(write.id);
    this.writes.push(write);
  }
}

/** O pool a partir da URL do banco (`DATABASE_URL`), com o tamanho pequeno de um serviço do plano de controle. */
export function createPostgresPool(connectionString: string): pg.Pool {
  return new pg.Pool({ connectionString, max: 5, idleTimeoutMillis: 30_000 });
}
