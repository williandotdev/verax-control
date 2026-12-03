/**
 * A importação do estado do Firestore para o PostgreSQL do plano de controle na AWS (`CP_PLATFORM=aws`, 02/12/2026):
 * lê a exportação feita pela API REST do Firestore (um JSON `{exportedAt, documents: [{path, fields, ...}]}`, com os
 * valores no formato REST: `stringValue`, `integerValue`, `timestampValue`, `mapValue`...) e grava cada documento pelo
 * `PostgresDocumentStore`, no mesmo caminho (`tenants/<id>/transitions/<id>` vira a coleção
 * `tenants/<id>/transitions` e o id). Idempotente: cada documento é substituído inteiro (`set`), então rodar de novo
 * com a mesma exportação não muda nada. Imprime só as contagens por coleção, nunca o conteúdo.
 *
 * Uso (dentro do contêiner do plano de controle, com DATABASE_URL no ambiente):
 *
 *   node dist/cli/importar-firestore.js --arquivo=/caminho/firestore.json
 *   node dist/cli/importar-firestore.js --arquivo=/caminho/firestore.json --conferir   (só confere e conta)
 *
 * Saída: 0 feito, 2 uso inválido, 3 arquivo fora do formato ou erro do banco.
 */
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { assertCollectionPath, assertDocumentId, type DocumentData } from '../firestore/document-store.js';
import { createPostgresPool, PostgresDocumentStore } from '../firestore/postgres-document-store.js';

export const EXIT = { ok: 0, usage: 2, failed: 3 } as const;

/** Quantos documentos por transação. */
const BATCH = 50;

export class ImportFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ImportFormatError';
  }
}

/** Um valor no formato REST do Firestore, convertido para o do domínio (o que o SDK devolveria). */
export function fromRestValue(value: unknown, where: string): unknown {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new ImportFormatError(`valor fora do formato em ${where}`);
  }
  const entries = Object.entries(value);
  if (entries.length !== 1) throw new ImportFormatError(`valor fora do formato em ${where}`);
  const [kind, raw] = entries[0] as [string, unknown];
  switch (kind) {
    case 'nullValue':
      return null;
    case 'booleanValue':
      if (typeof raw !== 'boolean') break;
      return raw;
    case 'stringValue':
      if (typeof raw !== 'string') break;
      return raw;
    case 'integerValue': {
      const number = typeof raw === 'string' ? Number(raw) : raw;
      if (typeof number !== 'number' || !Number.isSafeInteger(number)) break;
      return number;
    }
    case 'doubleValue': {
      const number = typeof raw === 'string' ? Number(raw) : raw;
      if (typeof number !== 'number' || Number.isNaN(number)) break;
      return number;
    }
    case 'timestampValue': {
      if (typeof raw !== 'string') break;
      const date = new Date(raw);
      if (Number.isNaN(date.getTime())) break;
      return date;
    }
    case 'mapValue': {
      if (raw === null || typeof raw !== 'object') break;
      return fromRestFields((raw as { fields?: unknown }).fields ?? {}, where);
    }
    case 'arrayValue': {
      if (raw === null || typeof raw !== 'object') break;
      const values = (raw as { values?: unknown }).values ?? [];
      if (!Array.isArray(values)) break;
      return values.map((item, index) => fromRestValue(item, `${where}[${index}]`));
    }
    default:
      throw new ImportFormatError(`tipo ${kind} não suportado em ${where}`);
  }
  throw new ImportFormatError(`valor fora do formato em ${where}`);
}

export function fromRestFields(fields: unknown, where: string): DocumentData {
  if (fields === null || typeof fields !== 'object' || Array.isArray(fields)) {
    throw new ImportFormatError(`campos fora do formato em ${where}`);
  }
  const result: DocumentData = {};
  for (const [key, value] of Object.entries(fields)) result[key] = fromRestValue(value, `${where}.${key}`);
  return result;
}

export interface ImportedDocument {
  collection: string;
  id: string;
  data: DocumentData;
}

/** Os documentos da exportação, conferidos e convertidos (sem gravar nada). */
export function parseExport(text: string): ImportedDocument[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new ImportFormatError('o arquivo não é JSON');
  }
  const documents = (parsed as { documents?: unknown } | null)?.documents;
  if (!Array.isArray(documents)) throw new ImportFormatError('sem a lista documents');
  return documents.map((document, index) => {
    const path = (document as { path?: unknown } | null)?.path;
    if (typeof path !== 'string') throw new ImportFormatError(`documento ${index} sem path`);
    const segments = path.split('/');
    const id = segments.pop() ?? '';
    const collection = segments.join('/');
    try {
      assertCollectionPath(collection);
      assertDocumentId(id);
    } catch {
      throw new ImportFormatError(`documento ${index} com caminho inválido`);
    }
    return { collection, id, data: fromRestFields((document as { fields?: unknown }).fields ?? {}, path) };
  });
}

/** A contagem por coleção, com os ids do meio trocados por `*` (`tenants/*\/transitions`). */
export function countByCollection(documents: readonly ImportedDocument[]): Map<string, number> {
  const counts = new Map<string, number>();
  for (const { collection } of documents) {
    const key = collection
      .split('/')
      .map((segment, index) => (index % 2 === 1 ? '*' : segment))
      .join('/');
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return new Map([...counts.entries()].sort(([a], [b]) => (a < b ? -1 : 1)));
}

export async function importDocuments(
  store: PostgresDocumentStore,
  documents: readonly ImportedDocument[],
): Promise<void> {
  for (let start = 0; start < documents.length; start += BATCH) {
    const batch = documents.slice(start, start + BATCH);
    await store.runTransaction((tx) => {
      for (const document of batch) tx.set(document.collection, document.id, document.data);
      return Promise.resolve();
    });
  }
}

export interface ImportIo {
  argv: readonly string[];
  env: Readonly<Record<string, string | undefined>>;
  out: (line: string) => void;
  readFile?: (path: string) => string;
  openStore?: (url: string) => { store: PostgresDocumentStore; close: () => Promise<void> };
}

export async function main(io: ImportIo): Promise<number> {
  let args;
  try {
    args = parseArgs({
      args: [...io.argv],
      options: { arquivo: { type: 'string' }, conferir: { type: 'boolean', default: false } },
      strict: true,
      allowPositionals: false,
    }).values;
  } catch {
    io.out('Uso: importar-firestore --arquivo=<exportação.json> [--conferir]');
    return EXIT.usage;
  }
  if (args.arquivo === undefined) {
    io.out('Informe --arquivo=<exportação.json>.');
    return EXIT.usage;
  }
  let documents: ImportedDocument[];
  try {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- o arquivo que o operador passou, não um request
    documents = parseExport((io.readFile ?? ((path) => readFileSync(path, 'utf8')))(args.arquivo));
  } catch (error) {
    io.out(
      `Exportação recusada: ${error instanceof ImportFormatError ? error.message : 'arquivo ilegível'}.`,
    );
    return EXIT.failed;
  }
  for (const [collection, count] of countByCollection(documents)) io.out(`${collection}: ${count}`);
  io.out(`total: ${documents.length}`);
  if (args.conferir) return EXIT.ok;

  const url = io.env['DATABASE_URL'];
  if (url === undefined || url === '') {
    io.out('DATABASE_URL não definida: nada foi gravado.');
    return EXIT.usage;
  }
  const opened =
    io.openStore?.(url) ??
    ((): { store: PostgresDocumentStore; close: () => Promise<void> } => {
      const pool = createPostgresPool(url);
      return { store: new PostgresDocumentStore(pool), close: () => pool.end() };
    })();
  try {
    await opened.store.ensureSchema();
    await importDocuments(opened.store, documents);
    io.out(`Importados: ${documents.length} documentos.`);
    return EXIT.ok;
  } catch (error) {
    io.out(
      `Erro do banco: ${error instanceof Error ? error.name : 'desconhecido'}. A importação pode ser repetida.`,
    );
    return EXIT.failed;
  } finally {
    await opened.close();
  }
}

if (import.meta.main) {
  process.exitCode = await main({
    argv: process.argv.slice(2),
    env: process.env,
    out: (line) => console.log(line),
  });
}
