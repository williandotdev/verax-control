/**
 * Validador mínimo de JSON Schema (draft-07) para os testes conferirem a exportação contra o esquema oficial do OCSF
 * (`schema/`), sem dependência nova. Cobre só as palavras-chave que o JSON Schema exportado pelo servidor do OCSF usa
 * (`$ref` local, `type`, `properties`, `required`, `additionalProperties`, `enum`, `const`, `items`, `anyOf`, `oneOf`,
 * `allOf` e `not`) e recusa qualquer outra (`UnsupportedKeywordError`): um esquema novo com palavra-chave que este
 * validador não entende para o teste, em vez de passar sem conferir.
 *
 * Não entra no pacote publicado para as telas (o `index.ts` não o exporta): é ferramenta de teste.
 */

export interface SchemaIssue {
  /** Onde, no valor: `$.finding_info.uid`. */
  path: string;
  message: string;
}

export class UnsupportedKeywordError extends Error {
  constructor(keyword: string) {
    super(`palavra-chave de JSON Schema não suportada: ${keyword}`);
    this.name = 'UnsupportedKeywordError';
  }
}

type Schema = boolean | { readonly [keyword: string]: unknown };

/** Só anotação: não muda a validação. */
const ANNOTATIONS: ReadonlySet<string> = new Set(['$schema', '$id', '$comment', 'title', 'description']);
const ASSERTIONS: ReadonlySet<string> = new Set([
  '$defs',
  '$ref',
  'type',
  'properties',
  'required',
  'additionalProperties',
  'enum',
  'const',
  'items',
  'anyOf',
  'oneOf',
  'allOf',
  'not',
]);

const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

function matchesType(type: string, value: unknown): boolean {
  switch (type) {
    case 'object':
      return isPlainObject(value);
    case 'array':
      return Array.isArray(value);
    case 'string':
      return typeof value === 'string';
    case 'integer':
      return typeof value === 'number' && Number.isInteger(value);
    case 'number':
      return typeof value === 'number' && Number.isFinite(value);
    case 'boolean':
      return typeof value === 'boolean';
    case 'null':
      return value === null;
    default:
      throw new UnsupportedKeywordError(`type ${type}`);
  }
}

/** Igualdade de valores JSON (o `enum` e o `const` do OCSF só têm números e textos, mas não custa ser exata). */
function jsonEqual(a: unknown, b: unknown): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

function resolveRef(root: Schema, ref: string): Schema {
  const match = /^#\/\$defs\/([A-Za-z0-9_]+)$/.exec(ref);
  const name = match?.[1];
  const defs = isPlainObject(root) ? root['$defs'] : undefined;
  if (name === undefined || !isPlainObject(defs) || !Object.hasOwn(defs, name)) {
    throw new Error(`referência não encontrada: ${ref}`);
  }
  return defs[name] as Schema;
}

function check(root: Schema, schema: Schema, value: unknown, path: string, issues: SchemaIssue[]): void {
  if (schema === true) return;
  if (schema === false) {
    issues.push({ path, message: 'nenhum valor é aceito aqui' });
    return;
  }
  for (const keyword of Object.keys(schema)) {
    if (!ANNOTATIONS.has(keyword) && !ASSERTIONS.has(keyword)) throw new UnsupportedKeywordError(keyword);
  }
  // No draft-07, o `$ref` ignora as palavras-chave ao lado dele (no OCSF, só o `title`).
  if (typeof schema['$ref'] === 'string') {
    check(root, resolveRef(root, schema['$ref']), value, path, issues);
    return;
  }

  const type = schema['type'];
  if (type !== undefined) {
    const types = Array.isArray(type) ? (type as string[]) : [type as string];
    if (!types.some((candidate) => matchesType(candidate, value))) {
      issues.push({ path, message: `tipo esperado: ${types.join(' ou ')}` });
      return;
    }
  }
  if (Array.isArray(schema['enum']) && !schema['enum'].some((option) => jsonEqual(option, value))) {
    issues.push({ path, message: 'valor fora da lista do esquema' });
  }
  if ('const' in schema && !jsonEqual(schema['const'], value)) {
    issues.push({ path, message: 'valor diferente do fixo no esquema' });
  }

  if (isPlainObject(value)) {
    const properties = isPlainObject(schema['properties']) ? schema['properties'] : {};
    for (const name of Array.isArray(schema['required']) ? (schema['required'] as string[]) : []) {
      if (!Object.hasOwn(value, name)) issues.push({ path: `${path}.${name}`, message: 'obrigatório' });
    }
    for (const [name, child] of Object.entries(value)) {
      if (Object.hasOwn(properties, name)) {
        check(root, properties[name] as Schema, child, `${path}.${name}`, issues);
      } else if (schema['additionalProperties'] === false) {
        issues.push({ path: `${path}.${name}`, message: 'atributo fora do esquema' });
      } else if (isPlainObject(schema['additionalProperties'])) {
        check(root, schema['additionalProperties'], child, `${path}.${name}`, issues);
      }
    }
  }
  if (Array.isArray(value) && schema['items'] !== undefined) {
    if (Array.isArray(schema['items'])) throw new UnsupportedKeywordError('items em lista (tupla)');
    value.forEach((item, index) => check(root, schema['items'] as Schema, item, `${path}[${index}]`, issues));
  }

  const passes = (branch: Schema): boolean => {
    const branchIssues: SchemaIssue[] = [];
    check(root, branch, value, path, branchIssues);
    return branchIssues.length === 0;
  };
  if (Array.isArray(schema['anyOf']) && !(schema['anyOf'] as Schema[]).some(passes)) {
    issues.push({ path, message: 'nenhuma das alternativas do esquema (anyOf)' });
  }
  if (Array.isArray(schema['oneOf'])) {
    const matched = (schema['oneOf'] as Schema[]).filter(passes).length;
    if (matched !== 1)
      issues.push({ path, message: `${matched} alternativas em vez de exatamente uma (oneOf)` });
  }
  if (Array.isArray(schema['allOf'])) {
    for (const branch of schema['allOf'] as Schema[]) check(root, branch, value, path, issues);
  }
  if (schema['not'] !== undefined && passes(schema['not'] as Schema)) {
    issues.push({ path, message: 'valor que o esquema proíbe (not)' });
  }
}

/** Os problemas do valor contra o esquema (vazio: válido). */
export function validateJsonSchema(schema: Schema, value: unknown): SchemaIssue[] {
  const issues: SchemaIssue[] = [];
  check(schema, schema, value, '$', issues);
  return issues;
}
