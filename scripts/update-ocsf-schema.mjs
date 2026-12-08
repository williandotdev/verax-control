// Gera o recorte do esquema oficial do OCSF que os testes da exportação usam (packages/shared/src/ocsf/schema/) a partir
// do JSON Schema que o servidor oficial publica para cada classe. Não acessa a rede: quem roda baixa os arquivos (os
// endereços e a licença estão em packages/shared/src/ocsf/schema/README.md).
//
//   node scripts/update-ocsf-schema.mjs <pasta com os JSON baixados> packages/shared/src/ocsf/schema
//
// A pasta de entrada tem, de cada classe, o arquivo sem perfil (`<classe>.json`, baixado com `?profiles=`) e, das que o
// exportador emite com a nuvem, o do perfil `cloud` (`<classe>.cloud.json`, com `?profiles=cloud`).
//
// O recorte só tira atributos opcionais que a exportação não emite, e só de objetos fechados (`additionalProperties:
// false`): o que sobra fica mais estrito que o oficial, então um registro que passa no recorte passa no esquema inteiro.
// Tipos, listas de valores, obrigatórios e as regras `anyOf`/`oneOf` dos atributos que ficam são os do arquivo oficial.
// Um atributo da lista abaixo que não existe no oficial para tudo, sem escrever nada (erro de digitação ou esquema
// mudou). Emitir um atributo novo pede acrescentá-lo aqui e gerar de novo.
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import process from 'node:process';
import { format, resolveConfig } from 'prettier';

/** A versão do OCSF da exportação (`OCSF_VERSION` em packages/shared/src/ocsf/ocsf-enums.ts). */
const VERSION = '1.10.0';

/** As classes e os perfis gerados: o nome do arquivo de saída é o mesmo da entrada. */
const FILES = [
  { cls: 'detection_finding', file: 'detection_finding.json', cloud: false },
  { cls: 'detection_finding', file: 'detection_finding.cloud.json', cloud: true },
  { cls: 'vulnerability_finding', file: 'vulnerability_finding.json', cloud: false },
  { cls: 'vulnerability_finding', file: 'vulnerability_finding.cloud.json', cloud: true },
  { cls: 'incident_finding', file: 'incident_finding.json', cloud: false },
];

const EVENT_BASE = [
  'activity_id',
  'activity_name',
  'category_uid',
  'category_name',
  'class_uid',
  'class_name',
  'type_uid',
  'type_name',
  'time',
  'severity_id',
  'severity',
  'status_id',
  'status',
  'status_code',
  'message',
  'start_time',
  'end_time',
  'metadata',
  'observables',
  'unmapped',
];

/** Os atributos que a exportação emite, por classe e por objeto (os obrigatórios do oficial ficam sempre). */
const ALLOWED = {
  detection_finding: [
    ...EVENT_BASE,
    'status_detail',
    'is_alert',
    'finding_info',
    'cloud',
    'resources',
    'evidences',
  ],
  vulnerability_finding: [
    ...EVENT_BASE,
    'status_detail',
    'finding_info',
    'cloud',
    'resources',
    'vulnerabilities',
  ],
  incident_finding: [
    ...EVENT_BASE,
    'desc',
    'resolved_time',
    'verdict_id',
    'verdict',
    'assignee',
    'assignee_group',
    'finding_info_list',
    'attacks',
    'src_url',
  ],
  metadata: ['version', 'profiles', 'product', 'tenant_uid'],
  product: ['name', 'vendor_name'],
  finding_info: [
    'uid',
    'title',
    'types',
    'data_sources',
    'analytic',
    'attacks',
    'created_time',
    'modified_time',
    'first_seen_time',
    'last_seen_time',
    'src_url',
  ],
  analytic: ['type_id', 'type', 'uid'],
  attack: ['tactic', 'technique', 'sub_technique'],
  tactic: ['uid', 'name'],
  technique: ['uid', 'name'],
  sub_technique: ['uid', 'name'],
  cloud: ['provider', 'account', 'region', 'project_uid'],
  account: ['uid', 'type_id', 'type'],
  resource_details: ['uid', 'type', 'region'],
  evidences: ['api', 'actor', 'src_endpoint'],
  api: ['operation'],
  actor: ['user'],
  user: ['uid', 'name', 'type_id', 'type', 'credential_uid'],
  network_endpoint: ['ip'],
  observable: ['name', 'type_id', 'type', 'value'],
  vulnerability: ['cve', 'advisory', 'title'],
  cve: ['uid'],
  advisory: ['uid'],
  group: ['uid', 'type'],
};

/** Os atributos que só existem com o perfil `cloud`: nos arquivos sem perfil, saem da lista. */
const CLOUD_ONLY = {
  detection_finding: ['cloud'],
  vulnerability_finding: ['cloud'],
  resource_details: ['region'],
};

/** A lista de um objeto ou classe no arquivo com ou sem o perfil `cloud`. */
const allowedIn = (name, cloud) =>
  (ALLOWED[name] ?? []).filter((attribute) => cloud || !(CLOUD_ONLY[name] ?? []).includes(attribute));

/**
 * O tipo `object` do dicionário do OCSF (o `unmapped`), se o arquivo não o trouxer: o JSON Schema com todos os perfis
 * aponta para `#/$defs/object` sem defini-lo. É o que o dicionário diz: um objeto qualquer.
 */
const OBJECT_DEF = { additionalProperties: true, properties: {}, title: 'Object', type: 'object' };

const MAX_FILE_BYTES = 4 * 1024 * 1024;

const args = process.argv.slice(2);
if (args.length !== 2) {
  console.error('uso: node scripts/update-ocsf-schema.mjs <pasta com os JSON baixados> <pasta de saída>');
  process.exit(2);
}
const [inDir, outDir] = args;

const readJson = (name) => {
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- pasta passada na linha de comando
  const bytes = readFileSync(join(inDir, name));
  if (bytes.length > MAX_FILE_BYTES) throw new Error(`${name}: arquivo grande demais`);
  return JSON.parse(bytes.toString('utf8'));
};

const refName = (ref) => {
  const match = /^#\/\$defs\/([a-z_]+)$/.exec(ref);
  if (match === null) throw new Error(`referência fora do padrão: ${ref}`);
  return match[1];
};

/** As referências (`$ref`) de um esquema de atributo, em qualquer profundidade. */
function refsOf(node, found = new Set()) {
  if (Array.isArray(node)) {
    for (const item of node) refsOf(item, found);
  } else if (node !== null && typeof node === 'object') {
    for (const [key, value] of Object.entries(node)) {
      if (key === '$ref') found.add(refName(value));
      else refsOf(value, found);
    }
  }
  return found;
}

/** O objeto com só os atributos da lista e os obrigatórios; confere que cada um da lista existe no oficial. */
function pruneObject(name, def, allowed) {
  const properties = def.properties ?? {};
  for (const attribute of allowed) {
    if (!Object.hasOwn(properties, attribute))
      throw new Error(`${name}: atributo ${attribute} não existe no oficial`);
  }
  if (def.additionalProperties !== false)
    throw new Error(`${name}: objeto aberto, o recorte o deixaria mais frouxo`);
  const keep = new Set([...allowed, ...(def.required ?? [])]);
  return {
    ...def,
    properties: Object.fromEntries(Object.entries(properties).filter(([attribute]) => keep.has(attribute))),
  };
}

function prune(cls, official, cloud) {
  const root = pruneObject(cls, official, allowedIn(cls, cloud));
  const defs = {};
  const pending = [...refsOf(root.properties)];
  while (pending.length > 0) {
    const name = pending.pop();
    if (Object.hasOwn(defs, name)) continue;
    if (name === 'object') {
      // O `unmapped`: aberto por definição, vai como o oficial publica (ou como o dicionário o define, se faltar).
      defs[name] = official.$defs[name] ?? OBJECT_DEF;
      continue;
    }
    const def = official.$defs[name];
    if (def === undefined) throw new Error(`${cls}: referência sem definição: ${name}`);
    if (ALLOWED[name] === undefined)
      throw new Error(`${cls}: objeto ${name} alcançável sem lista de atributos`);
    defs[name] = pruneObject(name, def, allowedIn(name, cloud));
    pending.push(...refsOf(defs[name].properties));
  }
  const sorted = Object.fromEntries(Object.entries(defs).sort(([a], [b]) => a.localeCompare(b)));
  return {
    $comment: `Recorte do JSON Schema oficial do OCSF ${VERSION} (Apache-2.0; ver README.md e LICENSE nesta pasta), gerado por scripts/update-ocsf-schema.mjs. Só saem atributos opcionais que a exportação da Verax não emite.`,
    ...root,
    $defs: sorted,
  };
}

// Gera todos antes de gravar qualquer um: um erro em qualquer arquivo não deixa a pasta pela metade.
const config = await resolveConfig(join(outDir, 'x.json'));
const outputs = [];
for (const { cls, file, cloud } of FILES) {
  const official = readJson(file);
  if (official.title === undefined || official.properties?.class_uid?.const === undefined) {
    throw new Error(`${file}: não parece o JSON Schema de uma classe do OCSF`);
  }
  if (cloud !== Object.hasOwn(official.properties, 'cloud')) throw new Error(`${file}: perfil cloud trocado`);
  const pruned = prune(cls, official, cloud);
  outputs.push({ file, pruned, text: await format(JSON.stringify(pruned), { ...config, parser: 'json' }) });
}
for (const { file, pruned, text } of outputs) {
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- pasta de saída, passada na linha de comando
  writeFileSync(join(outDir, file), text);
  console.log(
    `${file}: ${Object.keys(pruned.properties).length} atributos, ${Object.keys(pruned.$defs).length} objetos`,
  );
}
