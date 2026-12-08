/**
 * As 14 táticas do MITRE ATT&CK (Enterprise), na ordem da cadeia de ataque. O nome é o que vem nos alertas. Ficam num
 * módulo à parte porque os filtros dos achados e os relatórios usam as duas (sem import circular).
 */
export const MITRE_TACTICS = [
  { id: 'TA0043', name: 'Reconnaissance' },
  { id: 'TA0042', name: 'Resource Development' },
  { id: 'TA0001', name: 'Initial Access' },
  { id: 'TA0002', name: 'Execution' },
  { id: 'TA0003', name: 'Persistence' },
  { id: 'TA0004', name: 'Privilege Escalation' },
  { id: 'TA0005', name: 'Defense Evasion' },
  { id: 'TA0006', name: 'Credential Access' },
  { id: 'TA0007', name: 'Discovery' },
  { id: 'TA0008', name: 'Lateral Movement' },
  { id: 'TA0009', name: 'Collection' },
  { id: 'TA0011', name: 'Command and Control' },
  { id: 'TA0010', name: 'Exfiltration' },
  { id: 'TA0040', name: 'Impact' },
] as const;

export type MitreTacticName = (typeof MITRE_TACTICS)[number]['name'];

/** Os nomes das táticas, na mesma ordem (o filtro por tática aceita só estes). */
export const MITRE_TACTIC_NAMES = MITRE_TACTICS.map((tactic) => tactic.name) as unknown as readonly [
  MitreTacticName,
  ...MitreTacticName[],
];

/** Técnica ou subtécnica do MITRE ATT&CK: `T1078` ou `T1078.004`. */
export const MITRE_TECHNIQUE_PATTERN = /^T\d{4}$|^T\d{4}\.\d{3}$/;

type Tactic = MitreTacticName;
const RECON: Tactic = 'Reconnaissance';
const RESOURCE: Tactic = 'Resource Development';
const INITIAL: Tactic = 'Initial Access';
const EXECUTION: Tactic = 'Execution';
const PERSISTENCE: Tactic = 'Persistence';
const PRIVILEGE: Tactic = 'Privilege Escalation';
const EVASION: Tactic = 'Defense Evasion';
const CREDENTIAL: Tactic = 'Credential Access';
const DISCOVERY: Tactic = 'Discovery';
const LATERAL: Tactic = 'Lateral Movement';
const COLLECTION: Tactic = 'Collection';
const C2: Tactic = 'Command and Control';
const EXFILTRATION: Tactic = 'Exfiltration';
const IMPACT: Tactic = 'Impact';

/**
 * As táticas de cada técnica do MITRE ATT&CK (Enterprise), pela própria matriz: a técnica é publicada sob uma ou mais
 * táticas, e a subtécnica fica sob as mesmas da técnica mãe. Serve para a regra que só traz a técnica (a regra do
 * cliente, o XML do Wazuh) aparecer na tática certa. Técnica fora da tabela (uma descontinuada, uma nova) fica sem
 * tática: nada é inventado.
 */
export const MITRE_TECHNIQUE_TACTICS: Readonly<Record<string, readonly Tactic[]>> = {
  // Reconhecimento
  T1589: [RECON],
  T1590: [RECON],
  T1591: [RECON],
  T1592: [RECON],
  T1593: [RECON],
  T1594: [RECON],
  T1595: [RECON],
  T1596: [RECON],
  T1597: [RECON],
  T1598: [RECON],
  // Preparação de recursos
  T1583: [RESOURCE],
  T1584: [RESOURCE],
  T1585: [RESOURCE],
  T1586: [RESOURCE],
  T1587: [RESOURCE],
  T1588: [RESOURCE],
  T1608: [RESOURCE],
  T1650: [RESOURCE],
  // Acesso inicial
  T1189: [INITIAL],
  T1190: [INITIAL],
  T1133: [PERSISTENCE, INITIAL],
  T1200: [INITIAL],
  T1566: [INITIAL],
  T1091: [LATERAL, INITIAL],
  T1195: [INITIAL],
  T1199: [INITIAL],
  T1078: [EVASION, PERSISTENCE, PRIVILEGE, INITIAL],
  T1659: [INITIAL, C2],
  // Execução
  T1651: [EXECUTION],
  T1059: [EXECUTION],
  T1609: [EXECUTION],
  T1610: [EVASION, EXECUTION],
  T1203: [EXECUTION],
  T1559: [EXECUTION],
  T1106: [EXECUTION],
  T1053: [EXECUTION, PERSISTENCE, PRIVILEGE],
  T1648: [EXECUTION],
  T1129: [EXECUTION],
  T1072: [EXECUTION, LATERAL],
  T1569: [EXECUTION],
  T1204: [EXECUTION],
  T1047: [EXECUTION],
  // Persistência
  T1098: [PERSISTENCE, PRIVILEGE],
  T1197: [EVASION, PERSISTENCE],
  T1547: [PERSISTENCE, PRIVILEGE],
  T1037: [PERSISTENCE, PRIVILEGE],
  T1176: [PERSISTENCE],
  T1554: [PERSISTENCE],
  T1136: [PERSISTENCE],
  T1543: [PERSISTENCE, PRIVILEGE],
  T1546: [PERSISTENCE, PRIVILEGE],
  T1574: [PERSISTENCE, PRIVILEGE, EVASION],
  T1525: [PERSISTENCE],
  T1556: [CREDENTIAL, EVASION, PERSISTENCE],
  T1137: [PERSISTENCE],
  T1653: [PERSISTENCE],
  T1542: [EVASION, PERSISTENCE],
  T1505: [PERSISTENCE],
  T1205: [EVASION, PERSISTENCE, C2],
  // Escalada de privilégio
  T1548: [PRIVILEGE, EVASION],
  T1134: [EVASION, PRIVILEGE],
  T1484: [EVASION, PRIVILEGE],
  T1611: [PRIVILEGE],
  T1068: [PRIVILEGE],
  T1055: [EVASION, PRIVILEGE],
  // Evasão de defesas
  T1612: [EVASION],
  T1622: [EVASION, DISCOVERY],
  T1140: [EVASION],
  T1006: [EVASION],
  T1480: [EVASION],
  T1211: [EVASION],
  T1222: [EVASION],
  T1564: [EVASION],
  T1562: [EVASION],
  T1656: [EVASION],
  T1070: [EVASION],
  T1202: [EVASION],
  T1036: [EVASION],
  T1578: [EVASION],
  T1112: [EVASION],
  T1601: [EVASION],
  T1599: [EVASION],
  T1027: [EVASION],
  T1647: [EVASION],
  T1620: [EVASION],
  T1207: [EVASION],
  T1014: [EVASION],
  T1553: [EVASION],
  T1218: [EVASION],
  T1216: [EVASION],
  T1221: [EVASION],
  T1127: [EVASION],
  T1535: [EVASION],
  T1550: [EVASION, LATERAL],
  T1497: [EVASION, DISCOVERY],
  T1600: [EVASION],
  T1220: [EVASION],
  T1666: [EVASION],
  // Acesso a credenciais
  T1557: [CREDENTIAL, COLLECTION],
  T1110: [CREDENTIAL],
  T1555: [CREDENTIAL],
  T1212: [CREDENTIAL],
  T1187: [CREDENTIAL],
  T1606: [CREDENTIAL],
  T1056: [COLLECTION, CREDENTIAL],
  T1111: [CREDENTIAL],
  T1621: [CREDENTIAL],
  T1040: [CREDENTIAL, DISCOVERY],
  T1003: [CREDENTIAL],
  T1528: [CREDENTIAL],
  T1649: [CREDENTIAL],
  T1558: [CREDENTIAL],
  T1539: [CREDENTIAL],
  T1552: [CREDENTIAL],
  // Descoberta
  T1087: [DISCOVERY],
  T1010: [DISCOVERY],
  T1217: [DISCOVERY],
  T1580: [DISCOVERY],
  T1538: [DISCOVERY],
  T1526: [DISCOVERY],
  T1619: [DISCOVERY],
  T1613: [DISCOVERY],
  T1652: [DISCOVERY],
  T1482: [DISCOVERY],
  T1083: [DISCOVERY],
  T1615: [DISCOVERY],
  T1654: [DISCOVERY],
  T1046: [DISCOVERY],
  T1135: [DISCOVERY],
  T1201: [DISCOVERY],
  T1120: [DISCOVERY],
  T1069: [DISCOVERY],
  T1057: [DISCOVERY],
  T1012: [DISCOVERY],
  T1018: [DISCOVERY],
  T1518: [DISCOVERY],
  T1082: [DISCOVERY],
  T1614: [DISCOVERY],
  T1016: [DISCOVERY],
  T1049: [DISCOVERY],
  T1033: [DISCOVERY],
  T1007: [DISCOVERY],
  T1124: [DISCOVERY],
  // Movimento lateral
  T1210: [LATERAL],
  T1534: [LATERAL],
  T1570: [LATERAL],
  T1563: [LATERAL],
  T1021: [LATERAL],
  T1080: [LATERAL],
  // Coleta
  T1560: [COLLECTION],
  T1123: [COLLECTION],
  T1119: [COLLECTION],
  T1185: [COLLECTION],
  T1115: [COLLECTION],
  T1530: [COLLECTION],
  T1602: [COLLECTION],
  T1213: [COLLECTION],
  T1005: [COLLECTION],
  T1039: [COLLECTION],
  T1025: [COLLECTION],
  T1074: [COLLECTION],
  T1114: [COLLECTION],
  T1113: [COLLECTION],
  T1125: [COLLECTION],
  // Comando e controle
  T1071: [C2],
  T1092: [C2],
  T1132: [C2],
  T1001: [C2],
  T1568: [C2],
  T1573: [C2],
  T1008: [C2],
  T1665: [C2],
  T1105: [C2],
  T1104: [C2],
  T1095: [C2],
  T1571: [C2],
  T1572: [C2],
  T1090: [C2],
  T1219: [C2],
  T1102: [C2],
  // Exfiltração
  T1020: [EXFILTRATION],
  T1030: [EXFILTRATION],
  T1048: [EXFILTRATION],
  T1041: [EXFILTRATION],
  T1011: [EXFILTRATION],
  T1052: [EXFILTRATION],
  T1567: [EXFILTRATION],
  T1029: [EXFILTRATION],
  T1537: [EXFILTRATION],
  // Impacto
  T1531: [IMPACT],
  T1485: [IMPACT],
  T1486: [IMPACT],
  T1565: [IMPACT],
  T1491: [IMPACT],
  T1561: [IMPACT],
  T1499: [IMPACT],
  T1657: [IMPACT],
  T1495: [IMPACT],
  T1490: [IMPACT],
  T1498: [IMPACT],
  T1496: [IMPACT],
  T1489: [IMPACT],
  T1529: [IMPACT],
};

const TACTIC_ORDER: ReadonlyMap<string, number> = new Map(
  MITRE_TACTICS.map((tactic, index) => [tactic.name, index]),
);

/**
 * As táticas de uma técnica ou subtécnica (`T1110` ou `T1110.001`, pela mãe), na ordem da cadeia de ataque. Vazio para
 * texto fora do padrão ou técnica fora da tabela.
 */
export function mitreTacticsOfTechnique(technique: string | null | undefined): MitreTacticName[] {
  if (technique === null || technique === undefined || !MITRE_TECHNIQUE_PATTERN.test(technique)) return [];
  const tactics = MITRE_TECHNIQUE_TACTICS[technique.slice(0, 5)] ?? [];
  return [...tactics].sort((a, b) => (TACTIC_ORDER.get(a) ?? 0) - (TACTIC_ORDER.get(b) ?? 0));
}

/** As táticas de um conjunto de técnicas, mais as já dadas, sem repetição e na ordem da cadeia de ataque. */
export function mitreTacticsOf(
  techniques: readonly string[],
  tactics: readonly string[] = [],
): MitreTacticName[] {
  const all = new Set<string>(tactics);
  for (const technique of techniques)
    for (const tactic of mitreTacticsOfTechnique(technique)) all.add(tactic);
  return MITRE_TACTICS.map((tactic) => tactic.name).filter((name) => all.has(name));
}
