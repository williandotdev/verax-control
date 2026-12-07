"""Exporta até onde o módulo aws-s3 do Wazuh já leu cada fonte da AWS (onboarding self-service).

Só leitura. Roda dentro do contêiner do manager, com o Python do próprio Wazuh, chamado pelo host a cada 5 min
(infra/node/bin/wazuh-progress.sh, pelo verax-wazuh-progress.timer): o programa chega pela entrada padrão
(`python3 -I - <pasta>`), e a saída padrão é um documento JSON de uma linha, que o host grava, de uma vez, no sinal
`progress` da pasta que o worker lê (/run/verax/wazuh-signal). O worker confere cada campo de novo
(apps/api/src/aws/wazuh-progress.ts) e, com ele, mostra no painel o estado de cada fonte: é a prova de que o Wazuh leu.

O que é lido: os bancos SQLite em que o próprio módulo guarda os marcadores, na pasta dele
(/var/ossec/wodles/aws, o volume manager-wodles):

- s3_cloudtrail.db: uma tabela por tipo de bucket (`cloudtrail`, `vpcflow`, `guardduty` e `waf`), uma linha por objeto
  lido. Daqui sai, por tabela, `bucket_path`, conta e região (os flow logs, também o ID do flow log; o GuardDuty e o WAF
  não guardam a região): o último objeto lido (a maior chave, que é a que o módulo usa como marcador), quando o módulo
  leu pela última vez, o dia do objeto mais recente e quantas linhas há;
- aws_services.db: a tabela `cloudwatch_logs`, uma linha por região, grupo e stream. Daqui sai, por região e grupo, o
  horário do evento mais recente lido (`end_time`, em milissegundos) e quantos streams o módulo já olhou.

E o fim do registro do próprio manager (/var/ossec/logs/ossec.log, só as últimas LOG_TAIL_BYTES), para a parte `runs`:
como terminou cada execução recente do módulo em cada bucket. O módulo só grava os marcadores no fim de uma execução,
e a que termina com erro (`Returned exit code`) não grava nenhum: a seguinte relê o mesmo trecho. Pelos marcadores, isso
parece só uma fonte parada; pelo registro, é a execução que começa (`Executing Bucket Analysis`) e termina com erro, uma
atrás da outra. Por bucket, caminho, tipo e conta: em quantas passagens seguidas do módulo alguma execução terminou com
erro (sem nenhuma passagem, vista inteira, em que todas deram certo depois), quando começou a primeira delas, quando
terminou a última, o código de saída dela, quando terminou a última passagem em que todas deram certo e se há uma em
andamento. A contagem é por passagem porque o mesmo bucket pode ter dois blocos na lista (fontes autorizadas em dias
diferentes) e a linha do módulo não os distingue (read_runs). Só as linhas do módulo no formato exato do wm_aws.c
(4.14.9) contam; de cada uma, só o nome do bucket, o caminho, o tipo, a conta, o código e a hora, cada um conferido:
nenhuma mensagem, nenhum texto da saída do módulo.

Garantias:

- cada banco é aberto só para leitura (`file:...?mode=ro` e `PRAGMA query_only`): este programa não cria, não altera e
  não trava banco nenhum, e o módulo segue gravando neles sem saber dele;
- o banco que ainda não existe (`missing`), que o módulo está gravando (`locked`) ou que não abre (`error`) não é um
  erro: a parte dele sai vazia, com o motivo, e a outra sai inteira. A tabela que ainda não existe é só uma tabela sem
  linhas. O worker então não muda o estado de nenhuma fonte por falta de informação;
- a saída é limitada: no máximo MAX_ENTRIES grupos por parte (MAX_RUN_ENTRIES na `runs`), os mais recentes
  primeiro (com `truncated: true` quando corta), e um nome maior que o da AWS fica de fora. Só nomes de bucket, de objeto e de grupo
  de logs e horários: nenhum conteúdo de log, nenhuma credencial, nada do token do Google (a pasta dele nem é lida);
- o registro do manager também é só lido, e só o fim dele; sem ele (`missing`) ou sem abrir (`error`), a parte `runs`
  sai vazia, com o motivo. Na troca diária do registro (meia-noite), as execuções de antes ficam de fora: o worker
  segura o estado que já tinha até ver o resultado de uma execução nova.

Uso: `export-aws-progress.py [<pasta dos bancos>]` (o padrão é /var/ossec/wodles/aws). Sai com 0 e o documento na
saída padrão; com outro código, nada foi impresso.
"""

import json
import os
import re
import sqlite3
import sys
from datetime import datetime, timezone
from urllib.parse import quote

VERSION = 1
DEFAULT_DIR = "/var/ossec/wodles/aws"
S3_DATABASE = "s3_cloudtrail.db"
SERVICES_DATABASE = "aws_services.db"
# As tabelas do módulo que a Verax usa, as colunas que identificam uma leitura em cada uma (além de `bucket_path` e da
# conta) e a consulta de cada uma, escrita inteira: nenhum texto de fora (nem montado aqui) entra numa consulta. O único
# parâmetro é o teto de linhas.
S3_TABLES = (
    (
        "cloudtrail",
        ("aws_region",),
        "SELECT bucket_path, aws_account_id, aws_region, "
        "MAX(log_key), MAX(processed_date), MAX(created_date), COUNT(*) "
        "FROM cloudtrail GROUP BY bucket_path, aws_account_id, aws_region "
        "ORDER BY MAX(processed_date) DESC LIMIT ?",
    ),
    (
        "vpcflow",
        ("aws_region", "flow_log_id"),
        "SELECT bucket_path, aws_account_id, aws_region, flow_log_id, "
        "MAX(log_key), MAX(processed_date), MAX(created_date), COUNT(*) "
        "FROM vpcflow GROUP BY bucket_path, aws_account_id, aws_region, flow_log_id "
        "ORDER BY MAX(processed_date) DESC LIMIT ?",
    ),
    (
        "guardduty",
        (),
        "SELECT bucket_path, aws_account_id, "
        "MAX(log_key), MAX(processed_date), MAX(created_date), COUNT(*) "
        "FROM guardduty GROUP BY bucket_path, aws_account_id "
        "ORDER BY MAX(processed_date) DESC LIMIT ?",
    ),
    (
        "waf",
        (),
        "SELECT bucket_path, aws_account_id, "
        "MAX(log_key), MAX(processed_date), MAX(created_date), COUNT(*) "
        "FROM waf GROUP BY bucket_path, aws_account_id "
        "ORDER BY MAX(processed_date) DESC LIMIT ?",
    ),
)
LOG_GROUPS_TABLE = "cloudwatch_logs"
# O `end_time` que não é número (o módulo grava o texto "None" numa versão antiga) não conta.
LOG_GROUPS_QUERY = (
    "SELECT aws_region, aws_log_group, "
    "MAX(CASE WHEN typeof(end_time) = 'integer' THEN end_time END), COUNT(*) "
    "FROM cloudwatch_logs GROUP BY aws_region, aws_log_group "
    "ORDER BY 3 DESC LIMIT ?"
)
# O teto de linhas de cada parte (WAZUH_PROGRESS_MAX_ENTRIES no worker) e o tempo que a leitura espera um banco travado.
MAX_ENTRIES = 5000
BUSY_TIMEOUT_SECONDS = 2

# O registro do manager e quanto do fim dele é lido: um dia do módulo, com a coleta a cada 5 min e centenas de buckets,
# cabe com folga (o resto do manager escreve pouco no nível padrão).
MANAGER_LOG = "/var/ossec/logs/ossec.log"
LOG_TAIL_BYTES = 8 * 1024 * 1024
# O teto da parte `runs`: uma linha por bucket da lista do manager que correu no trecho lido, as que começaram por último
# primeiro. Menor que o das outras partes, para as três juntas ficarem abaixo do teto do documento no host (4 MB,
# MAX_BYTES do infra/node/bin/wazuh-progress.sh); o bucket que fica de fora é "não se sabe" para o worker.
MAX_RUN_ENTRIES = 2000
# Uma linha do módulo: a hora do contêiner (UTC no manager do nó), a etiqueta do módulo, o nível e a mensagem.
LOG_LINE = re.compile(
    r"(?P<at>[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}) wazuh-modulesd:aws-s3: (?P<level>[A-Z]+): (?P<message>.*)"
)
LOG_TIME = "%Y/%m/%d %H:%M:%S"
# O começo da execução de um bucket (wm_aws.c: "Executing Bucket Analysis: (Bucket: ..., Path: ..., Type: ..., ...)").
# Os campos opcionais vêm nesta ordem; o caminho e o sufixo não têm vírgula nem parêntese (o gerador só escreve letras,
# números, ponto, hífen, sublinhado e barra), e o alias não existe nas contas da Verax.
BUCKET_RUN = re.compile(
    r"Executing Bucket Analysis: \(Bucket: (?P<bucket>[a-z0-9][a-z0-9.-]{1,61}[a-z0-9])"
    r"(?:, Path: (?P<path>[A-Za-z0-9._/-]{1,1024}))?"
    r"(?:, Path suffix: [A-Za-z0-9._/-]{1,1024})?"
    r", Type: (?P<type>[a-z]{1,32})"
    r"(?:, Account ID: (?P<account>[0-9]{12}))?"
    r"(?:, Organization ID: o-[a-z0-9]{10,32})?"
    r"(?:, Profile: verax-(?P<profile>[0-9]{12}))?\)"
)
# O fim com erro dessa execução (wm_aws.c: "Bucket: <conta>  -  Returned exit code N"). Sem a linha, deu certo.
BUCKET_FAILED = re.compile(r"Bucket: (?:[0-9]{12} )? +- +Returned exit code (?P<code>[0-9]{1,3})")
# O que fecha a execução de um bucket sem dizer como ela terminou: a execução seguinte (de bucket, serviço ou
# assinante), o fim da passagem, o começo de outra e o módulo que parte de novo (o manager reiniciado no meio).
RUN_BOUNDARY = re.compile(
    r"Executing (?:Bucket|Service) Analysis: \(.*|Executing Subscriber fetch: \(.*|Fetching logs finished\."
    r"|Starting fetching of logs\.|Module AWS started"
)
RUN_TYPES = ("cloudtrail", "vpcflow", "guardduty", "waf")

ACCOUNT_ID = re.compile(r"[0-9]{12}")
REGION = re.compile(r"[a-z]{2}(-[a-z]{1,16}){1,3}-[0-9]")
FLOW_LOG_ID = re.compile(r"fl-[0-9a-f]{8,32}")
# `DATETIME('now')` do SQLite, em UTC.
PROCESSED = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}")
# Os limites da própria AWS: a chave de um objeto e o nome de um grupo de logs.
MAX_KEY = 1024
MAX_BUCKET_PATH = 1200
MAX_LOG_GROUP = 512
MAX_END_TIME = 8_640_000_000_000_000


def text(value, limit, pattern=None):
    """O valor como texto curto e sem caractere de controle (e no formato, se houver um); None fora disso."""
    if not isinstance(value, str) or not 0 < len(value) <= limit:
        return None
    if any(ord(char) < 0x20 or 0x7F <= ord(char) <= 0x9F for char in value):
        return None
    if pattern is not None and pattern.fullmatch(value) is None:
        return None
    return value


def connect(path):
    """O banco só para leitura. O que não existe não é criado: `mode=ro` falha, e a parte sai como `missing`."""
    connection = sqlite3.connect(f"file:{quote(path)}?mode=ro", uri=True, timeout=BUSY_TIMEOUT_SECONDS)
    connection.execute("PRAGMA query_only = ON")
    return connection


def is_locked(error):
    message = str(error).lower()
    return "locked" in message or "busy" in message


def read_database(path, read):
    """O que `read` tirou do banco, com o estado da leitura: (status, linhas, cortada)."""
    if not os.path.isfile(path):
        return "missing", [], False
    try:
        connection = connect(path)
    except sqlite3.Error as error:
        return ("locked" if is_locked(error) else "error"), [], False
    try:
        entries, truncated = read(connection)
        return "ok", entries, truncated
    except sqlite3.OperationalError as error:
        return ("locked" if is_locked(error) else "error"), [], False
    except sqlite3.Error:
        return "error", [], False
    finally:
        connection.close()


def table_exists(connection, name):
    row = connection.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)).fetchone()
    return row is not None


def s3_entry(table, extra, row):
    """Uma leitura do S3 conferida campo a campo; None para a linha que não serve."""
    bucket_path, account, *rest = row
    values = dict(zip(extra, rest[: len(extra)]))
    last_key, processed, created, keys = rest[len(extra) :]
    entry = {
        "table": table,
        "bucketPath": text(bucket_path, MAX_BUCKET_PATH),
        "accountId": text(account, 12, ACCOUNT_ID),
        "region": None,
        "flowLogId": None,
        "lastKey": text(last_key, MAX_KEY),
        "processedAt": None,
        "createdDate": created if isinstance(created, int) and 19_700_101 <= created <= 99_991_231 else None,
        "keys": keys if isinstance(keys, int) and keys >= 0 else 0,
    }
    if "aws_region" in extra:
        entry["region"] = text(values["aws_region"], 32, REGION)
        if entry["region"] is None:
            return None
    if "flow_log_id" in extra:
        entry["flowLogId"] = text(values["flow_log_id"], 64, FLOW_LOG_ID)
        if entry["flowLogId"] is None:
            return None
    processed = text(processed, 19, PROCESSED)
    if processed is not None:
        entry["processedAt"] = processed.replace(" ", "T") + "Z"
    if None in (entry["bucketPath"], entry["accountId"], entry["lastKey"], entry["processedAt"]):
        return None
    return entry


def read_s3(connection):
    """As leituras de cada tabela, as mais recentes primeiro; no máximo MAX_ENTRIES ao todo."""
    entries = []
    for table, extra, query in S3_TABLES:
        if not table_exists(connection, table):
            continue
        try:
            rows = connection.execute(query, (MAX_ENTRIES + 1,)).fetchall()
        except sqlite3.OperationalError as error:
            if is_locked(error):
                raise
            # Uma tabela com outras colunas (outra versão do módulo): fica de fora, e as outras entram.
            continue
        for row in rows:
            entry = s3_entry(table, extra, row)
            if entry is not None:
                entries.append(entry)
    entries.sort(key=lambda entry: entry["processedAt"], reverse=True)
    return entries[:MAX_ENTRIES], len(entries) > MAX_ENTRIES


def read_log_groups(connection):
    """Por região e grupo: o evento mais recente lido e os streams que o módulo já olhou."""
    if not table_exists(connection, LOG_GROUPS_TABLE):
        return [], False
    entries = []
    for region, group, end_time, streams in connection.execute(LOG_GROUPS_QUERY, (MAX_ENTRIES + 1,)).fetchall():
        entry = {
            "region": text(region, 32, REGION),
            "logGroup": text(group, MAX_LOG_GROUP),
            "endTime": end_time if isinstance(end_time, int) and 0 <= end_time <= MAX_END_TIME else None,
            "streams": streams if isinstance(streams, int) and streams >= 0 else 0,
        }
        if entry["region"] is not None and entry["logGroup"] is not None:
            entries.append(entry)
    return entries[:MAX_ENTRIES], len(entries) > MAX_ENTRIES


def read_log_tail(path):
    """As linhas inteiras do fim do registro do manager (no máximo LOG_TAIL_BYTES): (status, linhas)."""
    if not os.path.isfile(path):
        return "missing", []
    try:
        with open(path, "rb") as file:
            size = file.seek(0, os.SEEK_END)
            start = max(0, size - LOG_TAIL_BYTES)
            file.seek(start)
            raw = file.read(LOG_TAIL_BYTES)
    except OSError:
        return "error", []
    lines = raw.decode("utf-8", errors="replace").split("\n")
    # Começando no meio do arquivo, a primeira linha está pela metade; a última pode estar sendo escrita.
    if start > 0:
        lines = lines[1:]
    return "ok", lines[:-1] if lines and not raw.endswith(b"\n") else lines


def iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def read_runs(lines):
    """Como terminaram as execuções do módulo em cada bucket, passagem a passagem, na ordem do registro: (linhas, cortada).

    Uma execução começa na linha `Executing Bucket Analysis` e termina com erro na `Returned exit code` que vem logo
    depois dela; a que chega à fronteira seguinte (outra execução, o fim da passagem, o módulo partindo de novo) sem
    essa linha deu certo, e a que o registro ainda não fechou está em andamento. O manager reiniciado no meio de uma
    execução não diz como ela terminou: ela não conta para nenhum lado.

    A contagem é por passagem (de `Starting fetching of logs.` a `Fetching logs finished.`), e não por execução: o
    gerador escreve dois blocos <bucket> com o mesmo bucket, caminho, tipo e conta quando duas fontes dele foram
    autorizadas em dias diferentes (só as regiões e o only_logs_after mudam, e nenhum dos dois sai na linha do módulo).
    Numa passagem, a chave falhou se qualquer execução dela terminou com erro: a do bloco que dá certo não esconde a do
    que falha sempre. A contagem só zera na passagem vista inteira em que todas as execuções da chave deram certo; a
    passagem em andamento (ou cortada: o começo do trecho lido, o manager reiniciado) já conta o erro, mas não zera.
    O worker separa as fontes pelo marcador de cada uma (filtrado pela região): as do bloco saudável andam.
    """
    runs = {}
    current = None  # (chave, hora do começo)
    # O resultado de cada chave na passagem em andamento, e se ela começou dentro do trecho lido (vista inteira).
    passing = {}
    whole = False

    def close(at, failed=False, code=None, interrupted=False):
        """Fecha a execução em andamento: com erro (o código), interrompida, ou, sem nada disso, a que deu certo."""
        nonlocal current
        if current is None:
            return
        key, started = current
        current = None
        runs[key]["running"] = False
        if interrupted:
            return
        result = passing.setdefault(key, {"started": None, "failedAt": None, "code": None, "succeededAt": None})
        if not failed:
            result["succeededAt"] = at
            return
        # A primeira execução com erro da chave nesta passagem: o começo dela é o da sequência, se for a primeira.
        if result["started"] is None:
            result["started"] = started
        result.update(failedAt=at, code=code)

    def commit(complete):
        """Fecha a passagem: a chave com alguma execução com erro conta uma; a que só deu certo zera, se `complete`."""
        for key, result in passing.items():
            entry = runs[key]
            if result["started"] is not None:
                if entry["failedRuns"] == 0:
                    entry["firstFailedAt"] = iso(result["started"])
                entry["failedRuns"] += 1
                entry["lastFailedAt"] = iso(result["failedAt"])
                entry["lastExitCode"] = result["code"]
            elif complete:
                # Todas as execuções da chave deram certo: só contam as passagens com erro depois desta.
                entry.update(failedRuns=0, firstFailedAt=None, lastFailedAt=None, lastExitCode=None)
                entry["lastSucceededAt"] = iso(result["succeededAt"])
        passing.clear()

    for line in lines:
        parsed = LOG_LINE.fullmatch(line)
        if parsed is None:
            continue
        try:
            at = datetime.strptime(parsed["at"], LOG_TIME).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        message = parsed["message"]
        failed = BUCKET_FAILED.fullmatch(message)
        if failed is not None:
            close(at, failed=True, code=int(failed["code"]))
            continue
        if RUN_BOUNDARY.fullmatch(message) is None:
            continue
        restarted = message == "Module AWS started"
        close(at, interrupted=restarted)
        if restarted or message in ("Starting fetching of logs.", "Fetching logs finished."):
            # O fim da passagem (inteira só se o começo dela estava no trecho lido) ou o começo de outra sem o fim da
            # anterior: a anterior fica pela metade.
            commit(whole and message == "Fetching logs finished.")
            whole = message == "Starting fetching of logs."
            continue
        run = BUCKET_RUN.fullmatch(message)
        if run is None or run["type"] not in RUN_TYPES:
            continue
        # A conta do profile (a que a sessão lê) e, sem ele, a da pasta.
        account = run["profile"] or run["account"]
        key = (run["bucket"], run["path"], run["type"], account)
        entry = runs.setdefault(
            key,
            {
                "bucket": run["bucket"],
                "path": run["path"],
                "type": run["type"],
                "accountId": account,
                "failedRuns": 0,
                "firstFailedAt": None,
                "lastFailedAt": None,
                "lastExitCode": None,
                "lastSucceededAt": None,
                "lastStartedAt": None,
                "running": False,
            },
        )
        entry["lastStartedAt"] = iso(at)
        entry["running"] = True
        current = (key, at)
    # A passagem em andamento: o erro dela já conta; o que deu certo espera o fim dela.
    commit(False)
    # As que começaram por último primeiro, como as outras partes.
    entries = sorted(runs.values(), key=lambda entry: entry["lastStartedAt"], reverse=True)
    return entries[:MAX_RUN_ENTRIES], len(entries) > MAX_RUN_ENTRIES


def export(directory, now=None, manager_log=MANAGER_LOG):
    """O documento do sinal `progress`: as partes dos marcadores, cada uma com o estado da leitura do banco dela, e a
    das execuções, com o da leitura do registro do manager."""
    moment = now or datetime.now(timezone.utc)
    document = {"version": VERSION, "at": iso(moment)}
    parts = (("s3", S3_DATABASE, read_s3), ("cloudwatch", SERVICES_DATABASE, read_log_groups))
    for name, database, read in parts:
        status, entries, truncated = read_database(os.path.join(directory, database), read)
        document[name] = {"status": status, "truncated": truncated, "entries": entries}
    status, lines = read_log_tail(manager_log)
    entries, truncated = read_runs(lines)
    document["runs"] = {"status": status, "truncated": truncated, "entries": entries}
    return document


def main(arguments):
    if len(arguments) > 1:
        print("uso: export-aws-progress.py [<pasta dos bancos do módulo>]", file=sys.stderr)
        return 2
    directory = arguments[0] if arguments else DEFAULT_DIR
    document = export(directory)
    # Uma linha só, só ASCII: o host confere o começo e o tamanho antes de trocar o arquivo.
    sys.stdout.write(json.dumps(document, separators=(",", ":"), ensure_ascii=True) + "\n")
    summary = ", ".join(
        f"{name} {document[name]['status']} ({len(document[name]['entries'])})"
        for name in ("s3", "cloudwatch", "runs")
    )
    print(f"Marcadores do módulo da AWS exportados: {summary}.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
