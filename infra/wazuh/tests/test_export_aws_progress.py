"""Testes do exportador dos marcadores do módulo da AWS (scripts/export-aws-progress.py, onboarding self-service).

Só biblioteca padrão: rodam no CI (iac.yml) e localmente com `python3 -m unittest discover -s infra/wazuh/tests`. Os
bancos são criados com os mesmos `CREATE TABLE` do módulo aws-s3 do Wazuh 4.14.9 (buckets_s3/aws_bucket.py,
buckets_s3/vpcflow.py e services/cloudwatchlogs.py), e as contas são as de exemplo da documentação da AWS.
"""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from unittest import mock

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "export-aws-progress.py"
spec = importlib.util.spec_from_file_location("export_aws_progress", SCRIPT)
progress = importlib.util.module_from_spec(spec)
spec.loader.exec_module(progress)

ACCOUNT_A = "111122223333"
ACCOUNT_B = "444455556666"
NOW = datetime(2026, 11, 23, 12, 0, 0, tzinfo=timezone.utc)

# As tabelas como o módulo as cria.
LOGS_TABLE = """
    CREATE TABLE {table} (
        bucket_path 'text' NOT NULL,
        aws_account_id 'text' NOT NULL,
        aws_region 'text' NOT NULL,
        log_key 'text' NOT NULL,
        processed_date 'text' NOT NULL,
        created_date 'integer' NOT NULL,
        PRIMARY KEY (bucket_path, aws_account_id, aws_region, log_key));"""
FLOW_TABLE = """
    CREATE TABLE vpcflow (
        bucket_path 'text' NOT NULL,
        aws_account_id 'text' NOT NULL,
        aws_region 'text' NOT NULL,
        flow_log_id 'text' NOT NULL,
        log_key 'text' NOT NULL,
        processed_date 'text' NOT NULL,
        created_date 'integer' NOT NULL,
        PRIMARY KEY (bucket_path, aws_account_id, aws_region, flow_log_id, log_key));"""
CUSTOM_TABLE = """
    CREATE TABLE {table} (
        bucket_path 'text' NOT NULL,
        aws_account_id 'text' NOT NULL,
        log_key 'text' NOT NULL,
        processed_date 'text' NOT NULL,
        created_date 'integer' NOT NULL,
        PRIMARY KEY (bucket_path, aws_account_id, log_key));"""
METADATA_TABLE = "CREATE TABLE metadata (key 'text' NOT NULL, value 'text' NOT NULL, PRIMARY KEY (key, value));"
CLOUDWATCH_TABLE = """
    CREATE TABLE cloudwatch_logs (
        aws_region 'text' NOT NULL,
        aws_log_group 'text' NOT NULL,
        aws_log_stream 'text' NOT NULL,
        next_token 'text',
        start_time 'integer',
        end_time 'integer',
        PRIMARY KEY (aws_region, aws_log_group, aws_log_stream));"""


# Uma linha de cada tabela, com as colunas na ordem em que o módulo as cria.
INSERTS = {
    "cloudtrail": "INSERT INTO cloudtrail VALUES (?, ?, ?, ?, ?, ?)",
    "vpcflow": "INSERT INTO vpcflow VALUES (?, ?, ?, ?, ?, ?, ?)",
    "guardduty": "INSERT INTO guardduty VALUES (?, ?, ?, ?, ?)",
    "waf": "INSERT INTO waf VALUES (?, ?, ?, ?, ?)",
}


def trail_key(account, region, stamp, suffix="a"):
    day = f"{stamp[:4]}/{stamp[4:6]}/{stamp[6:8]}"
    return f"AWSLogs/{account}/CloudTrail/{region}/{day}/{account}_CloudTrail_{region}_{stamp}_{suffix}.json.gz"


class Wodles:
    """A pasta dos bancos do módulo, num diretório temporário."""

    def __init__(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self.dir.name)

    def cleanup(self):
        self.dir.cleanup()

    def s3(self, statements=(), rows=()):
        """Cria o s3_cloudtrail.db com as tabelas pedidas e as linhas `(tabela, valores)`."""
        connection = sqlite3.connect(self.path / "s3_cloudtrail.db")
        connection.execute(METADATA_TABLE)
        connection.execute("INSERT INTO metadata VALUES ('version', '4.14.9')")
        for statement in statements:
            connection.execute(statement)
        for table, values in rows:
            connection.execute(INSERTS[table], values)
        connection.commit()
        connection.close()

    def services(self, rows=(), table=True):
        connection = sqlite3.connect(self.path / "aws_services.db")
        connection.execute(METADATA_TABLE)
        if table:
            connection.execute(CLOUDWATCH_TABLE)
            connection.executemany("INSERT INTO cloudwatch_logs VALUES (?, ?, ?, ?, ?, ?)", rows)
        connection.commit()
        connection.close()

    def export(self):
        # O registro do manager num caminho que não existe: a parte `runs` tem os testes dela (RunsTest).
        return progress.export(str(self.path), NOW, manager_log=str(self.path / "sem-registro" / "ossec.log"))

    def snapshot(self):
        """O nome, o tamanho e o resumo de cada arquivo da pasta: nada pode mudar com a exportação."""
        return {
            item.name: (item.stat().st_size, hashlib.sha256(item.read_bytes()).hexdigest())
            for item in sorted(self.path.iterdir())
        }


class ExportTest(unittest.TestCase):
    def setUp(self):
        self.wodles = Wodles()
        self.addCleanup(self.wodles.cleanup)

    def all_tables(self):
        return (
            LOGS_TABLE.format(table="cloudtrail"),
            FLOW_TABLE,
            CUSTOM_TABLE.format(table="guardduty"),
            CUSTOM_TABLE.format(table="waf"),
        )

    def test_the_last_object_of_each_read_with_when_it_was_processed(self):
        older = trail_key(ACCOUNT_A, "sa-east-1", "20261123T1100Z")
        newer = trail_key(ACCOUNT_A, "sa-east-1", "20261123T1155Z")
        other = trail_key(ACCOUNT_A, "us-east-1", "20261122T2355Z")
        organization = (
            f"AWSLogs/o-exemplo1234/{ACCOUNT_B}/CloudTrail/us-east-1/2026/11/23/"
            f"{ACCOUNT_B}_CloudTrail_us-east-1_20261123T1150Z_b.json.gz"
        )
        flow = (
            f"AWSLogs/{ACCOUNT_A}/vpcflowlogs/sa-east-1/2026/11/23/"
            f"{ACCOUNT_A}_vpcflowlogs_sa-east-1_fl-0123456789abcdef0_20261123T1150Z_c.log.gz"
        )
        finding = f"AWSLogs/{ACCOUNT_A}/GuardDuty/sa-east-1/2026/11/22/achado.jsonl.gz"
        web_acl = f"AWSLogs/{ACCOUNT_A}/WAFLogs/sa-east-1/painel/2026/11/23/11/50/log.gz"
        self.wodles.s3(
            self.all_tables(),
            [
                ("cloudtrail", ("trilha/", ACCOUNT_A, "sa-east-1", older, "2026-11-23 11:05:10", 20261123)),
                ("cloudtrail", ("trilha/", ACCOUNT_A, "sa-east-1", newer, "2026-11-23 11:58:02", 20261123)),
                ("cloudtrail", ("trilha/", ACCOUNT_A, "us-east-1", other, "2026-11-23 00:03:00", 20261122)),
                ("cloudtrail", ("trilha-da-organizacao/", ACCOUNT_B, "us-east-1", organization,
                                "2026-11-23 11:57:00", 20261123)),
                ("vpcflow", ("fluxo/rede/", ACCOUNT_A, "sa-east-1", "fl-0123456789abcdef0", flow,
                             "2026-11-23 11:56:00", 20261123)),
                ("guardduty", ("achados/", ACCOUNT_A, finding, "2026-11-22 15:00:00", 20261122)),
                ("waf", (f"aws-waf-logs-painel/AWSLogs/{ACCOUNT_A}/WAFLogs/sa-east-1/painel/", ACCOUNT_A, web_acl,
                         "2026-11-23 11:55:00", 20261123)),
            ],
        )
        document = self.wodles.export()
        self.assertEqual((document["version"], document["at"]), (1, "2026-11-23T12:00:00Z"))
        self.assertEqual((document["s3"]["status"], document["s3"]["truncated"]), ("ok", False))
        self.assertEqual(
            document["s3"]["entries"],
            # As lidas mais recentemente primeiro.
            [
                {"table": "cloudtrail", "bucketPath": "trilha/", "accountId": ACCOUNT_A, "region": "sa-east-1",
                 "flowLogId": None, "lastKey": newer, "processedAt": "2026-11-23T11:58:02Z", "createdDate": 20261123,
                 "keys": 2},
                {"table": "cloudtrail", "bucketPath": "trilha-da-organizacao/", "accountId": ACCOUNT_B,
                 "region": "us-east-1", "flowLogId": None, "lastKey": organization,
                 "processedAt": "2026-11-23T11:57:00Z", "createdDate": 20261123, "keys": 1},
                {"table": "vpcflow", "bucketPath": "fluxo/rede/", "accountId": ACCOUNT_A, "region": "sa-east-1",
                 "flowLogId": "fl-0123456789abcdef0", "lastKey": flow, "processedAt": "2026-11-23T11:56:00Z",
                 "createdDate": 20261123, "keys": 1},
                {"table": "waf",
                 "bucketPath": f"aws-waf-logs-painel/AWSLogs/{ACCOUNT_A}/WAFLogs/sa-east-1/painel/",
                 "accountId": ACCOUNT_A, "region": None, "flowLogId": None, "lastKey": web_acl,
                 "processedAt": "2026-11-23T11:55:00Z", "createdDate": 20261123, "keys": 1},
                {"table": "cloudtrail", "bucketPath": "trilha/", "accountId": ACCOUNT_A, "region": "us-east-1",
                 "flowLogId": None, "lastKey": other, "processedAt": "2026-11-23T00:03:00Z", "createdDate": 20261122,
                 "keys": 1},
                {"table": "guardduty", "bucketPath": "achados/", "accountId": ACCOUNT_A, "region": None,
                 "flowLogId": None, "lastKey": finding, "processedAt": "2026-11-22T15:00:00Z",
                 "createdDate": 20261122, "keys": 1},
            ],
        )
        self.assertEqual(document["cloudwatch"], {"status": "missing", "truncated": False, "entries": []})

    def test_log_groups_with_the_latest_event_and_the_stream_count(self):
        self.wodles.services([
            ("sa-east-1", "/aws/lambda/cobranca", "2026/11/23/[1]a", "token", 1793520000000, 1793527200000),
            ("sa-east-1", "/aws/lambda/cobranca", "2026/11/23/[1]b", "token", 1793520000000, 1793530800000),
            # O módulo olhou o stream e ainda não leu evento: sem horário.
            ("sa-east-1", "/aws/rds/instance/banco/postgresql", "banco", None, None, None),
            # Uma versão antiga do módulo gravava o texto "None".
            ("us-east-1", "/aws/route53/exemplo.com.br", "consultas", None, "None", "None"),
        ])
        document = self.wodles.export()
        self.assertEqual(document["cloudwatch"]["status"], "ok")
        self.assertEqual(
            sorted(document["cloudwatch"]["entries"], key=lambda entry: (entry["region"], entry["logGroup"])),
            [
                {"region": "sa-east-1", "logGroup": "/aws/lambda/cobranca", "endTime": 1793530800000, "streams": 2},
                {"region": "sa-east-1", "logGroup": "/aws/rds/instance/banco/postgresql", "endTime": None,
                 "streams": 1},
                {"region": "us-east-1", "logGroup": "/aws/route53/exemplo.com.br", "endTime": None, "streams": 1},
            ],
        )
        self.assertEqual(document["s3"]["status"], "missing")

    def test_missing_databases_and_tables_are_empty_parts_not_errors(self):
        # Sem banco nenhum (o módulo nunca rodou): as duas partes vazias, e nenhum banco é criado.
        self.assertEqual(
            self.wodles.export(),
            {
                "version": 1,
                "at": "2026-11-23T12:00:00Z",
                "s3": {"status": "missing", "truncated": False, "entries": []},
                "cloudwatch": {"status": "missing", "truncated": False, "entries": []},
                # Sem o registro do manager, também (o da máquina do teste nunca é lido).
                "runs": {"status": "missing", "truncated": False, "entries": []},
            },
        )
        self.assertEqual(list(self.wodles.path.iterdir()), [])
        # Com os bancos e sem as tabelas (só a de metadados do módulo): lidos, sem linhas.
        self.wodles.s3()
        self.wodles.services(table=False)
        document = self.wodles.export()
        self.assertEqual(document["s3"], {"status": "ok", "truncated": False, "entries": []})
        self.assertEqual(document["cloudwatch"], {"status": "ok", "truncated": False, "entries": []})

    def test_a_table_of_another_shape_is_left_out_and_the_others_are_read(self):
        self.wodles.s3(
            (
                "CREATE TABLE cloudtrail (bucket_path 'text', outra 'text');",
                CUSTOM_TABLE.format(table="guardduty"),
            ),
            [("guardduty", ("achados/", ACCOUNT_A, "AWSLogs/x/2026/11/22/a.jsonl.gz", "2026-11-22 15:00:00", 20261122))],
        )
        document = self.wodles.export()
        self.assertEqual(document["s3"]["status"], "ok")
        self.assertEqual([entry["table"] for entry in document["s3"]["entries"]], ["guardduty"])

    def test_a_database_locked_by_the_module_is_reported_and_the_other_part_is_read(self):
        self.wodles.s3(self.all_tables(),
                       [("cloudtrail", ("trilha/", ACCOUNT_A, "sa-east-1",
                                        trail_key(ACCOUNT_A, "sa-east-1", "20261123T1155Z"), "2026-11-23 11:58:02",
                                        20261123))])
        self.wodles.services([("sa-east-1", "/aws/lambda/cobranca", "a", None, 1, 1793527200000)])
        writer = sqlite3.connect(self.wodles.path / "s3_cloudtrail.db", isolation_level=None)
        self.addCleanup(writer.close)
        writer.execute("BEGIN EXCLUSIVE")
        with mock.patch.object(progress, "BUSY_TIMEOUT_SECONDS", 0.05):
            document = self.wodles.export()
        self.assertEqual(document["s3"], {"status": "locked", "truncated": False, "entries": []})
        self.assertEqual(len(document["cloudwatch"]["entries"]), 1)
        writer.execute("ROLLBACK")
        self.assertEqual(self.wodles.export()["s3"]["status"], "ok")

    def test_a_write_in_progress_does_not_block_the_read_of_what_is_committed(self):
        key = trail_key(ACCOUNT_A, "sa-east-1", "20261123T1100Z")
        self.wodles.s3(self.all_tables(),
                       [("cloudtrail", ("trilha/", ACCOUNT_A, "sa-east-1", key, "2026-11-23 11:05:10", 20261123))])
        # O módulo com uma transação aberta (ele só confirma no fim da leitura do bucket): o que já está gravado é lido.
        writer = sqlite3.connect(self.wodles.path / "s3_cloudtrail.db", isolation_level=None)
        self.addCleanup(writer.close)
        writer.execute("BEGIN")
        writer.execute(
            "INSERT INTO cloudtrail VALUES (?, ?, ?, ?, ?, ?)",
            ("trilha/", ACCOUNT_A, "sa-east-1", trail_key(ACCOUNT_A, "sa-east-1", "20261123T1155Z"),
             "2026-11-23 11:58:02", 20261123),
        )
        with mock.patch.object(progress, "BUSY_TIMEOUT_SECONDS", 0.05):
            document = self.wodles.export()
        self.assertEqual(document["s3"]["status"], "ok")
        self.assertEqual([entry["lastKey"] for entry in document["s3"]["entries"]], [key])
        writer.execute("COMMIT")

    def test_a_file_that_is_not_a_database_is_an_error_of_that_part_only(self):
        (self.wodles.path / "s3_cloudtrail.db").write_bytes(b"isto nao e um banco" * 100)
        self.wodles.services([("sa-east-1", "/aws/lambda/cobranca", "a", None, 1, 1793527200000)])
        document = self.wodles.export()
        self.assertEqual(document["s3"], {"status": "error", "truncated": False, "entries": []})
        self.assertEqual(document["cloudwatch"]["status"], "ok")

    def test_nothing_is_written_to_the_module_folder(self):
        self.wodles.s3(self.all_tables(),
                       [("cloudtrail", ("trilha/", ACCOUNT_A, "sa-east-1",
                                        trail_key(ACCOUNT_A, "sa-east-1", "20261123T1155Z"), "2026-11-23 11:58:02",
                                        20261123))])
        self.wodles.services([("sa-east-1", "/aws/lambda/cobranca", "a", None, 1, 1793527200000)])
        before = self.wodles.snapshot()
        for _ in range(3):
            self.wodles.export()
        # Os mesmos arquivos, byte a byte, e nenhum arquivo novo (nem diário, nem WAL).
        self.assertEqual(self.wodles.snapshot(), before)
        self.assertEqual(sorted(before), ["aws_services.db", "s3_cloudtrail.db"])

    def test_the_connection_is_read_only(self):
        self.wodles.s3(self.all_tables())
        connection = progress.connect(str(self.wodles.path / "s3_cloudtrail.db"))
        self.addCleanup(connection.close)
        for statement in ("DELETE FROM cloudtrail", "DROP TABLE cloudtrail", "CREATE TABLE x (y)",
                          "INSERT INTO metadata VALUES ('a', 'b')"):
            with self.subTest(statement), self.assertRaises(sqlite3.OperationalError):
                connection.execute(statement)
        # O banco que não existe não é criado.
        with self.assertRaises(sqlite3.OperationalError):
            progress.connect(str(self.wodles.path / "nao-existe.db"))
        self.assertFalse((self.wodles.path / "nao-existe.db").exists())

    def test_rows_out_of_format_are_left_out(self):
        good = trail_key(ACCOUNT_A, "sa-east-1", "20261123T1155Z")
        self.wodles.s3(
            self.all_tables(),
            [
                ("cloudtrail", ("trilha/", ACCOUNT_A, "sa-east-1", good, "2026-11-23 11:58:02", 20261123)),
                ("cloudtrail", ("trilha/", "conta-errada", "sa-east-1", good, "2026-11-23 11:58:02", 20261123)),
                ("cloudtrail", ("trilha/", ACCOUNT_B, "sa-east-1; rm -rf /", good, "2026-11-23 11:58:02", 20261123)),
                ("cloudtrail", ("trilha/", ACCOUNT_B, "us-east-1", "chave\ncom quebra", "2026-11-23 11:58:02",
                                20261123)),
                ("cloudtrail", ("trilha/", ACCOUNT_B, "us-east-2", "k" * 1025, "2026-11-23 11:58:02", 20261123)),
                ("cloudtrail", ("trilha/", ACCOUNT_B, "eu-west-1", good, "ontem", 20261123)),
                ("vpcflow", ("fluxo/", ACCOUNT_A, "sa-east-1", "nao-e-um-flow-log", good, "2026-11-23 11:58:02",
                             20261123)),
                ("guardduty", ("b" * 1201, ACCOUNT_A, good, "2026-11-23 11:58:02", 20261123)),
            ],
        )
        self.wodles.services([
            ("sa-east-1", "/aws/lambda/cobranca", "a", None, 1, 1793527200000),
            ("regiao errada", "/aws/lambda/outra", "a", None, 1, 1793527200000),
            ("sa-east-1", "g" * 513, "a", None, 1, 1793527200000),
            ("us-east-1", "/aws/lambda/negativo", "a", None, 1, -5),
        ])
        document = self.wodles.export()
        self.assertEqual([(entry["accountId"], entry["region"]) for entry in document["s3"]["entries"]],
                         [(ACCOUNT_A, "sa-east-1")])
        self.assertEqual(
            sorted((entry["logGroup"], entry["endTime"]) for entry in document["cloudwatch"]["entries"]),
            [("/aws/lambda/cobranca", 1793527200000), ("/aws/lambda/negativo", None)],
        )

    def test_the_output_is_capped_and_says_when_it_was_cut(self):
        rows = [
            ("cloudtrail", (f"trilha-{index:02d}/", ACCOUNT_A, "sa-east-1",
                            trail_key(ACCOUNT_A, "sa-east-1", "20261123T1155Z"),
                            f"2026-11-23 11:{index:02d}:00", 20261123))
            for index in range(12)
        ]
        self.wodles.s3(self.all_tables(), rows)
        self.wodles.services([("sa-east-1", f"/aws/lambda/funcao-{index:02d}", "a", None, 1, 1793527200000 + index)
                              for index in range(12)])
        with mock.patch.object(progress, "MAX_ENTRIES", 5):
            document = self.wodles.export()
        self.assertEqual((len(document["s3"]["entries"]), document["s3"]["truncated"]), (5, True))
        # Ficam as lidas mais recentemente.
        self.assertEqual([entry["bucketPath"] for entry in document["s3"]["entries"]],
                         [f"trilha-{index:02d}/" for index in (11, 10, 9, 8, 7)])
        self.assertEqual((len(document["cloudwatch"]["entries"]), document["cloudwatch"]["truncated"]), (5, True))
        self.assertEqual(document["cloudwatch"]["entries"][0]["logGroup"], "/aws/lambda/funcao-11")

    def test_main_prints_one_ascii_line_and_only_the_summary_to_stderr(self):
        self.wodles.s3(self.all_tables(),
                       [("guardduty", ("achados/", ACCOUNT_A, "AWSLogs/x/2026/11/22/achado-ção.jsonl.gz",
                                       "2026-11-22 15:00:00", 20261122))])
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = progress.main([str(self.wodles.path)])
        self.assertEqual(code, 0)
        output = stdout.getvalue()
        self.assertTrue(output.startswith('{"version":1,"at":"'))
        self.assertEqual(output.count("\n"), 1)
        self.assertTrue(output.isascii())
        document = json.loads(output)
        self.assertEqual(document["s3"]["entries"][0]["lastKey"], "AWSLogs/x/2026/11/22/achado-ção.jsonl.gz")
        self.assertIn("s3 ok (1), cloudwatch missing (0)", stderr.getvalue())
        self.assertNotIn("achado", stderr.getvalue())

    def test_main_refuses_extra_arguments_without_printing_a_document(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = progress.main([str(self.wodles.path), "outra"])
        self.assertEqual((code, stdout.getvalue()), (2, ""))

    def test_without_the_manager_log_the_runs_part_is_missing_and_the_others_are_read(self):
        self.wodles.s3(self.all_tables())
        document = progress.export(str(self.wodles.path), NOW, manager_log=str(self.wodles.path / "ossec.log"))
        self.assertEqual(document["runs"], {"status": "missing", "truncated": False, "entries": []})
        self.assertEqual(document["s3"]["status"], "ok")
        self.assertEqual(progress.MANAGER_LOG, "/var/ossec/logs/ossec.log")

    @unittest.skipIf(os.name == "nt", "permissões POSIX")
    def test_a_database_the_reader_cannot_open_is_an_error_not_a_crash(self):
        self.wodles.s3(self.all_tables())
        path = self.wodles.path / "s3_cloudtrail.db"
        path.chmod(0o000)
        self.addCleanup(path.chmod, 0o600)
        if os.access(path, os.R_OK):
            self.skipTest("o usuário do teste lê qualquer arquivo (root)")
        self.assertEqual(self.wodles.export()["s3"]["status"], "error")


# As linhas do registro do manager como o wm_aws.c do Wazuh 4.14.9 as escreve (o começo da execução de um bucket e o fim
# com erro), com os buckets e as contas de exemplo.
TRAIL = "trilha-de-exemplo"


def started(at, bucket=TRAIL, account=ACCOUNT_A, kind="cloudtrail", path=None, organization=None):
    fields = [f"Bucket: {bucket}"]
    if path:
        fields.append(f"Path: {path}")
    fields.append(f"Type: {kind}")
    fields.append(f"Account ID: {account}")
    if organization:
        fields.append(f"Organization ID: {organization}")
    fields.append(f"Profile: verax-{account}")
    return f"{at} wazuh-modulesd:aws-s3: INFO: Executing Bucket Analysis: ({', '.join(fields)})"


def failed(at, account=ACCOUNT_A, code=1):
    return [
        f"{at} wazuh-modulesd:aws-s3: WARNING: Bucket: {account}  -  Returned exit code {code}",
        f"{at} wazuh-modulesd:aws-s3: WARNING: Bucket: {account}  -  Unknown error.",
    ]


def cycle(at):
    return f"{at} wazuh-modulesd:aws-s3: INFO: Starting fetching of logs."


def finished(at):
    return f"{at} wazuh-modulesd:aws-s3: INFO: Fetching logs finished."


def overtaken(at):
    return f"{at} wazuh-modulesd:aws-s3: WARNING: Interval overtaken."


class RunsTest(unittest.TestCase):
    """A parte `runs`: como terminaram as execuções recentes do módulo em cada bucket, pelo registro do manager."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.log = pathlib.Path(self.dir.name) / "ossec.log"

    def runs(self, lines, raw=None):
        self.log.write_bytes(raw if raw is not None else ("\n".join(lines) + "\n").encode("utf-8"))
        document = progress.export(self.dir.name, NOW, manager_log=str(self.log))
        self.assertEqual((document["runs"]["status"], document["runs"]["truncated"]), ("ok", False))
        return document["runs"]["entries"]

    def test_a_run_that_ends_in_error_again_and_again_is_counted_from_the_first_one(self):
        """O defeito de 03-04/12/2026: cada execução dura ~1 hora e termina com erro, sem marcador novo."""
        lines = []
        for hour in (8, 9, 10):
            lines += [cycle(f"2026/11/23 {hour:02d}:00:01"), started(f"2026/11/23 {hour:02d}:00:02")]
            lines += failed(f"2026/11/23 {hour:02d}:58:40")
            lines += [finished(f"2026/11/23 {hour:02d}:58:41"), overtaken(f"2026/11/23 {hour:02d}:58:41")]
        # A quarta, em andamento.
        lines += [cycle("2026/11/23 11:00:01"), started("2026/11/23 11:00:02")]
        self.assertEqual(
            self.runs(lines),
            [
                {
                    "bucket": TRAIL,
                    "path": None,
                    "type": "cloudtrail",
                    "accountId": ACCOUNT_A,
                    "failedRuns": 3,
                    "firstFailedAt": "2026-11-23T08:00:02Z",
                    "lastFailedAt": "2026-11-23T10:58:40Z",
                    "lastExitCode": 1,
                    "lastSucceededAt": None,
                    "lastStartedAt": "2026-11-23T11:00:02Z",
                    "running": True,
                }
            ],
        )

    def test_a_run_that_ends_well_resets_the_count(self):
        lines = [cycle("2026/11/23 08:00:01"), started("2026/11/23 08:00:02"), *failed("2026/11/23 08:30:00")]
        lines += [finished("2026/11/23 08:30:01"), cycle("2026/11/23 09:00:01"), started("2026/11/23 09:00:02")]
        # Sem a linha de erro até a fronteira seguinte: deu certo.
        lines += [finished("2026/11/23 09:10:00")]
        (entry,) = self.runs(lines)
        self.assertEqual(
            {key: entry[key] for key in ("failedRuns", "firstFailedAt", "lastExitCode", "lastSucceededAt", "running")},
            {"failedRuns": 0, "firstFailedAt": None, "lastExitCode": None,
             "lastSucceededAt": "2026-11-23T09:10:00Z", "running": False},
        )
        # Depois dela, só as que terminaram com erro de novo.
        lines += [cycle("2026/11/23 09:15:01"), started("2026/11/23 09:15:02"), *failed("2026/11/23 09:20:00", code=2)]
        (entry,) = self.runs(lines)
        self.assertEqual((entry["failedRuns"], entry["firstFailedAt"], entry["lastExitCode"]),
                         (1, "2026-11-23T09:15:02Z", 2))
        self.assertEqual(entry["lastSucceededAt"], "2026-11-23T09:10:00Z")

    def test_each_bucket_type_and_account_has_its_own_count(self):
        """Os buckets correm um atrás do outro: a linha de erro é a do último que começou."""
        lines = [cycle("2026/11/23 08:00:01")]
        lines += [started("2026/11/23 08:00:02"), *failed("2026/11/23 08:00:30")]
        lines += [started("2026/11/23 08:00:31", bucket="fluxo-de-exemplo", kind="vpcflow", path="rede")]
        lines += [started("2026/11/23 08:00:40", account=ACCOUNT_B, organization="o-exemplo1234")]
        lines += [*failed("2026/11/23 08:01:00", account=ACCOUNT_B, code=3)]
        lines += [started("2026/11/23 08:01:01", bucket="achados-de-exemplo", kind="guardduty")]
        lines += [f"2026/11/23 08:01:05 wazuh-modulesd:aws-s3: INFO: Executing Service Analysis: (Service: "
                  f"cloudwatchlogs, Profile: verax-{ACCOUNT_A}, Region: sa-east-1)"]
        lines += ["2026/11/23 08:01:09 wazuh-modulesd:aws-s3: WARNING: Service: cloudwatchlogs  -  Returned exit code 1"]
        lines += [finished("2026/11/23 08:01:10")]
        entries = {(entry["bucket"], entry["accountId"]): entry for entry in self.runs(lines)}
        self.assertEqual(
            {key: (entry["type"], entry["path"], entry["failedRuns"], entry["lastExitCode"], entry["running"])
             for key, entry in entries.items()},
            {
                (TRAIL, ACCOUNT_A): ("cloudtrail", None, 1, 1, False),
                ("fluxo-de-exemplo", ACCOUNT_A): ("vpcflow", "rede", 0, None, False),
                (TRAIL, ACCOUNT_B): ("cloudtrail", None, 1, 3, False),
                # O erro do serviço do CloudWatch Logs não é do GuardDuty que correu antes dele.
                ("achados-de-exemplo", ACCOUNT_A): ("guardduty", None, 0, None, False),
            },
        )

    def test_two_blocks_of_the_same_bucket_in_a_pass_one_failing_count_as_a_failing_pass(self):
        """O gerador escreve dois blocos do mesmo bucket, caminho, tipo e conta (duas fontes autorizadas em dias
        diferentes): a linha do módulo não os distingue. O bloco que dá certo não zera a contagem do que falha sempre,
        venha antes ou depois dele na passagem."""
        flow = {"bucket": "fluxo-de-exemplo", "kind": "vpcflow", "path": "rede"}
        for label, order in (("o que falha primeiro", (True, False)), ("o que falha depois", (False, True))):
            with self.subTest(label):
                lines = []
                for hour in range(8, 13):
                    lines.append(cycle(f"2026/11/23 {hour:02d}:00:01"))
                    for index, fails in enumerate(order):
                        lines.append(started(f"2026/11/23 {hour:02d}:0{index + 1}:00", **flow))
                        if fails:
                            lines += failed(f"2026/11/23 {hour:02d}:0{index + 1}:30")
                    lines.append(finished(f"2026/11/23 {hour:02d}:05:00"))
                (entry,) = self.runs(lines)
                first = "08:01:00" if order[0] else "08:02:00"
                last = "12:01:30" if order[0] else "12:02:30"
                self.assertEqual(
                    {key: entry[key] for key in ("failedRuns", "firstFailedAt", "lastFailedAt", "lastExitCode",
                                                 "lastSucceededAt", "running")},
                    {"failedRuns": 5, "firstFailedAt": f"2026-11-23T{first}Z", "lastFailedAt": f"2026-11-23T{last}Z",
                     "lastExitCode": 1, "lastSucceededAt": None, "running": False},
                )
                # Os dois blocos com erro na mesma passagem contam uma passagem só.
                both = [cycle("2026/11/23 13:00:01"), started("2026/11/23 13:01:00", **flow),
                        *failed("2026/11/23 13:01:30"), started("2026/11/23 13:02:00", **flow),
                        *failed("2026/11/23 13:02:30", code=2), finished("2026/11/23 13:05:00")]
                (entry,) = self.runs(lines + both)
                self.assertEqual((entry["failedRuns"], entry["lastExitCode"]), (6, 2))
                # A passagem em que os dois dão certo zera a contagem.
                healthy = [cycle("2026/11/23 14:00:01"), started("2026/11/23 14:01:00", **flow),
                           started("2026/11/23 14:02:00", **flow), finished("2026/11/23 14:05:00")]
                (entry,) = self.runs(lines + both + healthy)
                self.assertEqual((entry["failedRuns"], entry["firstFailedAt"], entry["lastSucceededAt"]),
                                 (0, None, "2026-11-23T14:05:00Z"))

    def test_a_pass_not_seen_whole_counts_the_error_but_does_not_reset(self):
        """A passagem em andamento, a que o trecho lido pega pela metade e a que o manager reiniciado cortou: o erro já
        conta; o bloco que deu certo nela não zera (outro bloco da mesma chave pode ainda não ter corrido)."""
        failing = []
        for hour in (8, 9, 10):
            failing += [cycle(f"2026/11/23 {hour:02d}:00:01"), started(f"2026/11/23 {hour:02d}:00:02"),
                        *failed(f"2026/11/23 {hour:02d}:30:00"), finished(f"2026/11/23 {hour:02d}:30:01")]
        for label, tail in (
            ("em andamento", [cycle("2026/11/23 11:00:01"), started("2026/11/23 11:00:02"),
                              started("2026/11/23 11:20:00", bucket="outro-de-exemplo")]),
            ("cortada pelo reinício", [cycle("2026/11/23 11:00:01"), started("2026/11/23 11:00:02"),
                                       started("2026/11/23 11:20:00", bucket="outro-de-exemplo"),
                                       "2026/11/23 11:25:00 wazuh-modulesd:aws-s3: INFO: Module AWS started"]),
            ("sem o fim, outra começa", [cycle("2026/11/23 11:00:01"), started("2026/11/23 11:00:02"),
                                         cycle("2026/11/23 11:20:00")]),
        ):
            with self.subTest(label):
                entry = next(item for item in self.runs(failing + tail) if item["bucket"] == TRAIL)
                self.assertEqual((entry["failedRuns"], entry["lastSucceededAt"]), (3, None))
        # O começo do trecho lido no meio de uma passagem: o bloco que deu certo não zera; o erro conta.
        partial = [started("2026/11/23 07:50:00"), finished("2026/11/23 07:55:00")]
        (entry,) = self.runs(partial)
        self.assertEqual((entry["failedRuns"], entry["lastSucceededAt"]), (0, None))
        (entry,) = self.runs([started("2026/11/23 07:50:00"), *failed("2026/11/23 07:54:00"),
                              finished("2026/11/23 07:55:00")])
        self.assertEqual((entry["failedRuns"], entry["firstFailedAt"]), (1, "2026-11-23T07:50:00Z"))

    def test_a_restart_in_the_middle_of_a_run_counts_for_neither_side(self):
        lines = [cycle("2026/11/23 08:00:01"), started("2026/11/23 08:00:02"), *failed("2026/11/23 08:40:00")]
        lines += [cycle("2026/11/23 09:00:01"), started("2026/11/23 09:00:02")]
        lines += ["2026/11/23 09:10:00 wazuh-modulesd:aws-s3: INFO: Module AWS started"]
        (entry,) = self.runs(lines)
        self.assertEqual((entry["failedRuns"], entry["lastSucceededAt"], entry["running"]), (1, None, False))

    def test_lines_out_of_the_exact_format_neither_open_nor_close_a_run_and_no_message_comes_out(self):
        """Só os campos conferidos saem: nenhuma mensagem do módulo (que pode trazer o nome de um objeto)."""
        message = "AccessDenied ao ler AWSLogs/111122223333/CloudTrail/sa-east-1/2026/11/23/objeto.json.gz"
        lines = [
            cycle("2026/11/23 08:00:01"),
            started("2026/11/23 08:00:02"),
            f"2026/11/23 08:00:03 wazuh-modulesd:aws-s3: WARNING: Bucket: {ACCOUNT_A}  -  {message}",
            # Outra etiqueta, outro formato de hora, uma data que não existe.
            f"2026/11/23 08:00:04 wazuh-analysisd: WARNING: Bucket: {ACCOUNT_A}  -  Returned exit code 9",
            f"23/11/2026 08:00:05 wazuh-modulesd:aws-s3: WARNING: Bucket: {ACCOUNT_A}  -  Returned exit code 9",
            f"2026/13/45 08:00:06 wazuh-modulesd:aws-s3: WARNING: Bucket: {ACCOUNT_A}  -  Returned exit code 9",
            *failed("2026/11/23 08:10:00", code=1),
        ]
        (entry,) = self.runs(lines)
        self.assertEqual((entry["failedRuns"], entry["lastExitCode"], entry["lastFailedAt"]),
                         (1, 1, "2026-11-23T08:10:00Z"))
        output = json.dumps(entry)
        for text in ("AccessDenied", "objeto.json.gz", "Unknown"):
            self.assertNotIn(text, output)

    def test_a_run_of_a_bucket_out_of_the_format_closes_the_previous_one_and_is_left_out(self):
        """A execução seguinte começou: a anterior acabou sem erro. A que não é da Verax (fora do formato) não entra."""
        for label, line in (
            ("nome fora do formato da AWS", started("2026/11/23 08:00:07", bucket="Bucket_Invalido")),
            ("tipo que a Verax não usa", started("2026/11/23 08:00:07", kind="custom")),
            ("caminho com vírgula", f"2026/11/23 08:00:07 wazuh-modulesd:aws-s3: INFO: Executing Bucket Analysis: "
                                    f"(Bucket: outro-de-exemplo, Path: a,b, Type: cloudtrail, Profile: verax-{ACCOUNT_A})"),
        ):
            with self.subTest(label):
                lines = [cycle("2026/11/23 08:00:01"), started("2026/11/23 08:00:02"), line,
                         *failed("2026/11/23 08:10:00"), finished("2026/11/23 08:10:01")]
                (entry,) = self.runs(lines)
                self.assertEqual((entry["bucket"], entry["failedRuns"], entry["lastSucceededAt"]),
                                 (TRAIL, 0, "2026-11-23T08:00:07Z"))
                for text in ("Bucket_Invalido", "custom", "a,b", "outro-de-exemplo"):
                    self.assertNotIn(text, json.dumps(entry))

    def test_only_the_tail_of_a_big_log_is_read(self):
        filler = b"2026/11/23 07:00:00 wazuh-remoted: INFO: linha de enchimento\n" * 1000
        head = ("\n".join([cycle("2026/11/23 06:00:01"), started("2026/11/23 06:00:02", bucket="antigo-de-exemplo"),
                           *failed("2026/11/23 06:10:00")]) + "\n").encode()
        tail = ("\n".join([cycle("2026/11/23 08:00:01"), started("2026/11/23 08:00:02"),
                           *failed("2026/11/23 08:10:00")]) + "\n").encode()
        with mock.patch.object(progress, "LOG_TAIL_BYTES", len(filler) + len(tail) - 10):
            entries = self.runs(None, raw=head + filler + tail)
        self.assertEqual([entry["bucket"] for entry in entries], [TRAIL])
        # Uma linha pela metade no fim (o manager escrevendo agora) fica de fora.
        entries = self.runs(None, raw=tail + started("2026/11/23 09:00:02", bucket="meia-linha").encode()[:-3])
        self.assertEqual([entry["bucket"] for entry in entries], [TRAIL])

    def test_the_runs_part_is_capped(self):
        lines = [cycle("2026/11/23 08:00:01")]
        lines += [started(f"2026/11/23 08:{index:02d}:00", bucket=f"trilha-{index:02d}") for index in range(12)]
        self.log.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
        with mock.patch.object(progress, "MAX_RUN_ENTRIES", 5):
            runs = progress.export(self.dir.name, NOW, manager_log=str(self.log))["runs"]
        self.assertEqual(([entry["bucket"] for entry in runs["entries"]], runs["truncated"]),
                         ([f"trilha-{index:02d}" for index in (11, 10, 9, 8, 7)], True))
        # O teto da parte é menor que o das outras: as três juntas cabem no teto do documento no host (4 MB).
        self.assertLess(progress.MAX_RUN_ENTRIES, progress.MAX_ENTRIES)


if __name__ == "__main__":
    unittest.main()
