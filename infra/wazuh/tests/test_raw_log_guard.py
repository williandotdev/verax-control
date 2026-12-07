"""Guarda: o nó nunca guarda nem faz backup do log bruto do cliente (regra de 04/12/2026).

A Verax guarda só alerta, incidente, risco e a evidência mínima que explica o alerta. A fonte é lida de passagem e o log
bruto fica na conta do cliente. Estes testes quebram o CI (iac.yml, job do Wazuh, em todo PR) se alguma configuração do
repositório passar a gravar evento que não virou alerta, a mandar alerta para um destino novo ou a copiar o Wazuh para
fora do nó:

- o ossec.conf do nó (sozinho e com os agentes) passa pela mesma `check_alerts_only` que o gerador roda antes de
  escrever, e cada desvio conhecido é recusado (`logall`, `logall_json`, `alerts_log`, `log_alert_level` abaixo do corte,
  bloco de saída novo, módulo fora da lista, como o `command`);
- o gerador escreve o `analysisd.log_fw=0`;
- o filebeat só grava em `wazuh-alerts-*` (nada de `wazuh-archives-*`);
- a retenção do indexer tem teto de 7 dias, não existe snapshot do indexer, e os arquivos do manager saem com 3 dias;
- nenhum script de infra/ cita o caminho no host dos volumes de dados do Wazuh nem a pasta dos snapshots num bucket.

Só biblioteca padrão. Localmente: `python3 -m unittest discover -s infra/wazuh/tests`.
"""

import importlib.util
import io
import os
import pathlib
import re
import tempfile
import unittest
from unittest import mock

WAZUH = pathlib.Path(__file__).resolve().parents[1]
INFRA = WAZUH.parent
SCRIPT = WAZUH / "scripts" / "render-manager-config.py"
spec = importlib.util.spec_from_file_location("render_manager_config_guard", SCRIPT)
render = importlib.util.module_from_spec(spec)
spec.loader.exec_module(render)

NODE_CONF = (WAZUH / "config" / "manager" / "ossec.conf").read_text(encoding="utf-8")
AGENTS_FRAGMENT = (WAZUH / "config" / "manager" / "agents" / "ossec-agents.conf").read_text(encoding="utf-8")
RULES_DIR = WAZUH / "config" / "manager" / "rules"


def replace_once(text, old, new):
    assert text.count(old) == 1, old
    return text.replace(old, new, 1)


def appended(text, block):
    """Mais um `<ossec_config>` no fim, como o do módulo aws-s3: vale o conjunto."""
    return text.rstrip("\n") + "\n<ossec_config>\n" + block + "</ossec_config>\n"


class NodeConfigTest(unittest.TestCase):
    def test_the_node_config_only_writes_alerts(self):
        render.check_alerts_only(NODE_CONF)

    def test_the_node_config_with_the_agents_only_writes_alerts(self):
        render.check_alerts_only(render.apply_agents(NODE_CONF, AGENTS_FRAGMENT))

    def test_the_aws_module_is_accepted(self):
        render.check_alerts_only(appended(NODE_CONF, '  <wodle name="aws-s3">\n    <disabled>no</disabled>\n  </wodle>\n'))

    def test_the_cut_is_the_one_of_the_findings_sync(self):
        self.assertEqual(render.ALERT_LEVEL_CUT, 5)
        self.assertIn("<log_alert_level>5</log_alert_level>", NODE_CONF)


class RefusedConfigTest(unittest.TestCase):
    CASES = {
        "logall ligado": lambda c: replace_once(c, "<logall>no</logall>", "<logall>yes</logall>"),
        "logall_json ligado": lambda c: replace_once(c, "<logall_json>no</logall_json>", "<logall_json>yes</logall_json>"),
        "alerts_log ligado": lambda c: replace_once(c, "<alerts_log>no</alerts_log>", "<alerts_log>yes</alerts_log>"),
        "alerts_log fora (nasce ligado no Wazuh)": lambda c: replace_once(c, "    <alerts_log>no</alerts_log>\n", ""),
        "logall fora": lambda c: replace_once(c, "    <logall>no</logall>\n", ""),
        "corte abaixo de 5": lambda c: replace_once(
            c, "<log_alert_level>5</log_alert_level>", "<log_alert_level>3</log_alert_level>"
        ),
        "sem corte (o padrão do Wazuh é 3)": lambda c: replace_once(
            c, "    <log_alert_level>5</log_alert_level>\n", ""
        ),
        "corte que não é número": lambda c: replace_once(
            c, "<log_alert_level>5</log_alert_level>", "<log_alert_level>cinco</log_alert_level>"
        ),
        "e-mail dos alertas": lambda c: replace_once(
            c, "<email_notification>no</email_notification>", "<email_notification>yes</email_notification>"
        ),
        "bloco seguinte religa o logall": lambda c: appended(c, "  <global>\n    <logall>yes</logall>\n  </global>\n"),
        "bloco seguinte baixa o corte": lambda c: appended(
            c, "  <alerts>\n    <log_alert_level>1</log_alert_level>\n  </alerts>\n"
        ),
        "integração (manda alertas para fora)": lambda c: appended(
            c, "  <integration>\n    <name>custom</name>\n  </integration>\n"
        ),
        "saída por syslog": lambda c: appended(c, "  <syslog_output>\n    <server>192.0.2.10</server>\n  </syslog_output>\n"),
        "saída para banco": lambda c: appended(c, "  <database_output>\n    <type>mysql</type>\n  </database_output>\n"),
        "relatórios por e-mail": lambda c: appended(c, "  <reports>\n    <title>diário</title>\n  </reports>\n"),
        "e-mail granular": lambda c: appended(c, "  <email_alerts>\n    <email_to>x</email_to>\n  </email_alerts>\n"),
        "socket de saída": lambda c: appended(c, "  <socket>\n    <name>saida</name>\n  </socket>\n"),
        "módulo de comando (copiaria os logs para fora)": lambda c: appended(
            c, '  <wodle name="command">\n    <command>tar -cf /tmp/l.tar /var/ossec/logs</command>\n  </wodle>\n'
        ),
        "módulo sem nome": lambda c: appended(c, "  <wodle>\n    <disabled>no</disabled>\n  </wodle>\n"),
        "XML quebrado": lambda c: c + "<ossec_config>",
    }

    def test_each_deviation_is_refused(self):
        for label, change in self.CASES.items():
            with self.subTest(label):
                with self.assertRaises(render.RawLogConfig):
                    render.check_alerts_only(change(NODE_CONF))

    def test_the_generator_writes_nothing_with_a_refused_config(self):
        with tempfile.TemporaryDirectory() as directory:
            base = pathlib.Path(directory) / "ossec.conf"
            base.write_text(replace_once(NODE_CONF, "<logall>no</logall>", "<logall>yes</logall>"), encoding="utf-8")
            with mock.patch("sys.stdin", io.StringIO("[]")), mock.patch("sys.stderr") as stderr:
                code = render.main(str(base), f"{directory}/config", f"{directory}/aws", str(RULES_DIR))
            self.assertEqual(code, 1)
            self.assertIn("sem cópia de log bruto", "".join(call.args[0] for call in stderr.write.call_args_list))
            self.assertFalse((pathlib.Path(directory) / "config").exists())


class InternalOptionsTest(unittest.TestCase):
    def test_the_generator_switches_off_the_firewall_log(self):
        with tempfile.TemporaryDirectory() as directory:
            base = pathlib.Path(directory) / "ossec.conf"
            base.write_text(NODE_CONF, encoding="utf-8")
            with mock.patch("sys.stdin", io.StringIO("[]")), mock.patch("sys.stderr"), mock.patch("sys.stdout"):
                code = render.main(str(base), f"{directory}/config", f"{directory}/aws", str(RULES_DIR))
            self.assertEqual(code, 0)
            options = (pathlib.Path(directory) / "config" / "etc" / "local_internal_options.conf").read_text(
                encoding="utf-8"
            )
            settings = [line for line in options.splitlines() if line and not line.startswith("#")]
            self.assertEqual(settings, ["analysisd.log_fw=0"])


class IndexerTest(unittest.TestCase):
    def test_filebeat_only_writes_the_alert_indices(self):
        roles = (WAZUH / "config" / "indexer" / "roles-verax.yml").read_text(encoding="utf-8")
        filebeat = roles.split("\nwazuh_filebeat:", 1)[1]
        patterns = re.findall(r"^\s+- '([^']+)'$", filebeat.split("index_patterns:", 1)[1].split("allowed_actions:", 1)[0], re.M)
        self.assertEqual(patterns, ["wazuh-alerts-*"])

    def test_the_index_retention_is_at_most_7_days(self):
        script = (WAZUH / "scripts" / "configure-indexer.sh").read_text(encoding="utf-8")
        self.assertIn("readonly max_retention=7\n", script)
        self.assertIn("retention=${ALERT_RETENTION_DAYS:-$max_retention}\n", script)
        self.assertIn("((retention > max_retention))", script)
        terraform = (INFRA / "terraform" / "modules" / "wazuh" / "main.tf").read_text(encoding="utf-8")
        self.assertIn("var.alert_retention_days <= 7 ", terraform)

    def test_no_snapshot_of_the_indexer(self):
        self.assertFalse((WAZUH / "config" / "indexer" / "sm-daily.json").exists())
        self.assertFalse((WAZUH / "scripts" / "restore-snapshot.sh").exists())
        for path in sorted((WAZUH / "scripts").glob("*.sh")) + sorted((INFRA / "node" / "bin").glob("*.sh")):
            text = path.read_text(encoding="utf-8")
            with self.subTest(path.name):
                # Política de snapshot só para apagar; snapshot e repositório só no teste do nó de antes (ci-test.sh).
                for line in text.splitlines():
                    if "_plugins/_sm/policies" in line and path.name != "ci-test.sh":
                        self.assertIn("DELETE", line)
                    if re.search(r"indexer_admin (PUT|POST) '?/_snapshot", line):
                        self.assertEqual(path.name, "ci-test.sh", line)


class ManagerFilesTest(unittest.TestCase):
    CLEANUP = INFRA / "node" / "bin" / "wazuh-alerts-cleanup.sh"

    def test_the_alert_files_go_after_3_days(self):
        minutes = [int(value) for value in re.findall(r"-mmin \+(\d+)", self.CLEANUP.read_text(encoding="utf-8"))]
        self.assertTrue(minutes)
        self.assertLessEqual(max(minutes), 3 * 24 * 60)

    def test_archives_and_firewall_are_cleaned(self):
        text = self.CLEANUP.read_text(encoding="utf-8")
        self.assertIn("for dir in /var/ossec/logs/archives /var/ossec/logs/firewall; do", text)
        self.assertIn("-links 1 -print -delete", text)


class NothingLeavesTheNodeTest(unittest.TestCase):
    # O caminho no host dos volumes de dados do Wazuh (`<projeto>_<volume>/_data`) e a pasta dos snapshots num bucket. Um
    # script que os cite está copiando o Wazuh (alertas, eventos ou logs) para fora do contêiner: só o banco e os segredos
    # saem do nó (docs/runbooks/no-verax.md, "Migração e restauração").
    FORBIDDEN = re.compile(r"_(indexer-data|indexer-snapshots|manager-logs|manager-queue|filebeat-var)\b|indexer-snapshots/")

    def test_no_script_copies_the_wazuh_volumes(self):
        checked = 0
        for path in sorted(INFRA.rglob("*")):
            if path.suffix not in (".sh", ".py", ".tftpl", ".tf", ".yaml", ".yml", ".json") or "tests" in path.parts:
                continue
            if not path.is_file():
                continue
            checked += 1
            text = path.read_text(encoding="utf-8")
            with self.subTest(str(path.relative_to(INFRA))):
                self.assertIsNone(self.FORBIDDEN.search(text))
        self.assertGreater(checked, 50)

    def test_the_wazuh_data_volumes_are_named_volumes_only(self):
        for compose in (INFRA / "node" / "compose.wazuh.yaml", WAZUH / "docker-compose.yml"):
            text = compose.read_text(encoding="utf-8")
            for target in ("/var/ossec/logs", "/var/lib/wazuh-indexer", "/var/ossec/queue"):
                with self.subTest(f"{compose.name}: {target}"):
                    mounts = re.findall(rf"^\s+- ([^\s:]+):{re.escape(target)}$", text, re.M)
                    self.assertTrue(mounts)
                    for source in mounts:
                        self.assertNotIn("/", source)


if __name__ == "__main__":
    unittest.main()
