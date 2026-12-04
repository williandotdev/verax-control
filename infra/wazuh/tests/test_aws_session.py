"""Testes do ajudante das sessões da AWS do manager fora da GCP (scripts/aws-session.py).

O ajudante é o único programa que o `credential_process` de um profile gerado pode chamar: recebe só o nome do profile
e devolve ao botocore a sessão de 1 hora que o host gravou para a conta (infra/node/bin/aws-token.sh), com a validade.
Aqui: o documento que ele imprime, a sessão nova depois de o host trocar o arquivo, o que ele recusa (o nome do profile,
o bloco fora do formato, a sessão vencida ou com validade demais) sem nunca imprimir o conteúdo do arquivo, e o que ele
combina com o host. O botocore de verdade, pedindo de novo perto do vencimento, fica no scripts/test-aws-profile.sh
(na imagem do manager).

Só biblioteca padrão: rodam no CI (iac.yml) e localmente com `python3 -m unittest discover -s infra/wazuh/tests`.
As contas são as de exemplo da documentação; as sessões, fictícias, no formato da AWS.
"""

import importlib.util
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "aws-session.py"
AWS_TOKEN = pathlib.Path(__file__).resolve().parents[2] / "node" / "bin" / "aws-token.sh"
NODE_COMPOSE = pathlib.Path(__file__).resolve().parents[2] / "node" / "compose.wazuh.yaml"
spec = importlib.util.spec_from_file_location("aws_session", SCRIPT)
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)

NOW = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)
ACCOUNT_A = "111111111111"
ACCOUNT_B = "222222222222"


def at(seconds):
    """A validade, no formato do arquivo, a `seconds` segundos do relógio do teste."""
    return (NOW + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def session(letter, expires=3600):
    """Uma sessão fictícia no formato da AWS: a chave temporária (ASIA), o segredo, o token e a validade."""
    return {
        "AccessKeyId": "ASIAEXEMPLO0000000" + letter * 2,
        "SecretAccessKey": letter * 40,
        "SessionToken": (letter + "t") * 150,
        "Expiration": at(expires) if isinstance(expires, int) else expires,
    }


def block(account, values):
    """O bloco de uma conta como o CLI `aws-sessions` o imprime e o aws-token.sh o grava."""
    return "\n".join(
        [
            f"[verax-{account}]",
            f"aws_access_key_id = {values['AccessKeyId']}",
            f"aws_secret_access_key = {values['SecretAccessKey']}",
            f"aws_session_token = {values['SessionToken']}",
            f"expiration = {values['Expiration']}",
        ]
    )


def sessions_file(*blocks):
    return "\n\n".join(blocks) + "\n"


class Folder:
    """A pasta do manager (/root/.aws) numa pasta temporária, com o arquivo das sessões que o host grava."""

    def __enter__(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self.dir.name) / "sessions"
        return self

    def __exit__(self, *exc):
        self.dir.cleanup()

    def host_writes(self, content):
        """Como o aws-token.sh: um arquivo temporário na mesma pasta e a troca de uma vez (rename)."""
        temporary = self.path.with_name(".sessions.teste")
        temporary.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
        os.replace(temporary, self.path)

    def ask(self, *arguments, now=NOW):
        """O ajudante como o botocore o chama: (código de saída, saída padrão, saída de erro)."""
        stdout, stderr = io.BytesIO(), io.BytesIO()
        code = helper.main(list(arguments), sessions_file=str(self.path), now=now, stdout=stdout, stderr=stderr)
        return code, stdout.getvalue().decode("utf-8"), stderr.getvalue().decode("utf-8")


class SessionDocumentTest(unittest.TestCase):
    def test_the_document_is_the_session_of_the_profile_with_its_expiration(self):
        with Folder() as folder:
            a, b = session("A"), session("B", 3000)
            folder.host_writes(sessions_file(block(ACCOUNT_A, a), block(ACCOUNT_B, b)))
            code, stdout, stderr = folder.ask(f"verax-{ACCOUNT_A}")
            self.assertEqual((code, stderr), (0, ""))
            # O formato do `credential_process` da AWS, versão 1: as quatro partes da sessão e mais nada, numa linha.
            self.assertEqual(json.loads(stdout), {"Version": 1, **a})
            self.assertEqual(list(json.loads(stdout)), ["Version", "AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration"])
            self.assertEqual(stdout.count("\n"), 1)
            # Com a validade, o botocore trata a credencial como renovável e volta a pedir perto do vencimento.
            self.assertEqual(json.loads(stdout)["Expiration"], "2026-12-04T13:00:00Z")
            # Cada profile só recebe a sessão da própria conta.
            code, stdout, _ = folder.ask(f"verax-{ACCOUNT_B}")
            self.assertEqual((code, json.loads(stdout)), (0, {"Version": 1, **b}))
            for value in a.values():
                self.assertNotIn(value, stdout)

    def test_after_the_host_renews_the_file_the_next_call_returns_the_new_session(self):
        """A renovação: o host troca o arquivo a cada 10 min, e cada chamada lê o que está lá naquele momento."""
        with Folder() as folder:
            first, second = session("A", 3600), session("C", 3600)
            folder.host_writes(sessions_file(block(ACCOUNT_A, first)))
            self.assertEqual(json.loads(folder.ask(f"verax-{ACCOUNT_A}")[1])["AccessKeyId"], first["AccessKeyId"])
            # 45 min depois, a primeira sessão está a 15 min de vencer (é quando o botocore pede de novo), e o host já
            # gravou outra, com 1 hora inteira pela frente.
            later = NOW + timedelta(minutes=45)
            renewed = {**second, "Expiration": (later + timedelta(minutes=55)).strftime("%Y-%m-%dT%H:%M:%SZ")}
            folder.host_writes(sessions_file(block(ACCOUNT_A, renewed)))
            code, stdout, stderr = folder.ask(f"verax-{ACCOUNT_A}", now=later)
            self.assertEqual((code, stderr), (0, ""))
            self.assertEqual(json.loads(stdout), {"Version": 1, **renewed})
            self.assertNotIn(first["SecretAccessKey"], stdout)

    def test_a_block_right_after_another_or_at_the_end_of_the_file_is_read(self):
        with Folder() as folder:
            a, b = session("A"), session("B")
            # Sem a linha em branco entre os blocos, e sem a quebra de linha no fim do arquivo.
            folder.host_writes(block(ACCOUNT_A, a) + "\n" + block(ACCOUNT_B, b))
            for account, expected in ((ACCOUNT_A, a), (ACCOUNT_B, b)):
                code, stdout, _ = folder.ask(f"verax-{account}")
                self.assertEqual((code, json.loads(stdout)), (0, {"Version": 1, **expected}))


class RefusedTest(unittest.TestCase):
    def refused(self, folder, *arguments, code=1, now=NOW):
        """Recusado: o código, nada na saída padrão e uma frase na saída de erro."""
        got, stdout, stderr = folder.ask(*arguments, now=now)
        self.assertEqual((got, stdout), (code, ""))
        self.assertRegex(stderr, r"\Aaws-session: [^\n]+\n\Z")
        return stderr

    def test_only_the_profile_name_is_accepted_as_input(self):
        with Folder() as folder:
            folder.host_writes(sessions_file(block(ACCOUNT_A, session("A"))))
            cases = (
                [],
                ["default"],
                ["verax-11111111111"],
                [f"verax-{ACCOUNT_A}1"],
                [f"verax-{ACCOUNT_A}\n"],
                [f" verax-{ACCOUNT_A}"],
                [f"VERAX-{ACCOUNT_A}"],
                [f"verax-{ACCOUNT_A}", f"verax-{ACCOUNT_B}"],
                [f"verax-{ACCOUNT_A}", "--arquivo", "/tmp/sessions"],
                ["../sessions"],
                ["/root/.aws/credentials"],
                [f"verax-{ACCOUNT_A}; id"],
                ["-c", "import os"],
                [""],
            )
            for arguments in cases:
                with self.subTest(arguments=arguments):
                    stderr = self.refused(folder, *arguments, code=2)
                    self.assertIn("uso: aws-session.py verax-<conta AWS de 12 dígitos>", stderr)

    def test_no_file_no_session(self):
        with Folder() as folder:
            self.assertIn("não está na pasta do manager", self.refused(folder, f"verax-{ACCOUNT_A}"))
            folder.host_writes("")
            self.assertIn(f"sem sessão da AWS para verax-{ACCOUNT_A}", self.refused(folder, f"verax-{ACCOUNT_A}"))
            # A conta que ficou de fora da última renovação (a entrada no papel recusada, a chave ausente).
            folder.host_writes(sessions_file(block(ACCOUNT_B, session("B"))))
            self.assertIn(f"sem sessão da AWS para verax-{ACCOUNT_A}", self.refused(folder, f"verax-{ACCOUNT_A}"))

    def test_a_block_out_of_format_is_refused_without_printing_it(self):
        good = session("A")
        lines = block(ACCOUNT_A, good).split("\n")
        other = block(ACCOUNT_B, session("B"))
        cases = {
            "sem a validade": "\n".join(lines[:4]) + "\n",
            "sem a validade, com outro bloco em seguida": "\n".join(lines[:4]) + "\n\n" + other + "\n",
            "só o nome do profile": lines[0] + "\n",
            "chave de longo prazo (AKIA)": block(ACCOUNT_A, {**good, "AccessKeyId": "AKIAEXEMPLO000000000"}) + "\n",
            "segredo curto": block(ACCOUNT_A, {**good, "SecretAccessKey": "S" * 39}) + "\n",
            "token com caractere de fora": block(ACCOUNT_A, {**good, "SessionToken": "T" * 20 + "$(id)"}) + "\n",
            "validade com fração de segundo": block(ACCOUNT_A, {**good, "Expiration": "2026-12-04T13:00:00.000Z"}) + "\n",
            "validade sem o fuso": block(ACCOUNT_A, {**good, "Expiration": "2026-12-04T13:00:00"}) + "\n",
            "validade que não existe": block(ACCOUNT_A, {**good, "Expiration": "2026-13-45T25:61:61Z"}) + "\n",
            "linhas fora da ordem": "\n".join([lines[0], lines[2], lines[1], lines[3], lines[4]]) + "\n",
            "linha a mais no bloco": "\n".join(lines + ["credential_process = /bin/sh"]) + "\n",
            "chave repetida": "\n".join(lines[:2] + [lines[1]] + lines[2:]) + "\n",
            "espaço no fim de uma linha": "\n".join(lines[:1] + [lines[1] + " "] + lines[2:]) + "\n",
            "quebra de linha do Windows nas linhas da sessão": lines[0] + "\n" + "\r\n".join(lines[1:]) + "\r\n",
            "linha em branco no meio": "\n".join(lines[:2] + [""] + lines[2:]) + "\n",
            "seção estranha em seguida": "\n".join(lines + ["[default]"]) + "\n",
        }
        for label, content in cases.items():
            with self.subTest(label), Folder() as folder:
                folder.host_writes(content)
                stderr = self.refused(folder, f"verax-{ACCOUNT_A}")
                self.assertIn(f"a sessão da AWS de verax-{ACCOUNT_A} está fora do formato", stderr)
                # Nenhuma parte da sessão (nem das linhas de fora do formato) vai para a mensagem.
                for value in (*good.values(), "AKIAEXEMPLO", "$(id)", "/bin/sh", "[default]"):
                    self.assertNotIn(value, stderr)
        # O nome do profile com algo a mais na linha (um espaço, a quebra de linha do Windows) não abre o bloco dele.
        for label, header in (("espaço", lines[0] + " "), ("quebra de linha do Windows", lines[0] + "\r")):
            with self.subTest(label), Folder() as folder:
                folder.host_writes("\n".join([header] + lines[1:]) + "\n")
                self.assertIn(f"sem sessão da AWS para verax-{ACCOUNT_A}", self.refused(folder, f"verax-{ACCOUNT_A}"))

    def test_two_sessions_for_the_same_profile_are_refused(self):
        with Folder() as folder:
            folder.host_writes(sessions_file(block(ACCOUNT_A, session("A")), block(ACCOUNT_A, session("C"))))
            self.assertIn(f"mais de uma sessão da AWS para verax-{ACCOUNT_A}", self.refused(folder, f"verax-{ACCOUNT_A}"))

    def test_a_file_that_is_not_the_sessions_file_is_refused(self):
        with Folder() as folder:
            folder.host_writes(sessions_file(block(ACCOUNT_A, session("A"))).encode("ascii") + "ç\n".encode("utf-8"))
            self.assertIn("fora do formato", self.refused(folder, f"verax-{ACCOUNT_A}"))
            folder.host_writes(b"#" * (helper.MAX_BYTES + 1))
            self.assertIn("passou do tamanho esperado", self.refused(folder, f"verax-{ACCOUNT_A}"))

    def test_only_a_session_still_valid_and_of_at_most_one_hour_is_delivered(self):
        """O manager só recebe a sessão de 1 hora: vencida, ou com a validade além dela (mais a folga), não sai."""
        limit = helper.SESSION_SECONDS + helper.CLOCK_SKEW_SECONDS
        self.assertEqual((helper.SESSION_SECONDS, helper.CLOCK_SKEW_SECONDS), (3600, 900))
        for seconds, accepted in ((-3600, False), (-1, False), (0, False), (1, True), (3600, True), (limit, True),
                                  (limit + 1, False), (12 * 3600, False), (365 * 24 * 3600, False)):
            with self.subTest(seconds=seconds), Folder() as folder:
                values = session("A", seconds)
                folder.host_writes(sessions_file(block(ACCOUNT_A, values)))
                if accepted:
                    code, stdout, _ = folder.ask(f"verax-{ACCOUNT_A}")
                    self.assertEqual((code, json.loads(stdout)["Expiration"]), (0, values["Expiration"]))
                    continue
                stderr = self.refused(folder, f"verax-{ACCOUNT_A}")
                self.assertIn("venceu e não foi renovada" if seconds <= 0 else "passa de 1 hora", stderr)
                for value in values.values():
                    self.assertNotIn(value, stderr)


class CommandLineTest(unittest.TestCase):
    """O ajudante como o profile o chama: `<python> -I aws-session.py <profile>`, sem shell."""

    def run_helper(self, *arguments, **options):
        return subprocess.run(
            [sys.executable, "-I", str(SCRIPT), *arguments], capture_output=True, timeout=60, check=False, **options
        )

    def test_the_only_file_it_reads_is_the_one_in_the_manager_folder(self):
        self.assertEqual(helper.SESSIONS_FILE, "/root/.aws/sessions")
        # Aqui a pasta do manager não existe: o nome do profile certo chega até a leitura do arquivo, e para nela.
        result = self.run_helper(f"verax-{ACCOUNT_A}")
        if not os.path.exists(helper.SESSIONS_FILE):
            self.assertEqual((result.returncode, result.stdout), (1, b""))
            self.assertIn("não está na pasta do manager", result.stderr.decode("utf-8"))
        result = self.run_helper("default")
        self.assertEqual((result.returncode, result.stdout), (2, b""))
        # A saída de erro é UTF-8, qualquer que seja o ambiente (o botocore a lê assim).
        self.assertIn("12 dígitos", result.stderr.decode("utf-8"))

    def test_the_isolated_interpreter_ignores_the_environment_and_the_current_folder(self):
        """O `-I` do comando: um módulo plantado na pasta atual ou no PYTHONPATH não é carregado pelo ajudante."""
        with tempfile.TemporaryDirectory() as planted:
            marker = pathlib.Path(planted) / "carregado"
            for module in ("json", "re", "datetime"):
                (pathlib.Path(planted) / f"{module}.py").write_text(
                    f"open({str(marker)!r}, 'w').close()\nraise SystemExit(99)\n", encoding="utf-8"
                )
            environment = {**os.environ, "PYTHONPATH": planted, "PYTHONSTARTUP": str(pathlib.Path(planted) / "json.py")}
            result = self.run_helper("default", cwd=planted, env=environment)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(marker.exists())


class HostContractTest(unittest.TestCase):
    """O que o ajudante lê é o que o host grava (infra/node/bin/aws-token.sh), onde o manager o monta."""

    def test_the_file_the_lines_and_the_validity_window_are_the_ones_of_the_host(self):
        aws_token = AWS_TOKEN.read_text(encoding="utf-8")
        compose = NODE_COMPOSE.read_text(encoding="utf-8")
        # A pasta do host montada só leitura em /root/.aws, e o arquivo `sessions` trocado de uma vez dentro dela.
        self.assertIn("      - /run/verax/wazuh-aws:/root/.aws:ro\n", compose)
        self.assertRegex(aws_token, r"(?m)^dir=\$run/wazuh-aws$")
        self.assertIn('mv -fT "$file" "$dir/sessions"', aws_token)
        self.assertEqual(helper.SESSIONS_FILE, "/root/.aws/sessions")
        # O host não grava mais o `credentials` do botocore: o que estivesse nele passaria na frente do ajudante.
        self.assertNotIn("$dir/credentials", aws_token)
        # As mesmas linhas, na mesma ordem e com os mesmos formatos.
        self.assertIn(r"[[ $line =~ ^\[verax-([0-9]{12})\]$ ", aws_token)
        self.assertEqual(helper.PROFILE.pattern, "verax-[0-9]{12}")
        self.assertEqual(helper.HEADER.pattern, r"\[verax-[0-9]{12}\]")
        checks = re.findall(r"^ +(\d)\)\s+\[\[ \$line =~ \^(\w+)\\ =\\ (.+)\$ \]\] \|\| break", aws_token, re.M)
        self.assertEqual([step for step, _, _ in checks], ["1", "2", "3", "4"])
        for (_, key, pattern), (name, _, expected) in zip(checks, helper.FIELDS):
            self.assertEqual(key, name)
            self.assertEqual(pattern.removeprefix("(").removesuffix(")"), expected.pattern)
        self.assertEqual(len(checks), len(helper.FIELDS))
        # A mesma validade: 1 hora, mais a folga de relógio.
        self.assertRegex(aws_token, rf"(?m)^SESSION_SECONDS={helper.SESSION_SECONDS}$")
        self.assertRegex(aws_token, rf"(?m)^CLOCK_SKEW_SECONDS={helper.CLOCK_SKEW_SECONDS}$")
        self.assertIn("expires <= now || expires > now + SESSION_SECONDS + CLOCK_SKEW_SECONDS", aws_token)
        self.assertRegex(aws_token, r"\(\(\$\{#sessions\} > " + str(helper.MAX_BYTES) + r"\)\)")


if __name__ == "__main__":
    unittest.main()
