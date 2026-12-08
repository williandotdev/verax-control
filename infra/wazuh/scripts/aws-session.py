"""Entrega ao botocore do manager do Wazuh a sessão de agora de uma conta AWS, nos nós fora da GCP.

Na VM própria do cliente e no nó na AWS (NODE_PLATFORM=vm e aws), o manager lê a AWS de cada conta com uma sessão de
1 hora que o host renova a cada 10 min (infra/node/bin/aws-token.sh, no arquivo `sessions` da pasta que o manager monta
só leitura em /root/.aws). O botocore só renova sozinho a credencial que ele sabe pedir de novo: a que vem pronta de um
arquivo `credentials` é lida uma vez, no começo da execução do módulo aws-s3, e uma leitura que passa de 1 hora morre
com a sessão vencida, sem gravar marcador nenhum (o módulo só os grava no fim). Este programa é o que o profile de cada
conta chama (`credential_process`, escrito pelo gerador, infra/wazuh/scripts/render-manager-config.py): ele devolve a
sessão que está no arquivo, com a validade dela (`Expiration`), e o botocore volta a chamá-lo quando faltam menos de
15 min para ela vencer. A essa altura o host já gravou outra, mais nova.

O que ele pode e o que não pode (é a única exceção à regra "nunca `credential_process`" dos profiles gerados):

- o caminho é fixo: o gerador só escreve `credential_process` com o interpretador do próprio Wazuh, este arquivo e o
  nome do profile, e recusa qualquer outro valor. O arquivo vem do pacote do nó (/opt/verax/wazuh/scripts) e é montado
  só leitura no manager, em /verax/aws-session.py (infra/node/compose.wazuh.yaml);
- a única entrada é o nome do profile (`verax-<conta de 12 dígitos>`), conferido de novo aqui. O botocore o passa como
  argumento, sem shell. Nada do banco, do cliente ou do ambiente vira comando, caminho ou opção: o arquivo lido é
  sempre o mesmo, e o interpretador roda isolado (`-I`: sem variável PYTHON* e sem a pasta atual nos módulos);
- só lê: abre o arquivo das sessões e imprime a sessão do profile pedido. Não chama a AWS, não guarda nada e não entra
  em papel nenhum. O manager continua só com a sessão de 1 hora do papel (ou do usuário) de leitura de cada conta;
- o bloco do profile é conferido linha a linha, no formato que o host já conferiu antes de gravar, e a validade tem de
  estar no futuro e a no máximo 1 hora daqui (mais a folga de relógio que a própria AWS aceita). Fora disso, sem
  sessão para a conta ou com a sessão vencida, sai com erro e uma frase fixa na saída de erro (o botocore a põe na
  mensagem dele, que o módulo leva para o ossec.log): nunca o conteúdo do arquivo.

Uso: `python3 -I aws-session.py verax-<conta>`. Sai com 0 e o documento da sessão na saída padrão (o formato do
`credential_process` da AWS, versão 1); com outro código, nada foi impresso na saída padrão.
"""

import json
import re
import sys
from datetime import datetime, timedelta, timezone

# O arquivo que o host grava, por troca atômica, na pasta montada só leitura no manager (aws-token.sh, `sessions`). Não
# é o `credentials` do botocore, de propósito: o que estivesse nele seria lido uma vez só, na frente deste programa.
SESSIONS_FILE = "/root/.aws/sessions"
# O teto do aws-token.sh (100 contas ficam muito abaixo disso).
MAX_BYTES = 1048576
# O nome do profile que o gerador escreve (PROFILE_NAME no render-manager-config.py) e a linha que abre o bloco dele.
PROFILE = re.compile(r"verax-[0-9]{12}")
HEADER = re.compile(r"\[verax-[0-9]{12}\]")
# As linhas de um bloco, na ordem em que o CLI `aws-sessions` as imprime e o aws-token.sh as confere: a chave do
# arquivo, o campo do documento que o botocore lê e o formato do valor (a chave temporária, ASIA; o segredo; o token da
# sessão; a validade em UTC, sem fração de segundo).
FIELDS = (
    ("aws_access_key_id", "AccessKeyId", re.compile(r"ASIA[A-Z0-9]{16}")),
    ("aws_secret_access_key", "SecretAccessKey", re.compile(r"[A-Za-z0-9/+]{40}")),
    ("aws_session_token", "SessionToken", re.compile(r"[A-Za-z0-9/+=]{16,4096}")),
    ("expiration", "Expiration", re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")),
)
EXPIRATION_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
# A sessão vale 1 hora (WAZUH_SESSION_SECONDS no CLI `aws-sessions`; é também o máximo de uma sessão de papel
# encadeado). A folga é a diferença de relógio que o S3 aceita numa requisição assinada: além dela, nada funcionaria.
SESSION_SECONDS = 3600
CLOCK_SKEW_SECONDS = 900


class SessionUnavailable(Exception):
    """A sessão não pode ser entregue. A mensagem é uma frase fixa: nunca traz o conteúdo do arquivo."""


def read_sessions(path):
    """As linhas do arquivo das sessões. Sem o arquivo, grande demais ou com algo que não é ASCII, não há sessão."""
    try:
        with open(path, "rb") as file:
            raw = file.read(MAX_BYTES + 1)
    except OSError:
        raise SessionUnavailable(
            "o arquivo das sessões da AWS não está na pasta do manager (o verax-aws-token do nó ainda não o gravou)"
        ) from None
    if len(raw) > MAX_BYTES:
        raise SessionUnavailable("o arquivo das sessões da AWS passou do tamanho esperado")
    try:
        return raw.decode("ascii").split("\n")
    except UnicodeDecodeError:
        raise SessionUnavailable("o arquivo das sessões da AWS está fora do formato") from None


def session_of(profile, lines, now):
    """O documento da sessão do profile, do bloco dele no arquivo: um só, inteiro, no formato e ainda valendo."""
    malformed = SessionUnavailable(f"a sessão da AWS de {profile} está fora do formato")
    starts = [index for index, line in enumerate(lines) if line == f"[{profile}]"]
    if not starts:
        # A conta ficou de fora da última renovação: sem a chave, com a entrada no papel recusada ou com o STS fora.
        raise SessionUnavailable(
            f"sem sessão da AWS para {profile} (a conta ficou de fora da última renovação do verax-aws-token)"
        )
    if len(starts) > 1:
        raise SessionUnavailable(f"mais de uma sessão da AWS para {profile}")
    block = lines[starts[0] + 1 : starts[0] + 2 + len(FIELDS)]
    if len(block) < len(FIELDS):
        raise malformed
    document = {"Version": 1}
    for line, (key, field, pattern) in zip(block, FIELDS):
        prefix = f"{key} = "
        if not line.startswith(prefix) or pattern.fullmatch(line[len(prefix) :]) is None:
            raise malformed
        document[field] = line[len(prefix) :]
    # Depois das quatro linhas, só o fim do bloco: uma linha em branco (ou o fim do arquivo) ou o bloco de outra conta.
    end = block[len(FIELDS)] if len(block) > len(FIELDS) else ""
    if end != "" and HEADER.fullmatch(end) is None:
        raise malformed
    try:
        expiration = datetime.strptime(document["Expiration"], EXPIRATION_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError:
        raise malformed from None
    if expiration <= now:
        # O host renova a cada 10 min: uma sessão vencida aqui é a renovação parada há quase 1 hora.
        raise SessionUnavailable(
            f"a sessão da AWS de {profile} venceu e não foi renovada (veja o verax-aws-token.service do nó)"
        )
    if expiration > now + timedelta(seconds=SESSION_SECONDS + CLOCK_SKEW_SECONDS):
        # Uma validade maior que a da sessão faria o botocore não pedir outra a tempo: a leitura morreria no meio.
        raise SessionUnavailable(f"a validade da sessão da AWS de {profile} passa de 1 hora")
    return document


def main(arguments, sessions_file=SESSIONS_FILE, now=None, stdout=None, stderr=None):
    stdout = stdout or sys.stdout.buffer
    stderr = stderr or sys.stderr.buffer

    def fail(message, code):
        # Em UTF-8, qualquer que seja o ambiente: o botocore lê a saída de erro como UTF-8.
        stderr.write(f"aws-session: {message}\n".encode("utf-8"))
        return code

    if len(arguments) != 1 or not isinstance(arguments[0], str) or PROFILE.fullmatch(arguments[0]) is None:
        return fail("uso: aws-session.py verax-<conta AWS de 12 dígitos>", 2)
    try:
        document = session_of(arguments[0], read_sessions(sessions_file), now or datetime.now(timezone.utc))
    except SessionUnavailable as error:
        return fail(str(error), 1)
    stdout.write((json.dumps(document, separators=(",", ":")) + "\n").encode("ascii"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
