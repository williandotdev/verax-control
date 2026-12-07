"""A versão do Wazuh fixada no repositório: só versão final da 4.14.x, a mesma em todo lugar (decisão de 04/12/2026).

O nó fica na 4.14.x até a migração para a 5.0 ser planejada (o caminho oficial 4.14 → 5.0 exige os agentes já na
4.14.x), e nunca num release candidate. Este teste confere o texto do repositório e roda em todo CI (iac.yml, job do
Wazuh, sem depender de o PR mexer no Wazuh); o scripts/ci-test.sh confere as imagens de verdade (a versão que o manager
e o indexer rodam, e o manager construído com os pacotes de produção da Wazuh).

Um PR do Dependabot que proponha uma 5.x ou uma tag com sufixo (`-rc1`, `-beta5`) falha aqui de propósito. Uma 4.14.x
nova entra trocando, juntos: as imagens das duas compose (o Dependabot só atualiza infra/wazuh), a versão e o SHA-512
dos pacotes do agente (packages/shared/src/agents.ts) e o UPGRADE_FROM do ci-test.sh (a versão que estava em produção).

Só biblioteca padrão: `python3 -m unittest discover -s infra/wazuh/tests`.
"""

import os
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]

# A série permitida e o formato de uma versão final dela (sem sufixo de pré-lançamento).
SERIES = (4, 14)
FINAL_VERSION = re.compile(r"^4\.14\.(0|[1-9][0-9]*)$")

# Qualquer referência a uma imagem do Wazuh: com tag, com tag e digest, ou só com o digest, que escaparia da conferência
# da versão se a busca exigisse a tag (o `[^...]` dos scripts que procuram a imagem não casa).
IMAGE_REF = re.compile(r"wazuh/wazuh-([a-z-]+)(?::[A-Za-z0-9._-]+(?:@sha256:[0-9a-f]+)?|@sha256:[0-9a-f]+)")
# Uma referência fixada como deve ser: o componente, a tag e o digest do índice multiarquitetura.
PINNED_IMAGE = re.compile(r"^wazuh/wazuh-(manager|indexer):([0-9][0-9a-z.-]*)@sha256:[0-9a-f]{64}$")

# Onde imagens são fixadas (infraestrutura e scripts). O código das aplicações só lê a imagem das compose.
SEARCHED_DIRS = ("infra", "scripts")
SEARCHED_SUFFIXES = {".yml", ".yaml", ".sh", ".tf", ".tftpl", ".py", ".json", ".env", ".tmpl", ".conf"}
SKIPPED_PARTS = {"node_modules", "dist", ".terraform", "__pycache__"}

COMPOSE_FILES = ("infra/wazuh/docker-compose.yml", "infra/node/compose.wazuh.yaml")
CI_TEST = "infra/wazuh/scripts/ci-test.sh"
AGENTS_TS = "packages/shared/src/agents.ts"

# O repositório de produção dos pacotes da Wazuh (o de pré-lançamento é packages-dev.wazuh.com).
PRODUCTION_PACKAGES = "https://packages.wazuh.com/4.x"


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def version_tuple(version):
    return tuple(int(part) for part in version.split("."))


def image_references():
    """Cada referência a uma imagem do Wazuh nos arquivos de código e de infraestrutura: (arquivo, texto)."""
    found = []
    for directory in SEARCHED_DIRS:
        # os.walk não segue links simbólicos, e as pastas de dependência e de build ficam de fora.
        for current, dirnames, filenames in os.walk(ROOT / directory):
            dirnames[:] = sorted(name for name in dirnames if name not in SKIPPED_PARTS)
            for name in sorted(filenames):
                path = pathlib.Path(current) / name
                if path.suffix not in SEARCHED_SUFFIXES:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
                for match in IMAGE_REF.finditer(text):
                    found.append((path.relative_to(ROOT).as_posix(), match.group(0)))
    return found


# O valor de cada linha `image:` das compose, com ou sem aspas.
COMPOSE_IMAGE = re.compile(r"^\s*image:\s*['\"]?([^\s'\"]+)['\"]?\s*$", re.MULTILINE)


def compose_images():
    """As imagens do Wazuh nas compose (toda linha `image:` que cita o Wazuh, em qualquer formato): {arquivo: [...]}."""
    return {
        path: [image for image in COMPOSE_IMAGE.findall(read(path)) if "wazuh" in image.lower()]
        for path in COMPOSE_FILES
    }


def pinned(image):
    """A referência fixada como deve ser; nenhuma imagem do Wazuh fora do formato fica de fora da conferência."""
    match = PINNED_IMAGE.match(image)
    if match is None:
        raise AssertionError(f"imagem do Wazuh sem tag e digest, ou de um componente que não usamos: {image}")
    return match


def compose_version():
    versions = {pinned(image).group(2) for images in compose_images().values() for image in images}
    if len(versions) != 1:
        raise AssertionError(f"as compose devem fixar uma versão só do Wazuh, e fixam {sorted(versions)}")
    return versions.pop()


class WazuhVersionPolicyTest(unittest.TestCase):
    def test_policy_regex_rejects_rc_and_other_series(self):
        # A própria conferência: aceita só a final da 4.14.x.
        for good in ("4.14.0", "4.14.9", "4.14.11", "4.14.123"):
            self.assertRegex(good, FINAL_VERSION)
        for bad in ("4.14.12-rc1", "5.0.0", "5.0.0-rc3", "4.15.0", "4.10.5", "4.14", "4.14.011", "v4.14.11", "latest"):
            self.assertNotRegex(bad, FINAL_VERSION)

    def test_search_sees_digest_only_and_quoted_images(self):
        # A própria busca: a referência só por digest (de um RC ou de uma 5.x, sem a tag) e a imagem entre aspas na
        # compose são vistas e reprovadas. Montadas aos pedaços para este arquivo não conter uma referência de verdade.
        repository, digest = "wazuh/" + "wazuh-", "0" * 64
        digest_only = f"{repository}manager@sha256:{digest}"
        self.assertEqual([match.group(0) for match in IMAGE_REF.finditer(f"x {digest_only} y")], [digest_only])
        with self.assertRaises(AssertionError):
            pinned(digest_only)
        for line in (f"    image: {digest_only}", f'    image: "{digest_only}"', f"    image: '{digest_only}'"):
            with self.subTest(linha=line):
                self.assertEqual(COMPOSE_IMAGE.findall(line), [digest_only])

    def test_every_wazuh_image_is_pinned_final_4_14(self):
        references = image_references()
        self.assertTrue(references, "nenhuma imagem do Wazuh encontrada: a busca está quebrada")
        for path, reference in references:
            with self.subTest(arquivo=path, imagem=reference):
                pinned = PINNED_IMAGE.match(reference)
                self.assertIsNotNone(pinned, "imagem do Wazuh sem digest, ou de um componente que não usamos")
                self.assertRegex(pinned.group(2), FINAL_VERSION, "só versão final da 4.14.x (nada de RC nem 5.x)")

    def test_compose_files_pin_the_same_manager_and_indexer(self):
        images = compose_images()
        for path in COMPOSE_FILES:
            # Toda imagem do Wazuh da compose, sem filtro: a que não está no formato reprova aqui (`pinned`).
            components = {pinned(image).group(1) for image in images[path]}
            self.assertEqual(components, {"manager", "indexer"}, path)
        self.assertEqual(set(images[COMPOSE_FILES[0]]), set(images[COMPOSE_FILES[1]]))
        # Manager e indexer na mesma versão (a Wazuh publica os dois juntos).
        self.assertRegex(compose_version(), FINAL_VERSION)

    def test_agent_packages_are_the_compose_version_from_production(self):
        agents = read(AGENTS_TS)
        declared = re.search(r"^export const WAZUH_AGENT_VERSION = '([^']+)';$", agents, re.MULTILINE)
        self.assertIsNotNone(declared, "WAZUH_AGENT_VERSION fora do formato esperado")
        # O manager recusa agente mais novo que ele, e o agente mais velho fica para trás na 5.0: a mesma versão.
        self.assertEqual(declared.group(1), compose_version())
        base = re.search(r"^const PACKAGES_BASE = '([^']+)';$", agents, re.MULTILINE)
        self.assertIsNotNone(base)
        self.assertEqual(base.group(1), PRODUCTION_PACKAGES)
        hashes = re.findall(r"sha512:\s*'([^']*)'", agents)
        self.assertEqual(len(hashes), 5, "um SHA-512 por pacote (deb e rpm em duas arquiteturas, e o msi)")
        for value in hashes:
            self.assertRegex(value, r"^[0-9a-f]{128}$")
        self.assertEqual(len(set(hashes)), 5, "SHA-512 repetido: algum pacote ficou com o hash de outro")

    def test_upgrade_test_starts_from_an_older_final_4_14(self):
        line = re.search(r"^UPGRADE_FROM=(\S+)$", read(CI_TEST), re.MULTILINE)
        self.assertIsNotNone(line)
        pinned = PINNED_IMAGE.match(line.group(1))
        self.assertIsNotNone(pinned)
        self.assertEqual(pinned.group(1), "manager")
        self.assertRegex(pinned.group(2), FINAL_VERSION)
        self.assertLess(version_tuple(pinned.group(2)), version_tuple(compose_version()))
        self.assertEqual(version_tuple(pinned.group(2))[:2], SERIES)


if __name__ == "__main__":
    unittest.main()
