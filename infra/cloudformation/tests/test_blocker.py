"""Testes de segurança do template do bloqueio no WAF (verax-control-blocker).

A pilha é opcional e fica à parte da pilha de leitura: o papel de leitura continua sem nenhuma escrita. Esta cria só
quatro listas de IPs da Verax (verax-bloqueio e verax-desafio, IPv4 e IPv6) e o papel verax-control-blocker, que só lê
e altera essas quatro listas, só pelo nó do Verax Control e só do IP de saída dele. As conferências usam o mesmo
avaliador mínimo de políticas do IAM dos testes do papel de leitura: cada chamada decidida com a política e o limite do
papel, e cada entrada no papel com a confiança. As mutações conferem que os testes pegam o que deveriam.
"""

import copy
import pathlib
import unittest

from cfnlint.decode import cfn_yaml
from test_reader import (
    ACCOUNT,
    AUDIENCE,
    EXTERNAL_ID,
    NODE_IP,
    NODE_ROLE,
    NODE_SA,
    OTHER_IP,
    Stack,
    decide,
    google_token,
    principal_matches,
    applies,
    web_identity_context,
)
from test_reader import TEMPLATE as READER_TEMPLATE

HERE = pathlib.Path(__file__).resolve().parents[1]
TEMPLATE = HERE / "verax-control-blocker.yaml"
README = HERE / "README.md"
REGION = "sa-east-1"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/verax/verax-control-blocker"
SET_IDS = {
    "BlockIpv4": "a1b2c3d4-0000-4000-8000-000000000001",
    "BlockIpv6": "a1b2c3d4-0000-4000-8000-000000000002",
    "ChallengeIpv4": "a1b2c3d4-0000-4000-8000-000000000003",
    "ChallengeIpv6": "a1b2c3d4-0000-4000-8000-000000000004",
}
SET_NAMES = {
    "BlockIpv4": "verax-bloqueio-v4",
    "BlockIpv6": "verax-bloqueio-v6",
    "ChallengeIpv4": "verax-desafio-v4",
    "ChallengeIpv6": "verax-desafio-v6",
}
# Uma lista e a Web ACL do cliente, na mesma conta e região: o papel nunca as altera.
CUSTOMER_SET = f"arn:aws:wafv2:{REGION}:{ACCOUNT}:regional/ipset/BloquearAuto/b2c3d4e5-0000-4000-8000-000000000009"
CUSTOMER_ACL = f"arn:aws:wafv2:{REGION}:{ACCOUNT}:regional/webacl/Api-Prod-Acl/c3d4e5f6-0000-4000-8000-000000000009"
# O que o papel nunca faz, nem do IP do nó.
MUST_DENY = [
    ("wafv2:UpdateIPSet", CUSTOMER_SET),
    ("wafv2:GetIPSet", CUSTOMER_SET),
    ("wafv2:UpdateWebACL", CUSTOMER_ACL),
    ("wafv2:GetWebACL", CUSTOMER_ACL),
    ("wafv2:CreateWebACL", "*"),
    ("wafv2:DeleteWebACL", CUSTOMER_ACL),
    ("wafv2:AssociateWebACL", CUSTOMER_ACL),
    ("wafv2:DisassociateWebACL", CUSTOMER_ACL),
    ("wafv2:PutLoggingConfiguration", CUSTOMER_ACL),
    ("wafv2:DeleteLoggingConfiguration", CUSTOMER_ACL),
    ("wafv2:CreateIPSet", "*"),
    ("wafv2:UpdateRuleGroup", "*"),
    ("wafv2:UpdateRegexPatternSet", "*"),
    ("wafv2:TagResource", CUSTOMER_SET),
    ("iam:PassRole", "*"),
    ("iam:PutRolePolicy", ROLE_ARN),
    ("iam:AttachRolePolicy", ROLE_ARN),
    ("iam:UpdateAssumeRolePolicy", ROLE_ARN),
    ("iam:TagRole", ROLE_ARN),
    ("sts:AssumeRole", "*"),
    ("s3:GetObject", "arn:aws:s3:::qualquer/objeto"),
    ("logs:FilterLogEvents", "*"),
    ("ec2:DescribeInstances", "*"),
]


class BlockerStack(Stack):
    """A pilha avaliada como o CloudFormation, com os IDs das listas que a AWS daria."""

    def ref(self, name):
        if name in getattr(self, "resources", {}) and self.template["Resources"][name]["Type"] == "AWS::WAFv2::IPSet":
            return f"{SET_NAMES[name]}|{SET_IDS[name]}|{self.params['Scope']}"
        return super().ref(name)

    def substitute(self, name):
        if name == "AWS::Region":
            return REGION
        return super().substitute(name)

    def attribute(self, name, attribute):
        resource = self.live(name)
        if resource["Type"] == "AWS::WAFv2::IPSet":
            scope = "global" if self.params["Scope"] == "CLOUDFRONT" else "regional"
            region = "us-east-1" if scope == "global" else REGION
            if attribute == "Arn":
                return f"arn:aws:wafv2:{region}:{ACCOUNT}:{scope}/ipset/{SET_NAMES[name]}/{SET_IDS[name]}"
            if attribute == "Id":
                return SET_IDS[name]
        return super().attribute(name, attribute)

    def set_arn(self, name):
        return self.attribute(name, "Arn")

    def role_policies(self, extra=()):
        documents = self.documents_by_arn()
        role = self.properties("BlockerRole")
        identity = [documents[arn] for arn in role.get("ManagedPolicyArns", [])]
        identity += [policy["PolicyDocument"] for policy in role.get("Policies", [])]
        identity += list(extra)
        boundary = documents.get(role["PermissionsBoundary"]) if "PermissionsBoundary" in role else None
        return identity, boundary

    def assumes(self, kind, principal, action, context):
        trust = self.properties("BlockerRole")["AssumeRolePolicyDocument"]["Statement"]
        hits = [s for s in trust if principal_matches(s, kind, principal) and applies(s, action, "*", context)]
        return any(s["Effect"] == "Allow" for s in hits) and not any(s["Effect"] == "Deny" for s in hits)


ADMIN = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


class BlockerTemplateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.template = cfn_yaml.load(str(TEMPLATE))
        cls.reader = cfn_yaml.load(str(READER_TEMPLATE))

    def stack(self, template=None, **values):
        values.setdefault("NodeServiceAccountId", NODE_SA)
        values.setdefault("NodeEgressIps", f"{NODE_IP}/32")
        return BlockerStack(template or self.template, **values)

    def aws_stack(self, **values):
        return self.stack(NodeServiceAccountId="", NodeRoleArn=NODE_ROLE, ExternalId=EXTERNAL_ID, **values)

    def test_only_the_four_verax_ip_sets_the_policy_and_the_role(self):
        types = sorted(resource["Type"] for resource in self.template["Resources"].values())
        self.assertEqual(
            types,
            ["AWS::IAM::ManagedPolicy", "AWS::IAM::Role"] + ["AWS::WAFv2::IPSet"] * 4,
        )
        for name, expected in SET_NAMES.items():
            properties = self.template["Resources"][name]["Properties"]
            self.assertEqual(properties["Name"], expected)
            self.assertEqual(properties["Addresses"], [])
            self.assertEqual(properties["IPAddressVersion"], "IPV6" if expected.endswith("v6") else "IPV4")
        # Nada de Web ACL, regra, grupo de regras, log, usuário ou chave.
        self.assertFalse([t for t in types if t in {"AWS::WAFv2::WebACL", "AWS::WAFv2::RuleGroup"}])
        self.assertNotIn("AWS::IAM::User", types)
        self.assertNotIn("AWS::IAM::AccessKey", types)

    def test_the_role_writes_only_the_four_verax_lists(self):
        stack = self.stack()
        for name in SET_NAMES:
            for action in ("wafv2:GetIPSet", "wafv2:UpdateIPSet"):
                self.assertTrue(stack.allows(action, stack.set_arn(name)), (action, name))
        for action, resource in MUST_DENY:
            with self.subTest(action=action):
                self.assertFalse(stack.allows(action, resource))
        # Só as próprias etiquetas: nenhum outro papel.
        self.assertTrue(stack.allows("iam:GetRole", ROLE_ARN))
        self.assertFalse(stack.allows("iam:GetRole", f"arn:aws:iam::{ACCOUNT}:role/verax/verax-control-reader"))

    def test_nothing_from_outside_the_node_ip_even_with_an_admin_policy_attached(self):
        stack = self.stack()
        arn = stack.set_arn("BlockIpv4")
        self.assertFalse(stack.allows("wafv2:UpdateIPSet", arn, source_ip=OTHER_IP))
        # O limite de permissões e as negações valem por cima de uma política de administrador anexada ao papel.
        for action, resource in MUST_DENY:
            with self.subTest(action=action):
                self.assertFalse(stack.allows(action, resource, extra=[ADMIN]))
        self.assertFalse(stack.allows("wafv2:UpdateWebACL", CUSTOMER_ACL, extra=[ADMIN]))

    def test_explicit_denies_hold_even_without_the_boundary(self):
        # Mutação: sem o limite, a política de administrador alcançaria tudo, menos o que as negações barram.
        template = copy.deepcopy(self.template)
        del template["Resources"]["BlockerRole"]["Properties"]["PermissionsBoundary"]
        stack = self.stack(template)
        for action, resource in [
            ("wafv2:UpdateIPSet", CUSTOMER_SET),
            ("wafv2:UpdateWebACL", CUSTOMER_ACL),
            ("wafv2:DeleteIPSet", stack.set_arn("BlockIpv4")),
            ("wafv2:PutLoggingConfiguration", CUSTOMER_ACL),
            ("iam:PassRole", "*"),
        ]:
            with self.subTest(action=action):
                self.assertFalse(stack.allows(action, resource, extra=[ADMIN]))
        # E o teste pega a falta da negação de outra lista.
        statements = template["Resources"]["BlockerPolicy"]["Properties"]["PolicyDocument"]["Statement"]
        statements[:] = [s for s in statements if s.get("Sid") != "NuncaOutraListaNemAWebAcl"]
        loose = self.stack(template)
        self.assertTrue(loose.allows("wafv2:UpdateIPSet", CUSTOMER_SET, extra=[ADMIN]))

    def test_the_trust_is_the_same_as_the_reader_role(self):
        reader = BlockerStack.__mro__[1](self.reader, NodeServiceAccountId=NODE_SA, NodeEgressIps=f"{NODE_IP}/32")
        mine = self.stack()
        self.assertEqual(
            mine.properties("BlockerRole")["AssumeRolePolicyDocument"],
            reader.properties("ReaderRole")["AssumeRolePolicyDocument"],
        )
        for name in ("NodeServiceAccountId", "NodeRoleArn", "ExternalId", "NodeEgressIps", "Audience"):
            reader_spec = {k: v for k, v in self.reader["Parameters"][name].items() if k != "Description"}
            blocker_spec = {k: v for k, v in self.template["Parameters"][name].items() if k != "Description"}
            self.assertEqual(blocker_spec, reader_spec, name)

    def test_only_the_node_enters_from_its_ip(self):
        google = self.stack()
        self.assertTrue(google.assumes("Federated", "accounts.google.com", "sts:AssumeRoleWithWebIdentity", web_identity_context(google_token(), NODE_IP)))
        self.assertFalse(google.assumes("Federated", "accounts.google.com", "sts:AssumeRoleWithWebIdentity", web_identity_context(google_token(), OTHER_IP)))
        self.assertFalse(
            google.assumes(
                "Federated",
                "accounts.google.com",
                "sts:AssumeRoleWithWebIdentity",
                web_identity_context(google_token(audience="https://outro.exemplo"), NODE_IP),
            )
        )
        aws = self.aws_stack()
        context = {"aws:SourceIp": NODE_IP, "sts:ExternalId": EXTERNAL_ID}
        self.assertTrue(aws.assumes("AWS", NODE_ROLE, "sts:AssumeRole", context))
        self.assertFalse(aws.assumes("AWS", NODE_ROLE, "sts:AssumeRole", {"aws:SourceIp": NODE_IP}))
        self.assertFalse(aws.assumes("AWS", NODE_ROLE, "sts:AssumeRole", {**context, "aws:SourceIp": OTHER_IP}))
        with self.assertRaises(ValueError):
            self.stack(NodeServiceAccountId="")
        with self.assertRaises(ValueError):
            self.stack(NodeServiceAccountId="", NodeRoleArn=NODE_ROLE)

    def test_the_role_tags_tell_the_node_where_the_lists_are(self):
        stack = self.stack()
        tags = {tag["Key"]: tag["Value"] for tag in stack.properties("BlockerRole")["Tags"]}
        self.assertEqual(tags["verax-control:template"], "1")
        self.assertEqual(
            tags["verax-control:waf-sets"],
            f"{REGION} REGIONAL " + " ".join(SET_IDS[name] for name in SET_NAMES),
        )
        self.assertLessEqual(len(tags["verax-control:waf-sets"]), 256)
        cloudfront = self.stack(Scope="CLOUDFRONT")
        self.assertTrue(cloudfront.allows("wafv2:UpdateIPSet", cloudfront.set_arn("BlockIpv4")))
        self.assertIn(":global/ipset/verax-bloqueio-v4/", cloudfront.set_arn("BlockIpv4"))
        with self.assertRaises(ValueError):
            self.stack(Scope="GLOBAL")

    def test_role_name_path_and_session(self):
        role = self.template["Resources"]["BlockerRole"]["Properties"]
        self.assertEqual((role["RoleName"], role["Path"], role["MaxSessionDuration"]), ("verax-control-blocker", "/verax/", 3600))
        policy = self.template["Resources"]["BlockerPolicy"]["Properties"]
        self.assertEqual((policy["ManagedPolicyName"], policy["Path"]), ("VeraxControlBlocker", "/verax/"))

    def test_readme_documents_the_blocker_stack(self):
        text = README.read_text(encoding="utf-8")
        for needle in ("verax-control-blocker", "verax-bloqueio-v4", "wafv2:UpdateIPSet", "depois das liberações"):
            self.assertIn(needle, text)
        self.assertIn(AUDIENCE, (HERE / "verax-control-blocker.yaml").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
