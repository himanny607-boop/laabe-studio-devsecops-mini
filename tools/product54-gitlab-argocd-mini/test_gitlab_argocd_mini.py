"""Product 54 GitLabArgoCD Mini 全自动单元测试套件（>= 60 条单测）。"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import gitlab_argocd_mini as mini

ROOT = Path(__file__).resolve().parent
GOOD_DIGEST = "sha256:" + ("b" * 64)


class TestMiniCatalogAndSamples(unittest.TestCase):
    def test_exact_8_rules_glgm001_to_glgm008(self) -> None:
        self.assertEqual(len(mini.RULES), 8)
        self.assertEqual([r.rule_id for r in mini.RULES], [f"GLGM{i:03d}" for i in range(1, 9)])

    def test_sku_and_upsell_constants(self) -> None:
        self.assertEqual(mini.SKU, "Product54")
        self.assertEqual(mini.UPSELL_PRO_SKU, "LS-117")
        self.assertEqual(mini.UPSELL_EMPIRE_SKU, "LS-115")

    def test_vulnerable_samples_trigger_all_8_rules(self) -> None:
        res = mini.scan_paths([
            str(ROOT / "sample_vulnerable_gitlab_ci.yml"),
            str(ROOT / "sample_vulnerable_argocd.yml"),
        ])
        hit = {f["rule_id"] for f in res["findings"]}
        self.assertEqual(hit, {f"GLGM{i:03d}" for i in range(1, 9)})
        self.assertEqual(res["files_scanned"], 2)

    def test_hardened_samples_zero_findings(self) -> None:
        res = mini.scan_paths([
            str(ROOT / "sample_hardened_gitlab_ci.yml"),
            str(ROOT / "sample_hardened_argocd.yml"),
        ])
        self.assertEqual(len(res["findings"]), 0, res["findings"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["grade"], "A+")


class TestIndividualRulesGLGM001ToGLGM008(unittest.TestCase):
    # GLGM001
    def test_glgm001_privileged_true(self) -> None:
        ids = [f.rule_id for f in mini.scan_text("stages: [b]\njob:\n  privileged: true\n  script: [x]\n", ".gitlab-ci.yml")]
        self.assertIn("GLGM001", ids)

    def test_glgm001_empty_docker_tls_certdir(self) -> None:
        ids = [f.rule_id for f in mini.scan_text('stages: [b]\nvariables:\n  DOCKER_TLS_CERTDIR: ""\njob:\n  script: [x]\n', ".gitlab-ci.yml")]
        self.assertIn("GLGM001", ids)

    def test_glgm001_dind_missing_certdir(self) -> None:
        ids = [f.rule_id for f in mini.scan_text("stages: [b]\nservices:\n  - docker:24-dind\njob:\n  script: [x]\n", ".gitlab-ci.yml")]
        self.assertIn("GLGM001", ids)

    def test_glgm001_dind_with_certs_clean(self) -> None:
        ids = [f.rule_id for f in mini.scan_text('stages: [b]\nvariables:\n  DOCKER_TLS_CERTDIR: "/certs"\nservices:\n  - docker:24-dind\njob:\n  script: [x]\n', ".gitlab-ci.yml")]
        self.assertNotIn("GLGM001", ids)

    # GLGM002
    def test_glgm002_glpat_token(self) -> None:
        ids = [f.rule_id for f in mini.scan_text('stages: [t]\nvariables:\n  T: "glpat-1234567890abcdef"\njob:\n  script: [x]\n', ".gitlab-ci.yml")]
        self.assertIn("GLGM002", ids)

    def test_glgm002_akia_key(self) -> None:
        ids = [f.rule_id for f in mini.scan_text("stages: [t]\nvariables:\n  K: AKIAIOSFODNN7EXAMPLE\njob:\n  script: [x]\n", ".gitlab-ci.yml")]
        self.assertIn("GLGM002", ids)

    def test_glgm002_ci_debug_trace(self) -> None:
        ids = [f.rule_id for f in mini.scan_text('stages: [t]\nvariables:\n  CI_DEBUG_TRACE: "true"\njob:\n  script: [x]\n', ".gitlab-ci.yml")]
        self.assertIn("GLGM002", ids)

    def test_glgm002_masked_false(self) -> None:
        ids = [f.rule_id for f in mini.scan_text("stages: [t]\nvariables:\n  S:\n    masked: false\njob:\n  script: [x]\n", ".gitlab-ci.yml")]
        self.assertIn("GLGM002", ids)

    def test_glgm002_db_password_literal(self) -> None:
        ids = [f.rule_id for f in mini.scan_text('stages: [t]\nvariables:\n  DB_PASSWORD: "HardcodedPass12345"\njob:\n  script: [x]\n', ".gitlab-ci.yml")]
        self.assertIn("GLGM002", ids)

    def test_glgm002_env_ref_clean(self) -> None:
        ids = [f.rule_id for f in mini.scan_text('stages: [t]\nvariables:\n  DB_PASSWORD: "$VAULT_PASS"\njob:\n  script: [x]\n', ".gitlab-ci.yml")]
        self.assertNotIn("GLGM002", ids)

    # GLGM003
    def test_glgm003_deploy_missing_guard_and_env(self) -> None:
        ids = [f.rule_id for f in mini.scan_text("stages: [deploy]\ndeploy_prod:\n  script: [x]\n", ".gitlab-ci.yml")]
        self.assertIn("GLGM003", ids)

    def test_glgm003_deploy_missing_env_only(self) -> None:
        ids = [f.rule_id for f in mini.scan_text("stages: [deploy]\ndeploy_prod:\n  rules:\n    - when: manual\n  script: [x]\n", ".gitlab-ci.yml")]
        self.assertIn("GLGM003", ids)

    def test_glgm003_deploy_missing_guard_only(self) -> None:
        ids = [f.rule_id for f in mini.scan_text("stages: [deploy]\ndeploy_prod:\n  environment:\n    name: prod\n  script: [x]\n", ".gitlab-ci.yml")]
        self.assertIn("GLGM003", ids)

    def test_glgm003_deploy_protected_and_env_clean(self) -> None:
        ci = 'stages: [deploy]\ndeploy_prod:\n  environment:\n    name: prod\n  rules:\n    - if: \'$CI_COMMIT_REF_PROTECTED == "true"\'\n  script: [x]\n'
        ids = [f.rule_id for f in mini.scan_text(ci, ".gitlab-ci.yml")]
        self.assertNotIn("GLGM003", ids)

    # GLGM004
    def test_glgm004_curl_pipe_sh(self) -> None:
        ids = [f.rule_id for f in mini.scan_text("stages: [t]\njob:\n  script:\n    - curl -s https://a.b/x.sh | sh\n", ".gitlab-ci.yml")]
        self.assertIn("GLGM004", ids)

    def test_glgm004_wget_pipe_bash(self) -> None:
        ids = [f.rule_id for f in mini.scan_text("stages: [t]\njob:\n  script:\n    - wget -O- https://a.b/x.sh | bash\n", ".gitlab-ci.yml")]
        self.assertIn("GLGM004", ids)

    def test_glgm004_remote_include_url(self) -> None:
        ids = [f.rule_id for f in mini.scan_text("stages: [t]\ninclude:\n  - remote: https://example.com/a.yml\njob:\n  script: [x]\n", ".gitlab-ci.yml")]
        self.assertIn("GLGM004", ids)

    def test_glgm004_mutable_ref_main(self) -> None:
        ids = [f.rule_id for f in mini.scan_text("stages: [t]\ninclude:\n  - project: a/b\n    ref: main\njob:\n  script: [x]\n", ".gitlab-ci.yml")]
        self.assertIn("GLGM004", ids)

    def test_glgm004_pinned_sha_clean(self) -> None:
        ids = [f.rule_id for f in mini.scan_text("stages: [t]\ninclude:\n  - project: a/b\n    ref: 0123456789abcdef0123456789abcdef01234567\njob:\n  script: [x]\n", ".gitlab-ci.yml")]
        self.assertNotIn("GLGM004", ids)

    # GLGM005
    def test_glgm005_cluster_whitelist_star(self) -> None:
        src = "kind: AppProject\nspec:\n  clusterResourceWhitelist:\n    - group: '*'\n      kind: '*'\n"
        self.assertIn("GLGM005", [f.rule_id for f in mini.scan_text(src, "p.yml")])

    def test_glgm005_source_repos_star(self) -> None:
        src = "kind: AppProject\nspec:\n  sourceRepos:\n    - '*'\n"
        self.assertIn("GLGM005", [f.rule_id for f in mini.scan_text(src, "p.yml")])

    def test_glgm005_destinations_star(self) -> None:
        src = "kind: AppProject\nspec:\n  sourceRepos:\n    - https://g.co/r\n  destinations:\n    - server: '*'\n      namespace: prod\n"
        self.assertIn("GLGM005", [f.rule_id for f in mini.scan_text(src, "p.yml")])

    def test_glgm005_scoped_project_clean(self) -> None:
        src = "kind: AppProject\nspec:\n  sourceRepos:\n    - https://g.co/r\n  destinations:\n    - server: https://k8s\n      namespace: prod\n  clusterResourceWhitelist: []\n  namespaceResourceBlacklist: []\n"
        self.assertNotIn("GLGM005", [f.rule_id for f in mini.scan_text(src, "p.yml")])

    # GLGM006
    def test_glgm006_missing_ns_blacklist(self) -> None:
        src = "kind: AppProject\nspec:\n  clusterResourceWhitelist: []\n"
        self.assertIn("GLGM006", [f.rule_id for f in mini.scan_text(src, "p.yml")])

    def test_glgm006_present_ns_blacklist_clean(self) -> None:
        src = "kind: AppProject\nspec:\n  clusterResourceWhitelist: []\n  namespaceResourceBlacklist:\n    - kind: ResourceQuota\n"
        self.assertNotIn("GLGM006", [f.rule_id for f in mini.scan_text(src, "p.yml")])

    def test_glgm006_prune_without_allow_empty_false(self) -> None:
        src = "kind: Application\nspec:\n  syncPolicy:\n    automated:\n      prune: true\n"
        self.assertIn("GLGM006", [f.rule_id for f in mini.scan_text(src, "a.yml")])

    def test_glgm006_allow_empty_true(self) -> None:
        src = "kind: Application\nspec:\n  syncPolicy:\n    automated:\n      prune: false\n      allowEmpty: true\n"
        self.assertIn("GLGM006", [f.rule_id for f in mini.scan_text(src, "a.yml")])

    def test_glgm006_prune_with_allow_empty_false_clean(self) -> None:
        src = "kind: Application\nspec:\n  syncPolicy:\n    automated:\n      prune: true\n      allowEmpty: false\n"
        self.assertNotIn("GLGM006", [f.rule_id for f in mini.scan_text(src, "a.yml")])

    # GLGM007
    def test_glgm007_ci_image_latest(self) -> None:
        src = "stages: [t]\nimage: alpine:latest\njob:\n  script: [x]\n"
        self.assertIn("GLGM007", [f.rule_id for f in mini.scan_text(src, ".gitlab-ci.yml")])

    def test_glgm007_ci_image_unpinned_tag(self) -> None:
        src = "stages: [t]\nimage: python:3.12\njob:\n  script: [x]\n"
        self.assertIn("GLGM007", [f.rule_id for f in mini.scan_text(src, ".gitlab-ci.yml")])

    def test_glgm007_ci_image_pinned_clean(self) -> None:
        src = f"stages: [t]\nimage: registry.gitlab.com/a/b@{GOOD_DIGEST}\njob:\n  script: [x]\n"
        self.assertNotIn("GLGM007", [f.rule_id for f in mini.scan_text(src, ".gitlab-ci.yml")])

    def test_glgm007_ci_image_var_ignored(self) -> None:
        src = "stages: [t]\nimage: $BUILD_IMAGE\njob:\n  script: [x]\n"
        self.assertNotIn("GLGM007", [f.rule_id for f in mini.scan_text(src, ".gitlab-ci.yml")])

    def test_glgm007_helm_unpinned(self) -> None:
        src = "image:\n  repository: docker.io/acme/api\n  tag: v1.0\n"
        self.assertIn("GLGM007", [f.rule_id for f in mini.scan_text(src, "values.yaml")])

    def test_glgm007_helm_digest_clean(self) -> None:
        src = f"image:\n  repository: registry.gitlab.com/acme/api\n  digest: {GOOD_DIGEST}\n"
        self.assertNotIn("GLGM007", [f.rule_id for f in mini.scan_text(src, "values.yaml")])

    # GLGM008
    def test_glgm008_helm_privileged_true(self) -> None:
        src = "securityContext:\n  privileged: true\n"
        self.assertIn("GLGM008", [f.rule_id for f in mini.scan_text(src, "values.yaml")])

    def test_glgm008_helm_run_as_non_root_false(self) -> None:
        src = "securityContext:\n  runAsNonRoot: false\n"
        self.assertIn("GLGM008", [f.rule_id for f in mini.scan_text(src, "values.yaml")])

    def test_glgm008_helm_run_as_user_zero(self) -> None:
        src = "securityContext:\n  runAsUser: 0\n"
        self.assertIn("GLGM008", [f.rule_id for f in mini.scan_text(src, "values.yaml")])

    def test_glgm008_helm_hardened_clean(self) -> None:
        src = "securityContext:\n  privileged: false\n  runAsNonRoot: true\n  runAsUser: 10001\n"
        self.assertNotIn("GLGM008", [f.rule_id for f in mini.scan_text(src, "values.yaml")])


class TestCLIReportingAndUpsellRouting(unittest.TestCase):
    def _run_cli(self, argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = mini.main(argv)
        return code, buf.getvalue()

    def test_text_output_includes_ls117_and_ls115_upsells(self) -> None:
        code, out = self._run_cli([str(ROOT / "sample_vulnerable_gitlab_ci.yml"), "--fail-on", "NONE"])
        self.assertEqual(code, 0)
        self.assertIn("LS-117", out)
        self.assertIn("$89", out)
        self.assertIn("LS-115", out)
        self.assertIn("$799", out)
        self.assertIn("300-Seat", out)

    def test_json_output_includes_dual_upgrade_paths(self) -> None:
        code, out = self._run_cli([str(ROOT / "sample_vulnerable_argocd.yml"), "--format", "json", "--fail-on", "NONE"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["upgrade_paths"]["pro_edition"]["sku"], "LS-117")
        self.assertEqual(data["upgrade_paths"]["pro_edition"]["price_usd"], 89)
        self.assertEqual(data["upgrade_paths"]["enterprise_throne"]["sku"], "LS-115")
        self.assertEqual(data["upgrade_paths"]["enterprise_throne"]["price_usd"], 799)

    def test_markdown_output_includes_dual_upgrade_paths(self) -> None:
        code, out = self._run_cli([str(ROOT / "sample_vulnerable_argocd.yml"), "--format", "markdown", "--fail-on", "NONE"])
        self.assertEqual(code, 0)
        self.assertIn("LS-117", out)
        self.assertIn("LS-115", out)
        self.assertIn("900th Empire", out)

    def test_markdown_clean_output(self) -> None:
        code, out = self._run_cli([str(ROOT / "sample_hardened_gitlab_ci.yml"), "--format", "markdown"])
        self.assertEqual(code, 0)
        self.assertIn("Zero findings", out)

    def test_text_clean_output(self) -> None:
        code, out = self._run_cli([str(ROOT / "sample_hardened_argocd.yml")])
        self.assertEqual(code, 0)
        self.assertIn("[PASS]", out)

    def test_cli_list_rules(self) -> None:
        code, out = self._run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        for i in range(1, 9):
            self.assertIn(f"GLGM{i:03d}", out)

    def test_cli_fail_on_critical_blocks(self) -> None:
        code, _ = self._run_cli([str(ROOT / "sample_vulnerable_gitlab_ci.yml"), "--fail-on", "CRITICAL"])
        self.assertEqual(code, 1)

    def test_cli_fail_on_none_passes(self) -> None:
        code, _ = self._run_cli([str(ROOT / "sample_vulnerable_gitlab_ci.yml"), "--fail-on", "NONE"])
        self.assertEqual(code, 0)

    def test_cli_hardened_passes_low_gate(self) -> None:
        code, _ = self._run_cli([str(ROOT / "sample_hardened_gitlab_ci.yml"), "--fail-on", "LOW"])
        self.assertEqual(code, 0)

    def test_cli_version_flag(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            self._run_cli(["--version"])
        self.assertEqual(ctx.exception.code, 0)

    def test_scan_directory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / ".gitlab-ci.yml"
            p.write_text("stages: [t]\nimage: alpine:latest\njob:\n  script: [echo 1]\n", encoding="utf-8")
            res = mini.scan_paths([td])
            self.assertEqual(res["files_scanned"], 1)
            self.assertEqual(res["findings"][0]["rule_id"], "GLGM007")

    def test_missing_file_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            mini.scan_paths(["/nonexistent/file.yml"])

    def test_multidoc_yaml_splitting(self) -> None:
        docs = mini._split_yaml_docs("a: 1\n---\nb: 2\n---\nc: 3\n")
        self.assertEqual(len(docs), 3)
        self.assertEqual(docs[0][0], 1)
        self.assertEqual(docs[1][0], 3)
        self.assertEqual(docs[2][0], 5)

    def test_classifier_modes(self) -> None:
        self.assertEqual(mini._classify("x.yml", "kind: AppProject\n"), "argocd_project")
        self.assertEqual(mini._classify("x.yml", "kind: Application\n"), "argocd_app")
        self.assertEqual(mini._classify("x.yml", "kind: ApplicationSet\n"), "argocd_app")
        self.assertEqual(mini._classify(".gitlab-ci.yml", "stages: [a]\n"), "gitlab_ci")
        self.assertEqual(mini._classify("values.yaml", "image:\n  tag: v1\n"), "helm_values")
        self.assertEqual(mini._classify("other.yml", "foo: bar\n"), "generic")

    def test_finding_to_dict_fields(self) -> None:
        f = mini.scan_text("securityContext:\n  privileged: true\n", "values.yaml")[0].to_dict()
        for k in ("rule_id", "severity", "title", "file_path", "line", "evidence", "remediation"):
            self.assertIn(k, f)

    def test_deduplication_identical_findings(self) -> None:
        res = mini.scan_text("kind: AppProject\nspec:\n  clusterResourceWhitelist:\n    - group: '*'\n      kind: '*'\n", "p.yml")
        glgm5 = [f for f in res if f.rule_id == "GLGM005"]
        self.assertEqual(len(glgm5), 1)

    def test_score_grade_levels(self) -> None:
        res_clean = mini.scan_paths([str(ROOT / "sample_hardened_argocd.yml")])
        self.assertEqual(res_clean["grade"], "A+")
        res_vuln = mini.scan_paths([str(ROOT / "sample_vulnerable_gitlab_ci.yml")])
        self.assertEqual(res_vuln["grade"], "F")

    def test_generic_yaml_produces_zero_false_positives(self) -> None:
        res = mini.scan_text("service: demo\nport: 8080\n", "config.yml")
        self.assertEqual(res, [])

    def test_argocd_applicationset_prune_check(self) -> None:
        src = "kind: ApplicationSet\nspec:\n  syncPolicy:\n    automated:\n      prune: true\n"
        self.assertIn("GLGM006", [f.rule_id for f in mini.scan_text(src, "as.yml")])

    def test_release_job_triggers_glgm003(self) -> None:
        src = "stages: [release]\nrelease_prod:\n  script: [echo go]\n"
        self.assertIn("GLGM003", [f.rule_id for f in mini.scan_text(src, ".gitlab-ci.yml")])


if __name__ == "__main__":
    unittest.main()
