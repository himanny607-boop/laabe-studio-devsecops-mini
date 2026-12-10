"""42-test offline unit suite for CloudTrailSIEM Mini (Product42)."""

from __future__ import annotations

import gzip
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import cloudtrail_mini as cm


def _rec(
    event_name: str,
    *,
    actor_type: str = "IAMUser",
    user_name: str = "alice",
    req: dict | None = None,
    resp: dict | None = None,
    extra: dict | None = None,
    event_time: str = "2026-05-12T10:00:00Z",
) -> dict:
    return {
        "eventTime": event_time,
        "eventName": event_name,
        "sourceIPAddress": "198.51.100.10",
        "userIdentity": {"type": actor_type, "userName": user_name, "arn": f"arn:aws:iam::111122223333:user/{user_name}"},
        "requestParameters": req or {},
        "responseElements": resp or {},
        "additionalEventData": extra or {},
    }


class TestCloudTrailMini(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _write_jsonl(self, name: str, recs: list[dict]) -> str:
        p = os.path.join(self.root, name)
        with open(p, "w", encoding="utf-8") as fh:
            for r in recs:
                fh.write(json.dumps(r) + "\n")
        return p

    def _write_json(self, name: str, payload: dict | list) -> str:
        p = os.path.join(self.root, name)
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        return p

    def _ids(self, recs: list[dict]) -> set[str]:
        p = self._write_jsonl("ev.jsonl", recs)
        return {f["rule_id"] for f in cm.scan_files([p])["findings"]}

    def test_01_metadata_and_8_rules(self) -> None:
        self.assertEqual(cm.TOOL_NAME, "CloudTrailSIEM Mini")
        self.assertEqual(cm.__version__, "1.0.0")
        self.assertEqual(len(cm.RULES), 8)
        for i in range(1, 9):
            self.assertIn(f"CTDM{i:03d}", cm.RULES)

    def test_02_parse_records_envelope(self) -> None:
        p = self._write_json("t.json", {"Records": [_rec("StopLogging", req={"name": "t1"})]})
        self.assertEqual(len(cm.parse_events(p)), 1)

    def test_03_parse_single_object(self) -> None:
        p = self._write_json("t.json", _rec("ListBuckets"))
        self.assertEqual(len(cm.parse_events(p)), 1)

    def test_04_parse_json_array(self) -> None:
        p = self._write_json("t.json", [_rec("ListBuckets"), _rec("GetCallerIdentity")])
        self.assertEqual(len(cm.parse_events(p)), 2)

    def test_05_parse_gzip_stream(self) -> None:
        p = os.path.join(self.root, "trail.json.gz")
        with gzip.open(p, "wt", encoding="utf-8") as fh:
            json.dump({"Records": [_rec("StopLogging", req={"name": "gz"})]}, fh)
        ids = {f["rule_id"] for f in cm.scan_files([p])["findings"]}
        self.assertIn("CTDM001", ids)

    def test_06_parse_empty_and_malformed_jsonl(self) -> None:
        p = os.path.join(self.root, "bad.jsonl")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("\n# comment\nnot-json\n" + json.dumps(_rec("DeleteTrail", req={"name": "t"})) + "\n")
        self.assertEqual(len(cm.parse_events(p)), 1)

    # CTDM001
    def test_07_ctdm001_stop_logging_positive(self) -> None:
        self.assertIn("CTDM001", self._ids([_rec("StopLogging", req={"name": "org-trail"})]))

    def test_08_ctdm001_delete_trail_positive(self) -> None:
        self.assertIn("CTDM001", self._ids([_rec("DeleteTrail", req={"name": "org-trail"})]))

    def test_09_ctdm001_start_logging_negative(self) -> None:
        self.assertNotIn("CTDM001", self._ids([_rec("StartLogging", req={"name": "org-trail"})]))

    # CTDM002
    def test_10_ctdm002_root_activity_positive(self) -> None:
        self.assertIn("CTDM002", self._ids([_rec("ListBuckets", actor_type="Root", user_name="root")]))

    def test_11_ctdm002_iam_user_negative(self) -> None:
        self.assertNotIn("CTDM002", self._ids([_rec("ListBuckets", actor_type="IAMUser")]))

    # CTDM003
    def test_12_ctdm003_console_login_no_mfa_positive(self) -> None:
        self.assertIn("CTDM003", self._ids([_rec("ConsoleLogin", resp={"ConsoleLogin": "Success"}, extra={"MFAUsed": "No"})]))

    def test_13_ctdm003_console_login_with_mfa_negative(self) -> None:
        self.assertNotIn("CTDM003", self._ids([_rec("ConsoleLogin", resp={"ConsoleLogin": "Success"}, extra={"MFAUsed": "Yes"})]))

    def test_14_ctdm003_console_login_failure_no_mfa_negative(self) -> None:
        self.assertNotIn("CTDM003", self._ids([_rec("ConsoleLogin", resp={"ConsoleLogin": "Failure"}, extra={"MFAUsed": "No"})]))

    # CTDM004
    def test_15_ctdm004_create_access_key_other_user_positive(self) -> None:
        self.assertIn("CTDM004", self._ids([_rec("CreateAccessKey", user_name="alice", req={"userName": "bob"})]))

    def test_16_ctdm004_create_access_key_root_positive(self) -> None:
        self.assertIn("CTDM004", self._ids([_rec("CreateAccessKey", actor_type="Root", user_name="root")]))

    def test_17_ctdm004_create_access_key_self_negative(self) -> None:
        self.assertNotIn("CTDM004", self._ids([_rec("CreateAccessKey", user_name="alice", req={"userName": "alice"})]))

    # CTDM005
    def test_18_ctdm005_attach_admin_policy_positive(self) -> None:
        self.assertIn("CTDM005", self._ids([_rec("AttachUserPolicy", req={"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})]))

    def test_19_ctdm005_attach_iam_full_access_positive(self) -> None:
        self.assertIn("CTDM005", self._ids([_rec("AttachRolePolicy", req={"policyArn": "arn:aws:iam::aws:policy/IAMFullAccess"})]))

    def test_20_ctdm005_put_wildcard_inline_policy_positive(self) -> None:
        doc = json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
        self.assertIn("CTDM005", self._ids([_rec("PutUserPolicy", req={"policyDocument": doc})]))

    def test_21_ctdm005_attach_readonly_negative(self) -> None:
        self.assertNotIn("CTDM005", self._ids([_rec("AttachUserPolicy", req={"policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"})]))

    # CTDM006
    def test_22_ctdm006_schedule_key_deletion_positive(self) -> None:
        self.assertIn("CTDM006", self._ids([_rec("ScheduleKeyDeletion", req={"keyId": "k1"})]))

    def test_23_ctdm006_disable_key_positive(self) -> None:
        self.assertIn("CTDM006", self._ids([_rec("DisableKey", req={"keyId": "k1"})]))

    def test_24_ctdm006_enable_key_negative(self) -> None:
        self.assertNotIn("CTDM006", self._ids([_rec("EnableKey", req={"keyId": "k1"})]))

    # CTDM007
    def test_25_ctdm007_s3_public_policy_positive(self) -> None:
        pol = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}]}
        self.assertIn("CTDM007", self._ids([_rec("PutBucketPolicy", req={"bucketName": "b", "bucketPolicy": pol})]))

    def test_26_ctdm007_s3_delete_public_access_block_positive(self) -> None:
        self.assertIn("CTDM007", self._ids([_rec("DeleteBucketPublicAccessBlock", req={"bucketName": "b"})]))

    def test_27_ctdm007_s3_public_read_acl_positive(self) -> None:
        self.assertIn("CTDM007", self._ids([_rec("PutBucketAcl", req={"bucketName": "b", "ACL": "public-read"})]))

    def test_28_ctdm007_s3_private_acl_negative(self) -> None:
        self.assertNotIn("CTDM007", self._ids([_rec("PutBucketAcl", req={"bucketName": "b", "ACL": "private"})]))

    def test_29_ctdm007_s3_policy_with_condition_negative(self) -> None:
        pol = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}}]}
        self.assertNotIn("CTDM007", self._ids([_rec("PutBucketPolicy", req={"bucketName": "b", "bucketPolicy": pol})]))

    # CTDM008
    def test_30_ctdm008_sg_ssh_world_positive(self) -> None:
        req = {"groupId": "sg-1", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}
        self.assertIn("CTDM008", self._ids([_rec("AuthorizeSecurityGroupIngress", req=req)]))

    def test_31_ctdm008_sg_rdp_ipv6_world_positive(self) -> None:
        req = {"groupId": "sg-2", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 3389, "toPort": 3389, "ipv6Ranges": {"items": [{"cidrIpv6": "::/0"}]}}]}}
        self.assertIn("CTDM008", self._ids([_rec("AuthorizeSecurityGroupIngress", req=req)]))

    def test_32_ctdm008_sg_all_ports_world_positive(self) -> None:
        req = {"groupId": "sg-3", "ipPermissions": {"items": [{"ipProtocol": "-1", "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}
        self.assertIn("CTDM008", self._ids([_rec("AuthorizeSecurityGroupIngress", req=req)]))

    def test_33_ctdm008_sg_https_world_negative(self) -> None:
        req = {"groupId": "sg-4", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 443, "toPort": 443, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}
        self.assertNotIn("CTDM008", self._ids([_rec("AuthorizeSecurityGroupIngress", req=req)]))

    def test_34_ctdm008_sg_ssh_private_cidr_negative(self) -> None:
        req = {"groupId": "sg-5", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "10.0.0.0/8"}]}}]}}
        self.assertNotIn("CTDM008", self._ids([_rec("AuthorizeSecurityGroupIngress", req=req)]))

    # Samples, Reporters, Upsell & CLI
    def test_35_bundled_attack_jsonl_triggers_all_8_rules(self) -> None:
        here = os.path.dirname(os.path.abspath(__file__))
        sample = os.path.join(here, "sample_attack_cloudtrail.jsonl")
        if os.path.exists(sample):
            ids = {f["rule_id"] for f in cm.scan_files([sample])["findings"]}
            self.assertEqual(ids, {f"CTDM{i:03d}" for i in range(1, 9)})

    def test_36_bundled_benign_jsonl_clean(self) -> None:
        here = os.path.dirname(os.path.abspath(__file__))
        sample = os.path.join(here, "sample_benign_cloudtrail.jsonl")
        if os.path.exists(sample):
            self.assertEqual(cm.scan_files([sample])["total_findings"], 0)

    def test_37_render_formats_and_pro_upsell(self) -> None:
        p = self._write_jsonl("atk.jsonl", [_rec("StopLogging", req={"name": "t1"})])
        res = cm.scan_files([p])
        txt = cm.render_output(res, "text")
        md = cm.render_output(res, "markdown")
        js = json.loads(cm.render_output(res, "json"))
        self.assertIn("LS-79", txt)
        self.assertIn("LS-72", md)
        self.assertEqual(js["total_findings"], 1)

    def test_38_cli_list_rules(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cm.main(["--list-rules"]), 0)
        self.assertIn("CTDM008", buf.getvalue())

    def test_39_cli_fail_on_exit_1_and_none_exit_0(self) -> None:
        p = self._write_jsonl("atk.jsonl", [_rec("StopLogging", req={"name": "t1"})])
        out = os.path.join(self.root, "out.json")
        self.assertEqual(cm.main([p, "--format", "json", "-o", out, "--fail-on", "HIGH"]), 1)
        self.assertTrue(os.path.exists(out))
        self.assertEqual(cm.main([p, "--format", "markdown", "--fail-on", "NONE"]), 0)

    def test_40_cli_clean_exit_0(self) -> None:
        p = self._write_jsonl("ok.jsonl", [_rec("ListBuckets")])
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cm.main([p, "--fail-on", "LOW"]), 0)
        self.assertIn("PASS:", buf.getvalue())

    def test_41_cli_missing_target_exit_2(self) -> None:
        self.assertEqual(cm.main([os.path.join(self.root, "missing.jsonl")]), 2)

    def test_42_collect_files_directory_walk(self) -> None:
        self._write_jsonl("a.jsonl", [_rec("ListBuckets")])
        self._write_json("b.json", {"Records": [_rec("ListBuckets")]})
        self.assertEqual(len(cm.collect_files([self.root])), 2)


if __name__ == "__main__":
    unittest.main()
