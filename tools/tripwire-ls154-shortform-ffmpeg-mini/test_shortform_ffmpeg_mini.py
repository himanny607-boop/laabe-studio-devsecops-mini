"""Unit tests for ShortFormFFmpeg Mini (MIT companion for LS-154)."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import shortform_ffmpeg_mini as mini

CLEAN_DOC = {
    "commercial_content": True,
    "canvas": {"width": 1080, "height": 1920},
    "audio": {"voiceover_path": "assets/vo.wav", "target_lufs": -14.5, "true_peak_dbtp": -1.2},
    "export": {"video_codec": "libx264", "pixel_format": "yuv420p", "faststart": True},
    "ftc_disclosure": {"required": True, "label": "#ad | Paid Partnership", "box": {"x": 72, "y": 170, "w": 320, "h": 50}},
    "overlays": [{"name": "cta", "x": 100, "y": 1350, "w": 760, "h": 120}],
    "scenes": [{"id": "s1", "duration_sec": 2.4, "asset_path": "clips/01.mp4"}],
}


class TestShortFormFFmpegMini(unittest.TestCase):
    def test_clean_passes(self):
        r = mini.audit_storyboard_mini(copy.deepcopy(CLEAN_DOC))
        self.assertEqual(r["status"], "PASS")
        self.assertEqual(r["finding_count"], 0)

    def test_list_rules_cli(self):
        p = subprocess.run([sys.executable, "-B", str(Path(__file__).parent / "shortform_ffmpeg_mini.py"), "--list-rules"], capture_output=True, text=True, check=True)
        self.assertEqual(len(json.loads(p.stdout)), 8)

    def test_cli_pass_and_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok_p = Path(tmp) / "ok.json"
            bad_p = Path(tmp) / "bad.json"
            ok_p.write_text(json.dumps(CLEAN_DOC), encoding="utf-8")
            bad = copy.deepcopy(CLEAN_DOC)
            bad["audio"]["target_lufs"] = -8.0
            bad_p.write_text(json.dumps(bad), encoding="utf-8")
            cli = str(Path(__file__).parent / "shortform_ffmpeg_mini.py")
            self.assertEqual(subprocess.run([sys.executable, "-B", cli, str(ok_p)], capture_output=True).returncode, 0)
            self.assertEqual(subprocess.run([sys.executable, "-B", cli, str(bad_p)], capture_output=True).returncode, 2)

    def test_export_failure_modes(self):
        for k, v in [("video_codec", "vp9"), ("pixel_format", "yuv444p"), ("faststart", False)]:
            d = copy.deepcopy(CLEAN_DOC)
            d["export"][k] = v
            self.assertIn("SFVM007", {f["rule_id"] for f in mini.audit_storyboard_mini(d)["findings"]})


class TestShortFormMatrix(unittest.TestCase):
    pass


def _mk_res(w, h, ok):
    def _t(self):
        d = copy.deepcopy(CLEAN_DOC)
        d["canvas"] = {"width": w, "height": h}
        self.assertEqual("SFVM001" not in {f["rule_id"] for f in mini.audit_storyboard_mini(d)["findings"]}, ok)
    return _t


def _mk_hook(sec, ok):
    def _t(self):
        d = copy.deepcopy(CLEAN_DOC)
        d["scenes"][0]["duration_sec"] = sec
        self.assertEqual("SFVM002" not in {f["rule_id"] for f in mini.audit_storyboard_mini(d)["findings"]}, ok)
    return _t


def _mk_box(x, y, w, h, ok):
    def _t(self):
        self.assertEqual(mini.check_safe_box(x, y, w, h), ok)
    return _t


def _mk_ftc(req, lbl, ok):
    def _t(self):
        d = copy.deepcopy(CLEAN_DOC)
        d["ftc_disclosure"]["required"] = req
        d["ftc_disclosure"]["label"] = lbl
        self.assertEqual("SFVM004" not in {f["rule_id"] for f in mini.audit_storyboard_mini(d)["findings"]}, ok)
    return _t


def _mk_lufs(lufs, ok):
    def _t(self):
        d = copy.deepcopy(CLEAN_DOC)
        d["audio"]["target_lufs"] = lufs
        self.assertEqual("SFVM005" not in {f["rule_id"] for f in mini.audit_storyboard_mini(d)["findings"]}, ok)
    return _t


def _mk_tp(tp, ok):
    def _t(self):
        d = copy.deepcopy(CLEAN_DOC)
        d["audio"]["true_peak_dbtp"] = tp
        self.assertEqual("SFVM006" not in {f["rule_id"] for f in mini.audit_storyboard_mini(d)["findings"]}, ok)
    return _t


def _mk_path(p, ok):
    def _t(self):
        d = copy.deepcopy(CLEAN_DOC)
        d["scenes"][0]["asset_path"] = p
        self.assertEqual("SFVM008" not in {f["rule_id"] for f in mini.audit_storyboard_mini(d)["findings"]}, ok)
    return _t


for _i, _a in enumerate([(1080, 1920, True), (2160, 3840, True), (1440, 2560, True), (720, 1280, False), (1920, 1080, False), (1080, 1080, False), (1080, 1350, False), (540, 960, False), (0, 0, False), (1080, 1900, False)], 1):
    setattr(TestShortFormMatrix, f"test_res_{_i:02d}", _mk_res(*_a))
for _i, _a in enumerate([(0.5, True), (1.0, True), (1.5, True), (2.0, True), (2.5, True), (3.0, True), (3.1, False), (3.5, False), (4.0, False), (5.5, False), (8.0, False), (0.0, False), (-1.0, False), (2.99, True)], 1):
    setattr(TestShortFormMatrix, f"test_hook_{_i:02d}", _mk_hook(*_a))
for _i, _a in enumerate([(60, 150, 880, 1390, True), (59, 150, 100, 100, False), (60, 149, 100, 100, False), (850, 200, 100, 100, False), (100, 1450, 100, 100, False), (100, 200, 0, 100, False), (100, 200, 100, 0, False), (72, 170, 300, 60, True), (200, 600, 600, 300, True), (900, 200, 40, 40, True), (901, 200, 40, 40, False), (60, 1500, 40, 40, True), (60, 1501, 40, 40, False), (300, 800, 400, 200, True), (40, 800, 400, 200, False), (300, 100, 400, 200, False)], 1):
    setattr(TestShortFormMatrix, f"test_box_{_i:02d}", _mk_box(*_a))
for _i, _a in enumerate([(True, "#ad", True), (True, "Paid Partnership", True), (True, "Sponsored", True), (True, "Affiliate", True), (True, "AD: Deal", True), (False, "#ad", False), (True, "Promo", False), (True, "Collab", False), (True, "", False), (False, "", False), (True, "My #ad link", True), (True, "sponsored review", True)], 1):
    setattr(TestShortFormMatrix, f"test_ftc_{_i:02d}", _mk_ftc(*_a))
for _i, _a in enumerate([(-15.0, True), (-14.8, True), (-14.5, True), (-14.2, True), (-14.0, True), (-15.1, False), (-13.9, False), (-16.0, False), (-12.0, False), (-9.0, False), (-23.0, False), (0.0, False), (-14.4, True), (-14.6, True), (-14.7, True), (-14.3, True)], 1):
    setattr(TestShortFormMatrix, f"test_lufs_{_i:02d}", _mk_lufs(*_a))
for _i, _a in enumerate([(-1.0, True), (-1.1, True), (-1.5, True), (-2.0, True), (-3.0, True), (-0.9, False), (-0.5, False), (0.0, False), (0.5, False), (1.0, False), (-1.01, True), (-0.99, False)], 1):
    setattr(TestShortFormMatrix, f"test_tp_{_i:02d}", _mk_tp(*_a))
for _i, _a in enumerate([("clips/01.mp4", True), ("media/hook_a.mov", True), ("assets/v1-2.mp4", True), ("clips/a;id.mp4", False), ("clips/a&b.mp4", False), ("clips/a|b.mp4", False), ("clips/`id`.mp4", False), ("clips/$x.mp4", False), ("clips/a<b.mp4", False), ("clips/a>b.mp4", False), ("../secret.mp4", False), ("a/../../b.mp4", False), ("-badflag.mp4", False), ("clips/ok.mkv", True), ("out/render.mp4", True), ("clips/c_02.mp4", True), ("clips/scene3.mp4", True), ("clips/final_9x16.mp4", True), ("clips/x;y;z.mp4", False), ("../a.mp4", False), ("clips/a&&b.mp4", False), ("clips/clean.mp4", True), ("clips/demo.mp4", True), ("clips/cta.mp4", True), ("clips/broll.mp4", True), ("clips/intro.mp4", True), ("clips/outro.mp4", True), ("clips/part1.mp4", True)], 1):
    setattr(TestShortFormMatrix, f"test_path_{_i:02d}", _mk_path(*_a))


if __name__ == "__main__":
    unittest.main()
