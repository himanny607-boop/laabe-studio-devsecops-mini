"""Automated 8-test unit suite for SubStudio Mini (Product12)."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import substudio_mini as mini  # noqa: E402

SAMPLE_SRT = """\ufeff1
00:00:01,000 --> 00:00:03,500
[CHAPTER: Cold Open]
Welcome to SubStudio Mini!

2
00:01:05,250 --> 00:01:08,750
[CHAPTER: Core Demo]
Clean SRT and WebVTT offline.
"""

SAMPLE_VTT = """WEBVTT

NOTE Skip this note

00:02.500 --> 00:05.000
Short VTT timestamp cue.
"""


class TestSubStudioMini(unittest.TestCase):
    def test_01_parse_srt_strips_bom_and_normalizes(self):
        cues = mini.parse_srt_or_vtt(SAMPLE_SRT)
        self.assertEqual(len(cues), 2)
        self.assertEqual(cues[0].start_ms, 1000)
        self.assertEqual(cues[1].end_ms, 68750)

    def test_02_parse_vtt_short_ts_and_ignores_note(self):
        cues = mini.parse_srt_or_vtt(SAMPLE_VTT)
        self.assertEqual(len(cues), 1)
        self.assertEqual(cues[0].start_ms, 2500)
        self.assertEqual(cues[0].text, "Short VTT timestamp cue.")

    def test_03_convert_srt_to_vtt_and_back(self):
        cues = mini.parse_srt_or_vtt(SAMPLE_SRT)
        vtt = mini.to_vtt(cues)
        self.assertTrue(vtt.startswith("WEBVTT"))
        back = mini.parse_srt_or_vtt(vtt)
        self.assertEqual(len(back), 2)
        self.assertEqual(mini.to_srt(back).splitlines()[1], "00:00:01,000 --> 00:00:03,500")

    def test_04_positive_millisecond_shift(self):
        cues = mini.parse_srt_or_vtt(SAMPLE_SRT)
        shifted = mini.shift_cues(cues, 500)
        self.assertEqual(shifted[0].start_ms, 1500)
        self.assertEqual(shifted[0].end_ms, 4000)

    def test_05_negative_shift_clamps_to_zero_preserving_duration(self):
        cues = mini.parse_srt_or_vtt(SAMPLE_SRT)
        shifted = mini.shift_cues(cues, -2000)
        self.assertEqual(shifted[0].start_ms, 0)
        self.assertEqual(shifted[0].end_ms, 2500)
        self.assertEqual(shifted[1].start_ms, 63250)

    def test_06_extract_explicit_youtube_chapters_starts_at_00_00(self):
        cues = mini.parse_srt_or_vtt(SAMPLE_SRT)
        yt = mini.extract_youtube_chapters(cues)
        self.assertTrue(yt.startswith("00:00 Intro"))
        self.assertIn("00:01 Cold Open", yt)
        self.assertIn("01:05 Core Demo", yt)

    def test_07_extract_interval_chapters_when_no_markers(self):
        cues = [
            mini.MiniCue(1, 0, 4000, "Opening line"),
            mini.MiniCue(2, 130000, 134000, "Deep dive topic"),
        ]
        yt = mini.extract_youtube_chapters(cues, interval_sec=120)
        self.assertIn("00:00 Intro", yt)
        self.assertIn("02:10 Deep dive topic", yt)

    def test_08_cli_subprocess_convert_shift_and_chapters(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "demo.srt"
            src.write_text(SAMPLE_SRT, encoding="utf-8")
            env = os.environ.copy()
            env["PYTHONDONTWRITEBYTECODE"] = "1"

            r1 = subprocess.run(
                [sys.executable, "-B", str(ROOT / "substudio_mini.py"), "convert", str(src), "--to", "vtt"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertTrue(r1.stdout.startswith("WEBVTT"))

            r2 = subprocess.run(
                [sys.executable, "-B", str(ROOT / "substudio_mini.py"), "chapters", str(src)],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertIn("01:05 Core Demo", r2.stdout)


if __name__ == "__main__":
    unittest.main()
