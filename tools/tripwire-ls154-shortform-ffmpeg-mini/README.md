# ShortFormFFmpeg Mini (MIT Open-Source Companion for `LS-154` `$19`)

Zero-dependency Python 3.11+ offline validator checking **8 core rules (`SFVM001`–`SFVM008`)** for 9:16 vertical resolution, 3s opening hooks, TikTok/Reels/Shorts UI safe zones, FTC disclosures, EBU R128 `-14.5 LUFS` loudness, true peak ceiling, H.264/faststart export, and path-injection safety.

> Need the full **20-Rule Auditor (`SFV001`–`SFV020`), Dynamic SRT & Safe-Zone 9:16 ASS Subtitle Aligner, Two-Pass EBU R128 `-14.5 LUFS` FFmpeg Compiler, Text/JSON/MD/SARIF/HTML Reports & QuickStart PDF**?
> Upgrade to **`LS-154` (`$19` one-time buyout — use `NEWYEAR2027` for 20% OFF)** at https://laabe-studio.pages.dev/

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B shortform_ffmpeg_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
