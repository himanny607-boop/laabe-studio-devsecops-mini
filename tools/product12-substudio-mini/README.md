# SubStudio Mini v1.0 — Free SRT/VTT Cleaner & YouTube Chapters CLI (5-Language Guide)

> **Price**: `$0+` Free Starter (Pay What You Want on Gumroad: https://quantong4.gumroad.com/)  
> **Upgrade to Pro (`LS-11` `$89`) or 10-Toolkit Master Vault (`LS-12` `$149`)**: https://laabe-studio.pages.dev/  
> **Support**: `quantong100001@gmail.com` | **Runtime**: Python 3.9+ Standard Library Only (Zero `pip install`)

---


```bash
# 1. Clean & convert SRT <-> WebVTT (strips BOM & fixes blank lines)
PYTHONDONTWRITEBYTECODE=1 python3 -B substudio_mini.py convert video.srt --to vtt -o video.vtt

# 2. Shift subtitle timestamps by exact milliseconds (+500ms or -250ms)
PYTHONDONTWRITEBYTECODE=1 python3 -B substudio_mini.py shift video.srt --ms 500 -o synced.srt

# 3. Extract copy-paste YouTube chapters (starts at 00:00 automatically)
PYTHONDONTWRITEBYTECODE=1 python3 -B substudio_mini.py chapters video.srt

# 4. Run all 8 automated unit tests (100% PASS)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_substudio_mini.py
```

- **EN**: Zero-dependency SRT↔VTT converter, millisecond shifter & YouTube chapter extractor.

---

## Mini (Free) vs. SubStudio Pro (`LS-11`, `$89`) vs. Master Vault (`LS-12`, `$149`)

| Capability | SubStudio Mini (`$0+`) | SubStudio Pro (`LS-11`, `$89`) | Master Vault (`LS-12`, `$149`) |
| :--- | :---: | :---: | :---: |
| SRT ↔ WebVTT Cleaner & Converter | Yes | Yes | Yes |
| Millisecond Timestamp Shift | Yes | Yes (+ Cue Range) | Yes |
| YouTube Chapters Extractor | Yes | Yes (+ Podcast Show Notes) | Yes |
| **ASS & JSON Lossless Conversion** | — | **Yes** | **Yes** |
| **Broadcast FPS Stretch (23.976↔25↔29.97↔30)** | — | **Yes** | **Yes** |
| **Netflix / YouTube CPS & Overlap QA Linter** | — | **Yes (CI Gate)** | **Yes** |
| **Smart 2-Line Reflow & CJK/EN Punctuation Cleaner** | — | **Yes** | **Yes** |
| **Multilingual Glossary Audit & Batch Replace** | — | **Yes** | **Yes** |
| **Offline HTML Subtitle Timeline Reviewer** | — | **Yes** | **Yes** |
| **All 11 Laabe Toolkits + Unified Hub + 5 Commercial Seats** | — | — | **Yes ($729 Value -> $149)** |

👉 **Upgrade Anytime at https://laabe-studio.pages.dev/** (One-time purchase · Zero monthly fees · Expense-ready Stripe Tax Invoice `txcd_10202003`).
