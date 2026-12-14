# tripwire-ls246-scorp-tax-split-mini (`LS-246` MIT Mini)

8-rule IRS Form 1120-S, Gusto W-2 reasonable salary 30%-75%, Form 941, Form 7203 basis & QBI 199A validator (`SCRPM001`–`SCRPM008`) + `--analyze-split`.

```bash
python3 -B scorp_tax_split_mini.py --list-rules
python3 -B -m unittest discover -s . -p 'test_*.py'
```
