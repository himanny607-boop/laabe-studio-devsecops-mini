# tripwire-ls249-capi-attribution-mini (`LS-249` MIT Mini)

8-rule Meta CAPI event_id dedup, EMQ>=8.0, SHA-256 PII hash, Stripe HMAC & _fbp/_fbc persistence validator (`CAPIM001`–`CAPIM008`) + `--analyze-attribution`.

```bash
python3 -B capi_attribution_mini.py --list-rules
python3 -B -m unittest discover -s . -p 'test_*.py'
```
