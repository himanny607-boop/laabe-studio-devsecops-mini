# GraphQLRESTDoS Mini (MIT Open-Source Companion for `LS-191`)

Zero-dependency Python 3.11+ offline validator (8 core rules `GQLM001`–`GQLM008` + `--calc-depth` GraphQL query nesting DoS scorer).

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B graphql_rest_dos_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p 'test_*.py'
```

**Need the full commercial pack?** Upgrade to **`LS-191` (`$19`)** — 22-Rule Py+TS GraphQL Depth/Complexity DoS & REST Breaking-Change Shield Kit at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for **20% OFF**).
