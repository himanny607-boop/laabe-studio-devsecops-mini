# GraphQL Depth, BatchAttack & Field AuthZ Mini (MIT · `LS-205` Companion)

Zero-dependency 8-rule GraphQL query depth, alias/batch DoS & field AuthZ audit CLI.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B graphql_depth_batch_authz_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B graphql_depth_batch_authz_mini.py --measure-depth '{ a { b { c } } }'
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_graphql_depth_batch_authz_mini.py
```

Need all **24 rules (`GQLG001`–`GQLG024`)**, `--eval-query`, SARIF 2.1.0, Py+TS Starters & Offline Workbench HTML? Upgrade to **`LS-205` (`$24`)** at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for **20% OFF**).
