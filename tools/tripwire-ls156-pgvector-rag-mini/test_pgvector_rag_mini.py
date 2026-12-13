"""Unit tests for PgvectorRAG Mini (MIT companion for LS-156)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pgvector_rag_mini as mini

CLEAN_SQL = """
CREATE TABLE rag_chunks (id bigserial, tenant_id uuid, embedding halfvec(1536));
CREATE INDEX idx_e ON rag_chunks USING hnsw (embedding halfvec_cosine_ops) WITH (m = 16, ef_construction = 128);
ALTER TABLE rag_chunks ENABLE ROW LEVEL SECURITY;
CREATE POLICY p ON rag_chunks USING (tenant_id = current_setting('app.tenant_id', true)::uuid);
SELECT id FROM rag_chunks ORDER BY embedding <=> $1 LIMIT 10;
"""


class TestPgvectorRAGMini(unittest.TestCase):
    def test_clean_sql_passes(self):
        self.assertEqual(mini.audit_pgvector_sql(CLEAN_SQL)["status"], "PASS")

    def test_list_rules_cli(self):
        p = subprocess.run([sys.executable, "-B", str(Path(__file__).parent / "pgvector_rag_mini.py"), "--list-rules"], capture_output=True, text=True, check=True)
        self.assertEqual(len(json.loads(p.stdout)), 8)

    def test_cli_pass_and_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok_p = Path(tmp) / "ok.sql"
            bad_p = Path(tmp) / "bad.sql"
            ok_p.write_text(CLEAN_SQL, encoding="utf-8")
            bad_p.write_text("CREATE TABLE t (e vector(3072));", encoding="utf-8")
            cli = str(Path(__file__).parent / "pgvector_rag_mini.py")
            self.assertEqual(subprocess.run([sys.executable, "-B", cli, str(ok_p)], capture_output=True).returncode, 0)
            self.assertEqual(subprocess.run([sys.executable, "-B", cli, str(bad_p)], capture_output=True).returncode, 2)

    def test_invalid_quantization_raises(self):
        with self.assertRaises(ValueError):
            mini.estimate_hnsw_gb(1000, 768, "bad")


class TestPgvectorMatrix(unittest.TestCase):
    pass


def _mk_sql(sql, rid, hit):
    def _t(self):
        ids = {f["rule_id"] for f in mini.audit_pgvector_sql(sql)["findings"]}
        self.assertEqual(rid in ids, hit)
    return _t


def _mk_ram(n, d, q, m):
    def _t(self):
        gb = mini.estimate_hnsw_gb(n, d, q, m)
        self.assertGreater(gb, 0.0)
    return _t


for _i, _a in enumerate([
    ("CREATE TABLE t (e halfvec(1536));", "PGVM001", True),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=16, ef_construction=128);", "PGVM001", False),
    ("USING ivfflat (e halfvec_cosine_ops) WITH (lists=200);", "PGVM001", False),
    ("CREATE TABLE t (e vector(3072));", "PGVM002", True),
    ("CREATE TABLE t (e vector(2001));", "PGVM002", True),
    ("CREATE TABLE t (e vector(2000));", "PGVM002", False),
    ("CREATE TABLE t (e vector(1536));", "PGVM002", False),
    ("CREATE TABLE t (e halfvec(3072));", "PGVM002", False),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=4, ef_construction=64);", "PGVM003", True),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=7, ef_construction=64);", "PGVM003", True),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=8, ef_construction=64);", "PGVM003", False),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=16, ef_construction=128);", "PGVM003", False),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=16, ef_construction=32);", "PGVM003", True),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=32, ef_construction=63);", "PGVM003", True),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=32, ef_construction=64);", "PGVM003", False),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=64, ef_construction=128);", "PGVM003", False),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=64, ef_construction=120);", "PGVM003", True),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=65, ef_construction=200);", "PGVM003", True),
    ("SELECT id FROM t ORDER BY e <=> $1;", "PGVM004", True),
    ("SELECT id FROM t ORDER BY e <=> $1 LIMIT 10;", "PGVM004", False),
    ("SELECT id FROM t ORDER BY e <-> $1;", "PGVM004", True),
    ("SELECT id FROM t ORDER BY e <-> $1 LIMIT 20;", "PGVM004", False),
    ("SELECT id FROM t ORDER BY e <#> $1;", "PGVM004", True),
    ("SELECT id FROM t ORDER BY e <#> $1 LIMIT 5;", "PGVM004", False),
    ("CREATE TABLE rag_chunks (id int);", "PGVM005", True),
    ("CREATE TABLE rag_chunks (id int); ALTER TABLE rag_chunks ENABLE ROW LEVEL SECURITY;", "PGVM005", False),
    ("CREATE POLICY open ON rag_chunks USING (true);", "PGVM006", True),
    ("CREATE POLICY open ON rag_chunks USING ( true );", "PGVM006", True),
    ("CREATE POLICY safe ON rag_chunks USING (tenant_id = current_setting('app.tenant_id', true)::uuid);", "PGVM006", False),
    ("SELECT id FROM t WHERE q = '${term}';", "PGVM007", True),
    ("SELECT id FROM t WHERE q = $1;", "PGVM007", False),
    ("SELECT id FROM t WHERE meta->>'k' = '${user.val}';", "PGVM007", True),
    ("postgresql://u:pw@db.example:5432/rag", "PGVM008", True),
    ("postgres://u:secret@10.0.0.5:5432/rag", "PGVM008", True),
    ("postgresql://db.example:5432/rag", "PGVM008", False),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=24, ef_construction=96);", "PGVM003", False),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=48, ef_construction=95);", "PGVM003", True),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=48, ef_construction=96);", "PGVM003", False),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=12, ef_construction=64);", "PGVM003", False),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=12, ef_construction=48);", "PGVM003", True),
    ("CREATE TABLE t (e vector(4096));", "PGVM002", True),
    ("CREATE TABLE t (e vector(768));", "PGVM002", False),
    ("CREATE TABLE t (e halfvec(4000));", "PGVM002", False),
    ("SELECT a, b FROM rag ORDER BY embedding <=> $1 LIMIT 40;", "PGVM004", False),
    ("SELECT a, b FROM rag ORDER BY embedding <=> $1;", "PGVM004", True),
    ("CREATE TABLE x (id int); ALTER TABLE x ENABLE ROW LEVEL SECURITY;", "PGVM005", False),
    ("CREATE TABLE x (id int);", "PGVM005", True),
    ("CREATE POLICY p ON x USING (true);", "PGVM006", True),
    ("CREATE POLICY p ON x USING (tenant_id = $1);", "PGVM006", False),
    ("SELECT * FROM x WHERE a = '${inj}';", "PGVM007", True),
    ("SELECT * FROM x WHERE a = $1;", "PGVM007", False),
    ("postgres://admin:demo_pw@localhost:5432/db", "PGVM008", True),
    ("postgres://localhost:5432/db", "PGVM008", False),
    ("USING hnsw (e vector_cosine_ops) WITH (m=16, ef_construction=64);", "PGVM003", False),
    ("USING hnsw (e vector_cosine_ops) WITH (m=16, ef_construction=63);", "PGVM003", True),
    ("USING ivfflat (e vector_cosine_ops) WITH (lists=100);", "PGVM001", False),
    ("SELECT 1;", "PGVM001", True),
    ("CREATE TABLE c (e vector(2500));", "PGVM002", True),
    ("CREATE TABLE c (e vector(1024));", "PGVM002", False),
    ("SELECT id FROM c ORDER BY e <=> $1 LIMIT 1;", "PGVM004", False),
    ("CREATE POLICY a ON c USING (true);", "PGVM006", True),
    ("SELECT '${x}';", "PGVM007", True),
    ("postgresql://a:b@h/d", "PGVM008", True),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=20, ef_construction=80);", "PGVM003", False),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=20, ef_construction=30);", "PGVM003", True),
    ("CREATE TABLE r (id int); ALTER TABLE r ENABLE ROW LEVEL SECURITY;", "PGVM005", False),
    ("SELECT id FROM r ORDER BY e <-> $1 LIMIT 15;", "PGVM004", False),
    ("SELECT id FROM r ORDER BY e <-> $1;", "PGVM004", True),
    ("CREATE TABLE z (e vector(384));", "PGVM002", False),
    ("CREATE TABLE z (e vector(3000));", "PGVM002", True),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=10, ef_construction=64);", "PGVM003", False),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=10, ef_construction=40);", "PGVM003", True),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=100, ef_construction=300);", "PGVM003", True),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=6, ef_construction=100);", "PGVM003", True),
    ("CREATE POLICY p ON z USING (tenant_id = current_user::uuid);", "PGVM006", False),
    ("SELECT id FROM z WHERE id = $1;", "PGVM007", False),
    ("postgresql://host:5432/ragdb", "PGVM008", False),
    ("USING hnsw (e halfvec_cosine_ops) WITH (m=16, ef_construction=200);", "PGVM003", False),
], 1):
    setattr(TestPgvectorMatrix, f"test_sql_{_i:02d}", _mk_sql(*_a))

for _i, _a in enumerate([
    (10_000, 384, "vector", 16), (10_000, 384, "halfvec", 16), (10_000, 384, "bit", 16),
    (100_000, 768, "vector", 16), (100_000, 768, "halfvec", 16), (100_000, 768, "bit", 16),
    (500_000, 1024, "vector", 16), (500_000, 1024, "halfvec", 16), (500_000, 1024, "bit", 16),
    (1_000_000, 1536, "vector", 16), (1_000_000, 1536, "halfvec", 16), (1_000_000, 1536, "bit", 16),
    (2_000_000, 1536, "halfvec", 24), (2_000_000, 1536, "bit", 24), (1_000_000, 3072, "halfvec", 16),
    (1_000_000, 3072, "bit", 16), (250_000, 512, "vector", 12), (250_000, 512, "halfvec", 12),
    (750_000, 1536, "halfvec", 32), (3_000_000, 768, "halfvec", 16), (50_000, 1536, "vector", 8),
    (50_000, 1536, "halfvec", 8), (50_000, 1536, "bit", 8), (5_000_000, 1536, "bit", 16),
    (1_500_000, 1024, "halfvec", 16), (800_000, 1536, "vector", 16), (800_000, 1536, "halfvec", 16),
    (800_000, 1536, "bit", 16), (400_000, 768, "halfvec", 20), (600_000, 1536, "halfvec", 16),
], 1):
    setattr(TestPgvectorMatrix, f"test_ram_{_i:02d}", _mk_ram(*_a))


if __name__ == "__main__":
    unittest.main()
