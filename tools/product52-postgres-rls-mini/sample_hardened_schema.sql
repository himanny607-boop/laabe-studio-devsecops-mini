-- Hardened PostgreSQL multi-tenant schema for PostgresRLS Mini
CREATE TABLE app.tenants_billing (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    ssn_enc bytea NOT NULL,
    email text NOT NULL
);

SECURITY LABEL FOR anon ON COLUMN app.tenants_billing.email IS 'MASKED WITH FUNCTION anon.fake_email()';

ALTER TABLE app.tenants_billing ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.tenants_billing FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON app.tenants_billing
    FOR ALL TO app_runtime
    USING (tenant_id = current_setting('app.current_tenant', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.current_tenant', true)::uuid);

CREATE ROLE app_runtime LOGIN NOSUPERUSER NOBYPASSRLS;
