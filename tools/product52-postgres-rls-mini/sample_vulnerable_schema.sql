-- Vulnerable PostgreSQL multi-tenant schema for PostgresRLS Mini
CREATE TABLE public.tenants_billing (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    ssn text NOT NULL,
    email varchar(255) NOT NULL
);

CREATE TABLE public.workspace_notes (
    id serial PRIMARY KEY,
    org_id uuid NOT NULL,
    note text
);
ALTER TABLE public.workspace_notes ENABLE ROW LEVEL SECURITY;

CREATE POLICY allow_all_workspace ON public.workspace_notes
    FOR ALL USING (true);

CREATE ROLE app_svc LOGIN SUPERUSER BYPASSRLS;
