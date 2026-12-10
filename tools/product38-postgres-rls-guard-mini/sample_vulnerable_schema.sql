-- Vulnerable PostgreSQL / Supabase schema sample for PostgresRLS Mini
CREATE TABLE public.accounts (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    email text NOT NULL
);

CREATE TABLE public.invoices (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL,
    amount integer NOT NULL
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

CREATE POLICY open_select ON public.invoices FOR SELECT USING (true);
CREATE POLICY open_insert ON public.invoices FOR INSERT WITH CHECK (true);
CREATE POLICY meta_admin ON public.invoices FOR UPDATE USING ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');

CREATE FUNCTION public.sum_invoices() RETURNS bigint LANGUAGE sql SECURITY DEFINER AS $$
    SELECT count(*) FROM public.invoices;
$$;

GRANT ALL PRIVILEGES ON TABLE public.invoices TO PUBLIC;
