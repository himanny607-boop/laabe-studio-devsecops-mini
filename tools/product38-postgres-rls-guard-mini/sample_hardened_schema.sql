-- Hardened PostgreSQL / Supabase schema sample (zero findings)
CREATE TABLE IF NOT EXISTS public.invoices (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL,
    amount integer NOT NULL
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.invoices FORCE ROW LEVEL SECURITY;

CREATE POLICY invoices_owner_only ON public.invoices
    FOR ALL
    TO authenticated
    USING ((SELECT auth.uid()) = user_id)
    WITH CHECK ((SELECT auth.uid()) = user_id);

CREATE OR REPLACE FUNCTION public.count_invoices()
RETURNS bigint
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT count(*) FROM public.invoices;
$$;
