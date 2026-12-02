-- 03_privileges.sql — what each role may touch at all, down to the column.
--
-- Privileges decide WHICH TABLES AND COLUMNS a role can use; row-level
-- security (04_rls.sql) decides WHICH ROWS. Both have to agree before
-- anything happens, so a mistake in one is caught by the other.

REVOKE ALL ON ALL TABLES    IN SCHEMA public FROM PUBLIC, anon, authenticated;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, anon, authenticated;

GRANT USAGE ON SCHEMA public TO anon, authenticated, service_role;

-- Backend jobs and webhooks.
GRANT ALL   ON ALL TABLES    IN SCHEMA public TO service_role;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO service_role;

-- The catalogue is public.
GRANT SELECT ON public.tools TO anon, authenticated;

-- Members: read (rows filtered by RLS), and edit ONLY these two columns.
GRANT SELECT ON public.members TO authenticated;
GRANT UPDATE (display_name, phone) ON public.members TO authenticated;

-- Bookings: members choose the tool and dates. member_id and status are not
-- granted: member_id defaults to the caller, status to 'requested'.
GRANT SELECT ON public.bookings TO authenticated;
GRANT INSERT (tool_id, starts_on, ends_on) ON public.bookings TO authenticated;
GRANT USAGE ON SEQUENCE public.bookings_id_seq TO authenticated;

-- Payments: read your own history. No INSERT or UPDATE, ever.
GRANT SELECT ON public.payments TO authenticated;

-- ID documents: upload metadata and read your own. review_status is not granted.
GRANT SELECT ON public.id_documents TO authenticated;
GRANT INSERT (kind, storage_path) ON public.id_documents TO authenticated;
GRANT USAGE ON SEQUENCE public.id_documents_id_seq TO authenticated;

-- app_secrets: nothing for anon or authenticated.
