-- 04_rls.sql — row-level security on EVERY table.
--
-- RLS is enabled even on tables that have no policies (app_secrets): with RLS
-- on and no policy, the answer is "no rows" for every role except the owner
-- and service_role. Deny by default; allow by policy.

ALTER TABLE public.members      ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tools        ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.bookings     ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.payments     ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.id_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.app_secrets  ENABLE ROW LEVEL SECURITY;

-- members: yourself, or everyone if you are staff.
CREATE POLICY members_read ON public.members
    FOR SELECT TO authenticated
    USING (id = auth.uid() OR public.is_staff());

CREATE POLICY members_update_self ON public.members
    FOR UPDATE TO authenticated
    USING (id = auth.uid())
    WITH CHECK (id = auth.uid());

-- tools: the public catalogue.
CREATE POLICY tools_read ON public.tools
    FOR SELECT TO anon, authenticated
    USING (true);

-- bookings: your own, or all if staff. New bookings must be yours, for a
-- tool that is available, and start as a request.
CREATE POLICY bookings_read ON public.bookings
    FOR SELECT TO authenticated
    USING (member_id = auth.uid() OR public.is_staff());

CREATE POLICY bookings_insert_own ON public.bookings
    FOR INSERT TO authenticated
    WITH CHECK (
        member_id = auth.uid()
        AND status = 'requested'
        AND EXISTS (SELECT 1 FROM public.tools t WHERE t.id = tool_id AND t.available)
    );

-- payments: read your own, or all if staff. Writes only via record_payment().
CREATE POLICY payments_read ON public.payments
    FOR SELECT TO authenticated
    USING (member_id = auth.uid() OR public.is_staff());

-- id_documents: read and upload your own; staff read all.
CREATE POLICY id_documents_read ON public.id_documents
    FOR SELECT TO authenticated
    USING (member_id = auth.uid() OR public.is_staff());

CREATE POLICY id_documents_insert_own ON public.id_documents
    FOR INSERT TO authenticated
    WITH CHECK (member_id = auth.uid() AND review_status = 'pending');

-- app_secrets: no policies on purpose.
