-- 02_functions.sql — server-side operations, each with an explicit caller.
--
-- Rules every SECURITY DEFINER function here follows:
--   * SET search_path = ''  and fully qualified names, so a caller cannot
--     shadow a table or function with their own object.
--   * The function checks WHO is calling before doing anything, because it
--     runs with the owner's rights and RLS will not stop it.
--   * EXECUTE is granted to exactly the role that needs it (default is none,
--     see 00_roles_and_auth.sql).

-- Is the caller staff? SECURITY DEFINER so policies on `members` can call it
-- without recursing into the members policy itself.
CREATE FUNCTION public.is_staff() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ''
AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.members
        WHERE id = auth.uid() AND role IN ('staff', 'admin')
    )
$$;
GRANT EXECUTE ON FUNCTION public.is_staff() TO authenticated;

CREATE FUNCTION public.require_staff() RETURNS void
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $$
BEGIN
    IF NOT public.is_staff() THEN
        RAISE EXCEPTION 'staff only' USING ERRCODE = '42501';
    END IF;
END
$$;
-- Not granted to anyone: only called from inside other definer functions.

-- LESSON 2. Column guard as an ALLOWLIST, not a denylist.
--
-- Column-level GRANTs (03_privileges.sql) are the first line. This trigger is
-- the second, for the day someone runs `GRANT UPDATE ON members` without
-- thinking. A denylist ("block role, tier, credit...") silently stops
-- protecting anything the moment a new sensitive column is added. An
-- allowlist protects every column that is not explicitly editable, including
-- ones that do not exist yet.
CREATE FUNCTION public.members_guard() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF current_user IN ('anon', 'authenticated')
       AND (to_jsonb(NEW) - 'display_name' - 'phone')
           IS DISTINCT FROM (to_jsonb(OLD) - 'display_name' - 'phone')
    THEN
        RAISE EXCEPTION 'members may only change display_name and phone'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER members_guard
    BEFORE UPDATE ON public.members
    FOR EACH ROW EXECUTE FUNCTION public.members_guard();

-- Staff: approve an ID document, which verifies the member.
CREATE FUNCTION public.approve_document(doc_id bigint) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $$
DECLARE
    owner uuid;
BEGIN
    PERFORM public.require_staff();
    UPDATE public.id_documents SET review_status = 'approved'
     WHERE id = doc_id
    RETURNING member_id INTO owner;
    IF owner IS NULL THEN
        RAISE EXCEPTION 'no such document';
    END IF;
    UPDATE public.members SET is_verified = true WHERE id = owner;
END
$$;
GRANT EXECUTE ON FUNCTION public.approve_document(bigint) TO authenticated;

-- Staff: change a member's tier (drives their discount).
CREATE FUNCTION public.set_member_tier(target uuid, tier int) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $$
BEGIN
    PERFORM public.require_staff();
    IF target = auth.uid() THEN
        RAISE EXCEPTION 'staff cannot change their own tier' USING ERRCODE = '42501';
    END IF;
    UPDATE public.members SET membership_tier = tier WHERE id = target;
END
$$;
GRANT EXECUTE ON FUNCTION public.set_member_tier(uuid, int) TO authenticated;

-- Staff: approve a booking request.
CREATE FUNCTION public.approve_booking(booking bigint) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $$
BEGIN
    PERFORM public.require_staff();
    UPDATE public.bookings SET status = 'approved'
     WHERE id = booking AND status = 'requested';
END
$$;
GRANT EXECUTE ON FUNCTION public.approve_booking(bigint) TO authenticated;

-- Payment webhook only. The payment provider's signed callback is verified by
-- the backend, which then calls this as service_role. A member must never be
-- able to mark a payment as succeeded.
CREATE FUNCTION public.record_payment(
    member uuid, booking bigint, amount bigint, ref text
) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $$
DECLARE
    new_id bigint;
BEGIN
    INSERT INTO public.payments (member_id, booking_id, amount_cents, status, provider_ref)
    VALUES (member, booking, amount, 'succeeded', ref)
    ON CONFLICT (provider_ref) DO NOTHING     -- a retried webhook is not a second payment
    RETURNING id INTO new_id;
    RETURN new_id;
END
$$;
GRANT EXECUTE ON FUNCTION public.record_payment(uuid, bigint, bigint, text) TO service_role;

-- Internal helper: adjust a member's credit. Granted to NOBODY. It exists to
-- show that "a function nobody calls from the app" is still callable by every
-- signed-in user unless EXECUTE is revoked; the lint test proves it is not.
CREATE FUNCTION public.adjust_credit(target uuid, delta bigint) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = ''
AS $$
    UPDATE public.members SET credit_cents = credit_cents + delta WHERE id = target
$$;

-- Member-facing read helper. SECURITY INVOKER (the default), so RLS applies
-- and it can only ever see the caller's own rows.
CREATE FUNCTION public.my_open_bookings()
RETURNS TABLE (id bigint, tool text, starts_on date, ends_on date, status text)
LANGUAGE sql STABLE SET search_path = ''
AS $$
    SELECT b.id, t.name, b.starts_on, b.ends_on, b.status
      FROM public.bookings b JOIN public.tools t ON t.id = b.tool_id
     WHERE b.status IN ('requested', 'approved')
     ORDER BY b.starts_on
$$;
GRANT EXECUTE ON FUNCTION public.my_open_bookings() TO authenticated;
