-- 99_seed.sql — fictional test data. Two members and one staff account.

INSERT INTO auth.users (id, email) VALUES
    ('00000000-0000-0000-0000-00000000000a', 'alice@example.test'),
    ('00000000-0000-0000-0000-00000000000b', 'bob@example.test'),
    ('00000000-0000-0000-0000-00000000000c', 'sam@example.test');

INSERT INTO public.members (id, display_name, phone, role, credit_cents) VALUES
    ('00000000-0000-0000-0000-00000000000a', 'Alice', '+00 0000 000001', 'member', 0),
    ('00000000-0000-0000-0000-00000000000b', 'Bob',   '+00 0000 000002', 'member', 1500),
    ('00000000-0000-0000-0000-00000000000c', 'Sam',   '+00 0000 000003', 'staff',  0);

INSERT INTO public.tools (name, daily_rate_cents, available) VALUES
    ('Cordless drill', 300, true),
    ('Tile cutter',    800, true),
    ('Pressure washer',1200, false);

INSERT INTO public.bookings (member_id, tool_id, starts_on, ends_on, status) VALUES
    ('00000000-0000-0000-0000-00000000000a', 1, '2026-01-10', '2026-01-12', 'approved'),
    ('00000000-0000-0000-0000-00000000000b', 2, '2026-01-11', '2026-01-11', 'requested');

INSERT INTO public.payments (member_id, booking_id, amount_cents, status, provider_ref) VALUES
    ('00000000-0000-0000-0000-00000000000a', 1, 900, 'succeeded', 'pay_demo_001'),
    ('00000000-0000-0000-0000-00000000000b', 2, 800, 'pending',   'pay_demo_002');

INSERT INTO public.id_documents (member_id, kind, storage_path) VALUES
    ('00000000-0000-0000-0000-00000000000a', 'passport', 'id-docs/a/passport.jpg'),
    ('00000000-0000-0000-0000-00000000000b', 'licence',  'id-docs/b/licence.jpg');

INSERT INTO public.app_secrets (name, value) VALUES
    ('payment_webhook_key', 'demo-not-a-real-secret');
