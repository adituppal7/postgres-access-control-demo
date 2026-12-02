-- 01_schema.sql — a small tool-lending library.
--
-- Members borrow tools, pay for bookings and upload an ID document to get
-- verified. Several columns are worth money or power if a member could set
-- them on their own row: role, membership_tier, is_verified, credit_cents.

CREATE TABLE public.members (
    id              uuid PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
    display_name    text NOT NULL,
    phone           text,
    role            text NOT NULL DEFAULT 'member'
                    CHECK (role IN ('member', 'staff', 'admin')),
    membership_tier int  NOT NULL DEFAULT 1 CHECK (membership_tier BETWEEN 1 AND 4),
    is_verified     boolean NOT NULL DEFAULT false,
    credit_cents    bigint  NOT NULL DEFAULT 0,
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE public.tools (
    id               serial PRIMARY KEY,
    name             text NOT NULL,
    daily_rate_cents int  NOT NULL CHECK (daily_rate_cents >= 0),
    available        boolean NOT NULL DEFAULT true
);

-- member_id defaults to the caller. Members are never granted the column
-- itself, so they cannot book on someone else's behalf.
CREATE TABLE public.bookings (
    id        bigserial PRIMARY KEY,
    member_id uuid NOT NULL DEFAULT auth.uid() REFERENCES public.members (id),
    tool_id   int  NOT NULL REFERENCES public.tools (id),
    starts_on date NOT NULL,
    ends_on   date NOT NULL,
    status    text NOT NULL DEFAULT 'requested'
              CHECK (status IN ('requested', 'approved', 'returned', 'cancelled')),
    CHECK (ends_on >= starts_on)
);

CREATE TABLE public.payments (
    id           bigserial PRIMARY KEY,
    member_id    uuid   NOT NULL REFERENCES public.members (id),
    booking_id   bigint REFERENCES public.bookings (id),
    amount_cents bigint NOT NULL CHECK (amount_cents > 0),
    status       text   NOT NULL CHECK (status IN ('pending', 'succeeded', 'failed')),
    provider_ref text   UNIQUE,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE public.id_documents (
    id            bigserial PRIMARY KEY,
    member_id     uuid NOT NULL DEFAULT auth.uid() REFERENCES public.members (id),
    kind          text NOT NULL,
    storage_path  text NOT NULL,
    review_status text NOT NULL DEFAULT 'pending'
                  CHECK (review_status IN ('pending', 'approved', 'rejected'))
);

-- Integration credentials, webhook signing keys and so on. Clients must never
-- see this table.
CREATE TABLE public.app_secrets (
    name  text PRIMARY KEY,
    value text NOT NULL
);
