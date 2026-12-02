# Postgres access control, tested by attacking it

A worked example of securing a Postgres backend that apps talk to directly, as on Supabase and similar hosted platforms. The app ships a public key, so the database has to be the security boundary. Anything the app's UI hides, a modified app or a `curl` script can still try.

The app here is fictional: a tool-lending library where members book tools, pay, and upload an ID to get verified. The patterns come from securing a real production backend of the same shape.

```sh
npm install
npm test        # 37 tests, real Postgres in-process via PGlite; no Docker or server needed
```

## What protects what

| Layer | File | Decides |
|---|---|---|
| Roles and identity | [00_roles_and_auth.sql](sql/00_roles_and_auth.sql) | Who the request runs as (`anon`, `authenticated`, `service_role`) and which user it is (`auth.uid()` from the verified JWT) |
| Privileges | [03_privileges.sql](sql/03_privileges.sql) | Which tables and **which columns** each role can touch |
| Row-level security | [04_rls.sql](sql/04_rls.sql) | Which **rows**: your own, or all of them if you are staff |
| Functions | [02_functions.sql](sql/02_functions.sql) | Operations that need more than a member has (approve, verify, record a payment), each checking its caller |
| Guard trigger | [02_functions.sql](sql/02_functions.sql) | A second line behind column privileges, for when someone grants too much |

A request has to pass the privilege check and the row-level policy, so a mistake in one is usually caught by the other.

## Four mistakes this is built to prevent

**1. Functions are callable by everyone by default.** Postgres grants `EXECUTE` on every new function to `PUBLIC`. A `SECURITY DEFINER` function runs with its owner's rights, and row-level security does not apply inside it. So a forgotten internal helper like `adjust_credit()` becomes a "give myself money" endpoint for every signed-in user. The fix is `ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC` before any function exists, then granting each function to exactly one role.

**2. Denylists rot.** A trigger that blocks changes to `role`, `tier` and `credit` stops protecting anything when someone adds a new sensitive column. The guard here is an allowlist: members may change `display_name` and `phone`, and every other column is blocked, including ones added later. A test adds a new column, grants far too much, and checks that the column is still protected.

**3. Trusting fields the client sends.** Members are never granted `member_id`, `status` or `review_status`. They default to the caller, `requested` and `pending`, so a member cannot book for someone else, create an approved booking, or upload a pre-approved ID.

**4. Money moved from the client.** Members have no write access to `payments`. Payments are recorded only by `record_payment()`, which only `service_role` can call, after the backend has verified the payment provider's signed webhook. A retried webhook is deduplicated by `provider_ref`, so it does not count twice.

Also applied throughout:
- Row-level security on every table, including `app_secrets`, which has no policies, so clients can never read it.
- `SET search_path = ''` with fully qualified names on every `SECURITY DEFINER` function, so a caller can't swap in their own tables or functions.
- Staff cannot change their own tier.

## The tests

**[attacks.test.js](test/attacks.test.js)** signs in as a normal member, a signed-out visitor, staff, or the backend, and tries each attack. It covers:
- reading other members' data
- promoting yourself to admin or giving yourself credit
- faking or completing a payment
- approving your own booking or ID
- calling staff and internal functions
- forging a request with no user ID

Every attack must fail with `insufficient_privilege`, and the legitimate action next to it must still work. Each test runs in a transaction that is rolled back, with a savepoint per statement.

**[lint.test.js](test/lint.test.js)** reads the database catalogue instead of attacking. It fails when:
- a table has no row-level security
- a function is callable by signed-in users and isn't on the allowlist
- any function is callable by signed-out visitors
- a `SECURITY DEFINER` function doesn't pin its `search_path`
- members can update any column beyond `display_name` and `phone`

**The tests have been checked against broken versions of the schema.** Leaving the default `EXECUTE` grant in place fails 4 tests. Turning off row-level security on `payments` fails 2. Letting members edit `role` fails 3.

## Running against a real Postgres

The SQL is plain Postgres 15+. To apply it elsewhere, run the files in `sql/` in order. `99_seed.sql` is fictional test data.
