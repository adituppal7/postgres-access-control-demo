-- 00_roles_and_auth.sql — who a request runs as, and how we know who they are.
--
-- Modelled on a hosted-Postgres backend (the Supabase pattern): the app talks
-- to the database directly with a public key, so the DATABASE is the security
-- boundary, not the app. Every request runs as one of three roles:
--
--   anon           not signed in
--   authenticated  signed in; auth.uid() says which user
--   service_role   trusted backend jobs and webhooks; bypasses RLS
--
-- auth.uid() reads the verified JWT's `sub` claim, which the API gateway puts
-- in the `request.jwt.claims` setting for the duration of the request.

-- LESSON 1. Postgres grants EXECUTE on every new function to PUBLIC by
-- default. That means any signed-in user can call any function, including
-- SECURITY DEFINER ones that run with the owner's rights. Turn that off
-- BEFORE creating any function, then grant each one deliberately.
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE ROLE anon NOLOGIN;
CREATE ROLE authenticated NOLOGIN;
CREATE ROLE service_role NOLOGIN BYPASSRLS;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE SCHEMA auth;
GRANT USAGE ON SCHEMA auth TO anon, authenticated, service_role;

CREATE TABLE auth.users (
    id    uuid PRIMARY KEY,
    email text UNIQUE NOT NULL
);

CREATE FUNCTION auth.uid() RETURNS uuid
LANGUAGE sql STABLE
AS $$
    SELECT (nullif(current_setting('request.jwt.claims', true), '')::json ->> 'sub')::uuid
$$;

GRANT EXECUTE ON FUNCTION auth.uid() TO anon, authenticated, service_role;
