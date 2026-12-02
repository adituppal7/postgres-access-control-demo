// Security lint: checks that read the database catalogue rather than trying
// attacks. These catch the mistake BEFORE anyone writes an attack for it:
// a new table without RLS, a new function callable by every user, a
// SECURITY DEFINER function without a pinned search_path.

import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { freshDb } from './db.js';

let db;
before(async () => { db = await freshDb(); });

const rowsOf = async (sql) => (await db.query(sql)).rows;

test('every table in the public schema has row-level security enabled', async () => {
  const missing = await rowsOf(`
    SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND NOT c.relrowsecurity`);
  assert.deepEqual(missing, [], 'tables without RLS');
});

test('only these functions are callable by signed-in users', async () => {
  const callable = await rowsOf(`
    SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname = 'public' AND has_function_privilege('authenticated', p.oid, 'EXECUTE')
     ORDER BY 1`);
  assert.deepEqual(callable.map((r) => r.proname), [
    'approve_booking',
    'approve_document',
    'is_staff',
    'my_open_bookings',
    'set_member_tier',
  ]);
});

test('no function in the public schema is callable by signed-out visitors', async () => {
  const callable = await rowsOf(`
    SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname = 'public' AND has_function_privilege('anon', p.oid, 'EXECUTE')`);
  assert.deepEqual(callable, []);
});

test('every SECURITY DEFINER function pins its search_path', async () => {
  const unpinned = await rowsOf(`
    SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname = 'public' AND p.prosecdef
       AND NOT EXISTS (SELECT 1 FROM unnest(coalesce(p.proconfig, '{}')) c WHERE c LIKE 'search_path=%')`);
  assert.deepEqual(unpinned, []);
});

test('signed-out visitors can read the tool catalogue and nothing else', async () => {
  const readable = await rowsOf(`
    SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'public' AND c.relkind = 'r'
       AND has_table_privilege('anon', c.oid, 'SELECT, INSERT, UPDATE, DELETE')
     ORDER BY 1`);
  assert.deepEqual(readable.map((r) => r.relname), ['tools']);
});

test('the only member columns a signed-in user may update are display_name and phone', async () => {
  const cols = await rowsOf(`
    SELECT a.attname FROM pg_attribute a
     WHERE a.attrelid = 'public.members'::regclass AND a.attnum > 0 AND NOT a.attisdropped
       AND has_column_privilege('authenticated', 'public.members'::regclass, a.attname, 'UPDATE')
     ORDER BY 1`);
  assert.deepEqual(cols.map((r) => r.attname), ['display_name', 'phone']);
});

test('signed-in users cannot write to payments or app_secrets in any way', async () => {
  for (const t of ['payments', 'app_secrets']) {
    const { rows } = await db.query(
      `SELECT has_table_privilege('authenticated', $1, 'INSERT, UPDATE, DELETE') AS w`, [`public.${t}`]);
    assert.equal(rows[0].w, false, t);
  }
});
