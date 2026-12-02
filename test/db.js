// Test harness: a real Postgres (PGlite, Postgres compiled to WebAssembly)
// running in-process, loaded with the migrations and seed data.
//
// Every test runs inside a transaction that is rolled back, so attacks that
// succeed (they should not) cannot leak into the next test.

import { PGlite } from '@electric-sql/pglite';
import { readFileSync, readdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const SQL_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'sql');

export const ALICE = '00000000-0000-0000-0000-00000000000a';
export const BOB = '00000000-0000-0000-0000-00000000000b';
export const SAM = '00000000-0000-0000-0000-00000000000c'; // staff

export async function freshDb() {
  const db = new PGlite();
  for (const f of readdirSync(SQL_DIR).filter((f) => f.endsWith('.sql')).sort()) {
    await db.exec(readFileSync(join(SQL_DIR, f), 'utf8'));
  }
  return db;
}

// Run `fn(q)` as a given role and user, the way an API request would:
// SET LOCAL ROLE plus the JWT claims, inside a transaction that is always
// rolled back. `q(sql, params)` returns { rows, affectedRows }.
export async function as(db, { role, user = null }, fn) {
  await db.exec('BEGIN');
  try {
    if (role !== 'owner') {
      await db.query(`SELECT set_config('request.jwt.claims', $1, true)`, [
        user ? JSON.stringify({ sub: user, role }) : '',
      ]);
      await db.exec(`SET LOCAL ROLE ${role}`);
    }
    // Each statement gets its own savepoint, so one rejected attack does not
    // abort the transaction and hide the result of the next one.
    const q = async (sql, params) => {
      await db.exec('SAVEPOINT stmt');
      try {
        const r = await db.query(sql, params);
        await db.exec('RELEASE SAVEPOINT stmt');
        return r;
      } catch (err) {
        await db.exec('ROLLBACK TO SAVEPOINT stmt');
        throw err;
      }
    };
    return await fn(q);
  } finally {
    await db.exec('ROLLBACK');
  }
}

export const asMember = (db, user, fn) => as(db, { role: 'authenticated', user }, fn);
export const asAnon = (db, fn) => as(db, { role: 'anon' }, fn);
export const asService = (db, fn) => as(db, { role: 'service_role' }, fn);
export const asOwner = (db, fn) => as(db, { role: 'owner' }, fn);
