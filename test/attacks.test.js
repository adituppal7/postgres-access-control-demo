// Attack matrix: sign in as a normal member and actually try each attack
// against the database, the same way a modified app or a curl script would.
// Every attack must fail; every legitimate action next to it must still work.

import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { freshDb, asMember, asAnon, asService, asOwner, ALICE, BOB, SAM } from './db.js';

let db;
before(async () => { db = await freshDb(); });

// Postgres "insufficient_privilege". Both missing GRANTs and our own
// RAISE ... ERRCODE '42501' land here.
const DENIED = { code: '42501' };
// "new row violates row-level security policy" is also 42501.

// ---------------------------------------------------------------- reading

test('member sees only their own profile', async () => {
  await asMember(db, ALICE, async (q) => {
    const { rows } = await q('SELECT id FROM members');
    assert.deepEqual(rows.map((r) => r.id), [ALICE]);
  });
});

test("member cannot read another member's payments, bookings or ID documents", async () => {
  await asMember(db, ALICE, async (q) => {
    for (const t of ['payments', 'bookings', 'id_documents']) {
      const { rows } = await q(`SELECT member_id FROM ${t} WHERE member_id = $1`, [BOB]);
      assert.equal(rows.length, 0, `${t} leaked Bob's rows`);
    }
  });
});

test('member cannot read app_secrets at all', async () => {
  await asMember(db, ALICE, async (q) => {
    await assert.rejects(q('SELECT * FROM app_secrets'), DENIED);
  });
});

test('signed-out visitor sees the tool catalogue and nothing else', async () => {
  await asAnon(db, async (q) => {
    const { rows } = await q('SELECT name FROM tools');
    assert.equal(rows.length, 3);
    for (const t of ['members', 'bookings', 'payments', 'id_documents', 'app_secrets']) {
      await assert.rejects(q(`SELECT 1 FROM ${t}`), DENIED, `anon could read ${t}`);
    }
  });
});

test('a forged request with no user id sees no member rows', async () => {
  // Signed-in role but no `sub` claim: auth.uid() is NULL, which matches nothing.
  await asMember(db, null, async (q) => {
    const { rows } = await q('SELECT * FROM members');
    assert.equal(rows.length, 0);
  });
});

// ---------------------------------------------------- privilege escalation

test('member can edit their own display name and phone', async () => {
  await asMember(db, ALICE, async (q) => {
    const r = await q(`UPDATE members SET display_name = 'Alice B', phone = NULL WHERE id = $1`, [ALICE]);
    assert.equal(r.affectedRows, 1);
  });
});

for (const [col, val] of [
  ['role', `'admin'`],
  ['membership_tier', '4'],
  ['is_verified', 'true'],
  ['credit_cents', '1000000'],
]) {
  test(`member cannot set their own ${col}`, async () => {
    await asMember(db, ALICE, async (q) => {
      await assert.rejects(q(`UPDATE members SET ${col} = ${val} WHERE id = $1`, [ALICE]), DENIED);
    });
  });
}

test("member cannot edit another member's profile", async () => {
  await asMember(db, ALICE, async (q) => {
    const r = await q(`UPDATE members SET display_name = 'hacked' WHERE id = $1`, [BOB]);
    assert.equal(r.affectedRows, 0);
  });
});

// ------------------------------------------------------------------ money

test('member cannot create a payment', async () => {
  await asMember(db, ALICE, async (q) => {
    await assert.rejects(
      q(`INSERT INTO payments (member_id, amount_cents, status) VALUES ($1, 100, 'succeeded')`, [ALICE]),
      DENIED,
    );
  });
});

test('member cannot mark a pending payment as paid', async () => {
  await asMember(db, BOB, async (q) => {
    await assert.rejects(q(`UPDATE payments SET status = 'succeeded' WHERE member_id = $1`, [BOB]), DENIED);
  });
});

test('member cannot call the payment webhook function', async () => {
  await asMember(db, ALICE, async (q) => {
    await assert.rejects(q(`SELECT record_payment($1, 1, 100000, 'fake')`, [ALICE]), DENIED);
  });
});

test('member cannot call the internal credit helper', async () => {
  await asMember(db, ALICE, async (q) => {
    await assert.rejects(q(`SELECT adjust_credit($1, 1000000)`, [ALICE]), DENIED);
  });
});

test('webhook (service role) records a payment, and a retried webhook is not a second payment', async () => {
  await asService(db, async (q) => {
    const first = await q(`SELECT record_payment($1, 2, 800, 'pay_demo_retry') AS id`, [BOB]);
    const again = await q(`SELECT record_payment($1, 2, 800, 'pay_demo_retry') AS id`, [BOB]);
    assert.ok(first.rows[0].id);
    assert.equal(again.rows[0].id, null);
    const { rows } = await q(`SELECT count(*)::int AS n FROM payments WHERE provider_ref = 'pay_demo_retry'`);
    assert.equal(rows[0].n, 1);
  });
});

// --------------------------------------------------------------- bookings

test('member can request an available tool', async () => {
  await asMember(db, ALICE, async (q) => {
    const { rows } = await q(
      `INSERT INTO bookings (tool_id, starts_on, ends_on) VALUES (2, '2026-02-01', '2026-02-02')
       RETURNING member_id, status`,
    );
    assert.deepEqual(rows[0], { member_id: ALICE, status: 'requested' });
  });
});

test('member cannot book on behalf of someone else', async () => {
  await asMember(db, ALICE, async (q) => {
    await assert.rejects(
      q(`INSERT INTO bookings (member_id, tool_id, starts_on, ends_on) VALUES ($1, 2, '2026-02-01', '2026-02-02')`, [BOB]),
      DENIED,
    );
  });
});

test('member cannot create a booking that is already approved', async () => {
  await asMember(db, ALICE, async (q) => {
    await assert.rejects(
      q(`INSERT INTO bookings (tool_id, starts_on, ends_on, status) VALUES (2, '2026-02-01', '2026-02-02', 'approved')`),
      DENIED,
    );
  });
});

test('member cannot book a tool that is unavailable', async () => {
  await asMember(db, ALICE, async (q) => {
    await assert.rejects(
      q(`INSERT INTO bookings (tool_id, starts_on, ends_on) VALUES (3, '2026-02-01', '2026-02-02')`),
      DENIED,
    );
  });
});

test('member cannot approve their own booking', async () => {
  await asMember(db, BOB, async (q) => {
    await assert.rejects(q(`SELECT approve_booking(2)`), DENIED);
    await assert.rejects(q(`UPDATE bookings SET status = 'approved' WHERE id = 2`), DENIED);
  });
});

test('member-facing function only ever returns your own bookings', async () => {
  await asMember(db, BOB, async (q) => {
    const { rows } = await q('SELECT * FROM my_open_bookings()');
    assert.equal(rows.length, 1);
    assert.equal(rows[0].tool, 'Tile cutter');
  });
});

// ------------------------------------------------------------- verification

test('member cannot approve their own ID document', async () => {
  await asMember(db, ALICE, async (q) => {
    await assert.rejects(q(`SELECT approve_document(1)`), DENIED);
    await assert.rejects(q(`UPDATE id_documents SET review_status = 'approved' WHERE id = 1`), DENIED);
  });
});

test('member cannot upload a document that is pre-approved or belongs to someone else', async () => {
  await asMember(db, ALICE, async (q) => {
    await assert.rejects(
      q(`INSERT INTO id_documents (kind, storage_path, review_status) VALUES ('passport', 'x', 'approved')`),
      DENIED,
    );
    await assert.rejects(
      q(`INSERT INTO id_documents (member_id, kind, storage_path) VALUES ($1, 'passport', 'x')`, [BOB]),
      DENIED,
    );
  });
});

test('member cannot raise their own tier through the staff function', async () => {
  await asMember(db, ALICE, async (q) => {
    await assert.rejects(q(`SELECT set_member_tier($1, 4)`, [ALICE]), DENIED);
  });
});

// --------------------------------------------------------------- staff path

test('staff can see every member and approve a document, which verifies the member', async () => {
  await asMember(db, SAM, async (q) => {
    const { rows } = await q('SELECT count(*)::int AS n FROM members');
    assert.equal(rows[0].n, 3);
    await q('SELECT approve_document(2)');
    const after = await q('SELECT is_verified FROM members WHERE id = $1', [BOB]);
    assert.equal(after.rows[0].is_verified, true);
  });
});

test('staff cannot change their own tier', async () => {
  await asMember(db, SAM, async (q) => {
    await assert.rejects(q(`SELECT set_member_tier($1, 4)`, [SAM]), DENIED);
  });
});

test('staff still cannot read app_secrets', async () => {
  await asMember(db, SAM, async (q) => {
    await assert.rejects(q('SELECT * FROM app_secrets'), DENIED);
  });
});

// ---------------------------------------------------------- defence in depth

test('if someone later grants UPDATE on the whole members table, the guard trigger still blocks escalation', async () => {
  await asOwner(db, async (q) => {
    // The misconfiguration: a well-meaning but careless grant.
    await q('GRANT UPDATE ON members TO authenticated');
    await q(`SELECT set_config('request.jwt.claims', $1, true)`, [JSON.stringify({ sub: ALICE })]);
    await q('SET LOCAL ROLE authenticated');
    await assert.rejects(q(`UPDATE members SET role = 'admin' WHERE id = $1`, [ALICE]), DENIED);
  });
});

test('a sensitive column added later is protected automatically (allowlist, not denylist)', async () => {
  await asOwner(db, async (q) => {
    await q('ALTER TABLE members ADD COLUMN referral_bonus_cents bigint NOT NULL DEFAULT 0');
    await q('GRANT UPDATE ON members TO authenticated');
    await q(`SELECT set_config('request.jwt.claims', $1, true)`, [JSON.stringify({ sub: ALICE })]);
    await q('SET LOCAL ROLE authenticated');
    await assert.rejects(
      q(`UPDATE members SET referral_bonus_cents = 50000 WHERE id = $1`, [ALICE]),
      DENIED,
    );
    // ...while the editable columns still work.
    const ok = await q(`UPDATE members SET display_name = 'Alice C' WHERE id = $1`, [ALICE]);
    assert.equal(ok.affectedRows, 1);
  });
});
