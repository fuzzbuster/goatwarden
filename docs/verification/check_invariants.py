"""Check inductive invariants of the Broker's committed transitions with Z3."""

import z3

PENDING, APPROVED, DENIED, EXPIRED, CONSUMED = range(5)
(
    IDLE, APPROVE, DENY, EXPIRE, REDEEM, REDEEM_OTHER, COMPLETE, REVOKE_GRANT,
    REVOKE_AGENT, TICK, ABORT,
) = range(11)

status, remaining, spent, redeemed, completed, decisions, now = z3.Ints(
    "status remaining spent redeemed completed decisions now"
)
capacity, request_expiry, grant_expiry, action, delta = z3.Ints(
    "capacity request_expiry grant_expiry action delta"
)
revoked_grant, revoked_agent, owns, fetched, in_scope, writes_ok = z3.Bools(
    "revoked_grant revoked_agent owns fetched in_scope writes_ok"
)

fresh_pending = z3.And(status == PENDING, now < request_expiry)
approve = z3.And(action == APPROVE, fresh_pending, writes_ok)
deny = z3.And(action == DENY, fresh_pending, writes_ok)
expire = z3.And(action == EXPIRE, status == PENDING, now >= request_expiry, writes_ok)
grant_eligible = z3.And(
    remaining > 0, now < grant_expiry, z3.Not(revoked_grant), z3.Not(revoked_agent),
    owns, in_scope, fetched, writes_ok,
)
redeem = z3.And(action == REDEEM, status == APPROVED, grant_eligible)
# Another matching Access Request uses its own guarded consume with the same Grant.
redeem_other = z3.And(action == REDEEM_OTHER, grant_eligible)
use = z3.Or(redeem, redeem_other)
complete = z3.And(
    action == COMPLETE, z3.Or(status == APPROVED, status == CONSUMED),
    completed == 0, owns, writes_ok,
)
decide = z3.Or(approve, deny, expire)

new_status = z3.If(approve, APPROVED, z3.If(deny, DENIED, z3.If(
    expire, EXPIRED, z3.If(redeem, CONSUMED, status),
)))
new_remaining = remaining - z3.If(use, 1, 0)
new_spent = spent + z3.If(use, 1, 0)
new_redeemed = redeemed + z3.If(redeem, 1, 0)
new_completed = completed + z3.If(complete, 1, 0)
new_decisions = decisions + z3.If(decide, 1, 0)
new_now = now + z3.If(action == TICK, delta, 0)
new_revoked_grant = z3.Or(revoked_grant, z3.And(action == REVOKE_GRANT, writes_ok))
new_revoked_agent = z3.Or(revoked_agent, z3.And(action == REVOKE_AGENT, writes_ok))


def invariant(s, r, u, own, done, terminal, time):
    return z3.And(
        s >= PENDING, s <= CONSUMED,
        r >= 0, r <= capacity, u >= 0, r + u == capacity,
        own == z3.If(s == CONSUMED, 1, 0), own <= u,
        done >= 0, done <= 1, z3.Implies(done == 1, z3.Or(s == APPROVED, s == CONSUMED)),
        terminal == z3.If(s == PENDING, 0, 1),
        time >= 0,
    )


current = invariant(status, remaining, spent, redeemed, completed, decisions, now)
successor = invariant(
    new_status, new_remaining, new_spent, new_redeemed, new_completed, new_decisions, new_now,
)
assumptions = z3.And(capacity > 0, delta >= 0, action >= IDLE, action <= ABORT)


def prove(name, premises, claim):
    solver = z3.Solver()
    solver.add(premises, z3.Not(claim))
    result = solver.check()
    assert result == z3.unsat, (name, result, solver.reason_unknown() if result == z3.unknown else solver.model())
    print(f"PROVED {name}")


prove("initial state", capacity > 0, invariant(PENDING, capacity, 0, 0, 0, 0, 0))
prove("inductive preservation for every transition", z3.And(assumptions, current), successor)
prove("a failed fetch or commit changes no Grant use or redemption audit count",
      z3.And(assumptions, current, z3.Or(z3.Not(fetched), z3.Not(writes_ok))),
      z3.And(new_remaining == remaining, new_spent == spent, new_redeemed == redeemed))
prove("expiry, either revocation, wrong Agent, and out-of-scope refs rule out redemption",
      z3.And(assumptions, current, z3.Or(now >= grant_expiry, revoked_grant, revoked_agent,
                                       z3.Not(owns), z3.Not(in_scope))),
      z3.Not(use))
prove("revocation and observed time are monotonic", assumptions,
      z3.And(z3.Implies(revoked_agent, new_revoked_agent),
             z3.Implies(revoked_grant, new_revoked_grant), new_now >= now))
prove("one-shot capacity permits at most one use", z3.And(assumptions, current, capacity == 1),
      new_spent <= 1)

# Check that the model permits useful transitions and expose the meaning of a completion event.
solver = z3.Solver()
solver.add(
    assumptions, current, status == APPROVED, remaining == capacity,
    action == COMPLETE, owns, writes_ok,
    new_completed == 1, new_redeemed == 0,
)
assert solver.check() == z3.sat
print("COUNTEREXAMPLE completion implies redemption: approved -> complete, Grant remains unspent")
