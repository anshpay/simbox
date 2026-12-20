// One device identity. Revisions fence inventory observations. Generation
// fences lease holders even when a later grant reuses the very same owner.
module lease_fencing {
  type Slot = { phase: str, owner: str, gen: int, rev: int }
  type Request = { op: str, actor: str, gen: int, fresh: bool }
  pure val initial = { phase: "idle", owner: "", gen: 0, rev: 0 }
  // Fresh means running and unfrozen for acquire, all effects cleared for
  // stoppedRestore. Both requests compete for the same generation.
  pure val acquisitions = Set("acquire", "stoppedRestore")
  pure val owners = Set("a", "b")
  var slot: Slot
  var before: Slot
  var last: Request
  // Independent ledger of outstanding grants and durable recovery evidence.
  var holders: Set[(str, int)]
  var recovery: Set[(str, int)]

  action init = all {
    slot' = initial, before' = initial,
    last' = { op: "init", actor: "", gen: 0, fresh: true },
    holders' = Set(), recovery' = Set(),
  }

  pure def transition(s: Slot, r: Request): Slot = {
    val matches = r.actor == s.owner and r.gen == s.gen
    val updated = { ...s, rev: s.rev + 1 }
    if (acquisitions.contains(r.op) and r.fresh and r.gen == s.gen and
        Set("idle", "released").contains(s.phase))
      { ...updated, phase: "leased", owner: r.actor, gen: s.gen + 1 }
    else if (r.op == "crash" and Set("leased", "cooling").contains(s.phase))
      { ...updated, phase: "recovering" }
    else if (not(matches)) s
    else if (r.op == "release" and s.phase == "leased")
      { ...updated, phase: "released" }
    else if (r.op == "cool" and s.phase == "released")
      { ...updated, phase: "cooling" }
    else if (r.fresh and ((r.op == "finish" and s.phase == "cooling") or
        (r.op == "resolve" and s.phase == "recovering")))
      { ...updated, phase: "idle", owner: "" }
    else s
  }

  // A lost append acknowledgement can expose either the committed prefix
  // followed by crash, or only the old prefix followed by crash.
  action attempt(op: str, actor: str, gen: int, fresh: bool): bool = {
    val r = { op: op, actor: actor, gen: gen, fresh: fresh }
    val nextSlot = transition(slot, r)
    val changed = nextSlot != slot
    val prior = Set((slot.owner, slot.gen))
    all {
      last' = r, before' = slot, slot' = nextSlot,
      holders' = if (changed and acquisitions.contains(op)) holders.union(Set((actor, gen + 1)))
        else if (changed and Set("release", "crash").contains(op)) holders.exclude(prior)
        else holders,
      recovery' = if (changed and op == "crash") recovery.union(prior)
        else if (changed and op == "resolve") recovery.exclude(prior)
        else recovery,
    }
  }

  action step = {
    nondet op = Set("acquire", "stoppedRestore", "release", "cool", "finish", "crash", "resolve").oneOf()
    nondet actor = owners.oneOf()
    nondet gen = Set(slot.gen, 0, slot.gen + 1).oneOf()
    nondet fresh = Bool.oneOf()
    // Favor valid requests while still exploring wrong-owner and stale retries.
    any {
      attempt(op, actor, gen, fresh),
      attempt(op, if (acquisitions.contains(op)) actor else slot.owner, slot.gen, true),
    }
  }

  val inv = all {
    slot.gen >= before.gen,
    (slot != before) implies slot.rev == before.rev + 1,
    (slot.gen != before.gen) implies
      (acquisitions.contains(last.op) and slot.gen == before.gen + 1 and slot.phase == "leased"),
    holders.size() <= 1,
    holders == (if (slot.phase == "leased") Set((slot.owner, slot.gen)) else Set()),
    recovery == (if (slot.phase == "recovering") Set((slot.owner, slot.gen)) else Set()),
    (last.op != "crash" and last.gen != before.gen) implies slot == before,
    (last.op != "crash" and not(acquisitions.contains(last.op)) and last.actor != before.owner) implies slot == before,
    (last.op == "cool" and before.phase == "leased") implies slot == before,
    (before.phase == "recovering" and (last.op != "resolve" or not(last.fresh))) implies slot == before,
    (last.op == "crash" and Set("leased", "cooling").contains(before.phase)) implies
      (slot.phase == "recovering" and slot.owner == before.owner and slot.gen == before.gen),
  }

  run reusedOwnerTest = init
    .then(attempt("acquire", "a", 0, true))
    .then(attempt("release", "a", 1, true))
    .then(attempt("acquire", "a", 1, true))
    .then(attempt("cool", "a", 1, true))
    .then(attempt("release", "a", 1, true))
    .expect(slot.gen == 2 and slot.phase == "leased" and inv)

  run stoppedRestoreTest = init
    .then(attempt("stoppedRestore", "a", 0, false))
    .expect(slot == initial and inv)
    .then(attempt("stoppedRestore", "a", 0, true))
    .then(attempt("acquire", "b", 1, true))
    .expect(slot.owner == "a" and slot.phase == "leased" and inv)
    .then(attempt("crash", "a", 1, true))
    .then(attempt("stoppedRestore", "b", 1, true))
    .expect(slot.phase == "recovering" and inv)
    // A surviving restore intent prevents affirmative evidence even when stopped.
    .then(attempt("resolve", "a", 1, false))
    .expect(slot.phase == "recovering" and recovery == Set(("a", 1)) and inv)
    .then(attempt("resolve", "a", 1, true))
    .then(attempt("stoppedRestore", "b", 1, true))
    .expect(slot.gen == 2 and slot.owner == "b" and inv)

  run recoveryTest = init
    .then(attempt("acquire", "a", 0, true))
    .then(attempt("release", "a", 1, true))
    .then(attempt("cool", "a", 1, true))
    .then(attempt("crash", "a", 1, true))
    .then(attempt("resolve", "a", 1, false))
    .expect(recovery == Set(("a", 1)) and inv)
    .then(attempt("resolve", "a", 1, true))
    .expect(slot.phase == "idle" and inv)
}
