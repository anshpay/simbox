// One contested generation. Each writer has a distinct operation ID and
// expects generation zero. Drivers fence writes until release, even if a
// participant dies. "death" models detection at a health check. A rename
// commits the whole cut, independently of seal restoration and delivery.
module coordinated_cut {
  pure val writers = Set(0, 1)
  pure val participants = Set(0, 1)
  pure val none = -1
  type Cut = {
    owner: int, paused: Set[int], scratch: Set[int],
    committed: int, members: Set[int], sealed: bool, acknowledged: int
  }
  pure val initial = {
    owner: none, paused: Set(), scratch: Set(),
    committed: none, members: Set(), sealed: false, acknowledged: none
  }
  var cut: Cut
  var before: Cut
  var event: str
  var actor: int

  action init = all {
    cut' = initial, before' = initial, event' = "init", actor' = none,
  }

  pure def release(s: Cut): Cut = { ...s, owner: none, paused: Set() }

  pure def transition(s: Cut, op: str, w: int, p: int): Cut = {
    // Acquiring the writer fence permits reaping abandoned scratch before
    // any new pause. A stale expected generation cannot replace a cut.
    if (op == "begin" and s.owner == none and s.committed == none)
      { ...s, owner: w, scratch: Set() }
    else if (op == "recover" and s.owner == none and s.committed != none)
      // Fenced verification of every member is atomic at this abstraction.
      { ...s, sealed: s.members == participants }
    else if (op == "inspect" and s.sealed and s.committed == w)
      { ...s, acknowledged: w }
    else if (w != s.owner) s
    else if (op == "crash" or op == "timeout") release(s)
    else if (s.committed != none) {
      if (op == "seal") { ...s, sealed: true }
      else if (op == "lose" and s.sealed) release(s)
      else if (op == "reply" and s.sealed) release({ ...s, acknowledged: w })
      else s
    }
    else if (op == "refuse" and not(s.paused.contains(p))) release(s)
    else if (op == "death" and s.paused.contains(p)) release(s)
    else if (op == "pause") { ...s, paused: s.paused.union(Set(p)) }
    else if (op == "copy" and s.paused == participants)
      { ...s, scratch: s.scratch.union(Set(p)) }
    else if (op == "rename" and s.paused == participants and s.scratch == participants)
      { ...s, committed: w, members: s.scratch, scratch: Set() }
    else s
  }

  action act(op: str, w: int, p: int): bool = all {
    before' = cut, event' = op, actor' = w,
    cut' = transition(cut, op, w, p),
  }

  action step = {
    nondet w = writers.oneOf()
    nondet p = participants.oneOf()
    nondet op = Set("begin", "refuse", "death", "crash", "timeout", "copy",
                    "rename", "seal", "lose", "reply", "inspect", "recover").oneOf()
    // Exercise useful schedules as well as out-of-order and rival requests.
    any {
      act(op, w, p),
      act("begin", w, p),
      if (cut.owner == none) act("recover", w, p)
      else if (cut.paused != participants) act("pause", cut.owner, p)
      else if (cut.committed != none) act("seal", cut.owner, p)
      else if (cut.scratch != participants) act("copy", cut.owner, p)
      else act("rename", cut.owner, p),
    }
  }

  val inv = all {
    (cut.owner == none) implies cut.paused == Set(),
    (cut.owner != none and cut.scratch != Set()) implies cut.paused == participants,
    (cut.committed == none) == (cut.members == Set()),
    (cut.committed != none) implies (cut.members == participants and cut.scratch == Set()),
    cut.sealed implies cut.committed != none,
    (cut.acknowledged != none) implies (cut.sealed and cut.acknowledged == cut.committed),
    (before.owner != none and actor != before.owner and event != "inspect") implies cut == before,
    (before.committed != none) implies
      (cut.committed == before.committed and cut.members == before.members),
    (cut.committed != before.committed) implies
      (event == "rename" and before.owner == actor and cut.committed == actor and
        before.paused == participants and before.scratch == participants),
    (event == "crash" or event == "timeout" or event == "lose") implies
      (cut.committed == before.committed and cut.acknowledged == before.acknowledged),
    (event == "crash" and actor == before.owner) implies
      (cut.owner == none and cut.scratch == before.scratch),
  }

  run refusalTest = init.then(act("begin", 0, 0)).then(act("pause", 0, 0))
    .then(act("copy", 0, 0)).expect(cut.scratch == Set() and inv)
    .then(act("refuse", 0, 1)).expect(cut == initial and inv)

  run participantDeathTest = init.then(act("begin", 0, 0))
    .then(act("pause", 0, 0)).then(act("pause", 0, 1)).then(act("copy", 0, 0))
    .then(act("death", 0, 1)).expect(cut.owner == none and cut.scratch == Set(0) and inv)
    .then(act("rename", 0, 0)).expect(cut.committed == none and inv)
    .then(act("begin", 1, 0)).expect(cut.owner == 1 and cut.scratch == Set() and inv)

  run competingWritersTest = init.then(act("begin", 0, 0)).then(act("pause", 0, 0))
    .then(act("begin", 1, 0)).expect(cut == before and inv)
    .then(act("pause", 0, 1)).then(act("copy", 0, 0)).then(act("copy", 0, 1))
    .then(act("rename", 1, 0)).expect(cut == before and inv)
    .then(act("crash", 0, 0)).expect(cut.scratch == participants and inv)
    .then(act("begin", 1, 0)).then(act("rename", 1, 0))
    .expect(cut.committed == none and cut.scratch == Set() and inv)

  run interruptedSealTest = init.then(act("begin", 0, 0))
    .then(act("pause", 0, 0)).then(act("pause", 0, 1))
    .then(act("copy", 0, 0)).then(act("copy", 0, 1)).then(act("rename", 0, 0))
    .then(act("crash", 0, 0)).expect(cut.committed == 0 and not(cut.sealed) and inv)
    .then(act("inspect", 0, 0)).expect(cut.acknowledged == none and inv)
    .then(act("recover", 1, 0)).then(act("inspect", 0, 0))
    .expect(cut.acknowledged == 0 and inv)

  run lostReplyTest = init.then(act("begin", 1, 0))
    .then(act("pause", 1, 0)).then(act("pause", 1, 1))
    .then(act("copy", 1, 1)).then(act("copy", 1, 0)).then(act("rename", 1, 0))
    .then(act("seal", 1, 0)).then(act("lose", 1, 0))
    .expect(cut.owner == none and cut.committed == 1 and cut.acknowledged == none and inv)
    .then(act("begin", 0, 0)).then(act("inspect", 0, 0))
    .expect(cut.owner == none and cut.acknowledged == none and inv)
    .then(act("inspect", 1, 0)).expect(cut.acknowledged == 1 and inv)
}
