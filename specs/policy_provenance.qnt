// Two candidates in preference order. Membership of the requested step is
// the only relevant bit of each policy list, including an empty override.
module policy_provenance {
  pure val mandatory = Set("sign", "archive", "release", "kmp-link", "xcode-asset")
  pure val steps = mandatory.union(Set("preflight", "build", "test", "xctest",
    "verify", "boot", "dev-run", "sweep"))
  pure val bindings = Map(
    "mac-native" -> "apple-hardware",
    "physical-ios" -> "physical-device", "linux-x86sim" -> "linux-emulated",
    "linux-kvm-vm" -> "linux-kvm", "android" -> "android-host",
    "external-interop" -> "external-provider")
  pure val provenances = bindings.keys().map(b => bindings.get(b))

  type Node = { backend: str, source: str, ready: bool, supports: bool }
  type Query = { kind: str, extra: bool, denied: bool }
  var query: Query
  var first: Node
  var second: Node
  var result: str

  pure def accepts(q: Query, n: Node): bool =
    n.ready and n.supports and bindings.get(n.backend) == n.source and
      (not(mandatory.contains(q.kind) or q.extra) or
        Set("apple-hardware", "physical-device").contains(n.source))

  action decide(q: Query, a: Node, b: Node): bool = all {
    query' = q, first' = a, second' = b,
    result' = if (q.denied) "denied" else if (accepts(q, a)) "first"
      else if (accepts(q, b)) "second" else "unavailable",
  }

  pure val sign = { kind: "sign", extra: false, denied: false }
  pure val linux = { backend: "linux-kvm-vm", source: "linux-kvm", ready: true, supports: true }
  pure val mac = { backend: "mac-native", source: "apple-hardware", ready: true, supports: true }
  pure val phone = { backend: "physical-ios", source: "physical-device", ready: true, supports: true }
  action init = decide(sign, linux, mac)
  action step = {
    nondet kind = steps.oneOf()
    nondet extra = Bool.oneOf()
    nondet denied = Bool.oneOf()
    // Claims are independent of the backend. Include mismatched pairs.
    nondet backendA = bindings.keys().oneOf()
    nondet backendB = bindings.keys().oneOf()
    nondet sourceA = provenances.oneOf()
    nondet sourceB = provenances.oneOf()
    nondet readyA = Bool.oneOf()
    nondet readyB = Bool.oneOf()
    nondet supportsA = Bool.oneOf()
    nondet supportsB = Bool.oneOf()
    decide({ kind: kind, extra: extra, denied: denied },
      { backend: backendA, source: sourceA, ready: readyA, supports: supportsA },
      { backend: backendB, source: sourceB, ready: readyB, supports: supportsB })
  }

  // Check the policy floor by backend, independently of the source check
  // in accepts. A Mac cannot claim physical-device provenance or vice versa.
  def eligible(n: Node): bool =
    n.ready and n.supports and n.source == bindings.get(n.backend) and
      (Set("mac-native", "physical-ios").contains(n.backend) or
        (not(query.extra) and not(mandatory.contains(query.kind))))

  val inv = all {
    (result == "denied") == query.denied,
    (result == "first") == (not(query.denied) and eligible(first)),
    (result == "second") == (not(query.denied) and not(eligible(first)) and eligible(second)),
    (result == "unavailable") == (not(query.denied) and not(eligible(first)) and not(eligible(second))),
    ((query.extra or mandatory.contains(query.kind)) and Set("first", "second").contains(result))
      implies Set("apple-hardware", "physical-device").contains(
        if (result == "first") first.source else second.source),
  }

  run emptyOverrideTest = init.expect(result == "second" and inv)
    .then(decide(sign, linux, { ...linux, source: "apple-hardware" }))
    .expect(result == "unavailable" and inv)
    .then(decide(sign, { ...mac, source: "physical-device" }, phone))
    .expect(result == "second" and inv)

  run preferenceTest = init
    .then(decide(sign, mac, phone)).expect(result == "first" and inv)
    .then(decide(sign, { ...mac, ready: false }, phone)).expect(result == "second" and inv)
    .then(decide(sign, { ...mac, supports: false }, phone)).expect(result == "second" and inv)
    .then(decide({ ...sign, denied: true }, mac, phone)).expect(result == "denied" and inv)

  run tightenedPolicyTest = init
    .then(decide({ ...sign, kind: "test" }, linux, mac)).expect(result == "first" and inv)
    .then(decide({ ...sign, kind: "test", extra: true }, linux, mac))
    .expect(result == "second" and inv)
}
