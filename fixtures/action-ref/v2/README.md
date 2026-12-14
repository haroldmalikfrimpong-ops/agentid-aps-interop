# fixtures/action-ref/v2 — framed `action_ref` (v2) next to the frozen raw-concat form (v1)

`action_ref` binds a receipt or attestation to one action tuple
`{agent_id, action_type, scope, timestamp_ms}`. Two constructions over the **same four fields**:

| Version | Construction | Property |
|---|---|---|
| `action_ref_version: 1` | `sha256hex( utf8(agent_id) ‖ utf8(action_type) ‖ utf8(scope) ‖ int64_be(timestamp_ms) )` — AgentID's original raw-concatenation form | **Tuple-ambiguous.** No field framing: bytes can move across a field boundary without changing the preimage. `("read","conformance-fixture")` and `("rea","dconformance-fixture")` hash identically. |
| `action_ref_version: 2` | `sha256hex( JCS({agent_id, action_type, scope, timestamp_ms}) )` — RFC 8785 JSON Canonicalization Scheme, `timestamp_ms` as a JSON integer | **Framed / injective over the tuple, within the domain below.** Keys and string delimiters bind every field; the same collision pairs produce distinct digests. |

## v2 domain (normative, added 2026-12-14)

A v2 value is defined only for inputs inside this domain. A verifier MUST refuse an input
outside it *before* hashing and MUST NOT coerce it into the domain.

1. **`timestamp_ms` is a JSON integer token in `[0, 2^53 − 1]`** (`9007199254740991`).
   RFC 8785 serialises numbers as IEEE-754 doubles, so integers at or above 2^53 have no
   canonical form: a strict canonicalizer refuses them and a lenient one maps
   `9007199254740993` onto `9007199254740992`, giving two tuples one digest. v1 covers all of
   int64; v2 does not. The token must be an integer: `1790882271509.0`, `"1790882271509"` and
   `true` are refused, not coerced.
2. **Exactly the four members** `agent_id`, `action_type`, `scope`, `timestamp_ms`. The
   `action_ref_version` label travels *beside* the value, never inside the preimage object.
3. **`agent_id`, `action_type`, `scope` are strings, taken as given.** No Unicode normalisation,
   trimming or case folding: composed and decomposed forms are different tuples.
4. **Canonicalisation is RFC 8785, not `json.dumps`.** For inputs inside the domain the stdlib
   form `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` is
   byte-identical to RFC 8785; outside it, it is not — which is why the domain check comes first.
   `tools/action_ref_v2.py` enforces the domain and cross-checks against the `jcs` package when
   installed; the independent reader at
   [probityai/agent-evidence-vectors@7f8ffa3a `interop/agentid-action-ref-v2`](https://github.com/probityai/agent-evidence-vectors/tree/7f8ffa3a0c700137a90c8f67bbc4545d4391eb43/interop/agentid-action-ref-v2)
   recomputes all 30 checks with the pinned `rfc8785` package and tests 15 domain cases, and
   runs in this repository's CI next to our own check.

`negative-domain-bounds.json` carries one in-range control (`timestamp_ms = 2^53 − 1`) and ten
refused inputs with the reason each is refused.

## Not the same primitive as argentum-core `action_ref`

argentum-core publishes its own `action_ref` (`SHA-256(JCS({agent_id, action_type, scope, timestamp}))`
with `timestamp` an RFC 3339 **string**). It shares three field names and the JCS + SHA-256
shape with AgentID v2, and differs in the fourth field's name and type. The two never collide
for the same action, and **neither ports to the other**: feeding a string timestamp where this
construction expects an integer, or the reverse, yields a different digest for what may be the
same real-world action. Treat them as independent primitives that happen to converge on a similar
shape, not a shared lineage. Within AgentID material the `action_ref_version` label beside the
value is what tells a verifier which recomputation applies; a value with no label is not v2.
(Raised by giskard09 on vocab #177, 2026-10-17.)

v1 is **frozen**: it is the value pinned in tag `interop-freeze-2026-10-01` and in
[babyblueviper1/preaction-governance-conformance#9](https://github.com/babyblueviper1/preaction-governance-conformance/pull/9)
(`adapters/agentid.fixtures/positive.raw.json`, `binding.action_ref`). Nothing here changes it;
`positive-pinned-pr9-tuple.json` reproduces that exact value from the tuple. v1 should not be
treated as an exact authorization binding — that is the finding these vectors document
([#177, astrogilda](https://github.com/aeoess/agent-governance-vocabulary/issues/177#issuecomment-5944104681)).

v2 is the framed form proposed in reply. JCS was chosen over length-prefixing because it is the
construction the cross-builder "one envelope → one id" vector on crewAI#4877 converged on, so one
form serves both threads. Emitters that adopt it set `action_ref_version: 2` beside the value so a
verifier knows which recomputation applies.

## Vectors

| File | What it shows | `expected` |
|---|---|---|
| `positive-pinned-pr9-tuple.json` | the PR #9 tuple (`agent_d1b7ef01f9af191f`, `read`, `conformance-fixture`, `1790882271509` = ms of `2026-10-01T19:17:51.509Z`) under v1 and v2 | `v1 == 6fe8b805…5ecb` (the pinned fixture value) |
| `negative-collision-action-type-scope-boundary.json` | `read`+`conformance-fixture` vs `rea`+`dconformance-fixture` | v1 preimage identical, v1 collides, v2 does not |
| `negative-collision-agent-id-action-type-boundary.json` | `agent_d1b7ef01f9af191f`+`read` vs `agent_d1b7ef01f9af191fr`+`ead` | v1 preimage identical, v1 collides, v2 does not |
| `control-distinct-tuples.json` | two genuinely different scopes | neither construction collides |
| `negative-domain-bounds.json` | `timestamp_ms = 2^53 − 1` control + ten out-of-domain inputs (above 2^53 − 1, negative, int64 max, float / string / boolean tokens, extra or missing member, non-string field) | control recomputes; every out-of-domain input is refused before hashing |

Collision pair values (same `agent_id`, same `timestamp_ms`):

```
a = ("read",  "conformance-fixture")   v1 6fe8b805ca46d0f71f06b1b4b3301be537ffd53cedb8726df2545c3369445ecb
b = ("rea",  "dconformance-fixture")   v1 6fe8b805ca46d0f71f06b1b4b3301be537ffd53cedb8726df2545c3369445ecb   ← identical
a                                      v2 08dae3cc5023ccad5b8b978e0b6dda181cc92cc10f28359015fc47d5bcc48ac2
b                                      v2 71411f6671a959bf2e7450355cca6aec63014c5c0e3fad2fb1ce7d76c72b9287   ← distinct
```

## Verify

```
python3 tools/action_ref_v2.py          # recompute every vector, assert `expected`; exit 0 iff all hold
python3 tools/action_ref_v2.py --emit   # also print the recomputed values
```

Stdlib only. The tool first checks every tuple against the v2 domain above and refuses anything
outside it; inside the domain RFC 8785 canonical form equals
`json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`, and when the `jcs`
package is installed the tool additionally asserts byte-equality with `jcs.canonicalize`.
CI (`.github/workflows/vectors.yml`) runs this tool, the composed v1/v2 verifiers, and the pinned
Probity reader on every push and pull request.

Tags: `interop-freeze-2026-10-06` (v2 defined, four vectors) · `interop-freeze-2026-12-14` (domain
stated, `negative-domain-bounds.json`, CI).

Note: the `action_ref` fields inside `fixtures/aps/**` are APS receipt identifiers (`act_…`) in
aeoess's vocabulary, not this construction; they are intentionally not labelled here.
