# Inversion rule-book + conformance recipes

How to turn a Structured Intent Model (SIM) into spec-traceable abuse cases (Engine B), and how to check the
code for each (Phase 3). Every row cites the SIM clause it came from.

## The inversion table — every positive rule becomes a negative test

| SIM element | Inverted abuse case | Class (CWE / OWASP) |
|---|---|---|
| Forbidden `(role, resource, action)` | call it as that role → expect deny | Broken access control, priv-esc (CWE-285/862) |
| "Owner-only" / tenant-scoped resource | act as non-owner / cross-tenant id | BOLA / IDOR (CWE-639), tenant isolation |
| Legal transition set for a state field | force an **illegal** transition | Business logic / state bypass (CWE-840) |
| Terminal / "once" / single-use / "locked" | **replay + race** the action (TOCTOU) | CWE-367, double-spend, coupon reuse |
| Limit / quota / max / free-tier / count | exceed via race, replay, boundary (`>=` vs `>`), negative | Economic abuse, rate-limit bypass |
| Server-set / derived / immutable / read-only field | set it in the create/update request | Mass assignment / param tampering (CWE-915) |
| Price / qty / currency / amount rule | negative, rounding, overflow, unit swap, typed-instead-of-derived | Logic / economic |
| URL / host / file input crossing an outbound call | internal/metadata/loopback target | SSRF (CWE-918), confused deputy |
| Inbound untrusted → stored/rendered/exec sink | *(locate only — hand to DAST)* | Injection / XSS / deser |
| Gap-ledger entry (assumption / non-goal / out-of-scope) | prove the missing control is absent | depends on the gap |
| Endpoint returns an entity | does it over-return fields for the role? | Excessive data exposure (CWE-213) |
| "respect view permission" / "only viewable" / "null if hidden" | query it via a *filter/search/relation* that bypasses the scoping | Broken object-level authz, oracle |

## Recurring anti-patterns (check these first — they repeat across Spec Kit adopters)
Found across SDTM runs; these are where "code smell" meets a named requirement.

1. **Unrestricted queryset in a custom resolver/filter/search.** A framework restricts the *base* queryset,
   but a plugin's custom GraphQL resolver, filter, or search subquery re-queries without re-applying the
   permission scope → data exposure / enumeration oracle. (ENFORCED looks like `.restrict(user,'view')`,
   `RestrictedPrefetch`, `get_queryset().for_user()`; MISSING looks like `Model.objects.filter(...)` /
   `.all()` inside the custom path.) *Also check: does a `regex`/`iregex` lookup get exposed on such a field?
   → user-supplied-regex-over-whole-table = ReDoS + efficient extraction oracle.*
2. **Fail-open on a backend error.** A quota/ownership/permission check that `return nil` / logs-and-continues
   when the backend read fails → unchecked action. Spec usually says "fail safely / reject" (e.g. FR-023).
   ENFORCED = `if err != nil { return err }` before the guarded action.
3. **Package-global / shared request state.** A handler reads/writes a package-level `var` (e.g. an
   `isAdmin` bool) instead of a request-scoped local → data race across goroutines; a concurrent privileged
   request flips an in-flight user request's branch → authz/quota skip. (Go/gin especially. ENFORCED =
   `x := ...` inside the handler closure; MISSING = `var x` at package scope reassigned per request.)
4. **No rollback of a partially-created resource.** Create → tag/configure/policy as separate steps with no
   cleanup on a later failure → orphaned resource that evades by-tag/by-owner accounting (quota evasion) and
   leaks. Spec often names it as an edge case ("passes the check but fails later during tagging…").
5. **Off-by-one on a limit.** `>` where the spec says reject at `>=` (or vice-versa) → one extra over quota.
6. **Authz by header/string heuristic.** Deciding "admin" from a header substring (`contains "Bearer"`),
   path, or presence of a field rather than the authenticated principal → fragile, often bypassable.
7. **Lock scoped too narrowly.** A per-owner lock that sits *after* the branch deciding whether the guarded
   path runs → the race is before the lock. Check what the lock actually serialises.

## Conformance grep recipes (Phase 3)

**Python / Django / DRF / NetBox-style**
```bash
grep -rnE "restrict\(|get_queryset|has_perm|permission_classes|IsAdmin|\.filter\(|\.all\(\)" <app>/
grep -rnE "read_only=True|read_only_fields|editable=False" <app>/           # mass-assignment guards
grep -rnE "def clean|full_clean|def validate|raise (Validation|PermissionDenied)" <app>/  # where invariants live
```
DRF note: model `clean()` is enforced on API writes only if the serializer calls `full_clean()` (NetBox's
`ValidatedModelSerializer` does). If invariants live only in forms/views, the **API path diverges**.

**Go / gin**
```bash
grep -rnE "^var [a-zA-Z]+ (bool|string)" pkg/handlers/        # package-global request state (anti-pattern #3)
grep -rnE "if err != nil \{\s*$|return nil|_ = " pkg/.../<guard>.go   # fail-open (#2)
grep -rnE "gin.AuthUserKey|GetHeader\(\"Authorization\"\)|c.Param|IsAdmin|cfg.Username" pkg/handlers/  # authz basis
grep -rnE ">=|> *limit|len\(.*\) >" pkg/.../quota*.go          # limit boundary (#5)
```

**TypeScript / Node**
```bash
grep -rnE "getUser|req.user|role|isAdmin|can\(|ability|scope|where:" src/
grep -rnE "readonly|@Exclude|pick\(|omit\(|strip" src/          # mass-assignment / field exposure
```

For each rule write the verdict line: `FR-id | ENFORCED|UNENFORCED|UNCLEAR | file:line | note`. Feed UNENFORCED
and UNCLEAR rows into Phase 4/5.
