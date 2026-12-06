# GuardPolicy architecture

```mermaid
flowchart LR
  Lock[Lockfiles and build SBOM] --> Inv[Immutable inventory]
  Inv --> Match[OSV version matching]
  Match --> Risk[FIRST EPSS enrichment]
  Risk --> DSL[Java ANTLR policy engine]
  DSL --> Reports[Scan and decision reports]
  Tests[Candidate tests and health checks] --> Release[Release controller]
  DSL --> Release
  Release --> Pointer[Active release]
  Release --> Reports
  Review[C/C++ review model] --> Reports
  Reports --> UI[Dashboard]
```

```mermaid
classDiagram
  Inventory "1" o-- "*" Dependency
  Feeds --> Inventory : scan
  Policy "1" *-- "*" Rule
  Rule "1" *-- "1" Expr
  Expr <|.. Compare
  Expr <|.. And
  Expr <|.. Or
  Expr <|.. Not
  Policy --> Event : evaluate
  Policy --> Result : immutable decision
```

The scanner reads dependency files without executing project code. The optional
source-review path produces review leads for owned C/C++ code. The dashboard reads
JSON reports from local storage. Its HTTP API is restricted to loopback.

The DSL interpreter parses text into immutable expression nodes. Recursive evaluation
descends into structurally smaller AST nodes and terminates at a comparison.
The npm, CycloneDX and filesystem walkers impose depth limits. Java `Policy` checks
its invariant at the entry and exit of public operations. Collections are copied
before the policy or event exposes them. Python dependencies and inventories are
frozen dataclasses, with tuples holding their contents.

OSV details load on a bounded pool. The cache lock serializes reads and writes to
the shared cache and network requests run outside that lock. Duplicate requests are
safe because advisory records are read-only. Report writes use temporary files and
atomic replacement. A release-store lock prevents two promotions from changing the
same pointer concurrently. The release controller tests and rescans the candidate
before promotion, then rolls back if post-activation health fails.

The operator provides test and health commands independently of the project inventory
and advisory text. The demo exercises a partial patch, a health failure and a healthy
candidate. Application CI and production rollout hooks belong to the deployment
environment.

The original assignment contains ten rules and its separate validation harness.
The project tests score parsing, incomplete scans, inventory coverage, candidate
safety and each dependency adapter. GitHub Actions verifies the Java build, tests
and demo candidate on pushes and pull requests. Team peer reviews can be recorded
on later pull requests.
