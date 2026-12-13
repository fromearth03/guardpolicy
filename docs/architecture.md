# GuardPolicy architecture

```mermaid
flowchart LR
  Clock[Scheduled timer] --> Q[Project queue]
  Hook[Signed Dependabot webhook] --> Q
  Q --> Worker[Java project worker]
  Worker --> Scan[Python inventory and OSV / EPSS lookup]
  Scan --> Worker
  Worker --> DSL[Java ANTLR policy and command dispatch]
  DSL --> Verify[Java candidate verification]
  Verify --> Tools[Python package updates and release operations]
  DSL --> Decisions[JSON decision log]
  Legacy[Python scan and release CLI] --> UI[Dashboard reports]
```

```mermaid
classDiagram
  AgentMain --> AgentSupervisor
  AgentMain --> WebhookServer
  WebhookServer --> AgentSupervisor : submits verified alert
  AgentSupervisor "1" *-- "1..*" ProjectAgentWorker
  AgentSupervisor "1" *-- "1" AdvisoryRegistry
  AgentSupervisor "1" *-- "1" DecisionLog
  ProjectAgentWorker "1" *-- "1" BlockingQueue
  ProjectAgentWorker "1" *-- "1" ProjectSecurityState
  ProjectAgentWorker --> AdvisorySource
  ProjectAgentWorker --> AdvisoryRegistry
  ProjectAgentWorker --> CommandContext
  ProjectSecurityState --> ScanEvent : latest
  ScanEvent *-- DependencyInventory
  ScanEvent *-- DependencyGraph
  ScanEvent *-- Finding
  Finding --> Dependency
  Finding --> Advisory
  AdvisoryRegistry --> Advisory : keyed by ID
  CommandContext --> Policy
  Policy *-- Rule
  Rule *-- Expr
  Expr <|.. Compare
  Expr <|.. And
  Expr <|.. Or
  Expr <|.. Not
  CommandContext --> AgentCommand
  AgentCommand <|.. BlockDeployment
  AgentCommand <|.. Alert
  AgentCommand <|.. UrgentReview
  AgentCommand <|.. Isolate
  AgentCommand <|.. ManualReview
  AgentCommand <|.. ApplyUpdate
  AgentCommand <|.. Promote
  AgentCommand <|.. Rollback
  CommandContext --> ReleaseHistory
  CommandContext --> RemediationTool
  AdvisorySource <|.. PythonTools
  RemediationTool <|.. PythonTools
  RemediationTool --> ReleaseTransaction
  CommandContext --> Decision
  DecisionLog --> Decision
```

## Scan and policy

The supervisor starts one worker per normalized project directory. The scheduler
queues an immediate scan and repeats at the configured interval, with at most one
outstanding timer request per project. The loopback webhook checks the signature
and repository mapping before queuing a request on the same worker. In-process
callers can also queue a completed scan event. A worker serializes scans and
release operations for its own project. Separate projects can progress concurrently.

The Python scanner reads manifests without running project code. It matches
resolved versions against OSV and optionally enriches findings with EPSS. Java
groups exact versions under a unique ecosystem and package key. The registry
locks advisory writes and snapshots, project state synchronizes updates, and the
decision log serializes atomic JSON replacements. A newly promoted release
adopts the verified candidate inventory in project state.

Dependency paths use explicit CycloneDX edges rooted at `metadata.component` and
scoped to each SBOM. A flat inventory can still produce findings and an empty path
for each finding. The graph search terminates at a target, an exhausted depth
budget or a previously visited node reached with at least as much budget. Each
recursive descent uses one edge from the remaining budget.

ANTLR collects syntax diagnostics at rule boundaries. The Java agent evaluates
valid rules and defers sandbox remediation whenever the policy has diagnostics.
The legacy JSON batch CLI keeps strict parsing. AST evaluation terminates at
comparisons. Boolean operators recurse only into smaller subtrees, and parser
limits bound nesting before ANTLR builds the tree. Policy evaluation suppresses
deployment actions that lack the required evidence or conflict with a block.

## Release transaction

`ApplyUpdate` passes Java's staging decisions to the Python sandbox updater.
Python selects available same-major fixes, installs them in a staged release and
checks the resolved versions. Java runs the candidate tests and preflight
health check through the release tool, then scans the candidate through the same
advisory source. It compares coverage and evaluates deployment policy with that
evidence. `Promote` switches the pointer tentatively and commits only after a
successful activation health check. `Rollback` restores the prior release after
a failed check. The Python session holds the existing store lock across that
sequence and also restores an outstanding activation if the controller closes
the session.

Check commands come from the operator's sandbox configuration. Alerts, manual
review and isolation requests are recorded in the decision log. The legacy
Python report and dashboard commands still read and write their existing report
formats. The Java agent writes a separate log for each run.

## Verification

The Java suite checks ADT invariants with assertions enabled, policy recovery,
bounded graph search, concurrency and the release decision flow. It uses fake
sources and tools for deterministic release scenarios and the real Python bridge
for lock contention, activation, rollback and abandoned transactions. The Python
suite covers the existing CLI components, dependency adapters and webhook behavior.
See [the bug log](bug-log.md) for reproduced failures.

## Live deployment kit

An operator can opt a sandbox into live deployment with `--deploy-hook FILE`.
`CommandContext` runs the configured argument arrays and records each outcome
and bounded output in the decision log. The Python session still holds the
release-store lock. For a live deployment it commits the pointer only after
Java verifies health through the proxy. For deployment, Compose, and the local
promotion and rollback proof, see the [deployment kit](../deploy/README.md).

The live updater can stage a verified major version after same-major options are
exhausted. If app tests fail, Java can authorize one LLM repair through the Python
session and rerun the isolated test hook. A passing retest and clean inventory
allow a source PR while the baseline stays active. The release store marks the
candidate as review-only before applying any generated file.
[LLM repair flow](llm-repair.md)
