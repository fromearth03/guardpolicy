# SgrA* (GuardPolicy) UML

All diagrams are Mermaid and describe the Java core in `core/src/security`. Names,
fields and methods come from the code. Items that are private or purely internal are
left out unless they matter to the design. `Engine.Policy`, `Engine.Event` and the
other `Engine.*` types are nested types of `security.Engine`; the diagrams drop the
`Engine.` prefix where the context is clear.

## 1. Model package (DTOs and ADTs)

Immutable DTOs are Java records (`Dependency`, `Advisory`, `Finding`, `ScanEvent`,
`Decision`, `WebhookAlert`, `WorkflowRun`, `SourceReview`). The ADTs define an abstraction function,
a representation invariant and `checkRep()`. `DependencyInventory`, `DependencyGraph`,
and `LlmPatch` are immutable. `AdvisoryRegistry`, `ProjectSecurityState`, and
`ReleaseHistory` are mutable and thread safe.

```mermaid
classDiagram
  direction LR

  class Dependency {
    <<record>>
    +String ecosystem
    +String name
    +String version
    +packageKey() PackageKey
  }
  class PackageKey {
    <<record>>
    +String ecosystem
    +String name
  }
  class Advisory {
    <<record>>
    +String id
    +String cve
    +List~String~ aliases
    +Double cvss
    +Double epss
    +Boolean kev
    +Boolean publicExploit
    +List~String~ fixedVersions
  }
  class Finding {
    <<record>>
    +Dependency dependency
    +Advisory advisory
  }
  class WebhookAlert {
    <<record>>
    +String ecosystem
    +String packageName
    +List~String~ advisoryIds
    +matches(Finding) boolean
  }
  class ScanEvent {
    <<record>>
    +Source source
    +Path project
    +List~Finding~ findings
    +Instant timestamp
    +DependencyInventory inventory
    +DependencyGraph graph
    +boolean complete
    +List~String~ diagnostics
    +String activeRelease
    +WebhookAlert alert
    +SourceReview sourceReview
  }
  class Source {
    <<enumeration>>
    SCHEDULE
    WEBHOOK
    SOURCE_REVIEW
  }
  class Decision {
    <<record>>
    +String project
    +Source source
    +String timestamp
    +String status
    +List~String~ matchedRules
    +List~String~ actions
    +List~String~ suppressed
    +List~FindingPath~ paths
    +String activeRelease
    +SourceReview sourceReview
  }
  class WorkflowRun {
    <<record>>
    +String repository
    +long id
    +String commit
  }
  class SourceReview {
    <<record>>
    +WorkflowRun run
    +JsonObject report
    +score() double
    +corroborated() int
  }
  class FindingPath {
    <<record>>
    +Dependency dependency
    +String advisoryId
    +List~Dependency~ path
  }
  SourceReview --> WorkflowRun
  ScanEvent --> SourceReview
  Decision --> SourceReview
  class DependencyInventory {
    <<ADT, immutable>>
    -Map versions
    -Set~String~ manifests
    +contains(Dependency) boolean
    +versions() Map
    +manifests() Set
    -checkRep() boolean
  }
  class DependencyGraph {
    <<ADT, immutable>>
    +int MAX_DEPTH = 128
    -Map~String, Dependency~ nodes
    -Map edges
    -List~String~ roots
    +pathTo(Dependency, int) List~Dependency~
    -search(String, Dependency, int, Map, List) boolean
    -checkRep() boolean
  }
  class AdvisoryRegistry {
    <<ADT, thread safe>>
    -Map~String, Advisory~ advisories
    -ReentrantReadWriteLock lock
    +registerAll(Collection~Advisory~) void
    +snapshot() Map~String, Advisory~
    -checkRep() boolean
  }
  class ProjectSecurityState {
    <<ADT, thread safe>>
    -Path project
    -ScanEvent latest
    +record(ScanEvent) boolean
    +latest() Optional~ScanEvent~
    +health() Health
    -checkRep() boolean
  }
  class Health {
    <<enumeration>>
    UNKNOWN
    INCOMPLETE
    FINDINGS
    CLEAN
  }
  class ReleaseHistory {
    <<ADT, thread safe>>
    -List~String~ releases
    -String active
    -String rollbackTarget
    +stage(String) void
    +activate(String) void
    +commit() void
    +rollback() void
    +active() String
    +releases() List~String~
    -checkRep() boolean
  }
  class LlmPatch {
    <<ADT, immutable record>>
    +String packageName
    +String fromVersion
    +String toVersion
    +String model
    +Map files
    +boolean verified
    +String testOutput
    +withVerification(boolean) LlmPatch
    -checkRep() boolean
  }

  Dependency ..> PackageKey : packageKey()
  Finding --> Dependency
  Finding --> Advisory
  WebhookAlert ..> Finding : matches
  ScanEvent --> Source
  ScanEvent o-- Finding
  ScanEvent --> DependencyInventory
  ScanEvent --> DependencyGraph
  ScanEvent --> WebhookAlert : alert, null for a schedule
  DependencyInventory ..> PackageKey : groups versions by
  DependencyGraph --> Dependency : node payload
  AdvisoryRegistry o-- Advisory : keyed by id
  ProjectSecurityState --> ScanEvent : latest
  ProjectSecurityState --> Health
  Decision --> Source
  Decision o-- FindingPath
  FindingPath --> Dependency
```

Notes on the diagram.

- `Source` is `ScanEvent.Source` and `Health` is `ProjectSecurityState.Health`.
  `FindingPath` is `Decision.FindingPath` and `PackageKey` is `Dependency.PackageKey`.
- `ReleaseHistory` has no association to the other model types. Its entries are release
  names (strings) supplied by the release tool.
- A `ScanEvent` with source `WEBHOOK` must carry an alert, and a `SCHEDULE` event must
  not. The constructor enforces this.

## 2. Agent structure

`AgentMain` builds the object graph. `AgentSupervisor` owns one `ProjectAgentWorker`
per project, and each worker owns a bounded `BlockingQueue` that is read by exactly one
thread. `CommandContext` is created by the worker for each unit of work and is confined
to that thread.

```mermaid
classDiagram
  direction TB

  class AgentMain {
    +main(String[]) void
    -run(String[]) int
  }
  class AgentSupervisor {
    -Map~Path, ProjectAgentWorker~ workers
    -AdvisoryRegistry registry
    -DecisionLog log
    -ExecutorService executor
    -ScheduledExecutorService timer
    -boolean closed
    -boolean scheduled
    +startSchedule(Duration) void
    +scanNow(Path) CompletableFuture~Decision~
    +webhook(Path, WebhookAlert) CompletableFuture~Decision~
    ~sourceReview(Path, WorkflowRun) CompletableFuture~Decision~
    +submit(ScanEvent) CompletableFuture~Decision~
    +health(Path) Health
    +advisories() Map
    +completed() int
    +close() void
  }
  class ProjectAgentWorker {
    -int MAX_QUEUED = 256
    -BlockingQueue~Work~ queue
    -ProjectSecurityState state
    -boolean open
    ~enqueue(ScanRequest, ScanEvent) CompletableFuture~Decision~
    ~stop() void
    ~health() Health
    ~run() void
    -checkRep() boolean
    -process(Work) void
  }
  class Work {
    <<record, private>>
    ScanRequest request
    ScanEvent observation
    CompletableFuture~Decision~ result
  }
  class ScanRequest {
    <<record>>
    +Path project
    +Source source
    +WebhookAlert alert
    +WorkflowRun run
  }
  class WebhookServer {
    -HttpServer server
    -ExecutorService threads
    -Dispatcher dispatcher
    +port() int
    ~accept(byte[], String, String, String) int
    +close() void
  }
  class Dispatcher {
    <<nested in WebhookServer>>
    -byte[] secret
    -Map~String, Path~ repositories
    -LinkedHashMap~String, Receipt~ deliveries
    -Set~String~ digests
    -Set~AlertEvent~ alertEvents
    -Set~RunKey~ pendingRuns
    -LinkedHashSet~RunKey~ completedRuns
    ~accept(byte[], String, String, String) int
    -dispatch(String, Receipt, Path, WebhookAlert) int
  }
  class AdvisorySource {
    <<interface>>
    +scan(ScanRequest) ScanEvent
  }
  class RemediationTool {
    <<interface>>
    +stage(ScanEvent, Set~Dependency~) ReleaseTransaction
    +resumeReview(ScanEvent) Optional~ReleaseTransaction~
  }
  class ReleaseTransaction {
    <<interface>>
    +candidateName() String
    +inventoryPath() Path
    +majorUpgrade() boolean
    +llmAvailable() boolean
    +llmRepair(String) Optional~LlmPatch~
    +llmAttempts() List~LlmAttempt~
    +llmReview() SourceFix
    +test() boolean
    +preflight() boolean
    +activate() void
    +health() boolean
    +commit() void
    +rollback() void
    +close() void
  }
  class PythonTools {
    -Path root
    -Set~Path~ sandboxes
    +scan(ScanRequest) ScanEvent
    +stage(ScanEvent, Set~Dependency~) ReleaseTransaction
    ~openRelease(Path, String, String) ReleaseTransaction
    -invoke(String, int, List) JsonObject
  }
  class PythonRelease {
    <<private, nested in PythonTools>>
    -Process process
    -BufferedReader reader
    -BufferedWriter writer
  }
  class CommandContext {
    <<one per observation>>
    -Set~Action~ actions
    ~execute(boolean) Decision
    ~record(Action) void
    ~stage() void
    ~repairUpgrade() void
    ~promote() void
    ~rollback() void
    ~promotedScan() Optional~ScanEvent~
    ~requireMatchingScan(ScanRequest, ScanEvent)$ void
    -checkRep() boolean
    -evaluate(Finding, boolean, boolean, boolean, boolean, boolean) Result
  }
  class DecisionLog {
    -Path path
    -List~Decision~ decisions
    ~append(Decision) void
    ~size() int
    ~imported(WorkflowRun) Decision
    -checkRep() boolean
  }
  class AdvisoryRegistry
  class ProjectSecurityState
  class Decision
  class ParseResult {
    <<record, Engine.ParseResult>>
    +Policy policy
    +List~String~ errors
  }

  AgentMain ..> AgentSupervisor : creates
  AgentMain ..> WebhookServer : creates, watch mode only
  AgentMain ..> PythonTools : creates
  AgentMain ..> ParseResult : Engine.parseRecovering
  WebhookServer "1" *-- "1" Dispatcher
  Dispatcher --> AgentSupervisor : queue alert or workflow run
  AgentSupervisor "1" *-- "1..*" ProjectAgentWorker : one per project
  AgentSupervisor "1" *-- "1" AdvisoryRegistry
  AgentSupervisor "1" *-- "1" DecisionLog
  ProjectAgentWorker "1" *-- "1" ProjectSecurityState
  ProjectAgentWorker "1" *-- "0..256" Work : queue
  Work --> ScanRequest
  ProjectAgentWorker --> AdvisorySource
  ProjectAgentWorker --> RemediationTool : may be null
  ProjectAgentWorker --> AdvisoryRegistry : registerAll
  ProjectAgentWorker --> DecisionLog : append
  ProjectAgentWorker --> ParseResult
  ProjectAgentWorker ..> CommandContext : new per Work
  CommandContext --> AdvisorySource : rescans candidate
  CommandContext --> RemediationTool
  CommandContext --> ReleaseTransaction : open during stage
  CommandContext --> LlmPatch : review evidence
  ReleaseTransaction ..> LlmPatch : stages proposal
  CommandContext --> ParseResult : policy.evaluate
  CommandContext ..> Decision : builds
  AdvisorySource <|.. PythonTools
  RemediationTool <|.. PythonTools
  RemediationTool *-- ReleaseTransaction : nested interface
  ReleaseTransaction <|.. PythonRelease
  PythonTools ..> PythonRelease : openRelease
```

Notes on the diagram.

- Only `AgentSupervisor`, `WebhookServer`, `PythonTools`, `AdvisorySource`,
  `RemediationTool` and `ScanRequest` are public. `ProjectAgentWorker`,
  `CommandContext`, `DecisionLog` and `AgentCommand` are package private.
- `updater` (the `RemediationTool`) is `null` unless `--sandbox` is passed, which turns
  the agent into a scan-only reporter.
- `ProjectAgentWorker.health()` reads the latest health from its private `ProjectSecurityState`
  for callers of `AgentSupervisor.health(Path)`.

## 3. AgentCommand hierarchy

`AgentCommand` is a sealed interface (command pattern). Each DSL action in `Engine.Action`
maps to exactly one record through the factory `AgentCommand.from(Action)`. The simple
commands only record that an action ran. Staging, repair, promotion, source
publishing, and rollback delegate to `CommandContext`.

```mermaid
classDiagram
  direction LR

  class Action {
    <<enumeration, Engine.Action>>
    block_deployment
    alert
    urgent_review
    isolate
    stage_patch
    llm_repair
    manual_review
    deploy_patch
    open_fix_pr
    rollback
  }
  class AgentCommand {
    <<sealed interface>>
    +execute(CommandContext) void
    +from(Action)$ AgentCommand
  }
  class BlockDeployment {
    <<record>>
  }
  class Alert {
    <<record>>
  }
  class UrgentReview {
    <<record>>
  }
  class Isolate {
    <<record>>
  }
  class ManualReview {
    <<record>>
  }
  class ApplyUpdate {
    <<record>>
  }
  class RepairUpgrade {
    <<record>>
  }
  class Promote {
    <<record>>
  }
  class OpenFixPr {
    <<record>>
  }
  class Rollback {
    <<record>>
  }
  class CommandContext {
    ~Set~String~ actions
    ~stage() void
    ~repairUpgrade() void
    ~promote() void
    ~openFixPr() void
    ~rollback() void
  }

  AgentCommand <|.. BlockDeployment
  AgentCommand <|.. Alert
  AgentCommand <|.. UrgentReview
  AgentCommand <|.. Isolate
  AgentCommand <|.. ManualReview
  AgentCommand <|.. ApplyUpdate
  AgentCommand <|.. RepairUpgrade
  AgentCommand <|.. Promote
  AgentCommand <|.. OpenFixPr
  AgentCommand <|.. Rollback
  Action ..> AgentCommand : from(action)
  BlockDeployment ..> CommandContext : actions.add("block_deployment")
  Alert ..> CommandContext : actions.add("alert")
  UrgentReview ..> CommandContext : actions.add("urgent_review")
  Isolate ..> CommandContext : actions.add("isolate")
  ManualReview ..> CommandContext : actions.add("manual_review")
  ApplyUpdate ..> CommandContext : stage()
  RepairUpgrade ..> CommandContext : repairUpgrade()
  Promote ..> CommandContext : promote()
  OpenFixPr ..> CommandContext : openFixPr()
  Rollback ..> CommandContext : rollback()
```

Action to command mapping (`AgentCommand.from`):

| DSL action | Command | Effect |
|---|---|---|
| `block_deployment` | `BlockDeployment` | records `block_deployment` |
| `alert` | `Alert` | records `alert` |
| `urgent_review` | `UrgentReview` | records `urgent_review` |
| `isolate` | `Isolate` | records `isolate` |
| `manual_review` | `ManualReview` | records `manual_review` |
| `stage_patch` | `ApplyUpdate` | `CommandContext.stage()`: stage, test, preflight, rescan, verify |
| `llm_repair` | `RepairUpgrade` | requests a source proposal through Python and reruns isolated tests |
| `deploy_patch` | `Promote` | `CommandContext.promote()`: activate, health check, commit or rollback |
| `open_fix_pr` | `OpenFixPr` | sends committed update or verified LLM review evidence to the source hook |
| `rollback` | `Rollback` | `CommandContext.rollback()`: restore baseline |

## 4. Sequence: webhook alert to promote or rollback

A signed Dependabot alert becomes an immutable `ScanRequest` message on the worker's
queue. The worker thread then scans, records the observation, evaluates the policy for
each finding, executes the commands and logs one `Decision`. The `alt` block at the end
shows the two outcomes of the release transaction.

```mermaid
sequenceDiagram
  autonumber
  participant GH as GitHub
  participant WS as WebhookServer
  participant SUP as AgentSupervisor
  participant Q as Worker queue
  participant W as ProjectAgentWorker
  participant PY as PythonTools
  participant ST as State and Registry
  participant CC as CommandContext
  participant POL as Engine.Policy
  participant FIX as Source fix hook
  participant LOG as DecisionLog

  GH->>WS: POST /webhook/github (body, X-Hub-Signature-256)
  WS->>WS: accept(): size check, HMAC-SHA256, event, repository, delivery id
  WS->>SUP: webhook(project, WebhookAlert) from dispatch(), after dedup check
  SUP->>W: enqueue(ScanRequest WEBHOOK, null)
  W->>Q: offer(Work), fails if closed or 256 queued
  WS-->>GH: 202 Accepted
  W->>Q: run(): poll(200 ms)
  Q-->>W: Work
  W->>PY: scan(request)
  PY-->>W: ScanEvent (inventory, findings, graph, EPSS)
  W->>W: requireMatchingScan(request, event)
  W->>ST: state.record(event) then registry.registerAll(advisories)
  W->>CC: new CommandContext(event, policy, scanner, updater, exposed)
  W->>CC: execute(current)
  loop for each finding
    CC->>CC: graph.pathTo(dependency, MAX_DEPTH)
    CC->>POL: evaluate(Event) with deny-overrides
    POL-->>CC: Result (matched rules, actions, suppressed)
  end
  CC->>CC: AgentCommand.from(action).execute() for block, alert, review, isolate
  CC->>CC: ApplyUpdate.execute() if stage_patch planned
  CC->>PY: stage(event, approved packages)
  PY-->>CC: ReleaseTransaction (Python release session)
  CC->>PY: test(), then preflight()
  CC->>PY: scan(candidate inventory)
  PY-->>CC: candidate ScanEvent
  CC->>POL: evaluate(candidate evidence: tests, health, patch_verified)
  alt policy permits deploy_patch
    CC->>CC: Promote.execute() calls promote()
    CC->>PY: activate()
    CC->>PY: health()
    alt healthy
      CC->>PY: commit()
      Note over CC: status promoted, history.commit()
    else unhealthy
      CC->>POL: evaluate(deployed candidate)
      CC->>PY: rollback() via Rollback.execute()
      Note over CC: status rolled_back, baseline active
    end
  else policy blocks
    Note over CC: status blocked, other actions recorded
  end
  CC->>PY: close release transaction
  opt promoted and policy permits open_fix_pr
    CC->>FIX: OpenFixPr.execute() with verification evidence
    FIX->>GH: publish manifest commit, open PR, request squash merge
    FIX-->>CC: source fix outcome
    Note over CC: promotion remains committed if publishing fails
  end
  CC-->>W: Decision
  W->>ST: state.record(promotedScan) if promoted
  W->>LOG: append(Decision) with atomic file replace
  W-->>SUP: future completes with the Decision
```

Notes on the diagram.

- Steps before the 202 response and the worker steps run on different threads. The
  HTTP handler never waits for the scan. The response is sent after `dispatch` queues
  the work.
- If staging is not allowed (no `--sandbox`, incomplete scan, policy diagnostics, alert
  matches no live finding), `CommandContext.stage()` records a suppression and the
  decision is still logged.
- The `ReleaseTransaction` is opened in a try-with-resources block in
  `CommandContext.stage()`. Closing it restores the baseline if an activation was left
  open.

## 5. Sequence: workflow completion to source review

```mermaid
sequenceDiagram
  participant GH as GitHub Actions
  participant WS as WebhookServer
  participant W as ProjectAgentWorker
  participant PY as PythonTools
  participant POL as CommandContext and Engine
  participant LOG as DecisionLog
  participant UI as Dashboard

  GH->>GH: Score changed C/C++ functions and map analyzer findings
  GH->>WS: Signed workflow_run delivery
  WS->>WS: Verify HMAC, repository, workflow and conclusion
  WS->>W: Enqueue workflow run through AgentSupervisor
  WS-->>GH: HTTP 202
  W->>LOG: Look up completed repository and run ID
  alt New run
    W->>PY: Import source review
    PY->>GH: List run artifacts and request download
    GH-->>PY: Signed download URL
    PY->>PY: Read bounded ZIP and validate report against commit
    PY-->>W: ScanEvent with SourceReview
    W->>POL: Evaluate source_score and source_corroborated
    Note over POL: Rule 11 alerts at 0.5. Rule 12 requests urgent review with corroboration.
    POL-->>W: Decision with source evidence
    W->>LOG: Append SOURCE_REVIEW
  end
  UI->>LOG: Read latest successful source review
```

## 6. Sequence: isolated LLM repair

```mermaid
sequenceDiagram
  participant CC as CommandContext
  participant POL as Engine.Policy
  participant PY as Python release session
  participant RUN as Isolated test container
  participant GEM as Gemini
  participant FIX as Source fix hook
  participant GH as GitHub

  CC->>RUN: Test staged upgrade
  RUN-->>CC: Failed test output
  CC->>PY: Rescan staged dependency inventory
  PY-->>CC: Candidate scan
  CC->>POL: Evaluate candidate with llm_available and failed tests
  POL-->>CC: llm_repair when permitted
  CC->>PY: Request repair with failing output
  PY->>GEM: Upgrade, test output, release notes and app source
  GEM-->>PY: Proposal or failed attempt
  PY->>PY: Record each attempt and persist cool-down after all fail (up to 3 tries with the new test output)
  PY->>PY: Validate paths and sizes, mark review-only, apply replacements
  PY-->>CC: Proposal or empty result with attempt evidence
  opt Patch applied
    CC->>RUN: Rerun app tests in a new container
    RUN-->>CC: Retest result and output
  end
  CC->>POL: Evaluate repair and scan outcome
  alt Verified repair
    POL-->>CC: open_fix_pr and manual_review
    CC->>FIX: Publish verified source and dependency diff for human review
    FIX->>GH: Push verified head and open PR
    FIX->>FIX: Record candidate, PR number and pushed head
    CC->>PY: Close release transaction
  else Failed repair
    POL-->>CC: block_deployment and manual_review
    CC->>PY: Close release transaction
  end
  Note over CC,GH: Baseline remains active until approval and fresh checks pass
  CC->>PY: Resume the published candidate on a subsequent scan
  PY->>GH: Read the recorded PR
  GH-->>PY: State, merge result and head SHA
  alt Merged with the recorded head
    PY-->>CC: Matching approval receipt
    CC->>RUN: Retest the staged candidate
    CC->>CC: Rescan candidate and check preflight health
    CC->>POL: Evaluate verified and approved LLM candidate
    POL-->>CC: Rule 16 deploy_patch if checks pass
    CC->>CC: Activate and commit after proxy health or roll back
  else Open, different head, or closed without merge
    PY-->>CC: Review state and reason
    CC->>CC: Retain baseline and record manual review
  end
```
