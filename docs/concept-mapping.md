# Concept mapping (SE-314 Software Construction)

This file maps each course concept to the code that implements it. Paths are relative
to the repository root. Line numbers refer to the commit
that last changed this file. They move when the files change, so use the class and
method names to search. The Java core is in `core/src/security`, the tests are in
`core/test/security`, and the grammar is in `core/grammar/GuardPolicy.g4`.

Run the checks with:

```bash
bash scripts/build-core.sh
bash scripts/test-core.sh            # JUnit with assertions enabled
python3 -m unittest discover -s tests
```

The C/C++ source-review module in `training/` is a separate machine-learning component
and is not part of the Java core. It is not covered here.

## 1. UML class diagrams

Where: `docs/uml.md`.

How: Mermaid diagrams written from the code.

- Section 1 is the model package, including the immutable `LlmPatch` ADT.
- Section 2 is the agent structure: `AgentSupervisor`, `ProjectAgentWorker`, the queue,
  `WebhookServer`, `PythonTools`, `CommandContext` and `DecisionLog`.
- Section 3 is the `AgentCommand` hierarchy and its mapping from `Engine.Action`.
- Section 4 is a sequence diagram from a webhook alert to promote or rollback.

Why it satisfies the concept: the three structures the rubric names (core entities,
agent structures, command hierarchy) each have their own diagram, and the behaviour that
crosses them is shown in one sequence. `docs/architecture.md` has a shorter overview
diagram of the same system.

## 2. Javadoc with pre and postconditions

Where: every public type and method in `core/src/security/**`, plus the package-private
members of the `agent` package (`CommandContext`, `ProjectAgentWorker`, `DecisionLog`,
`AgentCommand`).

How: each method comment has a main description, `@param`, `@return` and `@throws` tags,
and a declarative `Precondition:` or `Postcondition:` sentence. Examples:

- `DependencyGraph.pathTo` (`core/src/security/model/DependencyGraph.java:57`)
- `ProjectSecurityState.record` (`.../model/ProjectSecurityState.java:60`)
- `ReleaseHistory.activate` (`.../model/ReleaseHistory.java:60`)
- `Engine.Policy.evaluate` (`core/src/security/Engine.java:237`)
- `CommandContext.stage` (`.../agent/CommandContext.java:207`)

Check: run this from `core/`. It reports zero warnings for the files in this repository
(ANTLR output under `build/generated` is excluded).

```bash
javadoc -Xdoclint:all,-html -quiet -d /tmp/jd -cp 'build/classes:lib/*' \
  -sourcepath src:build/generated -subpackages security.model:security.agent \
  src/security/*.java 2>&1 | grep warning | grep -v build/generated
```

Adding `-package` to the command also checks the package-private members and still
reports zero warnings. Private members are not covered by this check.

Why it satisfies the concept: doclint with all groups enabled fails on a missing tag or
a missing description, so the coverage is checked by a tool and not by reading.
Preconditions state what the caller must supply, postconditions state what holds after
the call, and `@throws` lists the exceptions that signal a violated precondition.

## 3. Immutable DTOs with defensive copying

Where: the records `Dependency`, `Advisory`, `Finding`, `WebhookAlert`, `ScanEvent`,
`Decision` and `Decision.FindingPath` in `core/src/security/model`, `ScanRequest` in
`core/src/security/agent/ScanRequest.java:16`, and `Engine.Event` (`Engine.java:55`),
`Engine.Result` (`Engine.java:168`) and `Engine.ParseResult` (`Engine.java:301`).

How:

- A record has only final components, so there are no setters.
- The compact constructor validates the input and replaces each collection by
  `List.copyOf` or `Map.copyOf`. Later changes to the caller's list cannot reach the
  record. Example: `Advisory` constructor at `Advisory.java:34`, `ScanEvent` constructor
  at `ScanEvent.java:56`.
- The accessor for each collection component is overridden to return a fresh immutable
  copy (`Advisory.aliases()` at `Advisory.java:46`, `ScanEvent.findings()` at
  `ScanEvent.java:103`, `Decision.paths()` at `Decision.java:146`). This protects against a
  future change that could store a mutable list.
- The constructors reject invalid state: blank names (`Dependency`), scores outside
  [0, 10] or [0, 1] and non-finite values (`Advisory`), a webhook event without an alert
  (`ScanEvent`), and findings that are absent from the inventory (`ScanEvent`).

Why it satisfies the concept: after construction no thread can change a DTO, and no
reference held by a caller can change it either. This is also what makes the DTOs safe to
send through the worker queue (section 11).

## 4. Equivalence-partition and boundary tests, written test-first

Where: `core/test/security/**`. Each test class starts with a comment titled
`Testing strategy` that lists the input partitions and the boundaries.

How, by partition and boundary:

| Area | Partitions and boundaries | Tests |
|---|---|---|
| Dependency graph search | empty graph, unreachable target, target at the root, direct and transitive, depth 0, exact depth, depth -1 and `MAX_DEPTH + 1`, cycles, revisit with a larger budget | `DependencyGraphTest.java:19, 26, 36, 61, 83` |
| Advisory scores | valid endpoints 10.0 and 0.0, invalid 10.01 and NaN | `ModelTest.java:43` |
| Inventory | empty, duplicate rows, distinct versions, distinct ecosystems | `ModelTest.java:25` |
| Scan state | current, stale, wrong project | `ModelTest.java:94` |
| Release history | new, staged, active, committed, rolled back, illegal transitions | `ModelTest.java:108` |
| Policy parsing | valid, syntax error, lexical error, unknown field, duplicate name, no rules, 48 versus 49 nested `NOT` operators, 10,000 operators | `EngineRecoveryTest.java:19, 34, 40, 48` |
| Policy evaluation | safe versus suppressed deployment, rollback with and without a candidate | `EngineRecoveryTest.java:59` |
| Deployment thresholds | the adjacent doubles below and above CVSS 7, CVSS 9 and EPSS 0.7, plus each exact threshold | `DeploymentPolicyBoundaryTest` |
| LLM repair | repair predicates, denied deployment, source path partitions, UTF-8 size and file count limits, retest outcomes and persistent review restriction | [LLM repair partitions](test-first/llm-repair.txt) |
| Release flow | healthy commit, failed health check, lost coverage, unchanged findings, partial fix, new advisory, no possible update, incomplete scan, webhook that matches or does not match | `ReleaseFlowTest.java:34, 46, 58, 71, 91, 110, 122, 134, 159` |
| Crash handling | a worker that fails ends the agent with exit code 70 and leaves a record | `WorkerCrashTest` |
| Decision log | file limit, continued files, old files deleted, source reviews kept | `DecisionLogTest` |
| Agent | concurrent producers, stale telemetry, scan failure, signed webhook, wrong repository, duplicate delivery | `AgentSupervisorTest.java:32, 77, 101, 114` |
| Concurrent webhook dispatch | 16 simultaneous deliveries per round over 10 rounds, repeated delivery IDs and payloads, altered metadata, distinct alert numbers | `AgentSupervisorTest.concurrentDependabotDeliveriesDispatchEachAlertExactlyOnce` |
| Python bridge | incomplete scan evidence, lock contention, abandoned activation | `PythonToolsTest.java:23, 30, 46` |

The [test-first transcripts](test-first/) record the original failures and passing
runs for the rubric fixes. The shipped threshold rules already passed. Temporary
copies with changed comparison operators show that the tests detect each boundary error.

## 5. Recursive algorithms and termination proofs

### 5.1 Dependency graph search

Where: `DependencyGraph.search` (`core/src/security/model/DependencyGraph.java:78`),
called from `pathTo` (`DependencyGraph.java:57`).

How: depth-first search with a depth budget. `search(node, target, remaining,
visitedBudget, path)` returns true when the path list holds the chain from a root to the
target. `visitedBudget` maps each node to the largest budget with which it was entered.

```text
search(node, remaining):
  if visitedBudget[node] >= remaining:        return false      (base case 1)
  visitedBudget[node] = remaining
  push node's package onto path (if it has one)
  if the node's package equals target:        return true       (base case 2)
  if remaining > 0:                                              (base case 3: remaining = 0)
    for child in edges[node]:
      if search(child, remaining - 1): return true
  pop node's package from path
  return false
```

Base cases:

1. The node was already entered with a budget at least as large as `remaining`. The call
   returns false without recursing.
2. The node's package equals the target. The call returns true.
3. `remaining == 0`, or the node has no children. The loop body does not run.

Measure and termination proof:

- Let `B` be the starting budget (`0 <= B <= 128`, checked in `pathTo`) and `N` the
  number of distinct node IDs in the graph. The graph is finite, so `N` is finite.
- Budget decreases. A recursive call is made only when `remaining > 0`, and it passes
  `remaining - 1`. So every call has `0 <= remaining <= B`, and along any chain of
  nested calls the budget strictly decreases. A chain of nested calls therefore has at
  most `B + 1 <= 129` frames, so the recursion depth is bounded and cannot overflow the
  stack.
- Work is finite. A call that does not return at base case 1 sets `visitedBudget[node]`
  from a value `v < remaining` (or from the default -1) to `remaining`, which is a strict
  increase of at least 1. Each entry is bounded above by `B`, so the potential
  `sum over nodes of (visitedBudget[node] + 1)` is bounded by `N * (B + 1)`. The value
  is 0 at the start and each non-base call raises it by at least 1. So there are at most
  `N * (B + 1)` calls that pass base case 1.
- Each such call makes at most `outdegree(node)` further calls, and every other call
  returns immediately at base case 1. The total number of calls is therefore at most
  `1 + N * (B + 1) * maxOutdegree`, which is finite.
- The loop in `pathTo` runs once for each root, and the list of roots is finite.

So the search terminates for every input, including graphs with cycles (a node on a cycle
is re-entered with a smaller budget and stops at base case 1).

Why pruning is safe: if the node was entered earlier with a budget `>= remaining`, any
target reachable within `remaining` edges from it was already reachable within the earlier
budget. Either that earlier call already found it, or it is still on the stack, or it
failed. Keeping the largest budget (not just a visited flag) also allows a node first
reached by a long path to be entered again by a shorter path. Test
`DependencyGraphTest.java:36` shows this: with budget 1 there is no path, with budget 2 the
path through the shared node is found.

Path invariant: the path list is extended on entry and shortened on a failed return, so on
a false return it is the same as it was on entry. On a true return it holds the packages
along the successful chain. `pathTo` asserts that the last element equals the target.
Nodes without package data (roots and metadata nodes) are not added to the path.

### 5.2 AST evaluation

Where: `Expr.test` and its implementations `Compare`, `And`, `Or`, `Not`
(`core/src/security/Engine.java:99` to `134`), called by `Policy.evaluate`
(`Engine.java:237`).

How: the condition of each rule is an expression tree. `And`, `Or` and `Not` call `test`
on their children. `Compare` calls nothing.

Base case: `Compare.test` reads one field of the event and compares it to a constant.
It makes no recursive call.

Measure: `size(e)`, the number of nodes in the tree rooted at `e`. It is a natural
number.

- `size(Compare) = 1`.
- `size(Not(c)) = 1 + size(c)`, and `size(And(l, r)) = size(Or(l, r)) = 1 + size(l) + size(r)`.
- Every recursive call is on a direct child, so `size(child) < size(parent)`.

A natural-number measure that strictly decreases at every recursive call cannot decrease
forever, so every call chain ends at a `Compare`. So `test` terminates. The tree is finite
because it was built from a finite token list.

Stack depth: the depth of the call chain equals the height of the tree. The parser accepts
at most `MAX_RULE_TOKENS = 512` tokens per rule (`Engine.java:320`) and each inner node
needs its own operator token, so the height is at most 512. Nesting by `NOT` and
parentheses is limited to `MAX_PARSER_NESTING = 48` (`Engine.java:321`,
`validateComplexity` at `Engine.java:393`). That limit is what fixed the stack overflow in
the bug log. Short-circuit `&&` and `||` in `And.test` and `Or.test` only skip calls, so
they cannot lengthen a chain.

The same argument applies to the visitor `Builder` (`Engine.java:419`). Each `visit` call
descends into a child of the ANTLR parse tree. `visitOrExpr` and `visitAndExpr` iterate
over their children in a loop, and `visitUnaryExpr` recurses only for `NOT` and for a
parenthesized expression. The parse tree is finite and each call moves to a smaller
subtree, so building the AST terminates.

Tests: `EngineRecoveryTest.java:19` (nested `NOT` and `OR` in one rule) and
`EngineRecoveryTest.java:48` (depth 48, 49 and 10,000).

## 6. Bug-fix log

Where: `docs/bug-log.md`.

How: four entries. Each has the symptom, a reproduction that can be run, the
localization method, the root cause with the fix, and the regression test:

1. A rule with 10,000 `NOT` operators crashed the CLI with `StackOverflowError`.
   Regression: `EngineRecoveryTest.nestingBoundaryAndStackOverflowRegression` (line 48).
2. A JSON null EPSS score aborted the advisory scan in the Python feed code.
   Regression: `tests/test_feeds.py`, the test named in the log.
3. Stray text after a rule terminator discarded a valid rule in recovery mode.
   Regression: `EngineRecoveryTest.validRulesEitherSideOfStrayTokensAreRetained` (line 34).
4. Signed deliveries with changed metadata queued duplicate scans for the same alert.
   Regression: `AgentSupervisorTest.concurrentDependabotDeliveriesDispatchEachAlertExactlyOnce`.

Why it satisfies the concept: each fix is reproduced, explained by a root cause and
guarded by a test that fails without the fix.

## 7. ADTs with abstraction function, representation invariant and checkRep()

The AF and RI are in the class comment, and `checkRep()` is a private method.

| ADT | AF (short) | RI (short) | `checkRep` location |
|---|---|---|---|
| `DependencyInventory` | package key to the set of resolved versions, plus the inputs examined | no blank ecosystem, name, version or manifest; no empty version set | `DependencyInventory.java:38` |
| `DependencyGraph` | paths from the roots along directed dependency edges | no blank node IDs; every root has an adjacency entry | `DependencyGraph.java:41` |
| `AdvisoryRegistry` | latest advisory evidence for each ID | each key equals the advisory's ID; no null entries | `AdvisoryRegistry.java:20` |
| `ProjectSecurityState` | latest scan, scan time and health of one project | project path is absolute and normalized; the scan belongs to the project | `ProjectSecurityState.java:47` |
| `ReleaseHistory` | releases in staging order with an active release and a rollback target | names unique and nonblank; active is in the list; the rollback target is before the active release | `ReleaseHistory.java:31` |
| `LlmPatch` | source replacements, model, upgrade and test evidence | nonblank identifiers, one to five allowed source paths, and up to 64 KiB of UTF-8 content | `LlmPatch.checkRep` |
| `CommandContext` | evidence and actions for one decision, plus the release transaction during staging | approved dependencies are affected, evidence is nonnull, and promotion has a complete clean scan | `CommandContext.java` |
| `ProjectAgentWorker` | current project health and a queue of pending decisions | absolute normalized project and at most 256 entries, each with one input for that project | `ProjectAgentWorker.java` |
| `DecisionLog` | all decisions published in the run, in order | normalized absolute file path with a parent and no null decision entries | `DecisionLog.java` |

`Engine.Policy` (`Engine.java:209`) also has its own AF, RI and
`checkRep()` (`Engine.java:212`): rule names are unique and nonblank, conditions are
nonnull and action lists are nonempty. `Engine.Event` has a validity check
(`Engine.java:72`) as its RI.

How `checkRep()` is used:

- It is called with `assert` at the end of each constructor and at the entry and exit of
  each instance operation exposed to callers. The tests run with `-ea`, so a broken invariant
  raises `AssertionError`.
- Mutating methods use `try { ... } finally { assert checkRep(); }` so the invariant is
  checked on every exit path, including exceptions (`ReleaseHistory.java:44` to `97`,
  `ProjectSecurityState.java:60`).
- Constructors of the immutable graph also throw `IllegalArgumentException` if
  `checkRep()` fails (`DependencyGraph.java:37`), so a bad graph cannot be built even
  without `-ea`.

Why it satisfies the concept: the AF says what the representation means, the RI says
which representations are legal, and `checkRep()` makes the RI executable. The test at
`ModelTest.java:129` corrupts each representation by reflection and checks that the
next public call fails an assertion. `AgentInvariantTest` does the same for the three
agent classes and checks that invalid worker inputs are rejected before entering the queue.

## 8. Rep-exposure audit tests

Where: `ModelTest`, `DependencyGraphTest`, `EngineRecoveryTest` and `CommandContextTest`.

How: each test passes a mutable collection in, changes it after construction, and checks
that the ADT is unchanged. It then tries to modify what comes out and expects
`UnsupportedOperationException`.

| Class | Test | What it shows |
|---|---|---|
| `Advisory`, `ScanEvent`, `Decision`, `FindingPath`, `WebhookAlert` | `ModelTest.java:43` | inputs are copied; every returned list rejects `clear()` |
| `DependencyGraph` | `DependencyGraphTest.java:44` | nodes, adjacency lists and roots are copied; the returned path is immutable |
| `DependencyInventory` | `ModelTest.java:25` | returned maps and sets are immutable snapshots |
| `ReleaseHistory` | `ModelTest.java:108` | `releases()` snapshot is immutable and does not follow later changes |
| `LlmPatch` | `LlmPatchTest` | constructor and accessor preserve an immutable snapshot of the source map |
| `AdvisoryRegistry` | `ModelTest.java:148` | `snapshot()` is immutable and does not follow later writes; the batch passed to `registerAll` is copied |
| `ProjectSecurityState` | `ModelTest.java:94` | only immutable `ScanEvent` values leave the class |
| `Engine.ParseResult`, `Engine.Result`, `Engine.Event` | `EngineRecoveryTest.java:19` (`errors().clear()` rejected) | diagnostics are an immutable copy |
| `CommandContext` | `CommandContextTest.actionStorageIsPrivateAndDecisionActionsAreImmutableSnapshots` | the ordered set is private and decisions publish immutable snapshots |

The AF and RI comments of each ADT also carry a "Safety from rep exposure" argument that
says why no mutable internal object escapes. `Engine.Policy` exposes only `size()` and
`evaluate()`, so no AST node leaves the class.

## 9. ANTLR grammar, AST by visitor, syntax error recovery

Where:

- Grammar: `core/grammar/GuardPolicy.g4`. Rules: `program`, `singleRule`, `ruleDecl`,
  `expression`, `orExpr`, `andExpr`, `unaryExpr`, `comparison`, `operator`, `literal`,
  `action`. Lexer rules: `ID`, `NUMBER`, `STRING`, `COMMENT`, `WS`, `INVALID`.
- Generation: `scripts/build-core.sh` runs ANTLR with `-visitor -no-listener` into
  `core/build/generated`.
- AST builder: `Engine.Builder` extends `GuardPolicyBaseVisitor<Expr>`
  (`Engine.java:419`). Methods: `visitExpression`, `visitOrExpr`, `visitAndExpr`,
  `visitUnaryExpr`, `visitComparison`.
- Recovery: `Engine.parseRecovering` (`Engine.java:330`).

How the grammar encodes precedence: `NOT` binds tighter than `AND`, which binds tighter
than `OR`, because `orExpr` contains `andExpr` and `andExpr` contains `unaryExpr`.
Parentheses restart at `expression`. The lexer has a catch-all `INVALID: .;` token so a
bad character becomes a token and a diagnostic, not a crash of the lexer.

How the visitor builds the AST: the visitor returns an `Expr` for each parse node.
`visitOrExpr` folds the `andExpr` children into left-nested `Or` records, `visitAndExpr`
does the same with `And`, and `visitUnaryExpr` returns `Not`, the inner expression, or a
`Compare`. `visitComparison` also does the semantic checks that the grammar cannot do:
the field must be in `SCHEMA`, the literal type must match the field type, text and
boolean fields allow only `==` and `!=`, and score literals must be in range.
`buildRule` (`Engine.java:378`) checks that each action name is in `Engine.Action`.

How recovery works. `parseRecovering` does not hand the whole file to one parser:

1. The lexer tokenizes the whole text. Lexical errors go to the shared error listener.
2. The loop in `parseRecovering` cuts the token list into fragments. A fragment ends at
   the first `;` or just before the next `RULE` token, whichever comes first.
3. A fragment that does not start with `RULE` gets the diagnostic `Expected RULE`.
4. Each fragment that starts with `RULE` is checked by `validateComplexity` (token and
   nesting limits) and then parsed with its own `GuardPolicyParser`, using the
   `singleRule` start rule.
5. If the fragment parses without a new syntax error, `buildRule` runs the visitor. A
   semantic error or a duplicate rule name throws `IllegalArgumentException`, which is
   caught and becomes a diagnostic with the line and column of the rule.
6. Valid rules are kept in source order. The result is `ParseResult(policy, errors)`.

So one broken rule costs only that rule. `Engine.parse` (`Engine.java:288`) is the strict
variant: it throws if there is any diagnostic. The agent uses the recovering variant
(`AgentMain.java:50`) and refuses sandbox changes while diagnostics exist
(`CommandContext.stage`, `CommandContext.java:207`).

Tests: `EngineRecoveryTest.java:19, 34, 40, 48`. Example policy: `core/deployment.guard`.

## 10. Shared memory versus message passing

The agent uses both models. Each piece of shared state is small and has its own lock.

Message passing:

| Channel | Sender | Receiver | Message |
|---|---|---|---|
| `ArrayBlockingQueue<Work>` of capacity 256 (`ProjectAgentWorker.java:27`) | webhook handler threads, timer thread, in-process callers | the single worker thread of that project | `Work` holding a `ScanRequest` or a `ScanEvent`, and a future |
| `CompletableFuture<Decision>` inside `Work` | the worker | the caller of `scanNow`, `webhook` or `submit` | the `Decision`. `enqueue` returns `result.copy()` so the caller cannot complete it |
| Python subprocess pipes (`PythonTools.PythonRelease`, `PythonTools.java:259`) | the worker | the Python release session | one JSON line for each command and each reply |
| Scan output file (`PythonTools.invoke`, `PythonTools.java:220`) | Python scanner | the worker | one JSON document |

All messages are immutable records, so sending one does not share mutable state. The queue
is the only way work reaches a project's worker, so work for one project is processed one
item at a time, in queue order, by one thread.

Shared memory (locks, atomics and concurrent collections):

| State | Owner class | Guard |
|---|---|---|
| advisory map | `AdvisoryRegistry` | `ReentrantReadWriteLock` |
| latest scan and health of a project | `ProjectSecurityState` | `synchronized` methods |
| decision list and the log file | `DecisionLog` | `synchronized` methods |
| delivery IDs, digests and alert events for deduplication | `WebhookServer.Dispatcher` | `synchronized dispatch` |
| `open` flag of a worker | `ProjectAgentWorker` | `synchronized` `enqueue`, `stop`, `hasWork` |
| `closed` and `scheduled` flags | `AgentSupervisor` | `synchronized` methods and block in `close` |
| one outstanding timer scan for each project | `AgentSupervisor.startSchedule` | `AtomicBoolean.compareAndSet` |
| release list and active release | `ReleaseHistory` | `synchronized` methods |

Why this split: the queue gives ordering and isolation for work that takes seconds to
minutes (a scan, a test run, a health check). Locks are used only for short, shared
lookups where a copy of the state is cheap (the advisory snapshot, the health value, the
decision count).

## 11. Thread safety and race-condition arguments

Threads in a running agent: one worker thread for each project (`AgentSupervisor.java:93`,
fixed pool), one scheduler thread, two HTTP handler threads in `WebhookServer`, and the
caller threads that use the public methods of `AgentSupervisor`.

Per shared class:

- Immutable classes (`Dependency`, `Advisory`, `Finding`, `ScanEvent`, `Decision`,
  `WebhookAlert`, `ScanRequest`, `DependencyInventory`, `DependencyGraph`,
  `Engine.Policy`, `Engine.Event`). All fields are final and refer to immutable values.
  Safe publication comes from final fields, so any thread can read them without a lock.
  `DependencyGraph.pathTo` allocates a new `visitedBudget` and path list on each call, so
  concurrent searches share no mutable state.
- `AdvisoryRegistry`. A `HashMap` is not safe for concurrent use, so every access holds
  the lock: `registerAll` holds the write lock for the whole batch and `snapshot` holds
  the read lock while it copies. A batch is therefore visible all at once or not at
  all, and a snapshot never shows a half-written batch. Test: `ModelTest.java:148`
  runs 8 writers with 70 iterations each plus one shared key and checks that exactly
  `8 * 70 + 1 = 561` keys remain.
- `ProjectSecurityState`. `record` is a read-modify-write on `latest` (compare timestamps,
  then assign). It is `synchronized`, so no other thread can change `latest` between the
  comparison and the assignment. The timestamp never moves backward. `latest()` and
  `health()` are `synchronized` too, so a reader sees one consistent scan. Test:
  `ModelTest.java:94` and `AgentSupervisorTest.java:77` (stale telemetry cannot replace
  health).
- `ReleaseHistory`. Every method is `synchronized`. In practice a history is created and
  used inside one `CommandContext`, so the lock protects only against future misuse.
- `DecisionLog`. `append` and `size` are `synchronized`, so appends from several workers
  are serialized and the count matches the list. The file is written to a temporary file
  and moved over the log with `ATOMIC_MOVE`, so a reader of the file sees the old array
  or the new array, never a partial one. If the write fails, the decision is not added
  to the list. Test: `AgentSupervisorTest.java:32` checks that no decision is lost with
  concurrent producers.
- `ProjectAgentWorker`. The queue is thread safe. The `open` flag is read and written
  only under the worker's monitor, which also guards invariant checks. Producers call
  `enqueue`, and the single consumer calls `run`. `CommandContext`, the `ReleaseHistory` it creates and the
  `ReleaseTransaction` are created by the consumer thread and never handed to another
  thread. So they need no lock (thread confinement).
- `AgentSupervisor`. The worker map is unmodifiable after construction. `closed` and
  `scheduled` are accessed only under the monitor.
- `WebhookServer`. The secret is cloned, the repository map is copied, and each request
  creates its own `Mac` instance. The request dispatcher guards all deduplication
  state under its monitor.
- `PythonTools`. The configuration is immutable. Each `invoke` creates its own process and
  temporary files. Each `PythonRelease` belongs to the worker that opened it.

Race conditions and why they cannot happen:

1. Lost work after shutdown. `enqueue` tests `open` and calls `queue.offer` in one
   `synchronized` method, and `stop` sets `open = false` under the same monitor. A work
   item is accepted only before `stop`. The consumer loop is `while (hasWork())`, where
   `hasWork` is `open || !queue.isEmpty()`. After `stop` no item can be added, so when
   the queue becomes empty the loop can exit without missing an item. Items left after an
   error are completed exceptionally in the `finally` block (`ProjectAgentWorker.java:182`
   to `191`), so no caller waits forever.
2. Duplicate webhook processing. `dispatch` checks the delivery ID, digest and
   repository-scoped alert event under one monitor. It records those keys after the
   queue accepts the item, so an alert rejected with HTTP 503 can be retried. The cache
   holds the last 4,096 accepted deliveries. The concurrent regression checks that
   only one delivery per event reaches the worker and none of the distinct events are
   lost. `AgentSupervisorTest.concurrentDependabotDeliveriesDispatchEachAlertExactlyOnce`.
3. Overlapping timer scans. The timer thread uses `compareAndSet(false, true)` on a
   per-project `AtomicBoolean`. Only the thread that flips it queues a scan. The flag is
   cleared in `whenComplete` or when the queue rejects the item. So at most one timer scan
   is outstanding for each project, and a slow scan cannot fill the queue with timer
   requests.
4. Interleaved release operations. Release operations for a project run only in that
   project's worker thread, one `Work` at a time, so a scan, a staging run and a promotion
   for the same project cannot overlap. Different projects run in parallel and share only
   the structures above. The Python release session also holds a lock on the release store
   (`PythonToolsTest.java:30` checks that a second concurrent session is rejected).
5. Stale scan overwriting a newer one. See `ProjectSecurityState.record` above.

Deadlock freedom: the locks that can be held together are taken in one order:
`WebhookServer.Dispatcher` monitor, then `AgentSupervisor` monitor, then `ProjectAgentWorker`
monitor, then the queue's internal lock. `Dispatcher.dispatch` calls
`AgentSupervisor.webhook`, which calls `ProjectAgentWorker.enqueue`. `close()` takes the
supervisor monitor and then calls `ProjectAgentWorker.stop`. No method acquires them in
the reverse order: a worker never calls back into the supervisor or the web server. The
locks of `AdvisoryRegistry`, `ProjectSecurityState` and `DecisionLog` are leaf locks.
The worker holds its monitor when reading health and releases it before processing
scans. `AgentSupervisor.close` waits for the executor outside its monitor, so
workers that call `enqueue` or finish a task are never blocked behind it.

## 12. DSL execution engine (code as data)

Where: `core/src/security/Engine.java`, `core/src/security/agent/CommandContext.java`,
`core/src/security/agent/AgentCommand.java`, and the policy `core/deployment.guard`.

How the policy is data: a policy file is text. `Engine.parseRecovering` turns it into
`Rule(name, condition, actions)` records. A condition is a tree of `Compare`, `And`, `Or`
and `Not` records, and the actions are `Engine.Action` enum values. Nothing in the policy
is compiled into the program. Changing the file changes the behaviour at the next start,
with no rebuild (`--policy FILE` in `AgentMain`).

How the data is executed:

1. `CommandContext.evaluate` converts dependency and source evidence into an
   `Engine.Event`. The event includes CVE, package, CVSS, EPSS, exploitation flags,
   release evidence such as `tests_passed`, and the `source_review`,
   `source_score`, `source_corroborated` and `source_checker_findings` fields.
   `cvss_known` and `epss_known` tell a missing score from a measured zero.
   `remaining_findings` counts the advisories that a candidate still has. Older telemetry
   without these fields receives defaults that keep its meaning. The repair
   flags `major_upgrade`, `llm_available`, `llm_patch`, `llm_patch_verified`
   and `llm_patch_approved` default to false.
2. `Policy.evaluate` (`Engine.java:237`) walks each rule's tree with `Expr.test` and
   collects the actions of matching rules in source order, without duplicates.
3. `Policy.evaluate` then applies conflict resolution (deny overrides): `stage_patch` is
   removed unless the dependency is affected, a patch exists and the scan is complete;
   `deploy_patch` is removed unless tests, health, verification and scan evidence are all
   true and no blocking action takes priority. An LLM patch also needs approval
   of the exact verified head. `open_fix_pr` requires a deployable ordinary patch
   or a verified LLM patch awaiting approval. `rollback` is removed if no candidate is deployed. Each
   removal adds a reason to `suppressed`.
4. `CommandContext.execute` (`CommandContext.java:128`) maps each remaining action to an
   `AgentCommand` through `AgentCommand.from` and calls `execute`. The sealed command
   interface lists every possible command, so adding an action without a command fails
   to compile (the `switch` in `from` must be exhaustive).
5. The release commands run the staging, verification, promotion and rollback described in
   `docs/architecture.md`. Verification evidence (tests, preflight, rescan) is fed back
   into the policy through a second `evaluate` call, so the policy decides whether the
   candidate may be promoted. Rule 07 also selects `open_fix_pr`. After the healthy
   candidate becomes active and the release transaction closes, `OpenFixPr` calls
   the fixed `source_fix` hook with verification evidence on standard input. The
   command records the PR number, URL and merge state in `Decision.SourceFix`. A
   GitHub failure leaves the live decision in `promoted` status.
6. The webhook dispatcher queues verified workflow run identities for the same
   per-project worker. `PythonTools` imports the bounded LineVul artifact when the
   worker reaches that request. Rule 11 alerts at a highest function probability
   of 0.5 or above. Rule 12 also requires at least one analyzer finding within
   a function that meets that threshold before requesting urgent review.
   Source decisions can execute only the alert and human review commands.
   `Decision.sourceReview` carries a `SourceReview` record that copies its JSON
   tree when callers supply or retrieve it. The decision log
   records successful imports and provides run-ID deduplication after restart.
7. Rules 13 through 16 govern automated source repair. Rule 13 requests
   `llm_repair` after a failed staged test. Rule 14 requests a review PR and manual
   review for a verified repair. Rule 15 blocks a failed repair and requests
   manual review. The Python release session reads the exact published PR
   number and verifies the pushed head against GitHub's merged state on a
   subsequent scan. Rule 16 deploys the same candidate after current tests,
   scan and health checks pass. Attempt outcomes accompany the decision and
   the review PR. Rule 07 handles verified ordinary deployment.
   [LLM repair flow](llm-repair.md)
8. Rules 17 through 20 ask for manual review when the evidence has a gap. Rule 17 covers
   a missing CVSS score, rule 18 a missing EPSS score, and rule 19 a static checker
   finding without a high model score. Rule 20 covers a verified candidate that still
   has advisories.

Why it satisfies the concept: the rules are values that the program builds, validates
(schema, types, ranges, size limits) and interprets. The safety invariants are enforced in
code after the interpretation, so an operator cannot write a rule that deploys an
unverified release. `core/deployment.guard` is the policy used by default.

## 13. Team Git flow

What exists:

- Branches: `main` for releases, `develop` for finished work, and short-lived `feature/`,
  `bugfix/` and `docs/` branches.
- Commit messages are short imperative sentences that describe one change
  (for example `Recover malformed policy rules and add Java test tooling`).
- A GitHub Actions workflow (`.github/workflows/security.yml`) runs
  `scripts/build-core.sh`, `scripts/test-core.sh` and the Python tests on pushes and on a
  schedule.
- The remote is `origin` on GitHub.

- Changes reach `develop` through pull requests. The `Dependency security` workflow
  runs on each one. A merge into `develop` also deploys the live demo.

Use `git shortlog -sn` and the pull request pages for the current authors and reviews.

## Known gaps against the rubric

The four rubric fixes and their test evidence are recorded in
[docs/test-first](test-first/). `CommandContext` now keeps its action set private.
`CommandContext`, `ProjectAgentWorker` and `DecisionLog` have AFs, RIs and private
invariant checks. The tests exercise each numeric threshold in `deployment.guard` and
verify exactly-once dispatch for concurrent duplicates within the recent alert cache.

1. Historical test-first order cannot be shown from commits `ff5569e` and `92963c8`,
   which included both code and tests.
2. Git flow: pull requests 1 to 11 were merged without a peer review, and all commits up to
   13 December 2026 have one author. Peer review started with pull request 12: Shahzaib Ahmad
   left four comments, which were fixed, and Danyal Khalid approved and merged it (section 13).
3. `Engine.Event` stores `Map<String, Object>`. The types are checked at construction
   (`Engine.java:64`) but not by the compiler.
4. `DecisionLog.append` rewrites the current JSON array atomically, so readers never see a
   partial file. A file holds at most 500 decisions. Then the log continues in a new file.
5. The Mermaid diagrams in `docs/uml.md` were written by hand and were not rendered by a
   Mermaid tool in this environment. Render them (for example with GitHub or
   `mmdc`) before submission.
