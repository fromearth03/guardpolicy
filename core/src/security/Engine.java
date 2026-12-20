package security;

import java.io.IOException;
import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import org.antlr.v4.runtime.*;
import security.parser.*;

/**
 * Parses GuardPolicy programs and computes response plans.
 * Thread safety argument: parsing allocates local state and compiled policies are immutable.
 */
public final class Engine {
    private Engine() { }

    private enum Kind { BOOLEAN, NUMBER, TEXT }
    private static final Map<String, Kind> SCHEMA = Map.ofEntries(
        Map.entry("cve", Kind.TEXT), Map.entry("package", Kind.TEXT),
        Map.entry("cvss", Kind.NUMBER), Map.entry("epss", Kind.NUMBER),
        Map.entry("cvss_known", Kind.BOOLEAN), Map.entry("epss_known", Kind.BOOLEAN),
        Map.entry("affected", Kind.BOOLEAN), Map.entry("kev", Kind.BOOLEAN),
        Map.entry("exploit", Kind.BOOLEAN), Map.entry("exposed", Kind.BOOLEAN),
        Map.entry("patch_available", Kind.BOOLEAN), Map.entry("tests_passed", Kind.BOOLEAN),
        Map.entry("health_ok", Kind.BOOLEAN), Map.entry("patch_verified", Kind.BOOLEAN),
        Map.entry("scan_ok", Kind.BOOLEAN), Map.entry("candidate_deployed", Kind.BOOLEAN),
        Map.entry("source_review", Kind.BOOLEAN), Map.entry("source_score", Kind.NUMBER),
        Map.entry("source_corroborated", Kind.NUMBER), Map.entry("source_checker_findings", Kind.NUMBER),
        Map.entry("remaining_findings", Kind.NUMBER),
        Map.entry("major_upgrade", Kind.BOOLEAN), Map.entry("llm_available", Kind.BOOLEAN),
        Map.entry("llm_patch", Kind.BOOLEAN), Map.entry("llm_patch_verified", Kind.BOOLEAN),
        Map.entry("llm_patch_approved", Kind.BOOLEAN));
    /** Values for fields added after the first release, so earlier telemetry keeps its meaning. */
    private static final Map<String, Object> EVENT_DEFAULTS = Map.ofEntries(
        Map.entry("cvss_known", true), Map.entry("epss_known", true),
        Map.entry("source_review", false), Map.entry("source_score", 0.0),
        Map.entry("source_corroborated", 0.0), Map.entry("source_checker_findings", 0.0),
        Map.entry("remaining_findings", 0.0),
        Map.entry("major_upgrade", false), Map.entry("llm_available", false),
        Map.entry("llm_patch", false), Map.entry("llm_patch_verified", false),
        Map.entry("llm_patch_approved", false));
    private static final Set<String> COUNTS = Set.of("source_corroborated", "source_checker_findings",
        "remaining_findings");

    private static boolean validCount(double count) {
        return count >= 0 && count <= Integer.MAX_VALUE && count == Math.rint(count);
    }

    /** Immutable telemetry. AF: values map field names to one complete vulnerability observation.
     * RI: keys equal SCHEMA, values have declared types and valid ranges, and IDs are well formed.
     * Thread safety argument: validated fields and the map containing them are immutable.
     * @param values complete typed observation, defensively copied
     */
    public record Event(Map<String, Object> values) {
        /**
         * Validates and copies a complete telemetry observation.
         * @param values complete typed telemetry
         * @throws NullPointerException if values, its keys or values are null
         * @throws IllegalArgumentException if the telemetry is invalid
         * Precondition: values and its keys and values are nonnull, and every field matches the event schema.
         * Postcondition: subsequent changes to the supplied map cannot affect evaluation.
         */
        public Event {
            Objects.requireNonNull(values, "values");
            var complete = new HashMap<>(EVENT_DEFAULTS);
            complete.putAll(values);
            values = Map.copyOf(complete);
            if (!valid(values)) throw new IllegalArgumentException("Invalid event: fields, types, CVE, or score ranges");
            assert valid(values);
        }
        private static boolean valid(Map<String, Object> v) {
            if (!v.keySet().equals(SCHEMA.keySet())) return false;
            for (var e : SCHEMA.entrySet()) {
                Object x = v.get(e.getKey());
                if (e.getValue() == Kind.BOOLEAN && !(x instanceof Boolean)) return false;
                if (e.getValue() == Kind.TEXT && (!(x instanceof String s) || s.isBlank())) return false;
                if (e.getValue() == Kind.NUMBER && (!(x instanceof Double d) || !Double.isFinite(d))) return false;
            }
            return ((String)v.get("cve")).matches("[A-Za-z0-9][A-Za-z0-9._:-]{0,159}")
                && (double)v.get("cvss") >= 0 && (double)v.get("cvss") <= 10
                && (double)v.get("epss") >= 0 && (double)v.get("epss") <= 1
                && (double)v.get("source_score") >= 0 && (double)v.get("source_score") <= 1
                && COUNTS.stream().allMatch(field -> validCount((double)v.get(field)));
        }
        /**
         * Returns the telemetry values.
         * @return immutable observation map
         * Precondition: none. Postcondition: callers cannot alter event state.
         */
        @Override public Map<String, Object> values() { assert valid(values); return Map.copyOf(values); }
    }

    /**
     * Evaluates an expression by structural recursion. A comparison is the base case.
     * Each recursive call visits a proper subtree with strictly fewer nodes, so every
     * call chain terminates. The token limit also bounds the size of the call stack.
     */
    private interface Expr {
        /**
         * @param event validated telemetry
         * @return whether the expression matches
         * Precondition: the schema supplies all referenced fields. Postcondition: telemetry is unchanged.
         */
        boolean test(Event event);
    }
    private record Compare(String field, String op, Object value) implements Expr {
        /** {@inheritDoc} */
        public boolean test(Event event) {
            Object actual = event.values().get(field);
            if (actual instanceof Double d) {
                double rhs = (double)value;
                return switch (op) {
                    case "==" -> d == rhs; case "!=" -> d != rhs;
                    case ">" -> d > rhs; case ">=" -> d >= rhs;
                    case "<" -> d < rhs; case "<=" -> d <= rhs;
                    default -> throw new IllegalStateException("Unknown comparison");
                };
            }
            return op.equals("==") ? actual.equals(value) : !actual.equals(value);
        }
    }
    private record And(Expr left, Expr right) implements Expr {
        /** {@inheritDoc} */
        public boolean test(Event event) { return left.test(event) && right.test(event); }
    }
    private record Or(Expr left, Expr right) implements Expr {
        /** {@inheritDoc} */
        public boolean test(Event event) { return left.test(event) || right.test(event); }
    }
    private record Not(Expr child) implements Expr {
        /** {@inheritDoc} */
        public boolean test(Event event) { return !child.test(event); }
    }
    private record Rule(String name, Expr condition, List<Action> actions) {
        Rule { actions = List.copyOf(actions); }
    }

    /** Immutable DSL action identifiers shared by the CLI and agent command dispatch. */
    public enum Action {
        /** Prevent deployment of the affected release. */
        block_deployment,
        /** Publish an alert in the decision log. */
        alert,
        /** Request urgent human review. */
        urgent_review,
        /** Request isolation of the affected project. */
        isolate,
        /** Stage a patched candidate release in the sandbox. */
        stage_patch,
        /** Request source repair after a staged update fails its tests. */
        llm_repair,
        /** Request manual review when no fix exists. */
        manual_review,
        /** Promote a verified candidate release. */
        deploy_patch,
        /** Publish a committed dependency fix or an isolated, verified LLM repair. */
        open_fix_pr,
        /** Restore the prior release after a failed activation. */
        rollback
    }

    /** Immutable evaluation outcome. Thread safety argument: every list is an immutable snapshot.
     * @param matchedRules matching rule names in source order
     * @param actions permitted actions, deduplicated in source order
     * @param suppressed reasons an action was prevented by an invariant
     */
    public record Result(List<String> matchedRules, List<Action> actions, List<String> suppressed) {
        /**
         * Takes immutable copies of the evaluation outcome.
         * @param matchedRules matching names in source order
         * @param actions deduplicated permitted actions
         * @param suppressed suppression reasons
         * @throws NullPointerException if any input list or element is null
         * Precondition: every list and list element is nonnull.
         * Postcondition: subsequent edits to the inputs cannot alter the result.
         */
        public Result {
            matchedRules = List.copyOf(matchedRules);
            actions = List.copyOf(actions);
            suppressed = List.copyOf(suppressed);
        }

        /**
         * Returns the names of the matched rules.
         * @return immutable matched rules in source order
         * Precondition: none. Postcondition: the result is unchanged.
         */
        @Override public List<String> matchedRules() { return List.copyOf(matchedRules); }
        /**
         * Returns the actions that survived conflict resolution.
         * @return immutable permitted actions
         * Precondition: none. Postcondition: the result is unchanged.
         */
        @Override public List<Action> actions() { return List.copyOf(actions); }
        /**
         * Returns the reasons actions were removed.
         * @return immutable suppression reasons
         * Precondition: none. Postcondition: the result is unchanged.
         */
        @Override public List<String> suppressed() { return List.copyOf(suppressed); }
    }

    /** Immutable parsed policy ADT.
     * AF: ordered rules represent a security policy. RI: unique nonblank names,
     * nonnull conditions, nonempty action lists. No AST nodes or internal lists escape.
     * Thread safety argument: rules and all reachable nodes are immutable after construction.
     */
    public static final class Policy {
        private final List<Rule> rules;
        private Policy(List<Rule> rules) { this.rules = List.copyOf(rules); assert checkRep(); }
        private boolean checkRep() {
            Set<String> names = new HashSet<>();
            return rules.stream().allMatch(r -> !r.name().isBlank()
                && names.add(r.name()) && r.condition() != null && !r.actions().isEmpty());
        }
        /**
         * Counts the compiled rules.
         * @return number of rules
         * Precondition: none. Postcondition: the policy is unchanged.
         */
        public int size() { assert checkRep(); int n = rules.size(); assert checkRep(); return n; }

        /** Returns rule names in their original declaration order.
         * @return immutable list of names
         * Precondition: the policy was parsed successfully or recovered by the parser.
         * Postcondition: the policy and its evaluation order are unchanged.
         */
        public List<String> ruleNames() { return rules.stream().map(Rule::name).toList(); }

        /** Evaluates every rule and applies deny-overrides conflict resolution.
         * @param event validated immutable telemetry (nonnull)
         * @return immutable simulated response with matched rules and suppression reasons
         * @throws NullPointerException if event is null
         * Precondition: event is complete. Postcondition: no unsafe deployment action is returned.
         */
        public Result evaluate(Event event) {
            assert checkRep(); Objects.requireNonNull(event, "event");
            List<String> matches = new ArrayList<>();
            Set<Action> commands = new LinkedHashSet<>();
            List<String> suppressed = new ArrayList<>();
            for (Rule rule : rules) if (rule.condition().test(event)) {
                matches.add(rule.name()); commands.addAll(rule.actions());
            }
            if (commands.contains(Action.stage_patch) && !(flag(event, "affected")
                    && flag(event, "patch_available") && flag(event, "scan_ok"))) {
                commands.remove(Action.stage_patch);
                suppressed.add("stage_patch: affected dependency, available patch and complete scan required");
            }
            boolean llmPatch = flag(event, "llm_patch");
            boolean repairAllowed = flag(event, "affected") && flag(event, "patch_available")
                && !flag(event, "tests_passed") && flag(event, "llm_available") && !llmPatch;
            if (!repairAllowed && commands.remove(Action.llm_repair))
                suppressed.add("llm_repair: a staged failed upgrade and an available repair tool are required");
            boolean llmApproved = flag(event, "llm_patch_approved");
            boolean llmVerified = flag(event, "llm_patch_verified");
            boolean verified = llmPatch ? llmApproved && llmVerified
                : flag(event, "affected") && flag(event, "patch_available") && flag(event, "patch_verified");
            boolean deploySafe = verified && flag(event, "tests_passed") && flag(event, "health_ok") && flag(event, "scan_ok")
                && !commands.contains(Action.block_deployment) && !commands.contains(Action.isolate)
                && !commands.contains(Action.rollback);
            if (commands.contains(Action.deploy_patch) && !deploySafe) {
                commands.remove(Action.deploy_patch);
                suppressed.add("deploy_patch: verification incomplete or a blocking action takes priority");
            }
            boolean canPublish = llmPatch ? llmVerified && !llmApproved : commands.contains(Action.deploy_patch);
            if (!canPublish && commands.remove(Action.open_fix_pr))
                suppressed.add("open_fix_pr: verified promotion or isolated LLM repair required");
            if (commands.contains(Action.rollback) && !flag(event, "candidate_deployed")) {
                commands.remove(Action.rollback);
                suppressed.add("rollback: no deployed candidate exists");
            }
            assert !(commands.contains(Action.deploy_patch) && commands.contains(Action.rollback));
            assert checkRep();
            return new Result(matches, new ArrayList<>(commands), suppressed);
        }
    }
    private static boolean flag(Event event, String key) { return (boolean)event.values().get(key); }

    /** Parses and type-checks an entire script, rejecting partial policies on any error.
     * @param source nonnull GuardPolicy source
     * @return immutable policy with a complete AST
     * @throws IllegalArgumentException for syntax or semantic errors
     * @throws NullPointerException for null source
     * Precondition: source is nonnull.
     * Postcondition: no application actions have been performed.
     */
    public static Policy parse(String source) {
        ParseResult parsed = parseRecovering(source);
        if (!parsed.errors().isEmpty())
            throw new IllegalArgumentException("Policy errors:\n" + String.join("\n", parsed.errors()));
        return parsed.policy();
    }

    /**
     * A policy compiled from the valid rules and the diagnostics for discarded input.
     * Thread safety argument: both the compiled policy and diagnostic list are immutable.
     * @param policy immutable policy, possibly empty
     * @param errors diagnostics in source order
     */
    public record ParseResult(Policy policy, List<String> errors) {
        /**
         * Pairs a compiled policy with the diagnostics for discarded input.
         * @param policy immutable parsed policy
         * @param errors nonnull diagnostics in source order
         * @throws NullPointerException if policy, errors or a diagnostic is null
         * Precondition: policy, errors and every diagnostic are nonnull.
         * Postcondition: subsequent edits to the input diagnostics cannot change this result.
         */
        public ParseResult { Objects.requireNonNull(policy); errors = List.copyOf(errors); }

        /**
         * Returns the diagnostics in source order.
         * @return an immutable copy of the diagnostics
         * Precondition: none. Postcondition: the result is unchanged.
         */
        @Override public List<String> errors() { return List.copyOf(errors); }
    }

    private static final int MAX_RULE_TOKENS = 512;
    private static final int MAX_PARSER_NESTING = 48;

    /**
     * Compiles independent rules and collects syntax and semantic errors with source positions.
     * @param source nonnull GuardPolicy text
     * @return valid rules in source order and diagnostics for skipped text
     * @throws NullPointerException if source is null
     * Precondition: none beyond nonnull text. Postcondition: invalid rules cannot execute.
     */
    public static ParseResult parseRecovering(String source) {
        Objects.requireNonNull(source, "source");
        List<String> errors = new ArrayList<>();
        BaseErrorListener listener = new BaseErrorListener() {
            /** {@inheritDoc} */
            @Override public void syntaxError(Recognizer<?, ?> r, Object symbol, int line, int col,
                    String msg, RecognitionException e) { errors.add(line + ":" + (col + 1) + " " + msg); }
        };
        GuardPolicyLexer lexer = new GuardPolicyLexer(CharStreams.fromString(source));
        lexer.removeErrorListeners(); lexer.addErrorListener(listener);
        List<? extends Token> tokens = lexer.getAllTokens();
        List<Rule> rules = new ArrayList<>();
        Set<String> names = new HashSet<>();
        int start = 0;
        while (start < tokens.size()) {
            Token first = tokens.get(start);
            int end = start + 1;
            while (end < tokens.size() && !tokens.get(end).getText().equals("RULE")
                    && !tokens.get(end - 1).getText().equals(";")) end++;
            if (!first.getText().equals("RULE")) {
                errors.add(position(first) + "Expected RULE");
            } else {
                try {
                    var fragment = tokens.subList(start, end);
                    validateComplexity(fragment);
                    GuardPolicyParser parser = new GuardPolicyParser(
                        new CommonTokenStream(new ListTokenSource(new ArrayList<>(fragment))));
                    parser.removeErrorListeners();
                    parser.addErrorListener(listener);
                    int previousErrors = errors.size();
                    var node = parser.singleRule().ruleDecl();
                    if (errors.size() == previousErrors) {
                        var rule = buildRule(node);
                        if (rule.name().isBlank() || !names.add(rule.name()))
                            throw new IllegalArgumentException("Blank or duplicate rule name: " + rule.name());
                        rules.add(rule);
                    }
                } catch (IllegalArgumentException error) {
                    errors.add(position(first) + error.getMessage());
                }
            }
            start = end;
        }
        if (tokens.isEmpty()) errors.add("1:1 Expected RULE");
        assert rules.size() == names.size() : "Only complete, unique rules may enter the AST";
        return new ParseResult(new Policy(rules), errors);
    }

    private static Rule buildRule(GuardPolicyParser.RuleDeclContext node) {
        List<Action> actions = new ArrayList<>();
        for (var action : node.action()) {
            try { actions.add(Action.valueOf(action.getText())); }
            catch (IllegalArgumentException error) {
                throw new IllegalArgumentException("Unknown action: " + action.getText());
            }
        }
        return new Rule(unquote(node.STRING().getText()), new Builder().visit(node.expression()), actions);
    }

    private static String position(Token token) {
        return token.getLine() + ":" + (token.getCharPositionInLine() + 1) + " ";
    }

    private static void validateComplexity(List<? extends Token> tokens) {
        if (tokens.size() > MAX_RULE_TOKENS)
            throw new IllegalArgumentException("Rule exceeds " + MAX_RULE_TOKENS + " tokens");
        int parentheses = 0;
        int nots = 0;
        for (Token token : tokens) {
            switch (token.getText()) {
                case "(" -> parentheses++;
                case ")" -> parentheses = Math.max(0, parentheses - 1);
                case "NOT" -> nots++;
                default -> { }
            }
            // Counting every NOT is conservative and bounds all recursive unary frames.
            if (parentheses + nots > MAX_PARSER_NESTING)
                throw new IllegalArgumentException("Rule exceeds " + MAX_PARSER_NESTING + " nested expressions");
        }
        assert tokens.size() <= MAX_RULE_TOKENS : "Unbounded expression passed to the parser";
    }
    private static String unquote(String s) {
        StringBuilder out = new StringBuilder();
        for (int i = 1; i < s.length() - 1; i++) {
            if (s.charAt(i) == '\\') i++;
            out.append(s.charAt(i));
        }
        return out.toString();
    }
    private static final class Builder extends GuardPolicyBaseVisitor<Expr> {
        /** {@inheritDoc} */
        @Override public Expr visitExpression(GuardPolicyParser.ExpressionContext c) { return visit(c.orExpr()); }
        /** {@inheritDoc} */
        @Override public Expr visitOrExpr(GuardPolicyParser.OrExprContext c) {
            Expr expr = visit(c.andExpr(0));
            for (int i = 1; i < c.andExpr().size(); i++) expr = new Or(expr, visit(c.andExpr(i)));
            return expr;
        }
        /** {@inheritDoc} */
        @Override public Expr visitAndExpr(GuardPolicyParser.AndExprContext c) {
            Expr expr = visit(c.unaryExpr(0));
            for (int i = 1; i < c.unaryExpr().size(); i++) expr = new And(expr, visit(c.unaryExpr(i)));
            return expr;
        }
        /** {@inheritDoc} */
        @Override public Expr visitUnaryExpr(GuardPolicyParser.UnaryExprContext c) {
            if (c.unaryExpr() != null) return new Not(visit(c.unaryExpr()));
            if (c.expression() != null) return visit(c.expression());
            return visit(c.comparison());
        }
        /** {@inheritDoc} */
        @Override public Expr visitComparison(GuardPolicyParser.ComparisonContext c) {
            String field = c.ID().getText(), op = c.operator().getText();
            Kind expected = SCHEMA.get(field); Object value; Kind actual;
            if (expected == null) throw new IllegalArgumentException("Unknown field: " + field);
            if (c.literal().NUMBER() != null) { value = Double.parseDouble(c.literal().getText()); actual = Kind.NUMBER; }
            else if (c.literal().STRING() != null) { value = unquote(c.literal().getText()); actual = Kind.TEXT; }
            else { value = Boolean.parseBoolean(c.literal().getText()); actual = Kind.BOOLEAN; }
            if (expected != actual) throw new IllegalArgumentException("Wrong literal type for " + field);
            if (actual != Kind.NUMBER && !op.equals("==") && !op.equals("!="))
                throw new IllegalArgumentException("Only == and != are allowed for " + field);
            if (actual == Kind.NUMBER) {
                double number = (double)value;
                double max = field.equals("cvss") ? 10 : 1;
                boolean valid = COUNTS.contains(field) ? validCount(number)
                    : Double.isFinite(number) && number >= 0 && number <= max;
                if (!valid)
                    throw new IllegalArgumentException("Score literal out of range for " + field);
            }
            return new Compare(field, op, value);
        }
    }

    /** Reads a complete properties-format event. Unknown, missing, and malformed fields are rejected.
     * @param path readable event file
     * @return validated immutable event
     * @throws IOException if the file cannot be read
     * @throws IllegalArgumentException if telemetry is incomplete or invalid
     * Precondition: path is nonnull. Postcondition: the input file is unchanged.
     */
    public static Event loadEvent(Path path) throws IOException {
        Properties p = new Properties();
        try (Reader reader = Files.newBufferedReader(path)) { p.load(reader); }
        Map<String, Object> values = new HashMap<>();
        if (!SCHEMA.keySet().containsAll(p.stringPropertyNames()))
            throw new IllegalArgumentException("Unknown event field");
        for (var entry : SCHEMA.entrySet()) {
            String key = entry.getKey(), property = p.getProperty(key);
            if (property == null && EVENT_DEFAULTS.containsKey(key)) continue;
            if (property == null) throw new IllegalArgumentException("Missing event field: " + key);
            String text = property.trim();
            Object value = switch (entry.getValue()) {
                case TEXT -> text;
                case NUMBER -> Double.parseDouble(text);
                case BOOLEAN -> {
                    if (!text.equals("true") && !text.equals("false"))
                        throw new IllegalArgumentException("Expected true or false for " + key);
                    yield Boolean.parseBoolean(text);
                }
            };
            values.put(key, value);
        }
        return new Event(values);
    }
}
