package security;

import java.io.IOException;
import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import org.antlr.v4.runtime.*;
import security.parser.*;

/** Parses GuardPolicy programs and computes simulated response plans. No server is modified. */
public final class Engine {
    private Engine() { }

    private enum Kind { BOOLEAN, NUMBER, TEXT }
    private static final Map<String, Kind> SCHEMA = Map.ofEntries(
        Map.entry("cve", Kind.TEXT), Map.entry("package", Kind.TEXT),
        Map.entry("cvss", Kind.NUMBER), Map.entry("epss", Kind.NUMBER),
        Map.entry("affected", Kind.BOOLEAN), Map.entry("kev", Kind.BOOLEAN),
        Map.entry("exploit", Kind.BOOLEAN), Map.entry("exposed", Kind.BOOLEAN),
        Map.entry("patch_available", Kind.BOOLEAN), Map.entry("tests_passed", Kind.BOOLEAN),
        Map.entry("health_ok", Kind.BOOLEAN), Map.entry("patch_verified", Kind.BOOLEAN),
        Map.entry("scan_ok", Kind.BOOLEAN), Map.entry("candidate_deployed", Kind.BOOLEAN));

    /** Immutable telemetry; AF: values map field names to one complete vulnerability observation.
     * RI: keys equal SCHEMA; values have declared types and valid ranges; IDs are well formed.
     * @param values complete typed observation, defensively copied
     * @throws IllegalArgumentException if fields or values are invalid
     */
    public record Event(Map<String, Object> values) {
        public Event {
            Objects.requireNonNull(values, "values");
            values = Map.copyOf(values);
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
                && (double)v.get("epss") >= 0 && (double)v.get("epss") <= 1;
        }
        /** @return immutable observation map; postcondition: callers cannot alter event state. */
        @Override public Map<String, Object> values() { assert valid(values); return values; }
    }

    private interface Expr { boolean test(Event event); }
    private record Compare(String field, String op, Object value) implements Expr {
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
        public boolean test(Event event) { return left.test(event) && right.test(event); }
    }
    private record Or(Expr left, Expr right) implements Expr {
        public boolean test(Event event) { return left.test(event) || right.test(event); }
    }
    private record Not(Expr child) implements Expr {
        public boolean test(Event event) { return !child.test(event); }
    }
    private record Rule(String name, Expr condition, List<Action> actions) {
        Rule { actions = List.copyOf(actions); }
    }

    /** Whitelisted commands; these represent simulated operations only. */
    public enum Action { block_deployment, alert, urgent_review, isolate, stage_patch,
        manual_review, deploy_patch, rollback }

    /** Immutable evaluation outcome; lists are copied and never expose mutable state.
     * @param matchedRules matching rule names in source order
     * @param actions permitted actions, deduplicated in source order
     * @param suppressed reasons an action was prevented by an invariant
     */
    public record Result(List<String> matchedRules, List<Action> actions, List<String> suppressed) {
        public Result {
            matchedRules = List.copyOf(matchedRules);
            actions = List.copyOf(actions);
            suppressed = List.copyOf(suppressed);
        }
    }

    /** Immutable parsed policy ADT.
     * AF: ordered rules represent a security policy. RI: nonempty rules, unique nonblank names,
     * nonnull conditions, nonempty action lists. No AST nodes or internal lists escape.
     */
    public static final class Policy {
        private final List<Rule> rules;
        private Policy(List<Rule> rules) { this.rules = List.copyOf(rules); assert checkRep(); }
        private boolean checkRep() {
            Set<String> names = new HashSet<>();
            return !rules.isEmpty() && rules.stream().allMatch(r -> !r.name().isBlank()
                && names.add(r.name()) && r.condition() != null && !r.actions().isEmpty());
        }
        /** @return number of rules; precondition: none; postcondition: policy is unchanged. */
        public int size() { assert checkRep(); int n = rules.size(); assert checkRep(); return n; }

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
            boolean deploySafe = flag(event, "affected") && flag(event, "patch_available")
                && flag(event, "tests_passed") && flag(event, "health_ok")
                && flag(event, "patch_verified") && flag(event, "scan_ok")
                && !commands.contains(Action.block_deployment) && !commands.contains(Action.isolate)
                && !commands.contains(Action.rollback);
            if (commands.contains(Action.deploy_patch) && !deploySafe) {
                commands.remove(Action.deploy_patch);
                suppressed.add("deploy_patch: verification incomplete or a blocking action takes priority");
            }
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
     * Postcondition: no application actions have been performed.
     */
    public static Policy parse(String source) {
        Objects.requireNonNull(source, "source");
        List<String> errors = new ArrayList<>();
        BaseErrorListener listener = new BaseErrorListener() {
            @Override public void syntaxError(Recognizer<?, ?> r, Object symbol, int line, int col,
                    String msg, RecognitionException e) { errors.add(line + ":" + (col + 1) + " " + msg); }
        };
        GuardPolicyLexer lexer = new GuardPolicyLexer(CharStreams.fromString(source));
        lexer.removeErrorListeners(); lexer.addErrorListener(listener);
        GuardPolicyParser parser = new GuardPolicyParser(new CommonTokenStream(lexer));
        parser.removeErrorListeners(); parser.addErrorListener(listener);
        var tree = parser.program();
        if (!errors.isEmpty()) throw new IllegalArgumentException("Policy syntax errors:\n" + String.join("\n", errors));
        Builder builder = new Builder(); List<Rule> rules = new ArrayList<>(); Set<String> names = new HashSet<>();
        for (var node : tree.ruleDecl()) {
            String name = unquote(node.STRING().getText());
            if (name.isBlank() || !names.add(name)) throw new IllegalArgumentException("Blank or duplicate rule name: " + name);
            List<Action> actions = new ArrayList<>();
            for (var a : node.action()) {
                try { actions.add(Action.valueOf(a.getText())); }
                catch (IllegalArgumentException ex) { throw new IllegalArgumentException("Unknown action: " + a.getText()); }
            }
            rules.add(new Rule(name, builder.visit(node.expression()), actions));
        }
        return new Policy(rules);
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
        @Override public Expr visitExpression(GuardPolicyParser.ExpressionContext c) { return visit(c.orExpr()); }
        @Override public Expr visitOrExpr(GuardPolicyParser.OrExprContext c) {
            Expr expr = visit(c.andExpr(0));
            for (int i = 1; i < c.andExpr().size(); i++) expr = new Or(expr, visit(c.andExpr(i)));
            return expr;
        }
        @Override public Expr visitAndExpr(GuardPolicyParser.AndExprContext c) {
            Expr expr = visit(c.unaryExpr(0));
            for (int i = 1; i < c.unaryExpr().size(); i++) expr = new And(expr, visit(c.unaryExpr(i)));
            return expr;
        }
        @Override public Expr visitUnaryExpr(GuardPolicyParser.UnaryExprContext c) {
            if (c.unaryExpr() != null) return new Not(visit(c.unaryExpr()));
            if (c.expression() != null) return visit(c.expression());
            return visit(c.comparison());
        }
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
                double number = (double)value, max = field.equals("cvss") ? 10 : 1;
                if (!Double.isFinite(number) || number < 0 || number > max)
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
        if (!p.stringPropertyNames().equals(SCHEMA.keySet()))
            throw new IllegalArgumentException("Event must contain exactly these fields: " + new TreeSet<>(SCHEMA.keySet()));
        for (var entry : SCHEMA.entrySet()) {
            String key = entry.getKey(), text = p.getProperty(key).trim();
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
