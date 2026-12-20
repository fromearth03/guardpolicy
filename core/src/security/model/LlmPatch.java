package security.model;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * AF: one package upgrade's proposed source replacements, model and verification evidence.
 * RI: identifiers are nonblank, output is present, and one to five distinct application source
 * paths map to well-formed UTF-8 contents totaling at most 64 KiB.
 * Safety from rep exposure: the source map is immutable and all components are immutable.
 * @param packageName upgraded npm package
 * @param fromVersion previously installed version
 * @param toVersion staged version
 * @param model identifier of the model that returned the proposal
 * @param files application source paths and complete replacement contents
 * @param verified whether the isolated retest and candidate scan passed
 * @param testOutput captured failure from the initial test run
 */
public record LlmPatch(String packageName, String fromVersion, String toVersion, String model,
                       Map<String, String> files, boolean verified, String testOutput) {
    private static final int MAX_BYTES = 64 * 1024;
    private static final Pattern PATH_PART = Pattern.compile("[a-zA-Z0-9_][a-zA-Z0-9_.-]*");
    private static final Pattern NON_APP = Pattern.compile("(^|[._-])(tests?|specs?|config|setup|lock)([._-]|$)");
    private static final Set<String> EXCLUDED = Set.of("test", "tests", "__tests__", "spec", "specs",
        "__mocks__", "fixtures", "coverage", "node_modules", "deploy", "dist", "build", "scripts", "config");
    private static final Set<String> SOURCE_SUFFIXES = Set.of("js", "cjs", "mjs", "jsx", "ts", "tsx");

    /**
     * Constructs a repair proposal with an immutable source map.
     * @param packageName nonblank npm package name
     * @param fromVersion nonblank installed version
     * @param toVersion nonblank staged version
     * @param model nonblank model identifier
     * @param files permitted source paths and UTF-8 contents within the count and size caps
     * @param verified isolated test and scan outcome
     * @param testOutput nonnull initial test output
     * @throws IllegalArgumentException if the identifiers, output or file set are invalid
     * Precondition: identifiers are nonblank, testOutput is nonnull and files are permitted source paths within the caps.
     * Postcondition: modifying the supplied map cannot affect the patch.
     */
    public LlmPatch {
        if (files == null || files.entrySet().stream().anyMatch(entry -> entry.getKey() == null || entry.getValue() == null))
            throw new IllegalArgumentException("Patch files must contain nonnull paths and contents");
        files = Map.copyOf(files);
        if (!checkRep(packageName, fromVersion, toVersion, model, files, testOutput))
            throw new IllegalArgumentException("Invalid LLM patch evidence or source files");
    }

    private static boolean checkRep(String packageName, String fromVersion, String toVersion, String model,
                                    Map<String, String> files, String testOutput) {
        if (blank(packageName) || blank(fromVersion) || blank(toVersion) || blank(model) || testOutput == null
                || files.isEmpty() || files.size() > 5) return false;
        long bytes = 0;
        var utf8 = StandardCharsets.UTF_8.newEncoder();
        for (var entry : files.entrySet()) {
            String contents = entry.getValue();
            if (!isSourcePath(entry.getKey()) || contents.indexOf('\0') >= 0 || contents.length() > MAX_BYTES
                    || !utf8.canEncode(contents)) return false;
            bytes += contents.getBytes(StandardCharsets.UTF_8).length;
            if (bytes > MAX_BYTES) return false;
        }
        return true;
    }

    private static boolean blank(String value) {
        return value == null || value.isBlank();
    }

    private static boolean isSourcePath(String path) {
        if (path.contains("..")) return false;
        String[] parts = path.split("/", -1);
        for (String part : parts) {
            String lower = part.toLowerCase(Locale.ROOT);
            if (!PATH_PART.matcher(part).matches() || EXCLUDED.contains(lower) || NON_APP.matcher(lower).find())
                return false;
        }
        String name = parts[parts.length - 1].toLowerCase(Locale.ROOT);
        int dot = name.lastIndexOf('.');
        return dot > 0 && SOURCE_SUFFIXES.contains(name.substring(dot + 1)) && !name.startsWith("dockerfile");
    }

    /**
     * Returns the proposed source replacements.
     * @return immutable map of application paths to replacement contents
     * Precondition: none. Postcondition: callers cannot alter the proposal.
     */
    @Override public Map<String, String> files() {
        assert checkRep(packageName, fromVersion, toVersion, model, files, testOutput);
        var copy = Map.copyOf(files);
        assert checkRep(packageName, fromVersion, toVersion, model, files, testOutput);
        return copy;
    }

    /**
     * Copies this proposal with its isolated verification outcome.
     * @param passed whether the isolated retest and complete candidate scan passed
     * @return immutable proposal with the supplied verification outcome
     * Precondition: the proposal was retested in isolation.
     * Postcondition: the original proposal is unchanged.
     */
    public LlmPatch withVerification(boolean passed) {
        assert checkRep(packageName, fromVersion, toVersion, model, files, testOutput);
        var updated = new LlmPatch(packageName, fromVersion, toVersion, model, files, passed, testOutput);
        assert checkRep(packageName, fromVersion, toVersion, model, files, testOutput);
        return updated;
    }
}
