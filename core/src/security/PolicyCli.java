package security;

import com.google.gson.*;
import com.google.gson.reflect.TypeToken;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.regex.Pattern;
import java.util.stream.IntStream;

/** JSON batch bridge between the scanner and the Assignment 2 interpreter. */
public final class PolicyCli {
    private static final Pattern POSITION = Pattern.compile("(\\d+):(\\d+) (.*)", Pattern.DOTALL);

    private PolicyCli() {}

    /**
     * Evaluates batch telemetry or validates an entire policy for the admin API.
     * @param args one policy path, or --validate to read policy text from stdin
     * @throws IOException if an input cannot be read
     * @throws IllegalArgumentException for invalid arguments, policy or telemetry
     * Precondition: stdin contains a JSON array of complete events or UTF-8 policy text.
     * Postcondition: stdout contains JSON evaluation results or validation diagnostics.
     */
    public static void main(String[] args) throws IOException {
        if (args.length != 1) throw new IllegalArgumentException("Expected one policy path");
        if (args[0].equals("--validate")) {
            System.out.println(validate(System.in));
            return;
        }
        var policy = Engine.parse(Files.readString(Path.of(args[0])));
        var gson = new Gson();
        var batchType = new TypeToken<List<Map<String, Object>>>() {}.getType();
        List<Map<String, Object>> entries = gson.fromJson(
                new InputStreamReader(System.in, StandardCharsets.UTF_8), batchType);
        if (entries == null) throw new IllegalArgumentException("Expected an array of events");
        var results = entries.stream().map(Engine.Event::new).map(policy::evaluate).toList();
        System.out.println(gson.toJson(results));
    }

    private record Diagnostic(int line, int column, String message) { }
    private record Rule(int number, String name) { }
    private record Validation(boolean valid, List<Diagnostic> diagnostics, List<Rule> rules) { }

    /**
     * Reads a bounded policy request and validates it with the deployment parser.
     * @param input nonnull stream containing UTF-8 policy text
     * @return JSON validation result
     * @throws IOException if the text cannot be read or is invalid UTF-8
     * @throws IllegalArgumentException if the text exceeds 64 KiB
     * Precondition: the stream ends after the full policy text.
     * Postcondition: the input stream remains open and no rules have executed.
     */
    public static String validate(InputStream input) throws IOException {
        int maximum = 64 * 1024;
        byte[] source = input.readNBytes(maximum + 1);
        if (source.length > maximum) throw new IllegalArgumentException("Policy exceeds 64 KB");
        String text = StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(source)).toString();
        return validate(text);
    }

    /**
     * Validates and describes rules through the same parser used for deployment decisions.
     * @param source nonnull policy text
     * @return JSON with validity, source positions and rules in declaration order
     * @throws NullPointerException if source is null
     * Precondition: source contains the entire policy.
     * Postcondition: no policy rules have run and no files have changed.
     */
    static String validate(String source) {
        var parsed = Engine.parseRecovering(source);
        var diagnostics = parsed.errors().stream().map(error -> {
            var position = POSITION.matcher(error);
            if (!position.matches()) throw new IllegalStateException("Missing policy diagnostic position");
            return new Diagnostic(Integer.parseInt(position.group(1)), Integer.parseInt(position.group(2)),
                position.group(3));
        }).toList();
        var names = parsed.policy().ruleNames();
        var rules = IntStream.range(0, names.size()).mapToObj(index -> new Rule(index + 1, names.get(index))).toList();
        return new Gson().toJson(new Validation(diagnostics.isEmpty(), diagnostics, rules));
    }
}
