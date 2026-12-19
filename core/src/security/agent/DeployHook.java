package security.agent;

import com.google.gson.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import security.model.Decision.HookResult;

/**
 * AF: an operator's fixed command and timeout for each live deployment step.
 * RI: each step has a nonempty argument vector with an absolute executable and a positive timeout.
 * Safety from rep exposure: commands are immutable and each invocation owns its process and output.
 * Thread safety argument: the configuration is immutable and no process state is shared.
 */
public final class DeployHook {
    private static final int OUTPUT_LIMIT = 8192;
    private enum Step { test, build, start, preflight, activate, health, rollback, source_fix }
    private record Command(List<String> args, int timeoutSeconds) { }
    private final Map<Step, Command> commands;

    private DeployHook(Map<Step, Command> commands) {
        this.commands = Map.copyOf(commands);
        assert checkRep();
    }

    private boolean checkRep() {
        return Arrays.stream(Step.values()).allMatch(step -> step == Step.source_fix || commands.containsKey(step))
            && commands.values().stream().allMatch(command ->
            !command.args().isEmpty() && Path.of(command.args().getFirst()).isAbsolute()
                && command.timeoutSeconds() > 0 && command.timeoutSeconds() <= 300);
    }

    /**
     * Loads an operator-owned JSON file with a command and timeout for each deployment step.
     * @param file configuration path
     * @return immutable live deployment configuration
     * @throws IOException if the file is unreadable or malformed
     * Precondition: file names a readable, well-formed hook configuration.
     * Postcondition: modifying the file cannot alter the running configuration.
     */
    public static DeployHook load(Path file) throws IOException {
        try (var reader = Files.newBufferedReader(file)) {
            var config = JsonParser.parseReader(reader).getAsJsonObject();
            var commands = new EnumMap<Step, Command>(Step.class);
            for (String name : config.keySet()) Step.valueOf(name);
            for (Step step : Step.values()) {
                if (step == Step.source_fix && !config.has(step.name())) continue;
                var entry = config.getAsJsonObject(step.name());
                var parts = new ArrayList<String>();
                for (var argument : entry.getAsJsonArray("command")) {
                    if (!argument.getAsJsonPrimitive().isString() || argument.getAsString().indexOf('\0') >= 0)
                        throw new IllegalArgumentException("Expected string command arguments");
                    parts.add(argument.getAsString());
                }
                var timeout = entry.getAsJsonPrimitive("timeoutSeconds");
                if (!timeout.isNumber()) throw new IllegalArgumentException("Expected numeric timeoutSeconds");
                int seconds = timeout.getAsBigDecimal().intValueExact();
                if (parts.isEmpty() || !Path.of(parts.getFirst()).isAbsolute() || seconds < 1 || seconds > 300)
                    throw new IllegalArgumentException("Expected an absolute executable and timeoutSeconds from 1 to 300");
                commands.put(step, new Command(List.copyOf(parts), seconds));
            }
            return new DeployHook(commands);
        } catch (JsonParseException | IllegalStateException | IllegalArgumentException | NullPointerException
                 | ArithmeticException | ClassCastException error) {
            throw new IOException("Invalid deploy hook configuration: " + error.getMessage(), error);
        }
    }

    /**
     * Executes the selected argument array with the release context in environment variables.
     * @param step configured step name
     * @param store project release store
     * @param baseline original active release name
     * @param candidate staged release name
     * @return captured exit status and combined output
     * @throws InterruptedException on cancellation
     * Postcondition: a timed-out or cancelled process and its known descendants are terminated.
     */
    HookResult run(String step, Path store, String baseline, String candidate) throws InterruptedException {
        return run(Step.valueOf(step), store, baseline, candidate, null);
    }

    /**
     * Checks for the optional source repository command.
     * @return whether source fix publishing is configured
     * Postcondition: the hook configuration is unchanged.
     */
    boolean hasSourceFix() { return commands.containsKey(Step.source_fix); }

    /**
     * Sends verification evidence to the fixed source publishing command on standard input.
     * @param store project release store
     * @param baseline original active release name
     * @param candidate committed or review-only verified release name
     * @param evidence JSON with the scan and release check results
     * @return the bounded command outcome
     * @throws InterruptedException on cancellation
     * Precondition: source fix publishing is configured and the candidate can be published.
     * Postcondition: a timed-out process is terminated.
     */
    HookResult sourceFix(Path store, String baseline, String candidate, String evidence) throws InterruptedException {
        return run(Step.source_fix, store, baseline, candidate, evidence.getBytes(StandardCharsets.UTF_8));
    }

    private HookResult run(Step step, Path store, String baseline, String candidate, byte[] input)
            throws InterruptedException {
        assert checkRep();
        var command = commands.get(step);
        var builder = new ProcessBuilder(command.args()).redirectErrorStream(true);
        builder.environment().remove("GUARDPOLICY_WEBHOOK_SECRET");
        builder.environment().put("GUARDPOLICY_RELEASE_STORE", store.toString());
        builder.environment().put("GUARDPOLICY_BASELINE", baseline);
        builder.environment().put("GUARDPOLICY_CANDIDATE", candidate);
        var output = new ByteArrayOutputStream();
        var finished = new CountDownLatch(1);
        Process process = null;
        String status;
        try {
            process = builder.start();
            var stdin = process.getOutputStream();
            if (input == null) stdin.close();
            else Thread.startVirtualThread(() -> {
                try (stdin) {
                    stdin.write(input);
                } catch (IOException ignored) {
                    // The exit status also covers a child that stops reading input.
                }
            });
            var stream = process.getInputStream();
            Thread.startVirtualThread(() -> {
                try (stream) {
                    var buffer = new byte[1024];
                    int count;
                    while ((count = stream.read(buffer)) != -1) {
                        int remaining = OUTPUT_LIMIT + 1 - output.size();
                        if (remaining > 0) output.write(buffer, 0, Math.min(count, remaining));
                    }
                } catch (IOException ignored) {
                    // Process shutdown may close the pipe while the last bytes are being read.
                } finally {
                    finished.countDown();
                }
            });
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(command.timeoutSeconds());
            if (process.waitFor(command.timeoutSeconds(), TimeUnit.SECONDS)) {
                finished.await(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                status = process.exitValue() == 0 ? "passed" : "failed";
            } else {
                status = "timed_out";
            }
        } catch (IOException error) {
            return new HookResult(step.name(), "failed", error.toString());
        } finally {
            if (process != null && process.isAlive()) {
                process.descendants().forEach(ProcessHandle::destroyForcibly);
                process.destroyForcibly();
            }
            assert checkRep();
        }
        if (status.equals("timed_out")) finished.await(1, TimeUnit.SECONDS);
        byte[] captured = output.toByteArray();
        String message = new String(captured, 0, Math.min(captured.length, OUTPUT_LIMIT), StandardCharsets.UTF_8);
        if (captured.length > OUTPUT_LIMIT) message += "\n[output truncated]";
        return new HookResult(step.name(), status, message.strip());
    }
}
