package security;

import com.google.gson.*;
import com.google.gson.reflect.TypeToken;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** JSON batch bridge between the scanner and the Assignment 2 interpreter. */
public final class PolicyCli {
    private PolicyCli() {}

    /**
     * Evaluates a batch of complete policy events against the supplied policy file.
     * @param args one policy path
     * @throws IOException if an input cannot be read
     * @throws IllegalArgumentException for invalid arguments, policy or telemetry
     * Precondition: stdin contains a JSON array of complete policy events.
     * Postcondition: stdout contains their JSON results in array order on success.
     */
    public static void main(String[] args) throws IOException {
        if (args.length != 1) throw new IllegalArgumentException("Expected one policy path");
        var policy = Engine.parse(Files.readString(Path.of(args[0])));
        var gson = new Gson();
        var batchType = new TypeToken<List<Map<String, Object>>>() {}.getType();
        List<Map<String, Object>> entries = gson.fromJson(
                new InputStreamReader(System.in, StandardCharsets.UTF_8), batchType);
        if (entries == null) throw new IllegalArgumentException("Expected an array of events");
        var results = entries.stream().map(Engine.Event::new).map(policy::evaluate).toList();
        System.out.println(gson.toJson(results));
    }
}
