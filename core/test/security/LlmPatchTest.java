package security;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import security.model.LlmPatch;
import static org.junit.jupiter.api.Assertions.*;

/*
 * Testing strategy: allowed source paths, forbidden path partitions, inclusive file
 * count and combined UTF-8 byte caps, plus both directions of representation exposure.
 */
class LlmPatchTest {
    @Test void rejectsPathsOutsideAppSource() {
        for (String path : List.of("app.test.cjs", "test/helper.js", "package.json", "package-lock.json",
                "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", ".github/workflows/test.yml",
                "Dockerfile.dev", "deploy/entry.js", "/tmp/x.js", "../x", "src/../x.js")) {
            assertThrows(IllegalArgumentException.class, () -> patch(Map.of(path, "change")), path);
        }
    }

    @Test void enforcesFileCountAndAggregateUtf8SizeAtInclusiveLimits() {
        Map<String, String> files = new LinkedHashMap<>();
        files.put("src/a.js", "é".repeat(16_384));
        files.put("src/b.js", "b".repeat(32_765));
        files.put("src/c.js", "c");
        files.put("src/d.js", "d");
        files.put("src/e.js", "e");
        assertEquals(files, patch(files).files());

        files.put("src/b.js", files.get("src/b.js") + "b");
        assertThrows(IllegalArgumentException.class, () -> patch(files), "64 KiB + 1 byte");

        files.put("src/b.js", "b");
        files.put("src/f.js", "f");
        assertThrows(IllegalArgumentException.class, () -> patch(files), "six small files");
    }

    @Test void constructorAndAccessorKeepSourceFilesImmutable() {
        var input = new HashMap<>(Map.of("src/server.cjs", "replacement"));
        var patch = patch(input);
        input.clear();
        assertEquals(Map.of("src/server.cjs", "replacement"), patch.files());
        assertThrows(UnsupportedOperationException.class, () -> patch.files().put("src/other.js", "new"));
        assertEquals(Map.of("src/server.cjs", "replacement"), patch.files());
        assertEquals("marked", patch.packageName());
        assertEquals("2.1.3", patch.fromVersion());
        assertEquals("4.0.10", patch.toVersion());
        assertEquals("fixture-model", patch.model());
        assertFalse(patch.verified());
        assertEquals("initial test output", patch.testOutput());
    }

    private static LlmPatch patch(Map<String, String> files) {
        return new LlmPatch("marked", "2.1.3", "4.0.10", "fixture-model", files, false, "initial test output");
    }
}
