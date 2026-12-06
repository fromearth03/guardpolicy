package org.example;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import org.apache.commons.io.IOUtils;
import org.junit.Test;
import static org.junit.Assert.assertEquals;

public class DependencyTest {
    @Test
    public void readsApplicationText() throws Exception {
        var charset = StandardCharsets.UTF_8;
        var input = new ByteArrayInputStream("guard".getBytes(charset));
        assertEquals("guard", IOUtils.toString(input, charset));
    }
}
