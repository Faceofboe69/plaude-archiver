package app.plaude.core;

import static org.junit.Assert.assertEquals;

import java.io.File;
import org.junit.Test;

/** Runs CoreTests under Gradle. The vectors folder comes from the "vectors" system property. */
public class CoreTestsJUnit {
    @Test
    public void coreTests() throws Exception {
        String dir = System.getProperty("vectors", "../tests/vectors/out");
        assertEquals("core test failures", 0, CoreTests.run(new File(dir)));
    }
}
