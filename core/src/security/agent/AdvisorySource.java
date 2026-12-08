package security.agent;

import java.io.IOException;
import security.model.ScanEvent;

/** Scanner boundary. Implementations shared by workers must support concurrent calls. */
@FunctionalInterface
public interface AdvisorySource {
    /**
     * Obtains the inventory, advisory findings and available graph evidence.
     * @param request nonnull request for an operator-selected project
     * @return completed observation for the same project, source and alert
     * @throws IOException if the scanner could not return usable evidence
     * @throws InterruptedException if cancelled while scanning
     * Postcondition: the scan does not change the active release.
     */
    ScanEvent scan(ScanRequest request) throws IOException, InterruptedException;
}
