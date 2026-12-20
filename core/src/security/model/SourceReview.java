package security.model;

import com.google.gson.JsonObject;
import java.util.Objects;

/**
 * Imported C/C++ source evidence. The JSON tree is privately owned and copied at both boundaries.
 * @param run verified run identity
 * @param report validated LineVul JSON report for the run's commit
 */
public record SourceReview(WorkflowRun run, JsonObject report) {
    /**
     * Captures a validated report for policy evaluation and publication.
     * @param run nonnull verified run identity
     * @param report nonnull validated report from the artifact importer
     * @throws NullPointerException if a required value is missing
     * @throws IllegalArgumentException if the commit or a probability is invalid
     * Precondition: run and report are nonnull, their commits are equal and every probability is in [0, 1].
     * Postcondition: later edits to the supplied report cannot change this review.
     */
    public SourceReview {
        Objects.requireNonNull(run);
        report = report.deepCopy();
        if (!run.commit().equals(report.get("commit").getAsString()))
            throw new IllegalArgumentException("Source review commit differs from workflow run");
        for (var function : report.getAsJsonArray("functions")) {
            double probability = function.getAsJsonObject().get("probability").getAsDouble();
            if (!Double.isFinite(probability) || probability < 0 || probability > 1)
                throw new IllegalArgumentException("Invalid source review probability");
        }
    }

    /**
     * Returns an independent report snapshot.
     * @return deep copy of the LineVul report
     * Precondition: none. Postcondition: this review is unchanged.
     */
    @Override public JsonObject report() { return report.deepCopy(); }

    /**
     * Returns the maximum model probability used by policy.
     * @return highest function score, or zero if the report contains no functions
     * Precondition: none.
     * Postcondition: this review is unchanged.
     */
    public double score() {
        double result = 0;
        for (var function : report.getAsJsonArray("functions"))
            result = Math.max(result, function.getAsJsonObject().get("probability").getAsDouble());
        return result;
    }

    /**
     * Counts analyzer findings in functions whose model probability meets the review threshold.
     * @return number of analyzer findings in functions at or above 0.5
     * Precondition: none.
     * Postcondition: this review is unchanged.
     */
    public int corroborated() {
        int count = 0;
        for (var item : report.getAsJsonArray("functions")) {
            var function = item.getAsJsonObject();
            if (function.get("probability").getAsDouble() >= 0.5 && function.has("analyzer_findings"))
                count += function.getAsJsonArray("analyzer_findings").size();
        }
        return count;
    }

    /**
     * Counts analyzer findings that the model score does not support: those in functions below the
     * threshold and those outside every function, such as in a macro or a skipped function.
     * @return number of analyzer findings that corroborated() does not count
     * Precondition: none.
     * Postcondition: this review is unchanged.
     */
    public int checkerOnly() {
        int count = report.has("other_findings") ? report.getAsJsonArray("other_findings").size() : 0;
        for (var item : report.getAsJsonArray("functions")) {
            var function = item.getAsJsonObject();
            if (function.has("analyzer_findings")) count += function.getAsJsonArray("analyzer_findings").size();
        }
        return count - corroborated();
    }
}
