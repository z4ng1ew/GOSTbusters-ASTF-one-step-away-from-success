package org.owasp.astf.core.result;

/**
 * Represents a security finding from a test case execution.
 * This class is immutable - use the Builder pattern to create instances.
 */
public class Finding {
    private final String id;
    private final String title;
    private final String description;
    private final Severity severity;
    private final String testCaseId;
    private final String endpoint;
    private final String remediation;
    private final String evidence;
    private final String recommendation;

    /**
     * Private constructor - use Builder to create instances.
     */
    private Finding(Builder builder) {
        this.id = builder.id;
        this.title = builder.title;
        this.description = builder.description;
        this.severity = builder.severity;
        this.testCaseId = builder.testCaseId;
        this.endpoint = builder.endpoint;
        this.remediation = builder.remediation;
        this.evidence = builder.evidence;
        this.recommendation = builder.recommendation;
    }

    /**
     * Constructs a new Finding with the specified details.
     * @deprecated Use Builder instead
     */
    @Deprecated
    public Finding(String id, String title, String description, Severity severity, 
                   String testCaseId, String endpoint, String remediation) {
        this.id = id;
        this.title = title;
        this.description = description;
        this.severity = severity;
        this.testCaseId = testCaseId;
        this.endpoint = endpoint;
        this.remediation = remediation;
        this.evidence = null;
        this.recommendation = null;
    }

    // ✅ КРИТИЧЕСКИ ВАЖНО: Геттеры
    public String getId() { return id; }
    public String getTitle() { return title; }
    public String getDescription() { return description; }
    public Severity getSeverity() { return severity; }
    public String getTestCaseId() { return testCaseId; }
    public String getEndpoint() { return endpoint; }
    public String getRemediation() { return remediation; }
    public String getEvidence() { return evidence; }
    public String getRecommendation() { return recommendation; }

    /**
     * ✅ ИСПРАВЛЕНО: Метод для создания копии с измененным remediation
     * (т.к. класс immutable, мы не можем использовать setRemediation)
     */
    public Finding withRemediation(String newRemediation) {
        return new Builder()
            .id(this.id)
            .title(this.title)
            .description(this.description)
            .severity(this.severity)
            .testCaseId(this.testCaseId)
            .endpoint(this.endpoint)
            .remediation(newRemediation)
            .evidence(this.evidence)
            .recommendation(this.recommendation)
            .build();
    }

    /**
     * Creates a new Builder for constructing Finding instances.
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Builder class for constructing Finding instances.
     */
    public static class Builder {
        private String id;
        private String title;
        private String description;
        private Severity severity;
        private String testCaseId;
        private String endpoint;
        private String remediation;
        private String evidence;
        private String recommendation;

        public Builder id(String id) {
            this.id = id;
            return this;
        }

        public Builder title(String title) {
            this.title = title;
            return this;
        }

        public Builder description(String description) {
            this.description = description;
            return this;
        }

        public Builder severity(Severity severity) {
            this.severity = severity;
            return this;
        }

        public Builder testCaseId(String testCaseId) {
            this.testCaseId = testCaseId;
            return this;
        }

        public Builder endpoint(String endpoint) {
            this.endpoint = endpoint;
            return this;
        }

        public Builder remediation(String remediation) {
            this.remediation = remediation;
            return this;
        }

        public Builder evidence(String evidence) {
            this.evidence = evidence;
            return this;
        }

        public Builder recommendation(String recommendation) {
            this.recommendation = recommendation;
            return this;
        }

        public Finding build() {
            return new Finding(this);
        }
    }

    @Override
    public String toString() {
        return "Finding{" +
                "id='" + id + '\'' +
                ", title='" + title + '\'' +
                ", severity=" + severity +
                ", testCaseId='" + testCaseId + '\'' +
                ", endpoint='" + endpoint + '\'' +
                '}';
    }
}