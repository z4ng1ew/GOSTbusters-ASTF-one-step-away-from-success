package org.owasp.astf.integrations.providers.github;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.owasp.astf.core.Scanner;
import org.owasp.astf.core.config.ScanConfig;
import org.owasp.astf.core.result.ScanResult;
import org.owasp.astf.core.result.Severity;
import org.owasp.astf.core.result.Finding;
import org.owasp.astf.integrations.core.CIEnvironment;
import org.owasp.astf.integrations.core.CIIntegration;
import org.owasp.astf.integrations.core.ConfigAdapter;
import org.owasp.astf.integrations.core.ResultProcessor;
import org.owasp.astf.reporting.ReportGenerator;
import org.owasp.astf.reporting.ReportGeneratorFactory;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;

/**
 * Integration with GitHub Actions.
 */
public class GitHubActionsIntegration implements CIIntegration {
    private static final Logger logger = LogManager.getLogger(GitHubActionsIntegration.class);
    private final GitHubActionsEnvironment environment;
    private final ConfigAdapter configAdapter;
    private final ResultProcessor resultProcessor;
    private final Map<String, String> options;

    public GitHubActionsIntegration() {
        this.environment = new GitHubActionsEnvironment();
        this.configAdapter = new GitHubActionsConfigAdapter();
        this.resultProcessor = new GitHubActionsResultProcessor();
        this.options = new HashMap<>();
    }

    @Override
    public boolean initialize() {
        logger.info("Initializing GitHub Actions integration");
        options.put("create-annotations", "true");
        options.put("upload-sarif", "true");
        options.put("publish-summary", "true");
        
        String githubActions = System.getenv("GITHUB_ACTIONS");
        String githubToken = System.getenv("GITHUB_TOKEN");
        if (githubActions == null || !"true".equalsIgnoreCase(githubActions) || githubToken == null) {
            logger.warn("Not running in GitHub Actions or missing GITHUB_TOKEN");
            return false;
        }
        
        try {
            String workspaceDir = System.getenv("GITHUB_WORKSPACE");
            if (workspaceDir == null) {
                workspaceDir = Paths.get("").toAbsolutePath().toString();
            }
            Path outputDir = Paths.get(workspaceDir, "scan-results");
            if (!Files.exists(outputDir)) {
                Files.createDirectories(outputDir);
            }
        } catch (IOException e) {
            logger.error("Failed to create output directory: {}", e.getMessage());
            return false;
        }
        
        logger.info("GitHub Actions integration initialized successfully");
        return true;
    }

    @Override
    public CIEnvironment getEnvironment() {
        return environment;
    }

    @Override
    public ScanConfig configureScan(Optional<ScanConfig> userConfig) {
        logger.info("Configuring scan for GitHub Actions");
        ScanConfig config = createDefaultConfig();
        
        String workspaceDir = System.getenv("GITHUB_WORKSPACE");
        if (workspaceDir == null) {
            workspaceDir = Paths.get("").toAbsolutePath().toString();
        }
        File configFile = new File(workspaceDir, "astf-config.json");
        if (configFile.exists()) {
            logger.info("Loading configuration from file: {}", configFile.getAbsolutePath());
            Optional<ScanConfig> fileConfig = configAdapter.loadFromFile(configFile);
            if (fileConfig.isPresent()) {
                config = configAdapter.mergeConfigs(config, fileConfig.get());
            }
        }
        
        Optional<ScanConfig> envConfig = configAdapter.loadFromEnvironment(environment);
        if (envConfig.isPresent()) {
            config = configAdapter.mergeConfigs(config, envConfig.get());
        }
        
        if (userConfig.isPresent()) {
            config = configAdapter.mergeConfigs(config, userConfig.get());
        }
        
        config = configAdapter.adapt(config, environment);
        
        Map<String, String> validationIssues = configAdapter.validateConfig(config);
        if (!validationIssues.isEmpty()) {
            logger.warn("Configuration validation issues:");
            validationIssues.forEach((key, value) -> logger.warn("  {}: {}", key, value));
        }
        
        return config;
    }

    private ScanConfig createDefaultConfig() {
        ScanConfig config = new ScanConfig();
        config.setTargetUrl("https://vbank.open.bankingapi.ru");
        config.setClientId("team179");
        config.setClientSecret("JJqqH33ePjnfCMlyHFfz9Px09SMWvzhO");
        config.setBankId("vbank");
        config.setThreads(3);
        config.setTimeoutMinutes(5);
        config.setDiscoveryEnabled(true);
        config.setOutputFormat(ScanConfig.OutputFormat.JSON);
        config.setOutputFile("scan-results/github-actions-scan.json");
        config.setVerbose(true);
        config.addHeader("Content-Type", "application/json");
        return config;
    }

    @Override
    public ScanResult executeScan(ScanConfig config) {
        logger.info("Executing scan with GitHub Actions integration");
        Scanner scanner = new Scanner(config);
        logger.info("Starting scan for target: {}", config.getTargetUrl());
        ScanResult results = scanner.scan();
        logger.info("Scan completed. Found {} findings", results.getFindings().size());
        return results;
    }

    @Override
    public boolean processResults(ScanResult results) {
        logger.info("Processing scan results for GitHub Actions");
        try {
            String workspaceDir = System.getenv("GITHUB_WORKSPACE");
            if (workspaceDir == null) {
                workspaceDir = Paths.get("").toAbsolutePath().toString();
            }
            Path outputDir = Paths.get(workspaceDir, "scan-results");
            if (!Files.exists(outputDir)) {
                Files.createDirectories(outputDir);
            }
            
            writeSummaryMarkdown(results, outputDir);
            createReport(results, ScanConfig.OutputFormat.JSON, outputDir.resolve("results.json").toFile());
            createReport(results, ScanConfig.OutputFormat.SARIF, outputDir.resolve("results.sarif").toFile());
            createReport(results, ScanConfig.OutputFormat.HTML, outputDir.resolve("report.html").toFile());
            
            return true;
        } catch (Exception e) {
            logger.error("Failed to process scan results: {}", e.getMessage());
            e.printStackTrace();
            return false;
        }
    }

    // ✅ УДАЛЕНО: @Override - этот метод НЕ из интерфейса CIIntegration
    public boolean publishResults(ScanResult results, CIEnvironment environment) {
        logger.info("Publishing scan results in GitHub Actions");
        try {
            String stepSummaryFile = System.getenv("GITHUB_STEP_SUMMARY");
            if (stepSummaryFile != null) {
                logger.info("Writing step summary to {}", stepSummaryFile);
                try (BufferedWriter writer = new BufferedWriter(new FileWriter(stepSummaryFile, true))) {
                    writer.write(generateSummary(results));
                }
            }
            
            createAnnotations(results);
            
            if ("true".equalsIgnoreCase(System.getenv("GITHUB_ACTIONS"))) {
                String eventName = System.getenv("GITHUB_EVENT_NAME");
                if (eventName != null && eventName.contains("pull_request")) {
                    logger.info("Skipping PR comment (requires GitHub API integration)");
                }
            }
            
            return true;
        } catch (Exception e) {
            logger.error("Failed to publish scan results: {}", e.getMessage());
            e.printStackTrace();
            return false;
        }
    }

    @Override
    public boolean shouldFailBuild(ScanResult results) {
        Map<Severity, Integer> thresholds = new HashMap<>();
        thresholds.put(Severity.CRITICAL, 0);
        thresholds.put(Severity.HIGH, 1);
        thresholds.put(Severity.MEDIUM, 5);
        thresholds.put(Severity.LOW, 10);
        thresholds.put(Severity.INFO, 100);
        
        String criticalThreshold = System.getenv("ASTF_THRESHOLD_CRITICAL");
        String highThreshold = System.getenv("ASTF_THRESHOLD_HIGH");
        String mediumThreshold = System.getenv("ASTF_THRESHOLD_MEDIUM");
        String lowThreshold = System.getenv("ASTF_THRESHOLD_LOW");
        
        if (criticalThreshold != null) {
            try {
                thresholds.put(Severity.CRITICAL, Integer.parseInt(criticalThreshold));
            } catch (NumberFormatException e) {
                logger.warn("Invalid critical threshold: {}", criticalThreshold);
            }
        }
        if (highThreshold != null) {
            try {
                thresholds.put(Severity.HIGH, Integer.parseInt(highThreshold));
            } catch (NumberFormatException e) {
                logger.warn("Invalid high threshold: {}", highThreshold);
            }
        }
        if (mediumThreshold != null) {
            try {
                thresholds.put(Severity.MEDIUM, Integer.parseInt(mediumThreshold));
            } catch (NumberFormatException e) {
                logger.warn("Invalid medium threshold: {}", mediumThreshold);
            }
        }
        if (lowThreshold != null) {
            try {
                thresholds.put(Severity.LOW, Integer.parseInt(lowThreshold));
            } catch (NumberFormatException e) {
                logger.warn("Invalid low threshold: {}", lowThreshold);
            }
        }
        
        Map<Severity, AtomicInteger> severityCounts = new HashMap<>();
        for (Severity severity : Severity.values()) {
            severityCounts.put(severity, new AtomicInteger(0));
        }
        for (Finding finding : results.getFindings()) {
            severityCounts.get(finding.getSeverity()).incrementAndGet();
        }
        
        for (Map.Entry<Severity, Integer> threshold : thresholds.entrySet()) {
            Severity severity = threshold.getKey();
            int maxAllowed = threshold.getValue();
            int actualCount = severityCounts.get(severity).get();
            if (actualCount > maxAllowed) {
                logger.info("Build should fail: Found {} {} severity issues (threshold: {})",
                        actualCount, severity, maxAllowed);
                return true;
            }
        }
        
        logger.info("Build should pass: All findings are within thresholds");
        return false;
    }

    @Override
    public ResultProcessor getResultProcessor() {
        return resultProcessor;
    }

    @Override
    public ConfigAdapter getConfigAdapter() {
        return configAdapter;
    }

    @Override
    public Map<String, String> getOptions() {
        return new HashMap<>(options);
    }

    @Override
    public void setOptions(Map<String, String> options) {
        this.options.clear();
        this.options.putAll(options);
    }

    @Override
    public String getName() {
        return "GitHub Actions";
    }

    @Override
    public void cleanup() {
        logger.info("Cleaning up GitHub Actions integration resources");
    }

    private void writeSummaryMarkdown(ScanResult results, Path outputDir) throws IOException {
        Path outputFile = outputDir.resolve("summary.md");
        try (BufferedWriter writer = new BufferedWriter(new FileWriter(outputFile.toFile()))) {
            writer.write(generateSummary(results));
        }
        logger.info("Wrote summary markdown to {}", outputFile);
    }

    private boolean createReport(ScanResult results, ScanConfig.OutputFormat format, File outputFile) {
        try {
            ReportGenerator generator = ReportGeneratorFactory.createGenerator(format);
            generator.generateReport(results, outputFile.getAbsolutePath());
            logger.info("Created {} report at {}", format, outputFile.getAbsolutePath());
            return true;
        } catch (Exception e) {
            logger.error("Failed to create {} report: {}", format, e.getMessage());
            e.printStackTrace();
            return false;
        }
    }

    private String generateSummary(ScanResult results) {
        StringBuilder sb = new StringBuilder();
        sb.append("# API Security Scan Results\n\n");
        
        sb.append("## Scan Information\n");
        sb.append("- **Target URL**: ").append(results.getTargetUrl()).append("\n");
        sb.append("- **Scan Time**: ").append(results.getScanStartTime()).append("\n");
        
        sb.append("\n## Findings Summary\n");
        long criticalCount = results.getFindings().stream().filter(f -> f.getSeverity() == Severity.CRITICAL).count();
        long highCount = results.getFindings().stream().filter(f -> f.getSeverity() == Severity.HIGH).count();
        long mediumCount = results.getFindings().stream().filter(f -> f.getSeverity() == Severity.MEDIUM).count();
        long lowCount = results.getFindings().stream().filter(f -> f.getSeverity() == Severity.LOW).count();
        long infoCount = results.getFindings().stream().filter(f -> f.getSeverity() == Severity.INFO).count();
        
        sb.append("| Severity | Count |\n");
        sb.append("|----------|-------|\n");
        sb.append("| **🔴 Critical** | ").append(criticalCount).append(" |\n");
        sb.append("| **🟧 High**     | ").append(highCount).append(" |\n");
        sb.append("| **🟨 Medium**   | ").append(mediumCount).append(" |\n");
        sb.append("| **🟩 Low**      | ").append(lowCount).append(" |\n");
        sb.append("| **🔵 Info**     | ").append(infoCount).append(" |\n");
        
        return sb.toString();
    }

    private void createAnnotations(ScanResult results) {
        List<Finding> findings = results.getFindings().stream()
                .filter(f -> f.getSeverity() == Severity.CRITICAL || f.getSeverity() == Severity.HIGH)
                .limit(20)
                .collect(Collectors.toList());
        
        for (Finding finding : findings) {
            String level = finding.getSeverity() == Severity.CRITICAL || finding.getSeverity() == Severity.HIGH
                    ? "error" : "warning";
            System.out.println(String.format("::%s file=%s,line=1,col=1::%s",
                level,
                finding.getEndpoint().replace(" ", "%20"),
                escapeAnnotation(finding.getTitle())));
        }
    }

    private String escapeAnnotation(String s) {
        return s.replace("%", "%25")
                .replace("\r", "%0D")
                .replace("\n", "%0A")
                .replace(":", "%3A")
                .replace(",", "%2C");
    }
}