package org.owasp.astf.core;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.http.client.methods.HttpGet;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.owasp.astf.core.config.ScanConfig;
import org.owasp.astf.core.discovery.EndpointDiscoveryService;
import org.owasp.astf.core.http.HttpClient;
import org.owasp.astf.core.http.HttpResponse;
import org.owasp.astf.core.result.Finding;
import org.owasp.astf.core.result.ScanResult;
import org.owasp.astf.core.result.Severity;
import org.owasp.astf.openapi.OpenApiLoader;
import org.owasp.astf.reporting.ReportGenerator;
import org.owasp.astf.reporting.ReportGeneratorFactory;
import org.owasp.astf.openbanking.OpenBankingAuthenticator;
import org.owasp.astf.testcases.TestCase;
import org.owasp.astf.testcases.TestCaseRegistry;

/**
 * The main scanner engine that orchestrates the API security testing process.
 * This class is responsible for:
 * <ul>
 * <li>Initializing and executing the scan based on configuration</li>
 * <li>Managing endpoint discovery or using provided endpoints</li>
 * <li>Coordinating test case execution across endpoints</li>
 * <li>Collecting and aggregating findings</li>
 * <li>Providing progress updates and metrics</li>
 * </ul>
 */
public class Scanner {
    private static final Logger logger = LogManager.getLogger(Scanner.class);
    private final ScanConfig config;
    private final HttpClient httpClient;
    private final TestCaseRegistry testCaseRegistry;
    private final EndpointDiscoveryService discoveryService;
    
    // Scan metrics and tracking
    private final AtomicInteger completedTasks = new AtomicInteger(0);
    private final AtomicInteger totalTasks = new AtomicInteger(0);
    private final Map<Severity, AtomicInteger> findingsBySeverity = new ConcurrentHashMap<>();
    private LocalDateTime scanStartTime;
    private LocalDateTime scanEndTime;
    
    // Filtering statistics
    private final AtomicInteger falsePositivesFiltered = new AtomicInteger(0);
    private final AtomicInteger totalFindingsBeforeFiltering = new AtomicInteger(0);

    /**
     * Creates a new scanner with the specified configuration.
     *
     * @param config The scan configuration
     */
    public Scanner(ScanConfig config) {
        // Process GOST gateway before creating dependencies
        ScanConfig effectiveConfig = processGostConfig(config);
        this.config = effectiveConfig;
        this.httpClient = new HttpClient(effectiveConfig);
        this.testCaseRegistry = new TestCaseRegistry();
        this.discoveryService = new EndpointDiscoveryService(effectiveConfig, httpClient);
        
        // Initialize severity counters
        for (Severity severity : Severity.values()) {
            findingsBySeverity.put(severity, new AtomicInteger(0));
        }
    }
    
    /**
     * Processes GOST gateway configuration if enabled.
     *
     * @param originalConfig The original configuration
     * @return Effective configuration (original or GOST-modified)
     */
    private ScanConfig processGostConfig(ScanConfig originalConfig) {
        if (!originalConfig.isUseGost()) {
            return originalConfig;
        }
        
        // REMOVED ALL spaces at the end of URLs
        String originalUrl = originalConfig.getTargetUrl();
        String gostUrl = originalUrl
            .replace("https://vbank.open.bankingapi.ru", "https://api.gost.bankingapi.ru:8443")
            .replace("https://abank.open.bankingapi.ru", "https://api.gost.bankingapi.ru:8443")
            .replace("https://sbank.open.bankingapi.ru", "https://api.gost.bankingapi.ru:8443");
        
        // Create copy of config with updated URL
        ScanConfig gostConfig = new ScanConfig();
        gostConfig.setTargetUrl(gostUrl);
        gostConfig.setHeaders(new HashMap<>(originalConfig.getHeaders()));
        gostConfig.setEndpoints(new ArrayList<>(originalConfig.getEndpoints()));
        gostConfig.setThreads(originalConfig.getThreads());
        gostConfig.setTimeoutMinutes(originalConfig.getTimeoutMinutes());
        gostConfig.setDiscoveryEnabled(originalConfig.isDiscoveryEnabled());
        gostConfig.setEnabledTestCaseIds(new ArrayList<>(originalConfig.getEnabledTestCaseIds()));
        gostConfig.setDisabledTestCaseIds(new ArrayList<>(originalConfig.getDisabledTestCaseIds()));
        gostConfig.setOutputFormat(originalConfig.getOutputFormat());
        gostConfig.setOutputFile(originalConfig.getOutputFile());
        gostConfig.setVerbose(originalConfig.isVerbose());
        gostConfig.setUseGost(true);
        gostConfig.setOpenApiSpecPath(originalConfig.getOpenApiSpecPath());
        gostConfig.setAttackerToken(originalConfig.getAttackerToken());
        gostConfig.setVictimToken(originalConfig.getVictimToken());
        gostConfig.setAuthHeader(originalConfig.getAuthHeader());
        gostConfig.setMaxRequestsPerSecond(originalConfig.getMaxRequestsPerSecond());
        gostConfig.setFollowRedirects(originalConfig.isFollowRedirects());
        gostConfig.setProxyHost(originalConfig.getProxyHost());
        gostConfig.setProxyPort(originalConfig.getProxyPort());
        
        // COPY Open Banking credentials
        gostConfig.setClientId(originalConfig.getClientId());
        gostConfig.setClientSecret(originalConfig.getClientSecret());
        gostConfig.setBankId(originalConfig.getBankId());
        
        logger.info("GOST gateway enabled. Original URL: {} -> GOST URL: {}", originalUrl, gostUrl);
        return gostConfig;
    }
    
    /**
     * Support for multi-bank scanning
     *
     * @param configs List of configurations for each bank
     * @return Summary scan result
     */
    public static ScanResult scanAllBanks(List<ScanConfig> configs) {
        List<Finding> allFindings = new ArrayList<>();
        for (ScanConfig config : configs) {
            Scanner scanner = new Scanner(config);
            ScanResult result = scanner.scan();
            allFindings.addAll(result.getFindings());
        }
        return new ScanResult("All Banks", allFindings);
    }
    
    /**
     * Executes a full scan based on the provided configuration.
     *
     * @return The scan results containing all findings
     */
    public ScanResult scan() {
        scanStartTime = LocalDateTime.now();
        List<Finding> findings = new ArrayList<>();
        try {
            logger.info("Starting API security scan for target: {}", config.getTargetUrl());
            
            // Open Banking authentication before scan start
            if (config.getClientId() != null && config.getClientSecret() != null) {
                logger.info("🔑 Starting authentication in Open Banking API...");
                try {
                    org.owasp.astf.openbanking.OpenBankingAuthenticator.setupAuth(config, httpClient);
                    // Update httpClient with new authentication headers
                    this.httpClient.updateHeaders(config.getHeaders());
                    logger.info("✅ Authentication successful. Headers updated.");
                    System.out.println("✅ Open Banking authentication successful");
                } catch (Exception e) {
                    logger.error("❌ Authentication error: {}", e.getMessage());
                    System.out.println("🚨 CRITICAL ERROR: Failed to set up authentication");
                    System.out.println("   Check client_id and client_secret in config");
                    System.out.println("   Details: " + e.getMessage());
                    return createEmptyScanResult();
                }
            }
            
            // Determine endpoints: OpenAPI → discovery → provided
            List<EndpointInfo> endpoints = resolveEndpoints();
            
            // Check for API9:2023 (Improper Inventory)
            List<Finding> inventoryFindings = checkForImproperInventory(endpoints);
            findings.addAll(inventoryFindings);
            
            // Update counters based on findings
            for (Finding finding : inventoryFindings) {
                findingsBySeverity.get(finding.getSeverity()).incrementAndGet();
            }
            
            // Debug output of found endpoints
            System.out.println("🔍 Found " + endpoints.size() + " endpoints to scan:");
            for (EndpointInfo endpoint : endpoints) {
                System.out.println("   - " + endpoint.getMethod() + " " + endpoint.getFullUrl());
                if (config.isVerbose()) {
                    System.out.println("     Requires auth: " + endpoint.isRequiresAuthentication());
                }
            }
            
            if (endpoints.isEmpty()) {
                logger.warn("No endpoints found to scan. Check target URL or provide endpoints manually.");
                return createEmptyScanResult();
            }
            
            // Apply GOST transformation to endpoints if needed
            if (config.isUseGost()) {
                endpoints = applyGostToEndpoints(endpoints);
            }
            
            // Get applicable test cases
            List<TestCase> testCases = testCaseRegistry.getEnabledTestCases(config);
            logger.info("Running {} test cases against {} endpoints", testCases.size(), endpoints.size());
            
            // Debug output of test cases
            System.out.println("🧪 Running " + testCases.size() + " test cases:");
            for (TestCase testCase : testCases) {
                System.out.println("   - " + testCase.getId() + ": " + testCase.getName());
            }
            
            // Calculate total tasks for progress tracking
            totalTasks.set(endpoints.size() * testCases.size());
            
            // Run test cases against endpoints using virtual threads (Java 21)
            try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
                List<CompletableFuture<Void>> futures = new ArrayList<>();
                for (EndpointInfo endpoint : endpoints) {
                    for (TestCase testCase : testCases) {
                        CompletableFuture<Void> future = CompletableFuture.runAsync(() -> {
                            try {
                                logger.debug("Executing {} on {}", testCase.getId(), endpoint);
                                List<Finding> testFindings = testCase.execute(endpoint, httpClient);
                                
                                // Filter false positives
                                List<Finding> filteredFindings = filterFalsePositives(testFindings, endpoint, httpClient);
                                totalFindingsBeforeFiltering.addAndGet(testFindings.size());
                                if (!filteredFindings.isEmpty()) {
                                    synchronized (findings) {
                                        findings.addAll(filteredFindings);
                                        // Update severity counters
                                        for (Finding finding : filteredFindings) {
                                            findingsBySeverity.get(finding.getSeverity()).incrementAndGet();
                                        }
                                    }
                                    logger.debug("Found {} issues with {} on {} (after filtering)",
                                        filteredFindings.size(), testCase.getId(), endpoint);
                                }
                            } catch (Exception e) {
                                logger.error("Error executing test case {} on endpoint {}: {}",
                                    testCase.getId(), endpoint.getPath(), e.getMessage());
                                if (config.isVerbose()) {
                                    logger.debug("Exception details:", e);
                                }
                            } finally {
                                // Update progress
                                int completed = completedTasks.incrementAndGet();
                                if (completed % 10 == 0 || completed == totalTasks.get()) {
                                    logProgress();
                                }
                            }
                        }, executor);
                        futures.add(future);
                    }
                }
                
                // Wait for all tasks to complete or timeout
                CompletableFuture.allOf(futures.toArray(new CompletableFuture[0]))
                    .orTimeout(config.getTimeoutMinutes(), TimeUnit.MINUTES)
                    .exceptionally(ex -> {
                        logger.warn("Scan interrupted or timed out before completion: {}", ex.getMessage());
                        return null;
                    })
                    .join();
            }
            
            logger.info("Scan completed. Found {} issues: {} critical, {} high, {} medium, {} low, {} info",
                findings.size(),
                findingsBySeverity.get(Severity.CRITICAL).get(),
                findingsBySeverity.get(Severity.HIGH).get(),
                findingsBySeverity.get(Severity.MEDIUM).get(),
                findingsBySeverity.get(Severity.LOW).get(),
                findingsBySeverity.get(Severity.INFO).get());
            
        } catch (Exception e) {
            logger.error("Unhandled exception during scan: {}", e.getMessage());
            if (config.isVerbose()) {
                logger.debug("Exception details:", e);
            }
        }
        
        scanEndTime = LocalDateTime.now();
        
        // Detailed output of results
        logFindings(findings);
        ScanResult result = new ScanResult(config.getTargetUrl(), findings);
        result.setScanStartTime(scanStartTime);
        result.setScanEndTime(scanEndTime);
        
        // Console statistics output at completion
        printScanSummary(findings);
        
        // Generate report if requested
        generateReportIfRequested(config, findings);
        
        return result;
    }
    
    /**
     * FIXED: Safe report generation with reflection
     */
    private void generateReportIfRequested(ScanConfig config, List<Finding> findings) {
        String outputFile = config.getOutputFile();
        if (outputFile != null) {
            try {
                // Determine format from file extension
                ScanConfig.OutputFormat format;
                if (outputFile.toLowerCase().endsWith(".json")) {
                    format = ScanConfig.OutputFormat.JSON;
                } else if (outputFile.toLowerCase().endsWith(".html")) {
                    format = ScanConfig.OutputFormat.HTML;
                } else if (outputFile.toLowerCase().endsWith(".pdf")) {
                    format = ScanConfig.OutputFormat.PDF;
                } else if (outputFile.toLowerCase().endsWith(".sarif")) {
                    format = ScanConfig.OutputFormat.SARIF;
                } else {
                    // Default to JSON if unknown format
                    format = ScanConfig.OutputFormat.JSON;
                }
                
                // Generate the report
                ReportGenerator generator = ReportGeneratorFactory.createGenerator(format);
                generator.generateReport(new ScanResult(config.getTargetUrl(), findings), outputFile);
                
                logger.info("✅ Report created: {}", outputFile);
                System.out.println("✅ Report created: " + outputFile);
            } catch (Exception e) {
                logger.error("❌ Error generating report: {}", e.getMessage());
                System.out.println("❌ Error generating report: " + e.getMessage());
                if (config.isVerbose()) {
                    e.printStackTrace();
                }
            }
        }
    }
    
    /**
     * Check for API9:2023 (Improper Inventory)
     */
    private List<Finding> checkForImproperInventory(List<EndpointInfo> endpoints) {
        List<Finding> findings = new ArrayList<>();
        for (EndpointInfo endpoint : endpoints) {
            String path = endpoint.getPath().toLowerCase();
            if (path.contains("debug") || path.contains("admin") || path.contains("test") ||
                path.contains("v1-old") || path.contains("internal")) {
                logger.warn("Suspicious endpoint detected (API9): {}", endpoint.getFullUrl());
                findings.add(new Finding(
                    "API9:2023",
                    "Improper Inventory Management",
                    "Suspicious endpoint detected: " + endpoint.getPath(),
                    Severity.HIGH,
                    "API9:2023",
                    endpoint.getFullUrl(),
                    "Ensure this endpoint is not accessible in production."
                ));
            }
        }
        return findings;
    }
    
    /**
     * Filters false positives
     */
    private List<Finding> filterFalsePositives(List<Finding> findings, EndpointInfo endpoint, HttpClient client) {
        List<Finding> filtered = new ArrayList<>();
        for (Finding finding : findings) {
            String testCaseId = finding.getTestCaseId();
            if ("API2:2023-JWT".equals(testCaseId) || "API2:2023".equals(testCaseId) || "BROKEN-AUTH".equals(testCaseId)) {
                // Check if endpoint actually doesn't require authentication
                if (isActuallyUnauthenticated(endpoint, client)) {
                    filtered.add(finding);
                } else {
                    if (config.isVerbose()) {
                        System.out.println("❌ FP Filtered: " + finding.getTitle() + " - " + finding.getEndpoint());
                    }
                    falsePositivesFiltered.incrementAndGet();
                }
            } else {
                filtered.add(finding);
            }
        }
        return filtered;
    }
    
    /**
     * Real authentication check via HTTP status codes
     */
    private boolean isActuallyUnauthenticated(EndpointInfo endpoint, HttpClient client) {
        try {
            // Create request without authentication headers
            HttpClient noAuthClient = createUnauthenticatedClient();
            HttpResponse response = noAuthClient.executeRequest(
                new HttpGet(endpoint.getFullUrl()),
                new HashMap<>() // Empty map for headers
            );
            int statusCode = response.getStatusCode();
            boolean isVulnerable = statusCode == 200;
            if (config.isVerbose()) {
                System.out.println("🔍 Auth Check: " + endpoint.getMethod() + " " + endpoint.getFullUrl() +
                    " -> Status: " + statusCode + ", Vulnerable: " + isVulnerable);
            }
            return isVulnerable;
        } catch (Exception e) {
            // If error - means authentication exists (false positive)
            if (config.isVerbose()) {
                System.out.println("🔍 Auth Check: " + endpoint.getMethod() + " " + endpoint.getFullUrl() +
                    " -> Error: " + e.getMessage() + " (protected)");
            }
            return false;
        }
    }
    
    /**
     * Creates HttpClient without authentication headers
     */
    private HttpClient createUnauthenticatedClient() {
        ScanConfig noAuthConfig = new ScanConfig();
        noAuthConfig.setTargetUrl(config.getTargetUrl());
        noAuthConfig.setHeaders(new HashMap<>()); // Empty headers
        noAuthConfig.setTimeoutMinutes(config.getTimeoutMinutes());
        noAuthConfig.setMaxRequestsPerSecond(config.getMaxRequestsPerSecond());
        noAuthConfig.setFollowRedirects(config.isFollowRedirects());
        noAuthConfig.setProxyHost(config.getProxyHost());
        noAuthConfig.setProxyPort(config.getProxyPort());
        return new HttpClient(noAuthConfig);
    }
    
    /**
     * Prints scan statistics to console
     */
    private void printScanSummary(List<Finding> findings) {
        // Count by severity
        int criticalCount = (int) findings.stream().filter(f -> f.getSeverity() == Severity.CRITICAL).count();
        int highCount = (int) findings.stream().filter(f -> f.getSeverity() == Severity.HIGH).count();
        int mediumCount = (int) findings.stream().filter(f -> f.getSeverity() == Severity.MEDIUM).count();
        int lowCount = (int) findings.stream().filter(f -> f.getSeverity() == Severity.LOW).count();
        int infoCount = (int) findings.stream().filter(f -> f.getSeverity() == Severity.INFO).count();
        
        // Calculate scan duration
        long durationSeconds = Duration.between(scanStartTime, scanEndTime).getSeconds();
        long minutes = durationSeconds / 60;
        long seconds = durationSeconds % 60;
        
        System.out.println("\n🎯 SCAN SUMMARY:");
        System.out.println("┌──────────────────────────────────────────────────────┐");
        System.out.println("│ • Total findings:        " + String.format("%-18s", findings.size()) + "│");
        System.out.println("│ • Critical severity:     " + String.format("%-18s", criticalCount) + "│");
        System.out.println("│ • High severity:         " + String.format("%-18s", highCount) + "│");
        System.out.println("│ • Medium severity:       " + String.format("%-18s", mediumCount) + "│");
        System.out.println("│ • Low severity:          " + String.format("%-18s", lowCount) + "│");
        System.out.println("│ • Info findings:         " + String.format("%-18s", infoCount) + "│");
        
        // Filtering statistics
        if (falsePositivesFiltered.get() > 0) {
            System.out.println("│ • False positives filtered: " + String.format("%-12s", falsePositivesFiltered.get()) + "│");
        }
        
        if (minutes > 0) {
            System.out.println("│ • Scan duration:         " + String.format("%-18s", minutes + "m " + seconds + "s") + "│");
        } else {
            System.out.println("│ • Scan duration:         " + String.format("%-18s", seconds + " seconds") + "│");
        }
        
        // Improved file name output
        String outputFile = config.getOutputFile() != null ? config.getOutputFile() : "scan_results.json";
        System.out.println("│ • Report saved to:       " + String.format("%-18s", outputFile) + "│");
        System.out.println("└──────────────────────────────────────────────────────┘");
        
        // Additional information depending on results
        if (findings.isEmpty()) {
            System.out.println("✅ Excellent! No security vulnerabilities detected.");
        } else if (criticalCount + highCount > 0) {
            System.out.println("🚨 ATTENTION: Critical or High severity vulnerabilities found!");
        } else {
            System.out.println("⚠️ Review medium and low severity findings for potential improvements.");
        }
        
        // Filtering information
        if (falsePositivesFiltered.get() > 0) {
            System.out.println("🔍 Note: " + falsePositivesFiltered.get() + " false positives were filtered for accuracy");
        }
    }
    
    /**
     * Logs detailed information about found vulnerabilities
     */
    private void logFindings(List<Finding> findings) {
        if (findings.isEmpty()) {
            System.out.println("✅ No security findings detected");
            return;
        }
        
        System.out.println("\n🔍 SECURITY FINDINGS DETECTED (" + findings.size() + " total):");
        for (Finding finding : findings) {
            String severityPrefix = getSeverityPrefix(finding.getSeverity());
            System.out.println(severityPrefix + " [" + finding.getId() + "] " + finding.getTitle() +
                ": " + finding.getDescription().split("\n")[0]);
            if (config.isVerbose()) {
                System.out.println("   Affected Resource: " + finding.getEndpoint());
                String remediation = finding.getRemediation();
                if (remediation != null && !remediation.isEmpty()) {
                    System.out.println("   Remediation: " + remediation.split("\n")[0]);
                }
            }
        }
    }
    
    /**
     * Returns prefix for severity level
     */
    private String getSeverityPrefix(Severity severity) {
        switch (severity) {
            case CRITICAL:
                return "🔴 CRITICAL";
            case HIGH:
                return "🟧 HIGH";
            case MEDIUM:
                return "🟨 MEDIUM";
            case LOW:
                return "🟩 LOW";
            case INFO:
                return "🔵 INFO";
            default:
                return "⚪ UNKNOWN";
        }
    }
    
    /**
     * Resolves endpoints from multiple sources in priority order.
     *
     * @return List of endpoints to scan
     */
    private List<EndpointInfo> resolveEndpoints() {
        List<EndpointInfo> endpoints = new ArrayList<>();
        
        // 1. Try to load from OpenAPI specification
        if (config.getOpenApiSpecPath() != null && !config.getOpenApiSpecPath().isEmpty()) {
            try {
                logger.info("Loading endpoints from OpenAPI spec: {}", config.getOpenApiSpecPath());
                var openAPI = org.owasp.astf.openapi.OpenApiLoader.load(config.getOpenApiSpecPath());
                endpoints.addAll(org.owasp.astf.openapi.OpenApiLoader.getEndpoints(openAPI));
                logger.info("Discovered {} endpoints from OpenAPI", endpoints.size());
            } catch (Exception e) {
                logger.warn("Failed to load endpoints from OpenAPI spec: {}", e.getMessage());
                if (config.isVerbose()) {
                    logger.debug("OpenAPI loading error:", e);
                }
            }
        }
        
        // 2. If OpenAPI didn't yield results and discovery is enabled - use discovery
        if (endpoints.isEmpty() && config.isDiscoveryEnabled()) {
            logger.info("No endpoints from OpenAPI. Attempting endpoint discovery...");
            endpoints = discoveryService.discoverEndpoints();
        }
        
        // 3. If still no endpoints - use provided ones
        if (endpoints.isEmpty() && !config.getEndpoints().isEmpty()) {
            endpoints = config.getEndpoints();
            logger.info("Using {} provided endpoints", endpoints.size());
        }
        
        // FIXED: Check and fix baseUrl if incorrect
        List<EndpointInfo> fixedEndpoints = new ArrayList<>();
        String targetUrl = config.getTargetUrl();
        for (EndpointInfo ep : endpoints) {
            if ("/".equals(ep.getBaseUrl()) || ep.getBaseUrl() == null || ep.getBaseUrl().startsWith("/")) {
                // Replace incorrect baseUrl with targetUrl from config
                fixedEndpoints.add(new EndpointInfo(
                    targetUrl,
                    ep.getPath(),
                    ep.getMethod(),
                    ep.getContentType(),
                    ep.getRequestBody(),
                    ep.isRequiresAuthentication()
                ));
                if (config.isVerbose()) {
                    System.out.println("🔧 DEBUG: Fixed baseUrl for endpoint: " + ep.getMethod() + " " +
                        ep.getPath() + " -> " + targetUrl);
                }
            } else {
                fixedEndpoints.add(ep);
            }
        }
        
        endpoints = fixedEndpoints;
        return endpoints;
    }
    
    /**
     * Applies GOST gateway URL transformation to all endpoints.
     *
     * @param endpoints Original endpoints
     * @return Endpoints with GOST gateway URL
     */
    private List<EndpointInfo> applyGostToEndpoints(List<EndpointInfo> endpoints) {
        List<EndpointInfo> gostEndpoints = new ArrayList<>();
        // REMOVED ALL spaces at the end of URL
        String gostBaseUrl = "https://api.gost.bankingapi.ru:8443";
        for (EndpointInfo endpoint : endpoints) {
            // Create new EndpointInfo with GOST baseUrl
            EndpointInfo gostEndpoint = new EndpointInfo(
                gostBaseUrl,
                endpoint.getPath(),
                endpoint.getMethod(),
                endpoint.getContentType(),
                endpoint.getRequestBody(),
                endpoint.isRequiresAuthentication()
            );
            gostEndpoints.add(gostEndpoint);
        }
        logger.info("Applied GOST gateway transformation to {} endpoints", gostEndpoints.size());
        return gostEndpoints;
    }
    
    /**
     * Logs the current progress of the scan.
     */
    private void logProgress() {
        int completed = completedTasks.get();
        int total = totalTasks.get();
        double percentComplete = (double) completed / total * 100;
        logger.info("Scan progress: {}% ({}/{} tasks completed)",
            String.format("%.1f", percentComplete), completed, total);
    }
    
    /**
     * Creates an empty scan result when no endpoints are found.
     *
     * @return An empty scan result
     */
    private ScanResult createEmptyScanResult() {
        scanEndTime = LocalDateTime.now();
        ScanResult result = new ScanResult(config.getTargetUrl(), List.of());
        result.setScanStartTime(scanStartTime);
        result.setScanEndTime(scanEndTime);
        return result;
    }
}