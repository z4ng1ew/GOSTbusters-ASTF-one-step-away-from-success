package org.owasp.astf.integrations.providers.github;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.owasp.astf.core.EndpointInfo;
import org.owasp.astf.core.config.ScanConfig;
import org.owasp.astf.integrations.core.CIEnvironment;
import org.owasp.astf.integrations.core.ConfigAdapter;
import org.owasp.astf.integrations.detection.CIEnvironmentProvider;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Configuration adapter for GitHub Actions.
 * This class adapts scan configurations for GitHub Actions environments.
 */
public class GitHubActionsConfigAdapter implements CIEnvironmentProvider, ConfigAdapter {
    private static final Logger logger = LogManager.getLogger(GitHubActionsConfigAdapter.class);
    private static final String CONFIG_FILE_NAME = "astf-config.json";
    private static final ObjectMapper objectMapper = new ObjectMapper();

    @Override
    public String getName() {
        return "GitHub Actions";
    }

    @Override
    public boolean isApplicable() {
        return System.getenv("GITHUB_ACTIONS") != null || 
               System.getenv("GITHUB_WORKFLOW") != null;
    }

    @Override
    public CIEnvironment getEnvironment() {
        if (isApplicable()) {
            return new GitHubActionsEnvironment();
        }
        return null;
    }

    @Override
    public ScanConfig adapt(ScanConfig config, CIEnvironment environment) {
        logger.debug("Adapting configuration for GitHub Actions");

        ScanConfig adaptedConfig = new ScanConfig();

        adaptedConfig.setTargetUrl(config.getTargetUrl());
        adaptedConfig.setHeaders(new HashMap<>(config.getHeaders()));
        adaptedConfig.setEndpoints(new ArrayList<>(config.getEndpoints()));
        adaptedConfig.setThreads(config.getThreads());
        adaptedConfig.setTimeoutMinutes(config.getTimeoutMinutes());
        adaptedConfig.setDiscoveryEnabled(config.isDiscoveryEnabled());
        adaptedConfig.setEnabledTestCaseIds(new ArrayList<>(config.getEnabledTestCaseIds()));
        adaptedConfig.setDisabledTestCaseIds(new ArrayList<>(config.getDisabledTestCaseIds()));
        adaptedConfig.setOutputFormat(config.getOutputFormat());
        adaptedConfig.setOutputFile(config.getOutputFile());
        adaptedConfig.setVerbose(config.isVerbose());

        adaptedConfig.setClientId(config.getClientId());
        adaptedConfig.setClientSecret(config.getClientSecret());
        adaptedConfig.setBankId(config.getBankId());
        adaptedConfig.setConsentId(config.getConsentId());

        if (environment instanceof GitHubActionsEnvironment) {
            GitHubActionsEnvironment ghEnv = (GitHubActionsEnvironment) environment;
            if (ghEnv.isPullRequest()) {
                logger.info("Adapting configuration for pull request #{}", ghEnv.getPullRequestId().orElse("unknown"));

                String originalOutputFile = adaptedConfig.getOutputFile();
                if (originalOutputFile != null && !originalOutputFile.isEmpty()) {
                    String prNumber = ghEnv.getPullRequestId().orElse("unknown");
                    String newOutputFile = originalOutputFile.replace(".json", "-pr" + prNumber + ".json");
                    adaptedConfig.setOutputFile(newOutputFile);
                }

                if (ghEnv.isForkedRepository()) {
                    logger.info("Adapting configuration for forked repository pull request");
                    adaptedConfig.setDiscoveryEnabled(false);
                    adaptedConfig.setEndpoints(new ArrayList<>());

                    String baseUrl = config.getTargetUrl() != null ? config.getTargetUrl() : "http://localhost";
                    EndpointInfo safeEndpoint = new EndpointInfo(
                        baseUrl,
                        "/api/public", 
                        "GET",
                        "application/json",
                        null,
                        false
                    );
                    adaptedConfig.addEndpoint(safeEndpoint);
                }
            }
        }

        if (System.getenv("GITHUB_TOKEN") != null && 
            !adaptedConfig.getHeaders().containsKey("Authorization")) {
            adaptedConfig.addHeader("Authorization", "Bearer " + System.getenv("GITHUB_TOKEN"));
        }

        if (adaptedConfig.getOutputFile() == null || adaptedConfig.getOutputFile().isEmpty()) {
            String workspace = System.getenv("GITHUB_WORKSPACE");
            if (workspace != null) {
                adaptedConfig.setOutputFile(workspace + "/scan-results/scan-result.json");
            } else {
                adaptedConfig.setOutputFile("scan-results/scan-result.json");
            }
        }

        return adaptedConfig;
    }

    @Override
    public Optional<ScanConfig> loadFromFile(File configFile) {
        if (!configFile.exists() || !configFile.isFile()) {
            logger.warn("Configuration file does not exist: {}", configFile.getAbsolutePath());
            return Optional.empty();
        }

        try {
            JsonNode rootNode = objectMapper.readTree(configFile);
            return Optional.of(parseConfig(rootNode, null));
        } catch (IOException e) {
            logger.error("Failed to read configuration file: {}", e.getMessage());
            return Optional.empty();
        }
    }

    @Override
    public Optional<ScanConfig> loadFromEnvironment(CIEnvironment environment) {
        logger.debug("Loading configuration from GitHub Actions environment variables");

        ScanConfig config = new ScanConfig();
        boolean foundConfig = false;

        String targetUrl = System.getenv("ASTF_TARGET_URL");
        if (targetUrl != null && !targetUrl.isEmpty()) {
            config.setTargetUrl(targetUrl);
            foundConfig = true;
        }

        String authHeader = System.getenv("ASTF_AUTH_HEADER");
        if (authHeader != null && !authHeader.isEmpty()) {
            config.addHeader("Authorization", authHeader);
            foundConfig = true;
        }

        String threads = System.getenv("ASTF_THREADS");
        if (threads != null && !threads.isEmpty()) {
            try {
                config.setThreads(Integer.parseInt(threads));
                foundConfig = true;
            } catch (NumberFormatException e) {
                logger.warn("Invalid thread count: {}", threads);
            }
        }

        String timeout = System.getenv("ASTF_TIMEOUT");
        if (timeout != null && !timeout.isEmpty()) {
            try {
                config.setTimeoutMinutes(Integer.parseInt(timeout));
                foundConfig = true;
            } catch (NumberFormatException e) {
                logger.warn("Invalid timeout: {}", timeout);
            }
        }

        String discovery = System.getenv("ASTF_DISCOVERY_ENABLED");
        if (discovery != null && !discovery.isEmpty()) {
            config.setDiscoveryEnabled(Boolean.parseBoolean(discovery));
            foundConfig = true;
        }

        String outputFormat = System.getenv("ASTF_OUTPUT_FORMAT");
        if (outputFormat != null && !outputFormat.isEmpty()) {
            try {
                config.setOutputFormat(ScanConfig.OutputFormat.valueOf(outputFormat.toUpperCase()));
                foundConfig = true;
            } catch (IllegalArgumentException e) {
                logger.warn("Invalid output format: {}", outputFormat);
            }
        }

        String outputFile = System.getenv("ASTF_OUTPUT_FILE");
        if (outputFile != null && !outputFile.isEmpty()) {
            config.setOutputFile(outputFile);
            foundConfig = true;
        }

        String verbose = System.getenv("ASTF_VERBOSE");
        if (verbose != null && !verbose.isEmpty()) {
            config.setVerbose(Boolean.parseBoolean(verbose));
            foundConfig = true;
        }

        String clientId = System.getenv("ASTF_CLIENT_ID");
        String clientSecret = System.getenv("ASTF_CLIENT_SECRET");
        String bankId = System.getenv("ASTF_BANK_ID");
        
        if (clientId != null && clientSecret != null) {
            config.setClientId(clientId);
            config.setClientSecret(clientSecret);
            if (bankId != null) config.setBankId(bankId);
            foundConfig = true;
        }

        String enabledTests = System.getenv("ASTF_ENABLED_TESTS");
        if (enabledTests != null && !enabledTests.isEmpty()) {
            List<String> testIds = new ArrayList<>();
            for (String id : enabledTests.split(",")) {
                testIds.add(id.trim());
            }
            config.setEnabledTestCaseIds(testIds);
            foundConfig = true;
        }

        String disabledTests = System.getenv("ASTF_DISABLED_TESTS");
        if (disabledTests != null && !disabledTests.isEmpty()) {
            List<String> testIds = new ArrayList<>();
            for (String id : disabledTests.split(",")) {
                testIds.add(id.trim());
            }
            config.setDisabledTestCaseIds(testIds);
            foundConfig = true;
        }

        return foundConfig ? Optional.of(config) : Optional.empty();
    }

    @Override
    public ScanConfig createDefaultConfig(CIEnvironment environment) {
        logger.debug("Creating default configuration for GitHub Actions");

        ScanConfig config = new ScanConfig();

        String repoUrl = System.getenv("GITHUB_REPOSITORY");
        if (repoUrl != null && repoUrl.contains("/")) {
            config.setTargetUrl("https://vbank.open.bankingapi.ru");
        } else {
            config.setTargetUrl("https://localhost:8080");
        }

        config.setClientId("team179");
        config.setClientSecret("JJqqH33ePjnfCMlyHFfz9Px09SMWvzhO");
        config.setBankId("vbank");

        config.setThreads(5);
        config.setTimeoutMinutes(5);
        config.setDiscoveryEnabled(true);
        config.setOutputFormat(ScanConfig.OutputFormat.HTML);
        config.setVerbose(true);

        String workspace = System.getenv("GITHUB_WORKSPACE");
        String outputFile = workspace != null ? 
            workspace + "/scan-results/github-actions-scan.html" : 
            "scan-results/github-actions-scan.html";
        config.setOutputFile(outputFile);

        return config;
    }

    @Override
    public Map<String, String> validateConfig(ScanConfig config) {
        Map<String, String> issues = new HashMap<>();

        if (config.getTargetUrl() == null || config.getTargetUrl().isEmpty()) {
            issues.put("targetUrl", "Target URL is required");
        }

        if (config.getClientId() == null || config.getClientId().isEmpty()) {
            issues.put("clientId", "Open Banking Client ID is required for banking API testing");
        }
        if (config.getClientSecret() == null || config.getClientSecret().isEmpty()) {
            issues.put("clientSecret", "Open Banking Client Secret is required for banking API testing");
        }

        if (config.getThreads() <= 0) {
            issues.put("threads", "Thread count must be positive");
        }

        if (config.getTimeoutMinutes() <= 0) {
            issues.put("timeoutMinutes", "Timeout must be positive");
        }

        if (config.getOutputFile() != null && !config.getOutputFile().isEmpty()) {
            File outputFile = new File(config.getOutputFile());
            File parentDir = outputFile.getParentFile();
            if (parentDir != null && !parentDir.exists() && !parentDir.mkdirs()) {
                issues.put("outputFile", "Cannot create parent directories for output file");
            }
        }

        return issues;
    }

    @Override
    public ScanConfig sanitizeConfig(ScanConfig config) {
        ScanConfig sanitizedConfig = new ScanConfig();

        sanitizedConfig.setTargetUrl(config.getTargetUrl());
        sanitizedConfig.setThreads(config.getThreads());
        sanitizedConfig.setTimeoutMinutes(config.getTimeoutMinutes());
        sanitizedConfig.setDiscoveryEnabled(config.isDiscoveryEnabled());
        sanitizedConfig.setEnabledTestCaseIds(new ArrayList<>(config.getEnabledTestCaseIds()));
        sanitizedConfig.setDisabledTestCaseIds(new ArrayList<>(config.getDisabledTestCaseIds()));
        sanitizedConfig.setOutputFormat(config.getOutputFormat());
        sanitizedConfig.setOutputFile(config.getOutputFile());
        sanitizedConfig.setVerbose(config.isVerbose());
        sanitizedConfig.setEndpoints(new ArrayList<>(config.getEndpoints()));

        sanitizedConfig.setClientId(config.getClientId());
        sanitizedConfig.setClientSecret(config.getClientSecret());
        sanitizedConfig.setBankId(config.getBankId());
        sanitizedConfig.setConsentId(config.getConsentId());

        Map<String, String> sanitizedHeaders = new HashMap<>();
        for (Map.Entry<String, String> entry : config.getHeaders().entrySet()) {
            String key = entry.getKey();
            String value = entry.getValue();

            if (key.equalsIgnoreCase("Authorization") ||
                    key.equalsIgnoreCase("Cookie") ||
                    key.toLowerCase().contains("key") ||
                    key.toLowerCase().contains("token") ||
                    key.toLowerCase().contains("secret")) {
                value = "********";
            }

            sanitizedHeaders.put(key, value);
        }
        sanitizedConfig.setHeaders(sanitizedHeaders);

        return sanitizedConfig;
    }

    @Override
    public ScanConfig mergeConfigs(ScanConfig... configs) {
        if (configs.length == 0) {
            return new ScanConfig();
        }

        if (configs.length == 1) {
            return configs[0];
        }

        ScanConfig mergedConfig = new ScanConfig();
        mergedConfig.setHeaders(new HashMap<>());
        mergedConfig.setEndpoints(new ArrayList<>());
        mergedConfig.setEnabledTestCaseIds(new ArrayList<>());
        mergedConfig.setDisabledTestCaseIds(new ArrayList<>());

        for (ScanConfig config : configs) {
            if (config == null) continue;

            if (config.getTargetUrl() != null && !config.getTargetUrl().isEmpty()) {
                mergedConfig.setTargetUrl(config.getTargetUrl());
            }

            if (config.getHeaders() != null) {
                mergedConfig.getHeaders().putAll(config.getHeaders());
            }

            if (config.getEndpoints() != null) {
                for (EndpointInfo endpoint : config.getEndpoints()) {
                    if (!containsEndpoint(mergedConfig.getEndpoints(), endpoint)) {
                        mergedConfig.addEndpoint(endpoint);
                    }
                }
            }

            if (config.getThreads() > 0) {
                mergedConfig.setThreads(config.getThreads());
            }

            if (config.getTimeoutMinutes() > 0) {
                mergedConfig.setTimeoutMinutes(config.getTimeoutMinutes());
            }

            mergedConfig.setDiscoveryEnabled(config.isDiscoveryEnabled());
            mergedConfig.setVerbose(config.isVerbose());

            if (!config.getEnabledTestCaseIds().isEmpty()) {
                mergedConfig.setEnabledTestCaseIds(new ArrayList<>(config.getEnabledTestCaseIds()));
            }

            if (!config.getDisabledTestCaseIds().isEmpty()) {
                mergedConfig.setDisabledTestCaseIds(new ArrayList<>(config.getDisabledTestCaseIds()));
            }

            if (config.getOutputFormat() != null) {
                mergedConfig.setOutputFormat(config.getOutputFormat());
            }

            if (config.getOutputFile() != null && !config.getOutputFile().isEmpty()) {
                mergedConfig.setOutputFile(config.getOutputFile());
            }

            if (config.getClientId() != null) {
                mergedConfig.setClientId(config.getClientId());
            }
            if (config.getClientSecret() != null) {
                mergedConfig.setClientSecret(config.getClientSecret());
            }
            if (config.getBankId() != null) {
                mergedConfig.setBankId(config.getBankId());
            }
            if (config.getConsentId() != null) {
                mergedConfig.setConsentId(config.getConsentId());
            }
        }

        return mergedConfig;
    }

    @Override
    public String getConfigFileName() {
        return CONFIG_FILE_NAME;
    }

    @Override
    public ScanConfig convertFromPlatformFormat(Map<String, Object> platformConfig) {
        ScanConfig config = new ScanConfig();

        Object targetUrl = platformConfig.get("target-url");
        if (targetUrl != null) {
            config.setTargetUrl(targetUrl.toString());
        }

        Object clientId = platformConfig.get("client-id");
        Object clientSecret = platformConfig.get("client-secret");
        Object bankId = platformConfig.get("bank-id");
        
        if (clientId != null) {
            config.setClientId(clientId.toString());
        }
        if (clientSecret != null) {
            config.setClientSecret(clientSecret.toString());
        }
        if (bankId != null) {
            config.setBankId(bankId.toString());
        }

        Object authHeader = platformConfig.get("auth-header");
        if (authHeader != null) {
            config.addHeader("Authorization", authHeader.toString());
        }

        Object threads = platformConfig.get("threads");
        if (threads != null) {
            try {
                config.setThreads(Integer.parseInt(threads.toString()));
            } catch (NumberFormatException e) {
                logger.warn("Invalid thread count: {}", threads);
            }
        }

        Object timeout = platformConfig.get("timeout");
        if (timeout != null) {
            try {
                config.setTimeoutMinutes(Integer.parseInt(timeout.toString()));
            } catch (NumberFormatException e) {
                logger.warn("Invalid timeout: {}", timeout);
            }
        }

        Object discovery = platformConfig.get("discovery-enabled");
        if (discovery != null) {
            config.setDiscoveryEnabled(Boolean.parseBoolean(discovery.toString()));
        }

        Object outputFormat = platformConfig.get("output-format");
        if (outputFormat != null) {
            try {
                config.setOutputFormat(ScanConfig.OutputFormat.valueOf(outputFormat.toString().toUpperCase()));
            } catch (IllegalArgumentException e) {
                logger.warn("Invalid output format: {}", outputFormat);
            }
        }

        Object outputFile = platformConfig.get("output-file");
        if (outputFile != null) {
            config.setOutputFile(outputFile.toString());
        }

        Object verbose = platformConfig.get("verbose");
        if (verbose != null) {
            config.setVerbose(Boolean.parseBoolean(verbose.toString()));
        }

        Object enabledTests = platformConfig.get("enabled-tests");
        if (enabledTests != null) {
            List<String> testIds = new ArrayList<>();
            for (String id : enabledTests.toString().split(",")) {
                testIds.add(id.trim());
            }
            config.setEnabledTestCaseIds(testIds);
        }

        Object disabledTests = platformConfig.get("disabled-tests");
        if (disabledTests != null) {
            List<String> testIds = new ArrayList<>();
            for (String id : disabledTests.toString().split(",")) {
                testIds.add(id.trim());
            }
            config.setDisabledTestCaseIds(testIds);
        }

        return config;
    }

    private ScanConfig parseConfig(JsonNode rootNode, String baseUrl) {
        ScanConfig config = new ScanConfig();

        if (rootNode.has("targetUrl")) {
            config.setTargetUrl(rootNode.get("targetUrl").asText());
        }

        if (rootNode.has("threads")) {
            config.setThreads(rootNode.get("threads").asInt());
        }

        if (rootNode.has("timeoutMinutes")) {
            config.setTimeoutMinutes(rootNode.get("timeoutMinutes").asInt());
        }

        if (rootNode.has("discoveryEnabled")) {
            config.setDiscoveryEnabled(rootNode.get("discoveryEnabled").asBoolean());
        }

        if (rootNode.has("verbose")) {
            config.setVerbose(rootNode.get("verbose").asBoolean());
        }

        if (rootNode.has("outputFile")) {
            config.setOutputFile(rootNode.get("outputFile").asText());
        }

        if (rootNode.has("outputFormat")) {
            try {
                String formatStr = rootNode.get("outputFormat").asText();
                config.setOutputFormat(ScanConfig.OutputFormat.valueOf(formatStr.toUpperCase()));
            } catch (IllegalArgumentException e) {
                logger.warn("Invalid output format: {}", rootNode.get("outputFormat").asText());
            }
        }

        if (rootNode.has("clientId")) {
            config.setClientId(rootNode.get("clientId").asText());
        }
        if (rootNode.has("clientSecret")) {
            config.setClientSecret(rootNode.get("clientSecret").asText());
        }
        if (rootNode.has("bankId")) {
            config.setBankId(rootNode.get("bankId").asText());
        }
        if (rootNode.has("consentId")) {
            config.setConsentId(rootNode.get("consentId").asText());
        }

        if (rootNode.has("headers") && rootNode.get("headers").isObject()) {
            JsonNode headersNode = rootNode.get("headers");
            headersNode.fields().forEachRemaining(entry -> {
                config.addHeader(entry.getKey(), entry.getValue().asText());
            });
        }

        if (rootNode.has("enabledTestCaseIds") && rootNode.get("enabledTestCaseIds").isArray()) {
            List<String> enabledIds = new ArrayList<>();
            for (JsonNode idNode : rootNode.get("enabledTestCaseIds")) {
                enabledIds.add(idNode.asText());
            }
            config.setEnabledTestCaseIds(enabledIds);
        }

        if (rootNode.has("disabledTestCaseIds") && rootNode.get("disabledTestCaseIds").isArray()) {
            List<String> disabledIds = new ArrayList<>();
            for (JsonNode idNode : rootNode.get("disabledTestCaseIds")) {
                disabledIds.add(idNode.asText());
            }
            config.setDisabledTestCaseIds(disabledIds);
        }

        if (rootNode.has("endpoints") && rootNode.get("endpoints").isArray()) {
            for (JsonNode endpointNode : rootNode.get("endpoints")) {
                String path = endpointNode.has("path") ? endpointNode.get("path").asText() : null;
                String method = endpointNode.has("method") ? endpointNode.get("method").asText() : "GET";

                if (path != null && !path.isEmpty()) {
                    String contentType = endpointNode.has("contentType") ? endpointNode.get("contentType").asText() : "application/json";
                    String requestBody = endpointNode.has("requestBody") ? endpointNode.get("requestBody").asText() : null;
                    boolean requiresAuth = !endpointNode.has("requiresAuthentication") || endpointNode.get("requiresAuthentication").asBoolean();

                    String effectiveBaseUrl = baseUrl != null ? baseUrl : 
                        (config.getTargetUrl() != null ? config.getTargetUrl() : "http://localhost");
                    
                    EndpointInfo endpoint = new EndpointInfo(
                        effectiveBaseUrl,
                        path,
                        method,
                        contentType,
                        requestBody,
                        requiresAuth
                    );
                    config.addEndpoint(endpoint);
                }
            }
        }

        return config;
    }

    private boolean containsEndpoint(List<EndpointInfo> endpoints, EndpointInfo endpoint) {
        if (endpoints == null) return false;
        return endpoints.stream().anyMatch(e ->
                e.getPath().equals(endpoint.getPath()) &&
                        e.getMethod().equalsIgnoreCase(endpoint.getMethod())
        );
    }
}