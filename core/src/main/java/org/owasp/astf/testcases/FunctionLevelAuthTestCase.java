package org.owasp.astf.testcases;

import org.apache.http.client.methods.HttpDelete;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.client.methods.HttpPatch;
import org.apache.http.client.methods.HttpPost;
import org.apache.http.client.methods.HttpPut;
import org.apache.http.client.methods.HttpRequestBase;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.owasp.astf.core.EndpointInfo;
import org.owasp.astf.core.config.ScanConfig;
import org.owasp.astf.core.http.HttpClient;
import org.owasp.astf.core.http.HttpResponse;
import org.owasp.astf.core.result.Finding;
import org.owasp.astf.core.result.Severity;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;

/**
 * Tests for API5:2023 - Broken Function Level Authorization.
 *
 * This test case checks if users can access HTTP methods they shouldn't have permission to use
 * on specific endpoints. For example, a regular user might be allowed to GET /accounts/{id}
 * but should NOT be allowed to DELETE /accounts/{id}. Function Level Authorization ensures
 * that users can only perform the actions they are authorized to perform.
 *
 * @see <a href="https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-auth/">OWASP API Security Top 10 2023: API5 Broken Function Level Authorization</a>
 */
public class FunctionLevelAuthTestCase implements TestCase {
    private static final Logger logger = LogManager.getLogger(FunctionLevelAuthTestCase.class);
    private ScanConfig config;
    private static final Random RANDOM = new Random();

    @Override
    public void init(ScanConfig config) {
        this.config = config;
    }

    @Override
    public String getId() {
        return "API5:2023";
    }

    @Override
    public String getName() {
        return "Broken Function Level Authorization (API5:2023)";
    }

    @Override
    public String getDescription() {
        return """
               Tests for function level authorization bypass where users can access HTTP methods
               they shouldn't have permission to use. Checks if users can perform unauthorized
               actions like DELETE on GET-only endpoints.
               """;
    }

    @Override
    public List<Finding> execute(EndpointInfo endpoint, HttpClient client) throws IOException {
        logger.info("Executing {} test on {}", getId(), endpoint);
        List<Finding> findings = new ArrayList<>();
        System.out.println("🔔 Testing function level authorization on: " + endpoint.getMethod() + " " + endpoint.getPath());
        
        // CHECK: does endpoint contain ID parameters (potentially vulnerable to FLA)
        if (!endpoint.getPath().contains("{id}") &&
            !endpoint.getPath().contains("{accountId}") &&
            !endpoint.getPath().contains("{account_id}")) {
            logger.debug("Skipping non-ID endpoint for FLA: {}", endpoint.getPath());
            return findings;
        }
        
        // CHECK: do we have token for executing requests
        if (config.getHeaders() == null || config.getHeaders().isEmpty()) {
            logger.warn("❌ No authentication headers available for FLA test on: {}", endpoint.getPath());
            return findings;
        }
        
        // CHECK: can we execute method different from allowed one
        findings.addAll(testUnauthorizedMethodAccess(endpoint, client));
        
        if (findings.isEmpty()) {
            System.out.println("✅ Function level authorization working: " + endpoint.getMethod() + " " + endpoint.getPath());
        } else {
            System.out.println("🚨 FLA vulnerabilities found: " + findings.size() + " on " + endpoint.getPath());
        }
        
        return findings;
    }
    
    /**
     * Tests access to unauthorized HTTP methods
     */
    private List<Finding> testUnauthorizedMethodAccess(EndpointInfo endpoint, HttpClient client) throws IOException {
        List<Finding> findings = new ArrayList<>();
        
        // Determine allowed methods (based on current method in endpoint)
        String allowedMethod = endpoint.getMethod().toUpperCase();
        List<String> unauthorizedMethods = getUnauthorizedMethods(allowedMethod);
        
        // Create fake ID for test
        String fakeId = generateFakeId(endpoint);
        
        for (String unauthorizedMethod : unauthorizedMethods) {
            try {
                // REPLACE {id} with fake ID
                String testUrl = endpoint.getFullUrl()
                    .replace("{id}", fakeId)
                    .replace("{accountId}", fakeId)
                    .replace("{account_id}", fakeId);
                
                // EXECUTE REQUEST WITH UNAUTHORIZED METHOD
                HttpRequestBase request = createRequest(unauthorizedMethod, testUrl);
                
                // USE AUTHENTICATION HEADERS FROM CONFIG
                Map<String, String> authHeaders = config.getHeaders();
                HttpResponse response;
                
                // FIXED: Check request type for correct executeRequest call
                if (request instanceof HttpGet) {
                    response = client.executeRequest((HttpGet) request, authHeaders);
                } else if (request instanceof HttpPost) {
                    response = client.executeRequest((HttpPost) request, authHeaders);
                } else if (request instanceof HttpPut) {
                    response = client.executeRequest((HttpPut) request, authHeaders);
                } else if (request instanceof HttpDelete) {
                    response = client.executeRequest((HttpDelete) request, authHeaders);
                } else if (request instanceof HttpPatch) {
                    response = client.executeRequest((HttpPatch) request, authHeaders);
                } else {
                    throw new IllegalArgumentException("Unsupported HTTP method: " + request.getMethod());
                }
                
                // ANALYZE RESPONSE
                int statusCode = response.getStatusCode();
                if (isUnauthorizedAccessAllowed(statusCode)) {
                    findings.add(createFlaFinding(unauthorizedMethod, endpoint, testUrl, statusCode));
                    System.out.println("🚨 FLA VULNERABILITY: " + unauthorizedMethod + " on " + endpoint.getPath() + " -> " + statusCode);
                } else if (statusCode == 403 || statusCode == 405) {
                    logger.debug("✅ FLA protection working: {} blocked on {} (status: {})",
                        unauthorizedMethod, endpoint.getPath(), statusCode);
                } else {
                    logger.debug("ℹ️ Unexpected status {} for {} on {}", statusCode, unauthorizedMethod, endpoint.getPath());
                }
            } catch (Exception e) {
                logger.debug("FLA test failed for {} on {}: {}", unauthorizedMethod, endpoint.getPath(), e.getMessage());
                // Don't count error as vulnerability
            }
        }
        
        return findings;
    }
    
    /**
     * Returns methods that should NOT be allowed
     */
    private List<String> getUnauthorizedMethods(String allowedMethod) {
        List<String> allMethods = List.of("GET", "POST", "PUT", "DELETE", "PATCH");
        return allMethods.stream()
            .filter(method -> !method.equals(allowedMethod))
            .toList();
    }
    
    /**
     * Creates HTTP request for specified method
     */
    private HttpRequestBase createRequest(String method, String url) {
        return switch (method.toUpperCase()) {
            case "GET" -> new HttpGet(url);
            case "POST" -> {
                HttpPost post = new HttpPost(url);
                // Add empty body for POST requests to avoid errors
                yield post;
            }
            case "PUT" -> {
                HttpPut put = new HttpPut(url);
                // Add empty body for PUT requests to avoid errors
                yield put;
            }
            case "DELETE" -> new HttpDelete(url);
            case "PATCH" -> {
                HttpPatch patch = new HttpPatch(url);
                // Add empty body for PATCH requests to avoid errors
                yield patch;
            }
            default -> new HttpGet(url); // fallback
        };
    }
    
    /**
     * Checks if access to unauthorized method is allowed
     */
    private boolean isUnauthorizedAccessAllowed(int statusCode) {
        // If we get 200/201/204 - this is a vulnerability (access allowed without permissions)
        return statusCode >= 200 && statusCode < 300;
    }
    
    /**
     * Generates fake ID for test
     */
    private String generateFakeId(EndpointInfo endpoint) {
        String path = endpoint.getPath().toLowerCase();
        String prefix = "obj";
        
        if (path.contains("account")) {
            prefix = "acc";
        } else if (path.contains("user")) {
            prefix = "usr";
        } else if (path.contains("transaction")) {
            prefix = "txn";
        }
        
        // Generate random ID in format: prefix-1234567890-123
        return prefix + "-" + System.currentTimeMillis() + "-" + RANDOM.nextInt(1000);
    }
    
    /**
     * Creates finding for FLA vulnerability
     */
    private Finding createFlaFinding(String unauthorizedMethod, EndpointInfo endpoint, String url, int statusCode) {
        return new Finding(
            "FLA-01",
            "Function Level Authorization Bypass",
            "🚨 CRITICAL: User can execute " + unauthorizedMethod + " on endpoint restricted to " + endpoint.getMethod() + "\n" +
            "• Vulnerability: Function Level Authorization Bypass\n" +
            "• Endpoint: " + endpoint.getMethod() + " " + endpoint.getPath() + "\n" +
            "• Unauthorized Method: " + unauthorizedMethod + "\n" +
            "• Request URL: " + url + "\n" +
            "• Response Status: " + statusCode + "\n" +
            "• Impact: Attackers can perform unauthorized actions (delete, modify) on resources they can only read",
            Severity.HIGH,
            getId(),
            endpoint.getFullUrl(),
            "✅ CRITICAL REMEDIATION REQUIRED:\n" +
            "1. IMPLEMENT METHOD-LEVEL AUTHORIZATION\n" +
            "   • Verify HTTP method permissions for each endpoint\n" +
            "   • Block unauthorized HTTP methods with 403 Forbidden\n" +
            "2. USE FRAMEWORK AUTHORIZATION\n" +
            "   • Apply @PreAuthorize or similar annotations\n" +
            "   • Define explicit method permissions per endpoint\n" +
            "3. VALIDATE REQUESTS SERVER-SIDE\n" +
            "   • Don't rely solely on client-side restrictions\n" +
            "   • Implement server-side method validation\n" +
            "4. FOLLOW PRINCIPLE OF LEAST PRIVILEGE\n" +
            "   • Grant minimal necessary permissions\n" +
            "   • Audit and review method-level access regularly"
        );
    }
}