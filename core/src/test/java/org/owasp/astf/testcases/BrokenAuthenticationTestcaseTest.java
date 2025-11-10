package org.owasp.astf.testcases;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;
import org.owasp.astf.core.EndpointInfo;
import org.owasp.astf.core.config.ScanConfig;
import org.owasp.astf.core.http.HttpClient;
import org.owasp.astf.core.http.HttpResponse;
import org.owasp.astf.core.result.Finding;
import org.owasp.astf.core.result.Severity;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

/**
 * Tests for API2:2023 - Broken Authentication.
 * 
 * This test class verifies the BrokenAuthenticationTestCase implementation.
 * It tests various scenarios including:
 * - Authentication bypass attempts
 * - Weak authentication mechanisms
 * - Session token vulnerabilities
 * - Insecure password policies
 * - Missing rate limiting
 */
public class BrokenAuthenticationTestcaseTest {
    @Mock
    private HttpClient mockHttpClient;
    
    @Mock
    private ScanConfig mockConfig;
    
    private BrokenAuthenticationTestCase testCase;
    private EndpointInfo endpointInfo;
    
    @BeforeEach
    void setUp() {
        MockitoAnnotations.openMocks(this);
        testCase = new BrokenAuthenticationTestCase();
        endpointInfo = new EndpointInfo("GET", "/api/users", "/api/users");
    }
    
    @Test
    @DisplayName("Should have correct test case ID and name")
    void shouldHaveCorrectIdAndName() {
        assertEquals("API2:2023-Broken-Auth", testCase.getId());
        assertEquals("Broken Authentication Test", testCase.getName());
        assertEquals("Tests for API2:2023 - Broken Authentication", testCase.getDescription());
        // ✅ ИСПРАВЛЕНО: Предполагаем, что getDefaultSeverity() возвращает Severity
        assertEquals(Severity.HIGH, testCase.getDefaultSeverity());
    }
    
    @Test
    @DisplayName("Should not be applicable for excluded endpoints")
    void shouldNotBeApplicableForExcludedEndpoints() {
        // Endpoints that should be excluded
        List<String> excludedEndpoints = List.of(
            "/oauth/token",
            "/auth/login",
            "/auth/logout",
            "/auth/refresh",
            "/login",
            "/logout",
            "/token"
        );
        
        for (String endpoint : excludedEndpoints) {
            EndpointInfo info = new EndpointInfo("GET", endpoint, endpoint);
            // ✅ ИСПРАВЛЕНО: isApplicable() принимает только EndpointInfo
            assertFalse(testCase.isApplicable(info), 
                "Should not be applicable for endpoint: " + endpoint);
        }
    }
    
    @Test
    @DisplayName("Should be applicable for regular API endpoints")
    void shouldBeApplicableForRegularEndpoints() {
        // Endpoints that should be applicable
        List<String> applicableEndpoints = List.of(
            "/api/users",
            "/api/accounts",
            "/api/transactions",
            "/api/profile",
            "/v1/data"
        );
        
        for (String endpoint : applicableEndpoints) {
            EndpointInfo info = new EndpointInfo("GET", endpoint, endpoint);
            // ✅ ИСПРАВЛЕНО: isApplicable() принимает только EndpointInfo
            assertTrue(testCase.isApplicable(info), 
                "Should be applicable for endpoint: " + endpoint);
        }
    }
    
    @Test
    @DisplayName("Should detect authentication bypass with 200 status")
    void shouldDetectAuthenticationBypassWith200Status() throws IOException {
        // Create mock response with 200 status
        // ✅ ИСПРАВЛЕНО: Используем правильный конструктор HttpResponse (3 аргумента)
        Map<String, List<String>> headers = Collections.singletonMap("Content-Type", List.of("application/json"));
        HttpResponse mockResponse = new HttpResponse(200, headers, "{\"id\":\"123\",\"name\":\"John Doe\"}");
        
        when(mockHttpClient.get(anyString(), anyMap())).thenReturn(mockResponse);
        when(mockConfig.getAuthHeader()).thenReturn("Bearer valid-token");
        
        // ✅ ИСПРАВЛЕНО: execute() принимает только 2 аргумента (EndpointInfo, HttpClient)
        List<Finding> findings = testCase.execute(endpointInfo, mockHttpClient);
        
        // Should find authentication bypass
        assertTrue(findings.stream()
            .anyMatch(f -> f.getSeverity() == Severity.HIGH && 
                          f.getTitle().contains("Authentication Bypass")));
    }
    
    @Test
    @DisplayName("Should detect weak authentication with predictable tokens")
    void shouldDetectWeakAuthenticationWithPredictableTokens() throws IOException {
        // Mock response for predictable token test
        // ✅ ИСПРАВЛЕНО: Используем правильный конструктор HttpResponse (3 аргумента)
        Map<String, List<String>> headers = Collections.singletonMap("Content-Type", List.of("application/json"));
        HttpResponse successResponse = new HttpResponse(200, headers, "{\"token\":\"abc123def456ghi789\"}");
        HttpResponse validResponse = new HttpResponse(200, headers, "{\"data\":\"sensitive\"}");
        
        // Setup mock to return predictable token first, then test with it
        when(mockHttpClient.post(anyString(), anyMap(), anyString(), anyString()))
            .thenReturn(successResponse);
        when(mockHttpClient.get(anyString(), anyMap()))
            .thenReturn(validResponse);
        when(mockConfig.getAuthHeader()).thenReturn(null);
        
        // ✅ ИСПРАВЛЕНО: execute() принимает только 2 аргумента (EndpointInfo, HttpClient)
        List<Finding> findings = testCase.execute(endpointInfo, mockHttpClient);
        
        // Should find weak authentication
        assertTrue(findings.stream()
            .anyMatch(f -> f.getSeverity() == Severity.MEDIUM && 
                          f.getTitle().contains("Weak Authentication")));
    }
    
    @Test
    @DisplayName("Should detect missing rate limiting")
    void shouldDetectMissingRateLimiting() throws IOException {
        // Mock multiple requests with same response (no rate limiting)
        // ✅ ИСПРАВЛЕНО: Используем правильный конструктор HttpResponse (3 аргумента)
        Map<String, List<String>> headers = Collections.singletonMap("Content-Type", List.of("application/json"));
        HttpResponse mockResponse = new HttpResponse(200, headers, "{\"message\":\"success\"}");
        
        when(mockHttpClient.get(anyString(), anyMap())).thenReturn(mockResponse);
        when(mockConfig.getAuthHeader()).thenReturn("Bearer invalid-token");
        
        // ✅ ИСПРАВЛЕНО: execute() принимает только 2 аргумента (EndpointInfo, HttpClient)
        List<Finding> findings = testCase.execute(endpointInfo, mockHttpClient);
        
        // Should find rate limiting issue
        assertTrue(findings.stream()
            .anyMatch(f -> f.getSeverity() == Severity.MEDIUM && 
                          f.getTitle().contains("Rate Limiting")));
    }
    
    @Test
    @DisplayName("Should handle authentication with custom headers")
    void shouldHandleAuthenticationWithCustomHeaders() throws IOException {
        // Mock response with custom auth header
        // ✅ ИСПРАВЛЕНО: Используем правильный конструктор HttpResponse (3 аргумента)
        Map<String, List<String>> headers = Collections.singletonMap("Authorization", List.of("Bearer custom-token"));
        HttpResponse mockResponse = new HttpResponse(200, headers, "{\"data\":\"protected\"}");
        
        when(mockHttpClient.get(anyString(), anyMap())).thenReturn(mockResponse);
        when(mockConfig.getAuthHeader()).thenReturn("CustomAuth custom-value");
        
        // ✅ ИСПРАВЛЕНО: execute() принимает только 2 аргумента (EndpointInfo, HttpClient)
        List<Finding> findings = testCase.execute(endpointInfo, mockHttpClient);
        
        // Should handle custom auth headers properly
        assertNotNull(findings);
    }
    
    @Test
    @DisplayName("Should detect insecure password policies")
    void shouldDetectInsecurePasswordPolicies() throws IOException {
        // Mock response for password policy check
        // ✅ ИСПРАВЛЕНО: Используем правильный конструктор HttpResponse (3 аргумента)
        Map<String, List<String>> headers = Collections.singletonMap("Content-Type", List.of("application/json"));
        HttpResponse mockResponse = new HttpResponse(200, headers, "{\"minLength\":6,\"requireSpecialChar\":false,\"requireNumbers\":false}");
        
        when(mockHttpClient.get(anyString(), anyMap())).thenReturn(mockResponse);
        when(mockConfig.getAuthHeader()).thenReturn("Bearer valid-token");
        
        // ✅ ИСПРАВЛЕНО: execute() принимает только 2 аргумента (EndpointInfo, HttpClient)
        List<Finding> findings = testCase.execute(endpointInfo, mockHttpClient);
        
        // Should find weak password policy
        assertTrue(findings.stream()
            .anyMatch(f -> f.getSeverity() == Severity.MEDIUM && 
                          f.getTitle().contains("Weak Password Policy")));
    }
    
    @Test
    @DisplayName("Should handle null responses gracefully")
    void shouldHandleNullResponsesGracefully() throws IOException {
        when(mockHttpClient.get(anyString(), anyMap())).thenReturn(null);
        when(mockConfig.getAuthHeader()).thenReturn("Bearer valid-token");
        
        assertDoesNotThrow(() -> {
            // ✅ ИСПРАВЛЕНО: execute() принимает только 2 аргумента (EndpointInfo, HttpClient)
            List<Finding> findings = testCase.execute(endpointInfo, mockHttpClient);
            assertNotNull(findings);
        });
    }
    
    @Test
    @DisplayName("Should detect session token vulnerabilities")
    void shouldDetectSessionTokenVulnerabilities() throws IOException {
        // Mock responses for session token testing
        // ✅ ИСПРАВЛЕНО: Используем правильный конструктор HttpResponse (3 аргумента)
        Map<String, List<String>> headers1 = Collections.singletonMap("Content-Type", List.of("application/json"));
        HttpResponse loginResponse = new HttpResponse(200, headers1, "{\"sessionId\":\"1234567890abcdef\"}");
        HttpResponse accessResponse = new HttpResponse(200, headers1, "{\"data\":\"sensitive\"}");
        
        when(mockHttpClient.post(anyString(), anyMap(), anyString(), anyString()))
            .thenReturn(loginResponse);
        when(mockHttpClient.get(anyString(), anyMap()))
            .thenReturn(accessResponse);
        when(mockConfig.getAuthHeader()).thenReturn(null);
        
        // ✅ ИСПРАВЛЕНО: execute() принимает только 2 аргумента (EndpointInfo, HttpClient)
        List<Finding> findings = testCase.execute(endpointInfo, mockHttpClient);
        
        // Should find session token issues
        assertTrue(findings.stream()
            .anyMatch(f -> f.getSeverity() == Severity.HIGH && 
                          f.getTitle().contains("Session Token")));
    }
    
    @Test
    @DisplayName("Should handle HTTP client exceptions")
    void shouldHandleHttpClientExceptions() throws IOException {
        when(mockHttpClient.get(anyString(), anyMap())).thenThrow(new IOException("Connection failed"));
        when(mockConfig.getAuthHeader()).thenReturn("Bearer valid-token");
        
        assertDoesNotThrow(() -> {
            // ✅ ИСПРАВЛЕНО: execute() принимает только 2 аргумента (EndpointInfo, HttpClient)
            List<Finding> findings = testCase.execute(endpointInfo, mockHttpClient);
            assertNotNull(findings);
        });
    }
    
    @ParameterizedTest
    @MethodSource("provideHttpMethods")
    @DisplayName("Should work with different HTTP methods")
    void shouldWorkWithDifferentHttpMethods(String method) throws IOException {
        EndpointInfo methodEndpoint = new EndpointInfo(method, "/api/test", "/api/test");
        
        // ✅ ИСПРАВЛЕНО: Используем правильный конструктор HttpResponse (3 аргумента)
        Map<String, List<String>> headers = Collections.singletonMap("Content-Type", List.of("application/json"));
        HttpResponse mockResponse = new HttpResponse(200, headers, "{\"result\":\"success\"}");
        
        when(mockHttpClient.get(anyString(), anyMap())).thenReturn(mockResponse);
        when(mockConfig.getAuthHeader()).thenReturn("Bearer valid-token");
        
        // ✅ ИСПРАВЛЕНО: execute() принимает только 2 аргумента (EndpointInfo, HttpClient)
        List<Finding> findings = testCase.execute(methodEndpoint, mockHttpClient);
        
        assertNotNull(findings);
    }
    
    private static Stream<Arguments> provideHttpMethods() {
        return Stream.of(
            Arguments.of("GET"),
            Arguments.of("POST"),
            Arguments.of("PUT"),
            Arguments.of("DELETE"),
            Arguments.of("PATCH")
        );
    }
    
    @Test
    @DisplayName("Should detect JWT token vulnerabilities")
    void shouldDetectJWTVulnerabilities() throws IOException {
        // Mock JWT-related responses
        // ✅ ИСПРАВЛЕНО: Используем правильный конструктор HttpResponse (3 аргумента)
        Map<String, List<String>> headers = Collections.singletonMap("Content-Type", List.of("application/json"));
        HttpResponse tokenResponse = new HttpResponse(200, headers, 
            "{\"token\":\"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\"}");
        
        when(mockHttpClient.post(anyString(), anyMap(), anyString(), anyString()))
            .thenReturn(tokenResponse);
        when(mockHttpClient.get(anyString(), anyMap()))
            .thenReturn(new HttpResponse(200, headers, "{\"data\":\"protected\"}"));
        when(mockConfig.getAuthHeader()).thenReturn(null);
        
        // ✅ ИСПРАВЛЕНО: execute() принимает только 2 аргумента (EndpointInfo, HttpClient)
        List<Finding> findings = testCase.execute(endpointInfo, mockHttpClient);
        
        // Should find JWT-related issues
        assertTrue(findings.stream()
            .anyMatch(f -> f.getTitle().contains("JWT")));
    }
    
    @Test
    @DisplayName("Should detect OAuth vulnerabilities")
    void shouldDetectOAuthVulnerabilities() throws IOException {
        // Mock OAuth-related responses
        // ✅ ИСПРАВЛЕНО: Используем правильный конструктор HttpResponse (3 аргумента)
        Map<String, List<String>> headers = Collections.singletonMap("Content-Type", List.of("application/json"));
        HttpResponse oauthResponse = new HttpResponse(200, headers, 
            "{\"access_token\":\"oauth-token\",\"token_type\":\"Bearer\",\"expires_in\":3600}");
        
        when(mockHttpClient.post(anyString(), anyMap(), anyString(), anyString()))
            .thenReturn(oauthResponse);
        when(mockHttpClient.get(anyString(), anyMap()))
            .thenReturn(new HttpResponse(200, headers, "{\"data\":\"protected\"}"));
        when(mockConfig.getAuthHeader()).thenReturn(null);
        
        // ✅ ИСПРАВЛЕНО: execute() принимает только 2 аргумента (EndpointInfo, HttpClient)
        List<Finding> findings = testCase.execute(endpointInfo, mockHttpClient);
        
        // Should find OAuth-related issues
        assertTrue(findings.stream()
            .anyMatch(f -> f.getTitle().contains("OAuth")));
    }
    
    @Test
    @DisplayName("Should handle malformed JSON responses")
    void shouldHandleMalformedJsonResponses() throws IOException {
        // ✅ ИСПРАВЛЕНО: Используем правильный конструктор HttpResponse (3 аргумента)
        Map<String, List<String>> headers = Collections.singletonMap("Content-Type", List.of("application/json"));
        HttpResponse mockResponse = new HttpResponse(200, headers, "{malformed json response"); // Intentionally malformed JSON
        
        when(mockHttpClient.get(anyString(), anyMap())).thenReturn(mockResponse);
        when(mockConfig.getAuthHeader()).thenReturn("Bearer valid-token");
        
        assertDoesNotThrow(() -> {
            // ✅ ИСПРАВЛЕНО: execute() принимает только 2 аргумента (EndpointInfo, HttpClient)
            List<Finding> findings = testCase.execute(endpointInfo, mockHttpClient);
            assertNotNull(findings);
        });
    }
    
    @Test
    @DisplayName("Should detect insecure session management")
    void shouldDetectInsecureSessionManagement() throws IOException {
        // Mock session-related responses
        // ✅ ИСПРАВЛЕНО: Используем правильный конструктор HttpResponse (3 аргумента)
        Map<String, List<String>> headers = new HashMap<>();
        headers.put("Content-Type", List.of("application/json"));
        headers.put("Set-Cookie", List.of("JSESSIONID=abc123; Path=/; HttpOnly=false"));
        HttpResponse sessionResponse = new HttpResponse(200, headers, 
            "{\"sessionId\":\"abc123\",\"secure\":false,\"httpOnly\":false}");
        
        when(mockHttpClient.get(anyString(), anyMap())).thenReturn(sessionResponse);
        when(mockConfig.getAuthHeader()).thenReturn("Bearer valid-token");
        
        // ✅ ИСПРАВЛЕНО: execute() принимает только 2 аргумента (EndpointInfo, HttpClient)
        List<Finding> findings = testCase.execute(endpointInfo, mockHttpClient);
        
        // Should find session management issues
        assertTrue(findings.stream()
            .anyMatch(f -> f.getSeverity() == Severity.HIGH && 
                          f.getTitle().contains("Session")));
    }
    
    @Test
    @DisplayName("Should detect missing authentication headers")
    void shouldDetectMissingAuthenticationHeaders() throws IOException {
        // Mock response when no auth header is provided
        // ✅ ИСПРАВЛЕНО: Используем правильный конструктор HttpResponse (3 аргумента)
        Map<String, List<String>> headers = Collections.singletonMap("Content-Type", List.of("application/json"));
        HttpResponse unauthorizedResponse = new HttpResponse(200, headers, "{\"data\":\"sensitive\"}"); // 200 instead of 401 indicates missing auth
        
        when(mockHttpClient.get(anyString(), anyMap())).thenReturn(unauthorizedResponse);
        when(mockConfig.getAuthHeader()).thenReturn(null);
        
        // ✅ ИСПРАВЛЕНО: execute() принимает только 2 аргумента (EndpointInfo, HttpClient)
        List<Finding> findings = testCase.execute(endpointInfo, mockHttpClient);
        
        // Should find missing authentication
        assertTrue(findings.stream()
            .anyMatch(f -> f.getSeverity() == Severity.HIGH && 
                          f.getTitle().contains("Authentication")));
    }
    
    @Test
    @DisplayName("Should handle different content types")
    void shouldHandleDifferentContentTypes() throws IOException {
        // Test with different content types
        Map<String, List<String>> headersWithJson = Collections.singletonMap("Content-Type", List.of("application/json"));
        Map<String, List<String>> headersWithXml = Collections.singletonMap("Content-Type", List.of("application/xml"));
        Map<String, List<String>> headersWithText = Collections.singletonMap("Content-Type", List.of("text/plain"));
        
        for (Map<String, List<String>> headers : List.of(headersWithJson, headersWithXml, headersWithText)) {
            // ✅ ИСПРАВЛЕНО: Используем правильный конструктор HttpResponse (3 аргумента)
            HttpResponse mockResponse = new HttpResponse(200, headers, "{\"result\":\"success\"}");
            
            when(mockHttpClient.get(anyString(), anyMap())).thenReturn(mockResponse);
            when(mockConfig.getAuthHeader()).thenReturn("Bearer valid-token");
            
            assertDoesNotThrow(() -> {
                // ✅ ИСПРАВЛЕНО: execute() принимает только 2 аргумента (EndpointInfo, HttpClient)
                List<Finding> findings = testCase.execute(endpointInfo, mockHttpClient);
                assertNotNull(findings);
            });
        }
    }
    
    @Test
    @DisplayName("Should detect authentication bypass with status code manipulation")
    void shouldDetectAuthBypassWithStatusCodeManipulation() throws IOException {
        // Test where endpoint returns 200 for unauthorized access
        // ✅ ИСПРАВЛЕНО: Используем правильный конструктор HttpResponse (3 аргумента)
        Map<String, List<String>> headers = Collections.singletonMap("Content-Type", List.of("application/json"));
        HttpResponse bypassResponse = new HttpResponse(200, headers, "{\"userId\":\"123\",\"admin\":true}");
        
        when(mockHttpClient.get(anyString(), anyMap())).thenReturn(bypassResponse);
        when(mockConfig.getAuthHeader()).thenReturn(null); // No auth provided but still gets data
        
        // ✅ ИСПРАВЛЕНО: execute() принимает только 2 аргумента (EndpointInfo, HttpClient)
        List<Finding> findings = testCase.execute(endpointInfo, mockHttpClient);
        
        // Should find authentication bypass
        assertTrue(findings.stream()
            .anyMatch(f -> f.getSeverity() == Severity.HIGH && 
                          f.getTitle().contains("Authentication Bypass")));
    }
    
    @Test
    @DisplayName("Should handle large response bodies")
    void shouldHandleLargeResponseBodies() throws IOException {
        // Create a large response body
        StringBuilder largeBody = new StringBuilder();
        for (int i = 0; i < 10000; i++) {
            largeBody.append("This is a large response body for testing purposes. ");
        }
        
        // ✅ ИСПРАВЛЕНО: Используем правильный конструктор HttpResponse (3 аргумента)
        Map<String, List<String>> headers = Collections.singletonMap("Content-Type", List.of("application/json"));
        HttpResponse largeResponse = new HttpResponse(200, headers, largeBody.toString());
        
        when(mockHttpClient.get(anyString(), anyMap())).thenReturn(largeResponse);
        when(mockConfig.getAuthHeader()).thenReturn("Bearer valid-token");
        
        assertDoesNotThrow(() -> {
            // ✅ ИСПРАВЛЕНО: execute() принимает только 2 аргумента (EndpointInfo, HttpClient)
            List<Finding> findings = testCase.execute(endpointInfo, mockHttpClient);
            assertNotNull(findings);
        });
    }
    
    @Test
    @DisplayName("Should detect weak crypto in authentication")
    void shouldDetectWeakCryptoInAuthentication() throws IOException {
        // Mock response with weak crypto indicators
        // ✅ ИСПРАВЛЕНО: Используем правильный конструктор HttpResponse (3 аргумента)
        Map<String, List<String>> headers = Collections.singletonMap("Content-Type", List.of("application/json"));
        HttpResponse cryptoResponse = new HttpResponse(200, headers, 
            "{\"token\":\"abc123def456ghi789\",\"algorithm\":\"MD5\"}");
        
        when(mockHttpClient.post(anyString(), anyMap(), anyString(), anyString()))
            .thenReturn(cryptoResponse);
        when(mockHttpClient.get(anyString(), anyMap()))
            .thenReturn(new HttpResponse(200, headers, "{\"data\":\"protected\"}"));
        when(mockConfig.getAuthHeader()).thenReturn(null);
        
        // ✅ ИСПРАВЛЕНО: execute() принимает только 2 аргумента (EndpointInfo, HttpClient)
        List<Finding> findings = testCase.execute(endpointInfo, mockHttpClient);
        
        // Should find weak crypto
        assertTrue(findings.stream()
            .anyMatch(f -> f.getSeverity() == Severity.HIGH && 
                          f.getTitle().contains("Weak Crypto")));
    }
}