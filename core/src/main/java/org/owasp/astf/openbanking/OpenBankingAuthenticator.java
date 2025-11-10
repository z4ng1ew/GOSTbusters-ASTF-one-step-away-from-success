package org.owasp.astf.openbanking;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.owasp.astf.core.config.ScanConfig;
import org.owasp.astf.core.http.HttpClient;
import org.owasp.astf.core.http.HttpResponse;

import java.util.*;

public class OpenBankingAuthenticator {
    private static final Logger logger = LogManager.getLogger(OpenBankingAuthenticator.class);
    private static final ObjectMapper objectMapper = new ObjectMapper();

    public static void setupAuth(ScanConfig config, HttpClient client) {
        try {
            logger.info("🔐 Authentication in Open Banking API for bank: {}", config.getBankId());
            
            // Step 1: Get bank_token via form submission
            Map<String, String> tokenParams = new HashMap<>();
            tokenParams.put("client_id", config.getClientId());
            tokenParams.put("client_secret", config.getClientSecret());
            
            // ✅ ИСПРАВЛЕНО: Формируем тело запроса как form-url-encoded
            String formBody = "client_id=" + config.getClientId() + "&client_secret=" + config.getClientSecret();
            
            // ✅ ИСПРАВЛЕНО: Используем post с Content-Type application/x-www-form-urlencoded
            HttpResponse tokenResponse = client.post(
                config.getTargetUrl() + "/auth/bank-token", // URL
                config.getHeaders(),                       // Headers (если есть)
                "application/x-www-form-urlencoded",       // Content-Type
                formBody                                   // Body
            );
            
            if (tokenResponse.getStatusCode() != 200) {
                throw new RuntimeException("Token acquisition failed. Status: " + tokenResponse.getStatusCode() + 
                                          ", Response: " + tokenResponse.getBody()); // ✅ ИСПРАВЛЕНО: getBody()
            }
            
            // ✅ ИСПРАВЛЕНО: Используем Jackson для парсинга JSON
            JsonNode tokenJson = objectMapper.readTree(tokenResponse.getBody()); // ✅ ИСПРАВЛЕНО: getBody()
            String token = tokenJson.get("access_token").asText(); // ✅ ИСПРАВЛЕНО: asText()
            logger.info("✅ Token acquired successfully");
            
            // Step 2: Create consent for data access
            logger.info("📋 Creating consent for data access");
            
            // ✅ ИСПРАВЛЕНО: Create JSON request body
            Map<String, Object> consentRequest = new HashMap<>();
            consentRequest.put("client_id", config.getClientId() + "-1");
            
            List<String> permissions = Arrays.asList(
                "ReadAccountsDetail",
                "ReadBalances", 
                "ReadTransactionsDetail"
            );
            consentRequest.put("permissions", permissions);
            
            consentRequest.put("reason", "Automated security testing for VTB API Hackathon 2025");
            consentRequest.put("requesting_bank", config.getClientId());
            consentRequest.put("requesting_bank_name", "Team 179 Security Scanner");
            
            // ✅ ИСПРАВЛЕНО: Convert Map to JSON string
            String consentRequestJson = objectMapper.writeValueAsString(consentRequest);
            
            Map<String, String> consentHeaders = new HashMap<>();
            consentHeaders.put("Authorization", "Bearer " + token);
            consentHeaders.put("X-Requesting-Bank", config.getClientId());
            consentHeaders.put("Content-Type", "application/json");
            
            // ✅ ИСПРАВЛЕНО: Use post with JSON body
            HttpResponse consentResponse = client.post(
                config.getTargetUrl() + "/account-consents/request", // URL
                consentHeaders,                                     // Headers
                "application/json",                                 // Content-Type
                consentRequestJson                                  // Body
            );
            
            if (consentResponse.getStatusCode() != 200) {
                throw new RuntimeException("Consent creation failed. Status: " + consentResponse.getStatusCode() + 
                                          ", Response: " + consentResponse.getBody()); // ✅ ИСПРАВЛЕНО: getBody()
            }
            
            // ✅ ИСПРАВЛЕНО: Use Jackson for consent response parsing
            JsonNode consentJson = objectMapper.readTree(consentResponse.getBody()); // ✅ ИСПРАВЛЕНО: getBody()
            String consentId = consentJson.get("consent_id").asText(); // ✅ ИСПРАВЛЕНО: asText()
            logger.info("✅ Consent created successfully. Consent ID: {}", consentId);
            
            // Step 3: Configure headers for all requests
            Map<String, String> authHeaders = new HashMap<>();
            authHeaders.put("Authorization", "Bearer " + token);
            authHeaders.put("X-Requesting-Bank", config.getClientId());
            authHeaders.put("X-Consent-Id", consentId);
            config.setHeaders(authHeaders);
            
            // ✅ ИСПРАВЛЕНО: Update HttpClient headers to reflect new authentication
            client.updateHeaders(authHeaders); // ✅ ИСПРАВЛЕНО: updateHeaders вместо updateHeaders
            
            logger.info("✅ Authentication completed. Headers configured for bank: {}", config.getBankId());
            
        } catch (Exception e) {
            logger.error("❌ CRITICAL AUTHENTICATION ERROR: {}", e.getMessage());
            logger.debug("Error details:", e);
            throw new RuntimeException("Failed to configure Open Banking API authentication: " + e.getMessage(), e);
        }
    }
}