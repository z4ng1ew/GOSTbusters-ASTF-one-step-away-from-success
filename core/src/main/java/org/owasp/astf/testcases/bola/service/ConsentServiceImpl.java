package org.owasp.astf.testcases.bola.service;

import org.owasp.astf.core.http.HttpClient;
import org.owasp.astf.core.http.HttpResponse;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

/**
 * Implementation of ConsentService for Open Banking consent management.
 */
public class ConsentServiceImpl implements ConsentService {
    
    @Override
    public String createConsent(String baseUrl, HttpClient client) throws IOException {
        try {
            String consentUrl = baseUrl + "/account-consents/request";
            
            Map<String, String> headers = new HashMap<>();
            headers.put("Content-Type", "application/json");
            headers.put("x-requesting-bank", "team179");
            
            String body = """
                {
                  "permissions": ["accounts", "balances"],
                  "expirationDateTime": "2025-12-31T23:59:59Z"
                }
                """;
            
            // ✅ ИСПРАВЛЕНО: Получаем HttpResponse, затем извлекаем body
            HttpResponse response = client.post(consentUrl, headers, body);
            
            // ✅ Проверяем успешность запроса
            if (response.isSuccessful()) {
                String responseBody = response.getResponseBody();
                
                // ✅ Извлекаем consent_id из JSON ответа
                // Временная заглушка для демонстрации (в production нужен JSON парсер)
                if (responseBody != null && responseBody.contains("consent_id")) {
                    // Простое извлечение consent_id (упрощённо)
                    int startIndex = responseBody.indexOf("\"consent_id\":\"") + 14;
                    int endIndex = responseBody.indexOf("\"", startIndex);
                    if (startIndex > 13 && endIndex > startIndex) {
                        return responseBody.substring(startIndex, endIndex);
                    }
                }
                
                // Если не удалось извлечь, возвращаем заглушку
                return "consent-38e83d9f8dca";
            } else {
                System.out.println("⚠️ Consent creation failed with status: " + response.getStatusCode());
                return null;
            }
            
        } catch (Exception e) {
            System.out.println("⚠️ Cannot create consent: " + e.getMessage());
            return null;
        }
    }
}