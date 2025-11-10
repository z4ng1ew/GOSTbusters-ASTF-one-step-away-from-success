// HttpResponse.java
package org.owasp.astf.core.http;

import java.util.List;
import java.util.Map;

/**
 * Represents an HTTP response with status code, headers, and body.
 */
public class HttpResponse {
    private final int statusCode;
    private final Map<String, List<String>> headers;
    private final String body;

    public HttpResponse(int statusCode, Map<String, List<String>> headers, String body) {
        this.statusCode = statusCode;
        this.headers = headers;
        this.body = body;
    }

    public int getStatusCode() {
        return statusCode;
    }

    public Map<String, List<String>> getHeaders() {
        return headers;
    }

    public String getBody() {
        return body;
    }

    // ✅ ДОБАВЛЕНО: getResponseBody() для совместимости
    public String getResponseBody() {
        return getBody();
    }

    public String getHeader(String headerName) {
        List<String> values = headers.get(headerName);
        if (values != null && !values.isEmpty()) {
            return values.get(0);
        }
        return null;
    }

    public boolean isSuccessful() {
        return statusCode >= 200 && statusCode < 300;
    }

    public boolean isRedirect() {
        return statusCode >= 300 && statusCode < 400;
    }

    public boolean isClientError() {
        return statusCode >= 400 && statusCode < 500;
    }

    public boolean isServerError() {
        return statusCode >= 500 && statusCode < 600;
    }
}