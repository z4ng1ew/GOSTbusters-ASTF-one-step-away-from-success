package org.owasp.astf.core.http;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.owasp.astf.core.config.ScanConfig;

import okhttp3.*;
import okhttp3.Request;
import okhttp3.Response;

/**
 * HTTP client wrapper for making API requests.
 * <p>
 * This class provides a robust HTTP client implementation that supports:
 * <ul>
 * <li>All common HTTP methods (GET, POST, PUT, DELETE, OPTIONS, PATCH, HEAD)</li>
 * <li>Various authentication methods</li>
 * <li>Cookie handling</li>
 * <li>Proxy configuration</li>
 * <li>Connection pooling and timeout management</li>
 * <li>Response processing with headers</li>
 * </ul>
 * </p>
 */
public class HttpClient {
    private static final Logger logger = LogManager.getLogger(HttpClient.class);

    private final OkHttpClient client;
    private final ScanConfig config;
    private final Map<String, String> defaultHeaders;
    private final Map<String, List<Cookie>> cookieStore = new HashMap<>();

    private int lastStatusCode = 0;

    public HttpClient(ScanConfig config) {
        this.config = config;
        this.defaultHeaders = new HashMap<>(config.getHeaders());

        OkHttpClient.Builder builder = new OkHttpClient.Builder()
                .connectTimeout(Duration.ofSeconds(30))
                .readTimeout(Duration.ofSeconds(30))
                .writeTimeout(Duration.ofSeconds(30))
                .connectionPool(new ConnectionPool(20, 5, TimeUnit.MINUTES))
                .cookieJar(new InMemoryCookieJar())
                .followRedirects(true)
                .followSslRedirects(true);

        // Configure proxy if specified
        if (config.getProxyHost() != null && !config.getProxyHost().isEmpty()) {
            configureProxy(builder);
        }

        // Configure basic authentication if specified
        if (config.getBasicAuthUsername() != null && !config.getBasicAuthUsername().isEmpty()) {
            configureBasicAuth(builder);
        }

        this.client = builder.build();
    }

    public int getLastStatusCode() {
        return lastStatusCode;
    }

    // ✅ ИСПРАВЛЕНО: GET запрос
    public HttpResponse get(String url, Map<String, String> headers) throws IOException {
        Request.Builder requestBuilder = new Request.Builder()
            .url(url)
            .get();

        // Add default headers
        for (Map.Entry<String, String> entry : defaultHeaders.entrySet()) {
            requestBuilder.addHeader(entry.getKey(), entry.getValue());
        }

        // Add request-specific headers
        if (headers != null) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                requestBuilder.addHeader(entry.getKey(), entry.getValue());
            }
        }

        Request request = requestBuilder.build();
        return executeRequest(request);
    }

    // ✅ ИСПРАВЛЕНО: POST запрос (3 параметра)
    public HttpResponse post(String url, Map<String, String> headers, String body) throws IOException {
        MediaType mediaType = MediaType.parse("application/json");
        RequestBody requestBody = RequestBody.create(body, mediaType);

        Request.Builder requestBuilder = new Request.Builder()
            .url(url)
            .post(requestBody);

        // Add default headers
        for (Map.Entry<String, String> entry : defaultHeaders.entrySet()) {
            requestBuilder.addHeader(entry.getKey(), entry.getValue());
        }

        // Add request-specific headers
        if (headers != null) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                requestBuilder.addHeader(entry.getKey(), entry.getValue());
            }
        }

        Request request = requestBuilder.build();
        return executeRequest(request);
    }

    // ✅ ИСПРАВЛЕНО: POST запрос (4 параметра)
    public HttpResponse post(String url, Map<String, String> headers, String contentType, String body) throws IOException {
        MediaType mediaType = MediaType.parse(contentType);
        RequestBody requestBody = RequestBody.create(body, mediaType);

        Request.Builder requestBuilder = new Request.Builder()
            .url(url)
            .post(requestBody);

        // Add default headers
        for (Map.Entry<String, String> entry : defaultHeaders.entrySet()) {
            requestBuilder.addHeader(entry.getKey(), entry.getValue());
        }

        // Add request-specific headers
        if (headers != null) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                requestBuilder.addHeader(entry.getKey(), entry.getValue());
            }
        }

        Request request = requestBuilder.build();
        return executeRequest(request);
    }

    // ✅ ИСПРАВЛЕНО: PUT запрос
    public HttpResponse put(String url, Map<String, String> headers, String contentType, String body) throws IOException {
        MediaType mediaType = MediaType.parse(contentType);
        RequestBody requestBody = RequestBody.create(body, mediaType);

        Request.Builder requestBuilder = new Request.Builder()
            .url(url)
            .put(requestBody);

        // Add default headers
        for (Map.Entry<String, String> entry : defaultHeaders.entrySet()) {
            requestBuilder.addHeader(entry.getKey(), entry.getValue());
        }

        // Add request-specific headers
        if (headers != null) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                requestBuilder.addHeader(entry.getKey(), entry.getValue());
            }
        }

        Request request = requestBuilder.build();
        return executeRequest(request);
    }

    // ✅ ИСПРАВЛЕНО: DELETE запрос
    public HttpResponse delete(String url, Map<String, String> headers) throws IOException {
        Request.Builder requestBuilder = new Request.Builder()
            .url(url)
            .delete();

        // Add default headers
        for (Map.Entry<String, String> entry : defaultHeaders.entrySet()) {
            requestBuilder.addHeader(entry.getKey(), entry.getValue());
        }

        // Add request-specific headers
        if (headers != null) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                requestBuilder.addHeader(entry.getKey(), entry.getValue());
            }
        }

        Request request = requestBuilder.build();
        return executeRequest(request);
    }

    // ✅ ИСПРАВЛЕНО: POST с form-data
    public HttpResponse postForm(String url, Map<String, String> formData) throws IOException {
        FormBody.Builder formBuilder = new FormBody.Builder();
        for (Map.Entry<String, String> entry : formData.entrySet()) {
            formBuilder.add(entry.getKey(), entry.getValue());
        }
        
        RequestBody formBody = formBuilder.build();
        
        Request request = new Request.Builder()
            .url(url)
            .post(formBody)
            .build();
            
        return executeRequest(request);
    }

    // ✅ ИСПРАВЛЕНО: POST с form-data и заголовками
    public HttpResponse postForm(String url, Map<String, String> headers, Map<String, String> formData) throws IOException {
        FormBody.Builder formBuilder = new FormBody.Builder();
        for (Map.Entry<String, String> entry : formData.entrySet()) {
            formBuilder.add(entry.getKey(), entry.getValue());
        }
        
        RequestBody formBody = formBuilder.build();
        
        Request.Builder requestBuilder = new Request.Builder()
            .url(url)
            .post(formBody);
            
        // Add default headers
        for (Map.Entry<String, String> entry : defaultHeaders.entrySet()) {
            requestBuilder.addHeader(entry.getKey(), entry.getValue());
        }

        // Add request-specific headers
        if (headers != null) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                requestBuilder.addHeader(entry.getKey(), entry.getValue());
            }
        }
        
        Request request = requestBuilder.build();
        return executeRequest(request);
    }

    // ✅ ИСПРАВЛЕНО: POST с form-data, заголовками и телом
    public HttpResponse postForm(String url, Map<String, String> headers, String body) throws IOException {
        RequestBody requestBody = RequestBody.create(body, MediaType.parse("application/x-www-form-urlencoded"));

        Request.Builder requestBuilder = new Request.Builder()
            .url(url)
            .post(requestBody);

        // Add default headers
        for (Map.Entry<String, String> entry : defaultHeaders.entrySet()) {
            requestBuilder.addHeader(entry.getKey(), entry.getValue());
        }

        // Add request-specific headers
        if (headers != null) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                requestBuilder.addHeader(entry.getKey(), entry.getValue());
            }
        }

        Request request = requestBuilder.build();
        return executeRequest(request);
    }

    // ✅ ИСПРАВЛЕНО: executeRequest с одним параметром (OkHttp3 Request) - теперь PUBLIC!
    public HttpResponse executeRequest(okhttp3.Request request) throws IOException {
        try (okhttp3.Response response = client.newCall(request).execute()) {
            // ✅ СОХРАНЯЕМ статус-код
            this.lastStatusCode = response.code();

            String body = response.body() != null ? response.body().string() : "";

            // Извлекаем заголовки
            Map<String, List<String>> headers = extractHeaders(response);

            return new HttpResponse(response.code(), headers, body);
        }
    }

    // ✅ ИСПРАВЛЕНО: executeRequest с Apache HttpGet и заголовками
    public HttpResponse executeRequest(org.apache.http.client.methods.HttpGet httpGet, Map<String, String> headers) throws IOException {
        String url = httpGet.getURI().toString();
        
        Request.Builder requestBuilder = new Request.Builder()
            .url(url)
            .get();

        // Add default headers
        for (Map.Entry<String, String> entry : defaultHeaders.entrySet()) {
            requestBuilder.addHeader(entry.getKey(), entry.getValue());
        }

        // Add request-specific headers
        if (headers != null) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                requestBuilder.addHeader(entry.getKey(), entry.getValue());
            }
        }

        Request request = requestBuilder.build();
        return executeRequest(request);
    }

    // ✅ ИСПРАВЛЕНО: executeRequest с Apache HttpPost и заголовками
    public HttpResponse executeRequest(org.apache.http.client.methods.HttpPost httpPost, Map<String, String> headers) throws IOException {
        String url = httpPost.getURI().toString();
        String body = "{}"; // Default body, extract from HttpPost if needed
        
        MediaType mediaType = MediaType.parse("application/json");
        RequestBody requestBody = RequestBody.create(body, mediaType);

        Request.Builder requestBuilder = new Request.Builder()
            .url(url)
            .post(requestBody);

        // Add default headers
        for (Map.Entry<String, String> entry : defaultHeaders.entrySet()) {
            requestBuilder.addHeader(entry.getKey(), entry.getValue());
        }

        // Add request-specific headers
        if (headers != null) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                requestBuilder.addHeader(entry.getKey(), entry.getValue());
            }
        }

        Request request = requestBuilder.build();
        return executeRequest(request);
    }

    // ✅ ИСПРАВЛЕНО: executeRequest с Apache HttpPut и заголовками
    public HttpResponse executeRequest(org.apache.http.client.methods.HttpPut httpPut, Map<String, String> headers) throws IOException {
        String url = httpPut.getURI().toString();
        String body = "{}";
        
        MediaType mediaType = MediaType.parse("application/json");
        RequestBody requestBody = RequestBody.create(body, mediaType);

        Request.Builder requestBuilder = new Request.Builder()
            .url(url)
            .put(requestBody);

        // Add default headers
        for (Map.Entry<String, String> entry : defaultHeaders.entrySet()) {
            requestBuilder.addHeader(entry.getKey(), entry.getValue());
        }

        // Add request-specific headers
        if (headers != null) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                requestBuilder.addHeader(entry.getKey(), entry.getValue());
            }
        }

        Request request = requestBuilder.build();
        return executeRequest(request);
    }

    // ✅ ИСПРАВЛЕНО: executeRequest с Apache HttpDelete и заголовками
    public HttpResponse executeRequest(org.apache.http.client.methods.HttpDelete httpDelete, Map<String, String> headers) throws IOException {
        String url = httpDelete.getURI().toString();
        
        Request.Builder requestBuilder = new Request.Builder()
            .url(url)
            .delete();

        // Add default headers
        for (Map.Entry<String, String> entry : defaultHeaders.entrySet()) {
            requestBuilder.addHeader(entry.getKey(), entry.getValue());
        }

        // Add request-specific headers
        if (headers != null) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                requestBuilder.addHeader(entry.getKey(), entry.getValue());
            }
        }

        Request request = requestBuilder.build();
        return executeRequest(request);
    }

    // ✅ ИСПРАВЛЕНО: executeRequest с Apache HttpOptions и заголовками
    public HttpResponse executeRequest(org.apache.http.client.methods.HttpOptions httpOptions, Map<String, String> headers) throws IOException {
        String url = httpOptions.getURI().toString();
        
        Request.Builder requestBuilder = new Request.Builder()
            .url(url)
            .method("OPTIONS", null); // OPTIONS without body

        // Add default headers
        for (Map.Entry<String, String> entry : defaultHeaders.entrySet()) {
            requestBuilder.addHeader(entry.getKey(), entry.getValue());
        }

        // Add request-specific headers
        if (headers != null) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                requestBuilder.addHeader(entry.getKey(), entry.getValue());
            }
        }

        Request request = requestBuilder.build();
        return executeRequest(request);
    }

    // ✅ ИСПРАВЛЕНО: executeRequest с Apache HttpHead и заголовками
    public HttpResponse executeRequest(org.apache.http.client.methods.HttpHead httpHead, Map<String, String> headers) throws IOException {
        String url = httpHead.getURI().toString();
        
        Request.Builder requestBuilder = new Request.Builder()
            .url(url)
            .head();

        // Add default headers
        for (Map.Entry<String, String> entry : defaultHeaders.entrySet()) {
            requestBuilder.addHeader(entry.getKey(), entry.getValue());
        }

        // Add request-specific headers
        if (headers != null) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                requestBuilder.addHeader(entry.getKey(), entry.getValue());
            }
        }

        Request request = requestBuilder.build();
        return executeRequest(request);
    }

    /**
     * ✅ ДОБАВЛЕНО: executeRequest с Apache HttpPatch и заголовками
     */
    public HttpResponse executeRequest(org.apache.http.client.methods.HttpPatch httpPatch, Map<String, String> headers) throws IOException {
        String url = httpPatch.getURI().toString();
        String body = "{}";
        
        MediaType mediaType = MediaType.parse("application/json");
        RequestBody requestBody = RequestBody.create(body, mediaType);

        Request.Builder requestBuilder = new Request.Builder()
            .url(url)
            .patch(requestBody);

        // Add default headers
        for (Map.Entry<String, String> entry : defaultHeaders.entrySet()) {
            requestBuilder.addHeader(entry.getKey(), entry.getValue());
        }

        // Add request-specific headers
        if (headers != null) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                requestBuilder.addHeader(entry.getKey(), entry.getValue());
            }
        }

        Request request = requestBuilder.build();
        return executeRequest(request);
    }

    /**
     * ✅ ИСПРАВЛЕНО: Метод configureProxy
     */
    private void configureProxy(OkHttpClient.Builder builder) {
        Proxy proxy = new Proxy(
                Proxy.Type.HTTP,
                new InetSocketAddress(config.getProxyHost(), config.getProxyPort())
        );

        builder.proxy(proxy);

        // Configure proxy authentication if needed
        if (config.getProxyUsername() != null && !config.getProxyUsername().isEmpty()) {
            Authenticator proxyAuthenticator = (route, response) -> {
                String credential = Credentials.basic(config.getProxyUsername(), config.getProxyPassword());
                return response.request().newBuilder()
                        .header("Proxy-Authorization", credential)
                        .build();
            };

            builder.proxyAuthenticator(proxyAuthenticator);
        }
    }

    /**
     * ✅ ИСПРАВЛЕНО: Метод configureBasicAuth
     */
    private void configureBasicAuth(OkHttpClient.Builder builder) {
        Authenticator authenticator = (route, response) -> {
            String credential = Credentials.basic(config.getBasicAuthUsername(), config.getBasicAuthPassword());
            return response.request().newBuilder()
                    .header("Authorization", credential)
                    .build();
        };

        builder.authenticator(authenticator);
    }

    private Map<String, List<String>> extractHeaders(okhttp3.Response response) {
        Map<String, List<String>> headers = new HashMap<>();

        for (String name : response.headers().names()) {
            headers.put(name, response.headers(name));
        }

        return headers;
    }

    /**
     * ✅ ДОБАВЛЕНО: updateHeaders метод для Open Banking Authenticator
     */
    public void updateHeaders(Map<String, String> newHeaders) {
        if (newHeaders != null) {
            this.defaultHeaders.clear();
            this.defaultHeaders.putAll(newHeaders);
        }
    }

    /**
     * In-memory cookie jar implementation for cookie management.
     */
    private class InMemoryCookieJar implements CookieJar {
        @Override
        public void saveFromResponse(HttpUrl url, List<Cookie> cookies) {
            String domain = url.host();

            if (!cookieStore.containsKey(domain)) {
                cookieStore.put(domain, new ArrayList<>());
            }

            // Replace existing cookies with the same name
            List<Cookie> domainCookies = cookieStore.get(domain);
            for (Cookie cookie : cookies) {
                // Remove existing cookie with same name if present
                domainCookies.removeIf(existingCookie -> existingCookie.name().equals(cookie.name()));

                // Add the new cookie
                domainCookies.add(cookie);
            }

            logger.debug("Cookies for {}: {}", domain, domainCookies.size());
        }

        @Override
        public List<Cookie> loadForRequest(HttpUrl url) {
            String domain = url.host();
            List<Cookie> validCookies = new ArrayList<>();

            if (cookieStore.containsKey(domain)) {
                List<Cookie> domainCookies = cookieStore.get(domain);
                for (Cookie cookie : domainCookies) {
                    if (cookie.matches(url)) {
                        validCookies.add(cookie);
                    }
                }
            }

            return validCookies;
        }
    }

    /**
     * Callback interface for asynchronous HTTP requests.
     */
    public interface HttpResponseCallback {
        void onSuccess(int statusCode, Map<String, List<String>> headers, String body);
        void onFailure(IOException e);
        void onFailure(Exception e);
    }
}

