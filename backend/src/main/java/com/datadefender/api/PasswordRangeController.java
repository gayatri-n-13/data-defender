package com.datadefender.api;

import java.time.Duration;
import java.net.http.HttpClient;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import java.util.regex.Pattern;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/v1/passwords")
public class PasswordRangeController {
    private static final Pattern PREFIX = Pattern.compile("^[A-Fa-f0-9]{5}$");
    private final RestClient client = RestClient.builder()
        .requestFactory(requestFactory())
        .baseUrl("https://api.pwnedpasswords.com")
        .defaultHeader("User-Agent", "DataDefender-Hackathon/1.0")
        .defaultHeader("Add-Padding", "true")
        .build();

    private static JdkClientHttpRequestFactory requestFactory() {
        HttpClient httpClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(3))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();
        JdkClientHttpRequestFactory factory = new JdkClientHttpRequestFactory(httpClient);
        factory.setReadTimeout(Duration.ofSeconds(5));
        return factory;
    }

    @GetMapping("/range/{prefix}")
    public ResponseEntity<String> getHashRange(@PathVariable String prefix) {
        if (!PREFIX.matcher(prefix).matches()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid hash prefix");
        }
        try {
            String body = client.get().uri("/range/{prefix}", prefix.toUpperCase())
                .retrieve().body(String.class);
            if (body == null || body.length() > 2_000_000) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Lookup unavailable");
            }
            return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .header("Content-Type", "text/plain; charset=utf-8")
                .body(body);
        } catch (RestClientException ex) {
            // Do not return provider details or log user-related lookup data.
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Breach lookup temporarily unavailable");
        }
    }
}
