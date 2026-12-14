package com.datadefender.api;

import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    @GetMapping("/")
    Map<String, String> status() {
        return Map.of(
            "service", "data-defender-api",
            "status", "ok",
            "endpoint", "/api/v1/passwords/range/{prefix}"
        );
    }
}
