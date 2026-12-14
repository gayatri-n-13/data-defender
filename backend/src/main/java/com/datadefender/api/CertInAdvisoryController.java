package com.datadefender.api;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/intelligence")
public class CertInAdvisoryController {
    private final CertInAdvisoryService service;

    public CertInAdvisoryController(CertInAdvisoryService service) {
        this.service = service;
    }

    @GetMapping("/cert-in")
    CertInAdvisoryService.Snapshot latestAdvisories() {
        return service.getLatest();
    }
}
