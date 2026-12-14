package com.datadefender.api;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class ApiControllerTest {
    @Autowired
    private MockMvc mockMvc;

    @Test
    void rootReportsApiStatus() throws Exception {
        mockMvc.perform(get("/"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.service").value("data-defender-api"))
            .andExpect(jsonPath("$.status").value("ok"));
    }

    @Test
    void unknownRouteIsNotReportedAsServerFailure() throws Exception {
        mockMvc.perform(get("/api/unknown"))
            .andExpect(status().isNotFound())
            .andExpect(jsonPath("$.error").value("Resource not found"));
    }

    @Test
    void loopbackFrontendIsAllowedToCallApi() throws Exception {
        mockMvc.perform(options("/api/v1/passwords/range/ABCDE")
                .header("Origin", "http://127.0.0.1:5173")
                .header("Access-Control-Request-Method", "GET"))
            .andExpect(status().isOk())
            .andExpect(header().string("Access-Control-Allow-Origin", "http://127.0.0.1:5173"));
    }

    @Test
    void invalidHashPrefixIsRejectedBeforeOutboundLookup() throws Exception {
        mockMvc.perform(get("/api/v1/passwords/range/not-a-hash"))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.error").value("Invalid request"));
    }

    @Test
    void intelligenceEndpointAllowsTheLocalFrontend() throws Exception {
        mockMvc.perform(options("/api/v1/intelligence/cert-in")
                .header("Origin", "http://127.0.0.1:5173")
                .header("Access-Control-Request-Method", "GET"))
            .andExpect(status().isOk())
            .andExpect(header().string("Access-Control-Allow-Origin", "http://127.0.0.1:5173"));
    }
}
