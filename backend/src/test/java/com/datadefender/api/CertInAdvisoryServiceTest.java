package com.datadefender.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import org.junit.jupiter.api.Test;

class CertInAdvisoryServiceTest {
    @Test
    void parserExtractsOfficialIdsDatesTitlesAndBuildsTrustedLinks() throws IOException {
        String html = """
            <html><body><ul>
              <li><a href="/s2cMainServlet?VLCODE=CIAD-2026-0064">CERT-In Advisory CIAD-2026-0064</a>
                (December 09, 2026) Multiple Vulnerabilities in Microsoft Products</li>
              <li><a href="/s2cMainServlet?VLCODE=CIAD-2026-0063">CERT-In Advisory CIAD-2026-0063</a>
                (December 04, 2026) Cryptographic Security and Quantum Computing</li>
            </ul></body></html>
            """;

        var advisories = CertInAdvisoryService.parseAdvisories(html);

        assertEquals(2, advisories.size());
        assertEquals("CIAD-2026-0064", advisories.get(0).id());
        assertEquals("December 09, 2026", advisories.get(0).publishedDate());
        assertEquals("Multiple Vulnerabilities in Microsoft Products", advisories.get(0).title());
        assertEquals("https://www.cert-in.org.in/s2cMainServlet?VLCODE=CIAD-2026-0064&pageid=PUBVLNOTES02", advisories.get(0).url());
        assertTrue(advisories.get(1).title().contains("Quantum Computing"));
    }
}
