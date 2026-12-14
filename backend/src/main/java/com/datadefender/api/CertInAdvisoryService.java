package com.datadefender.api;

import java.io.IOException;
import java.io.StringReader;
import java.net.http.HttpClient;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.Year;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.swing.text.MutableAttributeSet;
import javax.swing.text.html.HTML;
import javax.swing.text.html.HTMLEditorKit;
import javax.swing.text.html.parser.ParserDelegator;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;

@Service
public class CertInAdvisoryService {
    static final String SOURCE_URL = "https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADVLIST";
    private static final String BASE_URL = "https://www.cert-in.org.in";
    private static final Pattern ADVISORY_ID = Pattern.compile("CERT-In Advisory (CIAD-\\d{4}-\\d{4})");
    private static final Pattern DATE = Pattern.compile("\\(?([A-Za-z]+\\s+\\d{1,2},\\s+\\d{4})\\)?");
    private static final Duration CACHE_TTL = Duration.ofMinutes(10);
    private final RestClient client = RestClient.builder()
        .requestFactory(requestFactory())
        .baseUrl(BASE_URL)
        .defaultHeader("User-Agent", "DataDefender-Hackathon/1.0")
        .build();
    private volatile Snapshot cachedSnapshot;

    public synchronized Snapshot getLatest() {
        if (cachedSnapshot != null && cachedSnapshot.fetchedAt().plus(CACHE_TTL).isAfter(Instant.now())) {
            return cachedSnapshot;
        }
        int currentYear = Year.now(ZoneId.of("Asia/Kolkata")).getValue();
        for (int year = currentYear; year >= currentYear - 1; year--) {
            int requestedYear = year;
            try {
                String html = client.get()
                    .uri(uri -> uri.path("/s2cMainServlet")
                        .queryParam("pageid", "PUBADVLIST02")
                        .queryParam("year", requestedYear)
                        .build())
                    .retrieve().body(String.class);
                if (html == null || html.length() > 1_000_000) continue;
                List<Advisory> advisories = parseAdvisories(html);
                if (!advisories.isEmpty()) {
                    cachedSnapshot = new Snapshot("CERT-In public advisories", SOURCE_URL, Instant.now(), advisories);
                    return cachedSnapshot;
                }
            } catch (RestClientException | IOException ex) {
                // Continue to last year's public list if the current year's page is unavailable.
            }
        }
        if (cachedSnapshot != null) return cachedSnapshot;
        throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "CERT-In public advisories are unavailable");
    }

    static List<Advisory> parseAdvisories(String html) throws IOException {
        AdvisoryParser callback = new AdvisoryParser();
        new ParserDelegator().parse(new StringReader(html), callback, true);
        callback.finish();
        return List.copyOf(callback.advisories.subList(0, Math.min(12, callback.advisories.size())));
    }

    private static JdkClientHttpRequestFactory requestFactory() {
        HttpClient httpClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(3))
            .followRedirects(HttpClient.Redirect.NORMAL)
            .build();
        JdkClientHttpRequestFactory factory = new JdkClientHttpRequestFactory(httpClient);
        factory.setReadTimeout(Duration.ofSeconds(5));
        return factory;
    }

    private static final class AdvisoryParser extends HTMLEditorKit.ParserCallback {
        private final List<Advisory> advisories = new ArrayList<>();
        private final StringBuilder anchorText = new StringBuilder();
        private final StringBuilder details = new StringBuilder();
        private String currentId;
        private boolean inAnchor;

        @Override
        public void handleStartTag(HTML.Tag tag, MutableAttributeSet attributes, int position) {
            if (tag == HTML.Tag.A) {
                if (currentId != null) finishCurrent();
                inAnchor = true;
                anchorText.setLength(0);
            }
        }

        @Override
        public void handleEndTag(HTML.Tag tag, int position) {
            if (tag == HTML.Tag.A && inAnchor) {
                inAnchor = false;
                Matcher idMatch = ADVISORY_ID.matcher(anchorText.toString().replaceAll("\\s+", " ").trim());
                if (idMatch.matches()) currentId = idMatch.group(1);
            }
        }

        @Override
        public void handleSimpleTag(HTML.Tag tag, MutableAttributeSet attributes, int position) {
            if (tag == HTML.Tag.BR && currentId != null && !inAnchor) details.append(' ');
        }

        @Override
        public void handleText(char[] data, int position) {
            if (inAnchor) anchorText.append(data).append(' ');
            else if (currentId != null) details.append(data).append(' ');
        }

        private void finish() {
            finishCurrent();
        }

        private void finishCurrent() {
            String text = details.toString().replaceAll("\\s+", " ").trim();
            Matcher dateMatch = DATE.matcher(text);
            String publishedDate = dateMatch.find() ? dateMatch.group(1) : "";
            String title = dateMatch.replaceAll("").trim();
            if (!title.isBlank() && currentId != null) {
                String url = BASE_URL + "/s2cMainServlet?VLCODE=" + currentId + "&pageid=PUBVLNOTES02";
                advisories.add(new Advisory(currentId, title, publishedDate, url));
            }
            currentId = null;
            details.setLength(0);
        }
    }

    public record Advisory(String id, String title, String publishedDate, String url) {}
    public record Snapshot(String source, String sourceUrl, Instant fetchedAt, List<Advisory> advisories) {}
}
