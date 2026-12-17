package dev.mcpmodulator;

import java.io.IOException;
import java.net.URI;
import java.util.*;

public final class HttpTransport implements Protocol.Transport {
    public record Reply(int status, Map<String, String> headers, String body) {
        public String header(String name) {
            return headers.entrySet().stream().filter(e -> e.getKey().equalsIgnoreCase(name))
                    .map(Map.Entry::getValue).findFirst().orElse(null);
        }
    }
    @FunctionalInterface public interface Sender {
        Reply send(URI endpoint, Map<String, String> headers, String body) throws Exception;
    }
    private final URI endpoint;
    private final Map<String, String> auth;
    private final Sender sender;
    private volatile String session;
    private volatile String version;

    public HttpTransport(URI endpoint, Map<String, String> auth, Sender sender) {
        this.endpoint = endpoint;
        this.auth = Map.copyOf(auth);
        this.sender = sender;
    }
    public void protocolVersion(String version) { this.version = version; }
    @Override public URI endpoint() { return endpoint; }
    @Override public Map<String, String> headers() {
        Map<String, String> headers = new LinkedHashMap<>(auth);
        headers.put("Content-Type", "application/json");
        headers.put("Accept", "application/json, text/event-stream");
        if (session != null) headers.put("Mcp-Session-Id", session);
        if (version != null) headers.put("MCP-Protocol-Version", version);
        return headers;
    }
    @Override public String exchange(String body) throws Exception {
        Reply reply = sender.send(endpoint, headers(), body);
        if (reply.status() < 200 || reply.status() >= 300)
            throw new IOException("HTTP " + reply.status() + " from " + endpoint
                    + (reply.header("WWW-Authenticate") == null ? "" : " (authentication required; see HTTP history)"));
        String next = reply.header("Mcp-Session-Id");
        if (next != null) session = next;
        return reply.body();
    }
    @Override public void close() { }
}
