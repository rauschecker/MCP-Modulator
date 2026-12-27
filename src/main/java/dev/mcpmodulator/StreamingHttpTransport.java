package dev.mcpmodulator;

import com.google.gson.*;
import java.io.*;
import java.net.URI;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;

/** Streamable HTTP using a loopback bridge instead of Burp's buffered HTTP client. */
public final class StreamingHttpTransport implements Protocol.Transport {
    private static final int MAX_BODY = 16 * 1024 * 1024;
    private final HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(15))
            .followRedirects(HttpClient.Redirect.NEVER).build();
    private final ExecutorService workers = Executors.newVirtualThreadPerTaskExecutor();
    private final HttpTransport transport;

    public StreamingHttpTransport(URI endpoint, Map<String, String> auth) {
        transport = new HttpTransport(endpoint, auth, this::send);
    }

    @Override public URI endpoint() { return transport.endpoint(); }
    @Override public void protocolVersion(String version) { transport.protocolVersion(version); }
    @Override public String exchange(String body) throws Exception { return transport.exchange(body); }

    private HttpTransport.Reply send(URI endpoint, Map<String, String> headers, String body) throws Exception {
        JsonObject message;
        try { message = JsonParser.parseString(body).getAsJsonObject(); }
        catch (JsonParseException | IllegalStateException e) { throw new IOException("Invalid JSON-RPC request", e); }
        JsonElement id = message.get("id");
        HttpRequest.Builder request = HttpRequest.newBuilder(endpoint).timeout(Duration.ofSeconds(65))
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
        headers.forEach(request::header);
        Future<HttpTransport.Reply> pending = workers.submit(() -> {
            HttpResponse<InputStream> response = client.send(request.build(), HttpResponse.BodyHandlers.ofInputStream());
            try (InputStream stream = response.body()) {
                Map<String, String> fields = new LinkedHashMap<>();
                response.headers().map().forEach((name, values) -> fields.put(name, values.getFirst()));
                String result = "";
                if (response.statusCode() >= 200 && response.statusCode() < 300 && id != null) {
                    String type = response.headers().firstValue("Content-Type").orElse("");
                    if (type.split(";", 2)[0].trim().equalsIgnoreCase("text/event-stream"))
                        result = readEventResponse(stream, id);
                    else {
                        byte[] bytes = stream.readNBytes(MAX_BODY + 1);
                        if (bytes.length > MAX_BODY) throw new IOException("MCP response exceeds 16 MiB");
                        result = new String(bytes, StandardCharsets.UTF_8);
                    }
                }
                return new HttpTransport.Reply(response.statusCode(), fields, result);
            }
        });
        try { return pending.get(65, TimeUnit.SECONDS); }
        catch (TimeoutException e) {
            pending.cancel(true);
            throw new IOException("MCP HTTP response timed out after 65 seconds", e);
        } catch (InterruptedException e) {
            pending.cancel(true);
            throw e;
        } catch (ExecutionException e) {
            if (e.getCause() instanceof Exception cause) throw cause;
            throw new IOException("MCP HTTP request failed", e.getCause());
        }
    }

    private static String readEventResponse(InputStream stream, JsonElement id) throws IOException {
        BufferedReader reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8));
        StringBuilder frame = new StringBuilder();
        String line;
        while ((line = reader.readLine()) != null) {
            frame.append(line).append('\n');
            if (frame.length() > MAX_BODY) throw new IOException("MCP SSE event exceeds 16 MiB");
            if (!line.isEmpty()) continue;
            for (Protocol.Event event : Protocol.events(frame.toString())) {
                if (!event.type().equals("message")) continue;
                JsonObject message;
                try { message = JsonParser.parseString(event.data()).getAsJsonObject(); }
                catch (JsonParseException | IllegalStateException e) { throw new IOException("Invalid MCP SSE message", e); }
                if (message.has("method") && message.has("id"))
                    throw new IOException("Server-to-client requests are not supported over the streaming HTTP bridge");
                if (id.equals(message.get("id")) && (message.has("result") || message.has("error")))
                    return message.toString();
            }
            frame.setLength(0);
        }
        throw new IOException("MCP SSE stream ended without a response matching JSON-RPC id " + id);
    }

    @Override public void close() {
        workers.shutdownNow();
        client.shutdownNow();
    }
}
