package dev.mcpmodulator;

import java.io.*;
import java.net.URI;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.*;
import java.util.function.Consumer;

public final class SseTransport implements Protocol.Transport {
    private final URI endpoint;
    private final Map<String, String> auth;
    private final HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(15))
            .followRedirects(HttpClient.Redirect.NEVER).build();
    private final CompletableFuture<URI> postEndpoint = new CompletableFuture<>();
    private final ExecutorService reader = Executors.newVirtualThreadPerTaskExecutor();
    private final RpcChannel channel;
    private volatile InputStream stream;
    private volatile boolean closed;

    public SseTransport(URI endpoint, Map<String, String> auth, Consumer<Throwable> errors) {
        this.endpoint = endpoint;
        this.auth = Map.copyOf(auth);
        channel = new RpcChannel(this::post, errors);
        reader.submit(() -> {
            try {
                HttpRequest.Builder request = HttpRequest.newBuilder(endpoint).GET().header("Accept", "text/event-stream");
                auth.forEach(request::header);
                HttpResponse<InputStream> response = client.send(request.build(), HttpResponse.BodyHandlers.ofInputStream());
                stream = response.body();
                if (closed) { stream.close(); return; }
                if (response.statusCode() != 200) throw new IOException("SSE GET returned HTTP " + response.statusCode());
                if (!response.headers().firstValue("Content-Type").orElse("").contains("text/event-stream"))
                    throw new IOException("Legacy endpoint did not return text/event-stream");
                try (BufferedReader lines = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
                    StringBuilder frame = new StringBuilder();
                    String line;
                    while ((line = lines.readLine()) != null) {
                        frame.append(line).append('\n');
                        if (frame.length() > 16 * 1024 * 1024) throw new IOException("SSE event exceeds 16 MiB");
                        if (line.isEmpty()) {
                            for (Protocol.Event event : Protocol.events(frame.toString())) {
                                if (event.type().equals("endpoint")) {
                                    URI target = Protocol.httpUri(endpoint.resolve(event.data()).toString());
                                    if (!Protocol.sameOrigin(endpoint, target))
                                        throw new IOException("Refusing cross-origin SSE message endpoint");
                                    postEndpoint.complete(target);
                                } else if (event.type().equals("message")) channel.accept(event.data());
                            }
                            frame.setLength(0);
                        }
                    }
                    if (!closed) throw new EOFException("MCP SSE stream closed");
                }
            } catch (Exception e) {
                if (!closed) { postEndpoint.completeExceptionally(e); channel.fail(e); }
            }
        });
    }
    private void post(String body) throws Exception {
        URI target = postEndpoint.get(20, TimeUnit.SECONDS);
        HttpRequest.Builder request = HttpRequest.newBuilder(target).timeout(Duration.ofSeconds(60))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
        auth.forEach(request::header);
        HttpResponse<Void> response = client.send(request.build(), HttpResponse.BodyHandlers.discarding());
        if (response.statusCode() < 200 || response.statusCode() >= 300)
            throw new IOException("SSE POST returned HTTP " + response.statusCode());
    }
    @Override public String exchange(String body) throws Exception { return channel.exchange(body); }
    @Override public URI endpoint() { return endpoint; }
    @Override public void close() {
        closed = true;
        channel.close();
        postEndpoint.completeExceptionally(new IOException("SSE transport closed"));
        try { if (stream != null) stream.close(); }
        catch (IOException e) { channel.fail(e); }
        client.shutdownNow();
        reader.shutdownNow();
    }
}
