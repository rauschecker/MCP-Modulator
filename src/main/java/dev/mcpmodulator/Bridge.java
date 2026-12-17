package dev.mcpmodulator;

import com.google.gson.*;
import com.sun.net.httpserver.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.*;
import java.util.function.Consumer;

public final class Bridge implements AutoCloseable {
    private final HttpServer server;
    private final ExecutorService workers = Executors.newVirtualThreadPerTaskExecutor();
    private final String path = "/mcp/" + UUID.randomUUID();
    private final Consumer<Throwable> errors;

    public Bridge(Protocol.Transport transport, Consumer<Throwable> errors) throws IOException {
        this.errors = errors;
        server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 32);
        server.createContext("/", exchange -> handle(exchange, transport));
        server.setExecutor(workers);
        server.start();
    }
    public URI endpoint() { return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + path); }

    private void handle(HttpExchange exchange, Protocol.Transport transport) throws IOException {
        try (exchange) {
            if (!exchange.getRequestURI().getPath().equals(path)
                    || !("127.0.0.1:" + server.getAddress().getPort()).equals(exchange.getRequestHeaders().getFirst("Host"))
                    || exchange.getRequestHeaders().containsKey("Origin")) {
                reply(exchange, 403, "{\"error\":\"Bridge access denied\"}");
                return;
            }
            if (!exchange.getRequestMethod().equals("POST")) {
                reply(exchange, 405, "{\"error\":\"POST required\"}");
                return;
            }
            byte[] bytes = exchange.getRequestBody().readNBytes(16 * 1024 * 1024 + 1);
            if (bytes.length > 16 * 1024 * 1024) {
                reply(exchange, 413, "{\"error\":\"Request exceeds 16 MiB\"}");
                return;
            }
            String body = new String(bytes, StandardCharsets.UTF_8);
            try {
                String response = transport.exchange(body);
                reply(exchange, response.isEmpty() ? 202 : 200, response);
            } catch (Exception e) {
                if (e instanceof InterruptedException) Thread.currentThread().interrupt();
                errors.accept(e);
                JsonObject error = new JsonObject();
                error.addProperty("bridgeError", e.getClass().getSimpleName() + ": " + e.getMessage());
                reply(exchange, 502, Protocol.JSON.toJson(error));
            }
        }
    }
    private static void reply(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
        if (bytes.length != 0) exchange.getResponseBody().write(bytes);
    }
    @Override public void close() { server.stop(0); workers.shutdownNow(); }
}
