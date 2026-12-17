package dev.mcpmodulator;

import com.google.gson.*;
import java.io.*;
import java.util.concurrent.*;
import java.util.function.Consumer;

/** Correlates concurrent bridge requests without rewriting their JSON-RPC IDs. */
final class RpcChannel implements AutoCloseable {
    @FunctionalInterface interface Writer { void write(String body) throws Exception; }
    private final ConcurrentMap<String, CompletableFuture<String>> pending = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, Slot> slots = new ConcurrentHashMap<>();
    private final Writer writer;
    private final Consumer<Throwable> errors;
    private volatile Throwable failure;
    private static final class Slot {
        final Semaphore gate = new Semaphore(1, true);
        int users;
    }

    RpcChannel(Writer writer, Consumer<Throwable> errors) { this.writer = writer; this.errors = errors; }

    String exchange(String body) throws Exception {
        JsonObject message = JsonParser.parseString(body).getAsJsonObject();
        if (!message.has("id")) {
            ensureOpen();
            writer.write(body);
            return "";
        }
        String key = message.get("id").toString();
        Slot slot = slots.compute(key, (k, existing) -> {
            Slot value = existing == null ? new Slot() : existing;
            value.users++;
            return value;
        });
        CompletableFuture<String> future = new CompletableFuture<>();
        boolean acquired = false;
        try {
            // Scanner commonly replays the same ID concurrently. Queue those requests, never mix their responses.
            if (!slot.gate.tryAcquire(60, TimeUnit.SECONDS))
                throw new IOException("Timed out waiting for an in-flight JSON-RPC ID: " + key);
            acquired = true;
            ensureOpen();
            pending.put(key, future);
            writer.write(body);
            return future.get(60, TimeUnit.SECONDS);
        } catch (ExecutionException e) {
            throw new IOException("MCP channel failed", e.getCause());
        } catch (TimeoutException e) {
            // After a timeout, a late response with the same ID could be mistaken for a subsequent replay.
            fail(new IOException("MCP response timed out for ID " + key + "; reconnect before replaying", e));
            throw new IOException("MCP response timed out for ID " + key, e);
        } finally {
            pending.remove(key, future);
            if (acquired) slot.gate.release();
            slots.computeIfPresent(key, (k, value) -> --value.users == 0 ? null : value);
        }
    }

    void accept(String body) throws Exception {
        JsonObject message = JsonParser.parseString(body).getAsJsonObject();
        if (message.has("id") && (message.has("result") || message.has("error"))) {
            CompletableFuture<String> future = pending.get(message.get("id").toString());
            if (future != null) future.complete(body);
            else errors.accept(new IOException("Unmatched/late JSON-RPC response ID " + message.get("id")));
        } else if (message.has("method") && message.has("id")) {
            JsonObject response = new JsonObject();
            response.addProperty("jsonrpc", "2.0");
            response.add("id", message.get("id"));
            JsonObject error = new JsonObject();
            error.addProperty("code", -32601);
            error.addProperty("message", "MCP Modulator does not implement server-to-client requests");
            response.add("error", error);
            writer.write(Protocol.JSON.toJson(response));
        }
    }

    void fail(Throwable error) {
        failure = error;
        pending.values().forEach(f -> f.completeExceptionally(error));
        errors.accept(error);
    }
    private void ensureOpen() throws IOException {
        if (failure != null) throw new IOException("MCP channel is closed", failure);
    }
    @Override public void close() {
        failure = new IOException("MCP channel closed");
        pending.values().forEach(f -> f.completeExceptionally(failure));
    }
}
