package dev.mcpmodulator;

import com.google.gson.*;
import java.io.IOException;
import java.net.URI;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;

public final class Protocol {
    public static final Gson JSON = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();
    public static final String VERSION = "2025-03-26";
    private final Transport transport;
    private final AtomicLong ids = new AtomicLong();
    private JsonObject capabilities = new JsonObject();
    private JsonObject initialization;

    public Protocol(Transport transport) { this.transport = transport; }

    public interface Transport extends AutoCloseable {
        String exchange(String body) throws Exception;
        URI endpoint();
        default Map<String, String> headers() { return Map.of(); }
        default void protocolVersion(String version) { }
        @Override void close();
    }

    public static JsonObject message(String method, JsonObject params, JsonElement id) {
        JsonObject request = new JsonObject();
        request.addProperty("jsonrpc", "2.0");
        if (id != null) request.add("id", id);
        request.addProperty("method", method);
        request.add("params", params);
        return request;
    }

    public JsonObject request(String method, JsonObject params) {
        return message(method, params, new JsonPrimitive(ids.incrementAndGet()));
    }

    public JsonObject initialize() throws Exception {
        JsonObject params = new JsonObject();
        params.addProperty("protocolVersion", VERSION);
        params.add("capabilities", new JsonObject());
        JsonObject client = new JsonObject();
        client.addProperty("name", "MCP Modulator");
        client.addProperty("version", "0.1.0");
        params.add("clientInfo", client);
        initialization = call("initialize", params);
        String negotiated = initialization.get("protocolVersion").getAsString();
        if (!Set.of("2024-11-05", VERSION, "2025-06-18", "2025-11-25").contains(negotiated))
            throw new IOException("Unsupported negotiated MCP version: " + negotiated);
        transport.protocolVersion(negotiated);
        capabilities = initialization.getAsJsonObject("capabilities");
        if (capabilities == null) throw new IOException("Initialize response is missing capabilities");
        transport.exchange(JSON.toJson(message("notifications/initialized", new JsonObject(), null)));
        return initialization;
    }

    public JsonObject call(String method, JsonObject params) throws Exception {
        JsonObject request = request(method, params);
        JsonObject response = response(transport.exchange(JSON.toJson(request)), request.get("id"));
        if (response.has("error")) throw new IOException("MCP " + method + ": " + response.get("error"));
        if (!response.has("result") || !response.get("result").isJsonObject())
            throw new IOException("MCP " + method + " returned no result object");
        return response.getAsJsonObject("result");
    }

    public record Entry(String kind, String name, JsonObject definition) {
        @Override public String toString() { return kind + "  " + name; }
    }

    public List<Entry> catalog() throws Exception {
        List<Entry> entries = new ArrayList<>();
        if (capabilities.has("tools")) list(entries, "tools/list", "tools", "Tool");
        if (capabilities.has("resources")) {
            list(entries, "resources/list", "resources", "Resource");
            list(entries, "resources/templates/list", "resourceTemplates", "Template");
        }
        return entries;
    }

    private void list(List<Entry> entries, String method, String key, String kind) throws Exception {
        Set<String> seen = new HashSet<>();
        String cursor = null;
        do {
            JsonObject params = new JsonObject();
            if (cursor != null) params.addProperty("cursor", cursor);
            JsonObject result = call(method, params);
            if (!result.has(key) || !result.get(key).isJsonArray())
                throw new IOException(method + " response is missing " + key);
            for (JsonElement element : result.getAsJsonArray(key)) {
                JsonObject item = element.getAsJsonObject();
                String name = item.has("name") ? item.get("name").getAsString() : item.get("uri").getAsString();
                entries.add(new Entry(kind, name, item));
            }
            cursor = result.has("nextCursor") && !result.get("nextCursor").isJsonNull()
                    ? result.get("nextCursor").getAsString() : null;
            if (cursor != null && !seen.add(cursor)) throw new IOException("Repeated pagination cursor in " + method);
        } while (cursor != null);
    }

    public JsonObject invocation(Entry entry) {
        JsonObject params = new JsonObject();
        if (entry.kind().equals("Tool")) {
            params.addProperty("name", entry.definition().get("name").getAsString());
            params.add("arguments", sample(entry.definition().getAsJsonObject("inputSchema")));
            return request("tools/call", params);
        }
        String key = entry.kind().equals("Template") ? "uriTemplate" : "uri";
        params.addProperty("uri", entry.definition().get(key).getAsString());
        return request("resources/read", params);
    }

    private static JsonElement sample(JsonObject schema) {
        if (schema == null) return new JsonObject();
        if (schema.has("default")) return schema.get("default").deepCopy();
        if (schema.has("enum") && !schema.getAsJsonArray("enum").isEmpty())
            return schema.getAsJsonArray("enum").get(0).deepCopy();
        String type = schema.has("type") && schema.get("type").isJsonPrimitive()
                ? schema.get("type").getAsString() : "object";
        return switch (type) {
            case "string" -> new JsonPrimitive("REPLACE_ME");
            case "number", "integer" -> new JsonPrimitive(0);
            case "boolean" -> new JsonPrimitive(false);
            case "array" -> new JsonArray();
            case "null" -> JsonNull.INSTANCE;
            default -> {
                JsonObject object = new JsonObject();
                if (schema.has("properties"))
                    schema.getAsJsonObject("properties").entrySet().forEach(e ->
                            object.add(e.getKey(), sample(e.getValue().getAsJsonObject())));
                yield object;
            }
        };
    }

    public record Event(String type, String data) {}

    public static List<Event> events(String text) {
        List<Event> result = new ArrayList<>();
        String type = "message";
        StringBuilder data = new StringBuilder();
        for (String line : (text + "\n\n").split("\\r?\\n", -1)) {
            if (line.isEmpty()) {
                if (!data.isEmpty()) result.add(new Event(type, data.substring(0, data.length() - 1)));
                type = "message";
                data.setLength(0);
            } else if (!line.startsWith(":")) {
                int colon = line.indexOf(':');
                String field = colon < 0 ? line : line.substring(0, colon);
                String value = colon < 0 ? "" : line.substring(colon + 1);
                if (value.startsWith(" ")) value = value.substring(1);
                if (field.equals("event")) type = value;
                if (field.equals("data")) data.append(value).append('\n');
            }
        }
        return result;
    }

    public static JsonObject response(String body, JsonElement id) throws IOException {
        try {
            if (body.stripLeading().startsWith("{")) {
                JsonObject object = JsonParser.parseString(body).getAsJsonObject();
                if (id.equals(object.get("id"))) return object;
            } else {
                for (Event event : events(body)) {
                    if (!event.type().equals("message")) continue;
                    JsonObject object = JsonParser.parseString(event.data()).getAsJsonObject();
                    if (id.equals(object.get("id"))) return object;
                }
            }
        } catch (JsonParseException | IllegalStateException e) {
            throw new IOException("Invalid MCP JSON response", e);
        }
        throw new IOException("No MCP response matching JSON-RPC id " + id);
    }

    public static URI httpUri(String value) {
        URI uri = URI.create(value);
        if (!Set.of("http", "https").contains(uri.getScheme()) || uri.getHost() == null
                || uri.getUserInfo() != null || uri.getFragment() != null)
            throw new IllegalArgumentException("Expected an absolute HTTP(S) URL without userinfo or fragment");
        return uri;
    }

    public static boolean sameOrigin(URI a, URI b) {
        return a.getScheme().equalsIgnoreCase(b.getScheme()) && a.getHost().equalsIgnoreCase(b.getHost())
                && port(a) == port(b);
    }

    private static int port(URI uri) {
        return uri.getPort() >= 0 ? uri.getPort() : uri.getScheme().equals("https") ? 443 : 80;
    }
}
