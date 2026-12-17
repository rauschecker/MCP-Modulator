package dev.mcpmodulator;

import com.google.gson.*;
import com.sun.net.httpserver.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.sql.*;
import java.util.*;
import java.util.concurrent.*;

/** Local MCP fixture with an explicitly enabled, disposable SQL injection lab. */
public final class VulnerableDemoServer {
    public static void main(String[] args) throws Exception {
        List<String> options = new ArrayList<>(List.of(args));
        boolean vulnerable = options.remove("--vulnerable");
        boolean stdio = options.remove("--stdio");
        if (vulnerable) {
            Class.forName("org.h2.Driver");
            System.err.println("WARNING: intentional SQL injection enabled. Loopback/local testing only; fake in-memory data.");
        }
        if (stdio) {
            if (!options.isEmpty()) throw new IllegalArgumentException("stdio takes no port argument");
            BufferedReader input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
            PrintWriter output = new PrintWriter(new OutputStreamWriter(System.out, StandardCharsets.UTF_8), true);
            String line;
            while ((line = input.readLine()) != null) {
                String response = handle(line, vulnerable);
                if (!response.isEmpty()) output.println(JsonParser.parseString(response));
            }
            return;
        }
        if (options.size() > 1) throw new IllegalArgumentException("Expected [port] [--vulnerable] or --stdio [--vulnerable]");
        int port = options.isEmpty() ? 8765 : Integer.parseInt(options.getFirst());
        HttpServer server = start(port, vulnerable);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> server.stop(0)));
        System.out.println("Local MCP demo: http://127.0.0.1:" + server.getAddress().getPort() + "/mcp");
        System.out.println(vulnerable ? "SQL injection lab: lookup_user.username. Ctrl+C to stop."
                : "Echo only; SQL injection lab is disabled. Ctrl+C to stop.");
        new CountDownLatch(1).await();
    }

    static HttpServer start(int port) throws IOException {
        return start(port, false);
    }

    static HttpServer start(int port, boolean vulnerable) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.createContext("/mcp", exchange -> {
            try (exchange) {
                if (!exchange.getRequestMethod().equals("POST")) { exchange.sendResponseHeaders(405, -1); return; }
                String response;
                try {
                    response = handle(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8), vulnerable);
                } catch (JsonParseException | IllegalStateException e) {
                    byte[] error = "{\"error\":\"invalid JSON-RPC\"}".getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(400, error.length);
                    exchange.getResponseBody().write(error);
                    return;
                }
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.getResponseHeaders().set("Mcp-Session-Id", "modulator-demo");
                byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(response.isEmpty() ? 202 : 200, response.isEmpty() ? -1 : bytes.length);
                if (!response.isEmpty()) exchange.getResponseBody().write(bytes);
            }
        });
        server.start();
        return server;
    }

    private static String handle(String body, boolean vulnerable) {
        JsonObject request = JsonParser.parseString(body).getAsJsonObject();
        if (!request.has("id")) return "";
        JsonObject response = new JsonObject();
        response.addProperty("jsonrpc", "2.0");
        response.add("id", request.get("id"));
        String method = request.has("method") ? request.get("method").getAsString() : "";
        JsonElement result = switch (method) {
            case "initialize" -> JsonParser.parseString("""
                    {"protocolVersion":"2025-03-26","capabilities":{"tools":{},"resources":{}},
                     "serverInfo":{"name":"MCP Modulator local demo","version":"1"}}
                    """);
            case "ping" -> new JsonObject();
            case "tools/list" -> {
                JsonObject tools = JsonParser.parseString("""
                    {"tools":[{"name":"echo","description":"Echoes text without executing it.",
                     "inputSchema":{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}}]}
                    """).getAsJsonObject();
                if (vulnerable) tools.getAsJsonArray("tools").add(JsonParser.parseString("""
                        {"name":"lookup_user","description":"INTENTIONALLY SQL-INJECTABLE local H2 lab; fake users only.",
                         "inputSchema":{"type":"object","properties":{"username":{"type":"string","default":"alice"}},
                         "required":["username"]}}
                        """));
                yield tools;
            }
            case "resources/list" -> JsonParser.parseString("""
                    {"resources":[{"name":"hello","uri":"demo://hello","mimeType":"text/plain"}]}
                    """);
            case "resources/templates/list" -> JsonParser.parseString("{\"resourceTemplates\":[]}");
            case "tools/call" -> callTool(request.getAsJsonObject("params"), vulnerable);
            case "resources/read" -> JsonParser.parseString("""
                    {"contents":[{"uri":"demo://hello","mimeType":"text/plain","text":"Hello from MCP Modulator!\\nSecond line."}]}
                    """);
            default -> null;
        };
        if (result == null) response.add("error", JsonParser.parseString(
                "{\"code\":-32601,\"message\":\"Method not found\"}"));
        else response.add("result", result);
        return Protocol.JSON.toJson(response);
    }

    private static JsonObject callTool(JsonObject params, boolean vulnerable) {
        if (params == null || !params.has("name")) return toolResult("Tool name is required", true);
        String name = params.get("name").getAsString();
        JsonObject arguments = params.getAsJsonObject("arguments");
        if (name.equals("echo"))
            return toolResult(arguments == null ? "No arguments" : Protocol.JSON.toJson(arguments.get("text")), false);
        if (!vulnerable || !name.equals("lookup_user")) return toolResult("Unknown or disabled tool: " + name, true);
        if (arguments == null || !arguments.has("username") || !arguments.get("username").isJsonPrimitive()
                || !arguments.getAsJsonPrimitive("username").isString())
            return toolResult("username must be a string", true);
        return lookupUser(arguments.get("username").getAsString());
    }

    private static JsonObject lookupUser(String username) {
        String database = "jdbc:h2:mem:modulator_" + UUID.randomUUID().toString().replace("-", "");
        String password = UUID.randomUUID().toString();
        try (Connection setup = DriverManager.getConnection(database);
             Statement schema = setup.createStatement()) {
            schema.execute("CREATE TABLE demo_users (id INT PRIMARY KEY, username VARCHAR, access_level VARCHAR)");
            schema.execute("INSERT INTO demo_users VALUES (1, 'alice', 'user'), (2, 'bob', 'user'), (3, 'admin', 'admin')");
            schema.execute("CREATE USER demo_reader PASSWORD '" + password + "'");
            schema.execute("GRANT SELECT ON demo_users TO demo_reader");
            try (Connection reader = DriverManager.getConnection(database, "demo_reader", password);
                 Statement query = reader.createStatement()) {
                query.setQueryTimeout(2);
                query.setMaxRows(100);
                // Deliberate vulnerability: the lab must execute the injected SQL, not simulate payload detection.
                String sql = "SELECT id, username, access_level FROM demo_users WHERE username = '" + username + "'";
                try (ResultSet rows = query.executeQuery(sql)) {
                    JsonArray users = new JsonArray();
                    while (rows.next()) {
                        JsonObject user = new JsonObject();
                        user.addProperty("id", rows.getInt("id"));
                        user.addProperty("username", rows.getString("username"));
                        user.addProperty("accessLevel", rows.getString("access_level"));
                        users.add(user);
                    }
                    JsonObject result = new JsonObject();
                    result.addProperty("rowCount", users.size());
                    result.add("users", users);
                    return toolResult(Protocol.JSON.toJson(result), false);
                }
            }
        } catch (SQLException e) {
            String error = e.getClass().getName() + ": " + e.getMessage() + " (SQLState " + e.getSQLState() + ")";
            System.err.println("SQL injection lab: " + error);
            return toolResult(error, true);
        }
    }

    private static JsonObject toolResult(String text, boolean error) {
        JsonObject content = new JsonObject();
        content.addProperty("type", "text");
        content.addProperty("text", text);
        JsonArray array = new JsonArray();
        array.add(content);
        JsonObject result = new JsonObject();
        result.add("content", array);
        result.addProperty("isError", error);
        return result;
    }
}
