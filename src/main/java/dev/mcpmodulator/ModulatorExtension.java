package dev.mcpmodulator;

import burp.api.montoya.*;
import burp.api.montoya.core.*;
import burp.api.montoya.http.*;
import burp.api.montoya.http.message.*;
import burp.api.montoya.http.message.requests.*;
import burp.api.montoya.scanner.*;
import burp.api.montoya.scanner.audit.Audit;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.ui.contextmenu.*;
import javax.swing.*;
import java.awt.Component;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.List;
import java.util.concurrent.*;

public final class ModulatorExtension implements BurpExtension, AutoCloseable {
    private MontoyaApi api;
    private ModulatorPanel panel;
    private final List<Registration> registrations = new ArrayList<>();
    private final List<AutoCloseable> connections = new ArrayList<>();
    private final Set<String> endpoints = ConcurrentHashMap.newKeySet();
    private final ExecutorService work = Executors.newSingleThreadExecutor(r -> {
        Thread thread = new Thread(r, "mcp-modulator-work");
        thread.setDaemon(true);
        return thread;
    });
    private volatile boolean closed;

    @Override public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName("MCP Modulator");
        Runnable install = () -> {
            panel = new ModulatorPanel(this, api);
            registrations.add(api.userInterface().registerSuiteTab("MCP Modulator", panel));
        };
        try {
            if (SwingUtilities.isEventDispatchThread()) install.run();
            else SwingUtilities.invokeAndWait(install);
            registrations.add(api.userInterface().registerHttpResponseEditorProvider(context -> new ReadableResponse()));
            registrations.add(api.userInterface().registerContextMenuItemsProvider(new Menus()));
            if (professional())
                registrations.add(api.scanner().registerAuditIssueHandler(issue -> {
                    if (issue.requestResponses().stream().anyMatch(p -> endpoints.contains(endpointKey(p.request().url()))))
                        SwingUtilities.invokeLater(() -> { if (!closed) panel.addIssue(issue); });
                }));
            registrations.add(api.extension().registerUnloadingHandler(this::close));
            api.logging().logToOutput("MCP Modulator ready.");
        } catch (Exception e) {
            close();
            throw new IllegalStateException("Cannot initialize MCP Modulator", e);
        }
    }
    boolean professional() { return api.burpSuite().version().edition() == BurpSuiteEdition.PROFESSIONAL; }
    void submit(CheckedRunnable action) {
        if (closed) return;
        work.submit(() -> {
            try { action.run(); }
            catch (Exception e) {
                if (e instanceof InterruptedException) Thread.currentThread().interrupt();
                error(e);
            }
        });
    }
    @FunctionalInterface interface CheckedRunnable { void run() throws Exception; }
    void error(Throwable e) {
        api.logging().logToError(e);
        SwingUtilities.invokeLater(() -> {
            if (!closed && panel != null) panel.status("Error: " + e.getClass().getSimpleName() + ": " + e.getMessage());
        });
    }
    void log(String message) { api.logging().logToOutput(message); }
    synchronized void retain(AutoCloseable connection) throws Exception {
        if (closed) { connection.close(); throw new IOException("Extension is unloading"); }
        connections.add(connection);
    }
    void track(URI endpoint) { endpoints.add(endpointKey(endpoint.toString())); }
    private static String endpointKey(String url) {
        URI uri = URI.create(url);
        return uri.getScheme() + "://" + uri.getRawAuthority() + uri.getRawPath();
    }
    HttpRequest request(URI url, Map<String, String> headers, String body) {
        HttpRequest request = HttpRequest.httpRequestFromUrl(url.toString()).withMethod("POST");
        for (var entry : headers.entrySet()) request = request.withHeader(entry.getKey(), entry.getValue());
        return request.withBody(ByteArray.byteArray(body.getBytes(StandardCharsets.UTF_8)));
    }
    static final class StreamingResponseException extends IOException {
        StreamingResponseException(RuntimeException cause) { super("Burp received a streaming HTTP response", cause); }
    }
    HttpTransport.Reply send(URI endpoint, Map<String, String> headers, String body) throws IOException {
        HttpRequestResponse pair;
        try {
            pair = api.http().sendRequest(request(endpoint, headers, body),
                    RequestOptions.requestOptions().withResponseTimeout(65000).withRedirectionMode(RedirectionMode.NEVER));
        } catch (RuntimeException e) {
            if ("Streaming response received".equals(e.getMessage())) throw new StreamingResponseException(e);
            throw e;
        }
        if (!pair.hasResponse()) throw new IOException("No HTTP response from " + endpoint);
        Map<String, String> responseHeaders = new LinkedHashMap<>();
        pair.response().headers().forEach(h -> responseHeaders.put(h.name(), h.value()));
        return new HttpTransport.Reply(pair.response().statusCode(), responseHeaders,
                new String(pair.response().body().getBytes(), StandardCharsets.UTF_8));
    }
    void repeater(HttpRequest request, String name) {
        api.repeater().sendToRepeater(request, "MCP " + name);
        panel.status("Sent to Repeater: " + name);
    }
    void intruder(HttpRequest request, String name) {
        api.intruder().sendToIntruder(request, "MCP " + name);
        panel.status("Sent to Intruder: " + name);
    }
    void audit(HttpRequest request, Range range) {
        audit(List.of(request), range);
    }
    void audit(List<HttpRequest> requests) {
        audit(requests, null);
    }
    private void audit(List<HttpRequest> requests, Range range) {
        if (!professional()) throw new IllegalStateException("Burp Active Scan requires Professional");
        List<HttpRequest> targets = List.copyOf(requests);
        if (targets.isEmpty()) throw new IllegalArgumentException("Select at least one request to scan");
        String scope = range == null ? targets.size() + " request(s), all Burp-recognized insertion points" :
                "selected bytes [" + range.startIndexInclusive() + ", " + range.endIndexExclusive() + ")";
        if (range != null) {
            if (targets.size() != 1 || range.startIndexInclusive() < 0
                    || range.endIndexExclusive() > targets.getFirst().toByteArray().length()
                    || range.startIndexInclusive() >= range.endIndexExclusive())
                throw new IllegalArgumentException("Select a nonempty range in the raw request editor");
        }
        targets.forEach(request -> track(URI.create(request.url())));
        submit(() -> {
            Audit audit = api.scanner().startAudit(AuditConfiguration.auditConfiguration(
                    BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS));
            try {
                for (HttpRequest request : targets) {
                    if (range == null) audit.addRequest(request);
                    else audit.addRequest(request, List.of(range));
                }
            } catch (RuntimeException e) { audit.delete(); throw e; }
            SwingUtilities.invokeLater(() -> panel.status("Active Scan queued in Burp Dashboard: " + scope));
        });
    }
    JMenuItem item(String title, Runnable action) {
        JMenuItem item = new JMenuItem(title);
        item.addActionListener(event -> {
            try { action.run(); } catch (RuntimeException e) { error(e); }
        });
        return item;
    }
    private final class Menus implements ContextMenuItemsProvider {
        @Override public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<Component> items = new ArrayList<>();
            var editor = event.messageEditorRequestResponse();
            HttpRequestResponse pair = editor.map(MessageEditorHttpRequestResponse::requestResponse)
                    .orElseGet(() -> event.selectedRequestResponses().isEmpty() ? null : event.selectedRequestResponses().get(0));
            if (pair == null) return items;
            items.add(item("MCP Modulator: send to Repeater", () -> repeater(pair.request(), "request")));
            if (professional()) {
                items.add(item("MCP Modulator: scan entire request", () -> audit(pair.request(), null)));
                editor.filter(e -> e.selectionContext() == MessageEditorHttpRequestResponse.SelectionContext.REQUEST)
                        .flatMap(MessageEditorHttpRequestResponse::selectionOffsets)
                        .filter(r -> r.endIndexExclusive() > r.startIndexInclusive())
                        .ifPresent(range -> items.add(item("MCP Modulator: scan selected insertion point",
                                () -> audit(pair.request(), range))));
            }
            return items;
        }
        @Override public List<Component> provideMenuItems(AuditIssueContextMenuEvent event) {
            if (event.selectedIssues().isEmpty()) return List.of();
            return List.of(item("MCP Modulator: inspect evidence / replay", () ->
                    event.selectedIssues().forEach(panel::addIssue)));
        }
    }
    @Override public synchronized void close() {
        if (closed) return;
        closed = true;
        work.shutdownNow();
        for (int i = registrations.size() - 1; i >= 0; i--) {
            try { registrations.get(i).deregister(); } catch (RuntimeException e) { api.logging().logToError(e); }
        }
        for (int i = connections.size() - 1; i >= 0; i--) {
            try { connections.get(i).close(); } catch (Exception e) { api.logging().logToError(e); }
        }
        connections.clear();
    }
}
