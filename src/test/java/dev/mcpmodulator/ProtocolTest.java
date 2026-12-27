package dev.mcpmodulator;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.audit.issues.*;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import com.google.gson.*;
import com.sun.net.httpserver.*;
import javax.swing.*;
import javax.swing.plaf.basic.BasicTreeUI;
import javax.swing.tree.*;
import java.awt.Component;
import java.awt.Container;
import java.awt.Graphics;
import java.awt.image.BufferedImage;
import java.io.*;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.net.*;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

public final class ProtocolTest {
    public static void main(String[] args) throws Exception {
        if (args.length > 0 && args[0].equals("stdio-server")) { stdioServer(); return; }
        protocolAndHttp();
        streamingHttpBridge();
        demoRoundTrip();
        sqlInjectionRoundTrip();
        sseCorrelationAndBridge();
        stdioAndBridge();
        failuresAndFormatting();
        panelPresentation();
        firstCatalogPresentation();
        batchInterfaceActions();
        System.out.println("PASS: initialization, session/version/auth headers, pagination, invocation generation, SSE correlation,"
                + " stdio replay, bridge access controls, errors, readable responses, real HTTP/stdio SQL injection,"
                + " interface tree/batch actions, native batch audits, and severity/evidence rendering");
    }

    private static void batchInterfaceActions() throws Exception {
        MontoyaObjectFactory previous = ObjectFactoryLocator.FACTORY;
        ObjectFactoryLocator.FACTORY = requestFactory();
        AtomicReference<ModulatorExtension> extension = new AtomicReference<>();
        AtomicReference<List<burp.api.montoya.http.message.requests.HttpRequest>> scanned = new AtomicReference<>();
        LoaderSmokeTest.messageQueues.clear();
        try {
            SwingUtilities.invokeAndWait(() -> {
                ModulatorExtension instance = new ModulatorExtension();
                extension.set(instance);
                instance.initialize(LoaderSmokeTest.mock(MontoyaApi.class));
                ModulatorPanel panel = (ModulatorPanel) LoaderSmokeTest.implementationTab;
                HttpRequestEditor draft = connectPanelFixture(panel);
                Protocol.Entry first = toolEntry("first");
                Protocol.Entry second = toolEntry("second");
                Protocol.Entry resource = new Protocol.Entry("Resource", "hello",
                        JsonParser.parseString("{\"uri\":\"demo://hello\"}").getAsJsonObject());
                panel.setCatalog(List.of(first, second, resource));
                JTree tree = findComponent(panel, JTree.class);
                DefaultMutableTreeNode root = (DefaultMutableTreeNode) tree.getModel().getRoot();
                DefaultMutableTreeNode tools = (DefaultMutableTreeNode) root.getChildAt(0);
                TreePath branch = new TreePath(tools.getPath());
                TreePath firstPath = branch.pathByAddingChild(tools.getChildAt(0));
                TreePath secondPath = branch.pathByAddingChild(tools.getChildAt(1));
                DefaultMutableTreeNode resources = (DefaultMutableTreeNode) root.getChildAt(1);
                TreePath resourcePath = new TreePath(resources.getPath()).pathByAddingChild(resources.getChildAt(0));
                TreePath emptyBranch = new TreePath(((DefaultMutableTreeNode) root.getChildAt(2)).getPath());
                tree.setSelectionInterval(tree.getRowForPath(firstPath), tree.getRowForPath(secondPath));
                check(tree.getSelectionCount() == 2, "Shift-range selection retains multiple interfaces");
                JsonObject edited = JsonParser.parseString(draft.getRequest().bodyToString()).getAsJsonObject();
                check(edited.getAsJsonObject("params").get("name").getAsString().equals("second"),
                        "the lead interface supplies the editable draft");
                edited.getAsJsonObject("params").getAsJsonObject("arguments").addProperty("edited", "keep me");
                var editedRequest = draft.getRequest().withBody(ByteArray.byteArray(edited.toString().getBytes(StandardCharsets.UTF_8)));
                draft.setRequest(editedRequest);
                List<Protocol.Entry> selected = panel.contextEntries(firstPath);
                check(selected.size() == 2 && tree.getSelectionCount() == 2, "right-click preserves the existing selection");
                var targets = panel.interfaceRequests(selected);
                check(targets.get(second) == editedRequest && JsonParser.parseString(targets.get(first).bodyToString())
                        .getAsJsonObject().getAsJsonObject("params").get("name").getAsString().equals("first"),
                        "batch requests preserve the displayed edits and generate the other interface separately");
                JPopupMenu menu = panel.interfaceMenu(targets);
                check(((JMenuItem) menu.getComponent(0)).getText().endsWith("(2)"), "batch menu shows its target count");
                tree.addSelectionPath(resourcePath);
                check(tree.getSelectionCount() == 3 && panel.contextEntries(secondPath).size() == 3,
                        "Ctrl-style selection supports interfaces from different branches");
                ((JMenuItem) menu.getComponent(0)).doClick();
                ((JMenuItem) menu.getComponent(1)).doClick();
                check(takeMessages("sendToRepeater", 2).equals(new ArrayList<>(targets.values()))
                        && takeMessages("sendToIntruder", 2).equals(new ArrayList<>(targets.values())),
                        "batch Repeater and Intruder dispatch each captured request exactly once");
                tree.collapsePath(branch);
                tree.clearSelection();
                List<Protocol.Entry> branchEntries = panel.contextEntries(branch);
                check(branchEntries.equals(List.of(first, second)) && tree.getSelectionCount() == 1,
                        "a nonselected collapsed branch targets all its descendants");
                var branchTargets = panel.interfaceRequests(branchEntries);
                scanned.set(List.copyOf(branchTargets.values()));
                tree.setSelectionPaths(new TreePath[]{branch, firstPath, resourcePath});
                check(new HashSet<>(panel.contextEntries(branch)).equals(Set.of(first, second, resource))
                        && panel.contextEntries(branch).size() == 3, "branch-plus-child selections do not duplicate requests");
                int selectionCount = tree.getSelectionCount();
                check(panel.contextEntries(emptyBranch).isEmpty() && tree.getSelectionCount() == selectionCount
                        && panel.contextEntries(null).isEmpty(), "empty branches and blank space have no context menu targets");
                ((JMenuItem) panel.interfaceMenu(branchTargets).getComponent(2)).doClick();
            });
            check(takeMessages("startAudit", 1).size() == 1
                    && takeMessages("addRequest", 2).equals(new ArrayList<>(scanned.get())),
                    "one native audit receives every branch request");
            check(LoaderSmokeTest.messageQueues.get("startAudit").isEmpty(), "batch scan does not create duplicate audits");
            Range range = new Range() {
                @Override public int startIndexInclusive() { return 1; }
                @Override public int endIndexExclusive() { return 5; }
                @Override public boolean contains(int index) { return index >= 1 && index < 5; }
            };
            SwingUtilities.invokeAndWait(() -> extension.get().audit(scanned.get().getFirst(), range));
            takeMessages("startAudit", 1);
            takeMessages("addRequest", 1);
            Object[] arguments = (Object[]) LoaderSmokeTest.messageValues.get("addRequest.arguments");
            check(arguments.length == 2 && arguments[0] == scanned.get().getFirst()
                    && arguments[1].equals(List.of(range)), "single-request selected insertion-point scans are preserved");
        } finally {
            SwingUtilities.invokeAndWait(() -> { if (extension.get() != null) extension.get().close(); });
            ObjectFactoryLocator.FACTORY = previous;
        }
    }

    private static HttpRequestEditor connectPanelFixture(ModulatorPanel panel) {
        URI endpoint = URI.create("http://127.0.0.1:8765/mcp");
        HttpTransport transport = new HttpTransport(endpoint, Map.of(), (uri, headers, body) -> {
            throw new AssertionError("Selecting or sending an interface to a tool must not execute it");
        });
        try {
            for (var entry : Map.of("protocol", new Protocol(transport), "transport", transport,
                    "replayEndpoint", endpoint).entrySet()) {
                var field = ModulatorPanel.class.getDeclaredField(entry.getKey());
                field.setAccessible(true);
                field.set(panel, entry.getValue());
            }
            var field = ModulatorPanel.class.getDeclaredField("draft");
            field.setAccessible(true);
            return (HttpRequestEditor) field.get(panel);
        } catch (ReflectiveOperationException e) { throw new AssertionError(e); }
    }
    private static Protocol.Entry toolEntry(String name) {
        JsonObject definition = new JsonObject();
        definition.addProperty("name", name);
        definition.add("inputSchema", JsonParser.parseString("{\"type\":\"object\"}"));
        return new Protocol.Entry("Tool", name, definition);
    }
    private static List<Object> takeMessages(String name, int count) {
        BlockingQueue<Object> queue = LoaderSmokeTest.messageQueues.computeIfAbsent(name, key -> new LinkedBlockingQueue<>());
        List<Object> messages = new ArrayList<>();
        try {
            for (int i = 0; i < count; i++) {
                Object message = queue.poll(5, TimeUnit.SECONDS);
                check(message != null, "missing native API call: " + name);
                messages.add(message);
            }
        } catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new AssertionError(e); }
        return messages;
    }
    private static MontoyaObjectFactory requestFactory() {
        return MontoyaObjectFactory.class.cast(Proxy.newProxyInstance(MontoyaObjectFactory.class.getClassLoader(),
                new Class<?>[]{MontoyaObjectFactory.class}, (proxy, method, args) -> switch (method.getName()) {
                    case "httpRequestFromUrl" -> requestStub((String) args[0], "");
                    case "byteArray" -> bytesStub((byte[]) args[0]);
                    case "auditConfiguration" -> LoaderSmokeTest.mock(AuditConfiguration.class);
                    case "requestOptions" -> LoaderSmokeTest.mock(burp.api.montoya.http.RequestOptions.class);
                    default -> throw new UnsupportedOperationException(method.getName());
                }));
    }
    private static burp.api.montoya.http.message.requests.HttpRequest requestStub(String url, String body) {
        Class<burp.api.montoya.http.message.requests.HttpRequest> type = burp.api.montoya.http.message.requests.HttpRequest.class;
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type},
                (proxy, method, args) -> switch (method.getName()) {
                    case "withMethod", "withHeader" -> proxy;
                    case "withBody" -> requestStub(url, new String(((ByteArray) args[0]).getBytes(), StandardCharsets.UTF_8));
                    case "bodyToString", "toString" -> body;
                    case "url" -> url;
                    case "toByteArray" -> bytesStub(body.getBytes(StandardCharsets.UTF_8));
                    case "equals" -> proxy == args[0];
                    case "hashCode" -> System.identityHashCode(proxy);
                    default -> throw new UnsupportedOperationException(method.getName());
                }));
    }
    private static ByteArray bytesStub(byte[] bytes) {
        return ByteArray.class.cast(Proxy.newProxyInstance(ByteArray.class.getClassLoader(), new Class<?>[]{ByteArray.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getBytes" -> bytes.clone();
                    case "length" -> bytes.length;
                    default -> throw new UnsupportedOperationException(method.getName());
                }));
    }

    private static void firstCatalogPresentation() throws Exception {
        AtomicReference<ModulatorExtension> extension = new AtomicReference<>();
        AtomicReference<ModulatorPanel> panel = new AtomicReference<>();
        AtomicBoolean hostReady = new AtomicBoolean();
        SwingUtilities.invokeAndWait(() -> {
            ModulatorExtension instance = new ModulatorExtension();
            extension.set(instance);
            instance.initialize(LoaderSmokeTest.mock(MontoyaApi.class));
            ModulatorPanel view = (ModulatorPanel) LoaderSmokeTest.implementationTab;
            panel.set(view);
            JTabbedPane tabs = findComponent(view, JTabbedPane.class);
            JTree tree = findComponent(view, JTree.class);
            tabs.addChangeListener(event -> {
                if (tabs.getSelectedIndex() == 1) SwingUtilities.invokeLater(() -> {
                    tree.setUI(new BasicTreeUI());
                    hostReady.set(true);
                });
            });
            view.showConnectedCatalog(List.of(new Protocol.Entry("Tool", "echo", new JsonObject())),
                    "Connected to fixture");
            check(tabs.getSelectedIndex() == 1 && tree.getRowCount() == 3,
                    "show the Interfaces tab before populating its first catalog");
        });
        SwingUtilities.invokeAndWait(() -> {
            try {
                JTree tree = findComponent(panel.get(), JTree.class);
                check(hostReady.get() && tree.getRowCount() == 4, "catalog rendered after the host's tab-show UI setup");
                check(tree.getRowBounds(1).x > tree.getRowBounds(0).x,
                        "first connected tool is visually indented beneath its branch without refreshing");
                check(tree.getShowsRootHandles() && tree.isExpanded(0),
                        "first connected catalog retains expandable hierarchy controls");
            } finally { extension.get().close(); }
        });
    }

    private static void panelPresentation() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            ModulatorExtension extension = new ModulatorExtension();
            extension.initialize(LoaderSmokeTest.mock(MontoyaApi.class));
            try {
                ModulatorPanel panel = (ModulatorPanel) LoaderSmokeTest.implementationTab;
                JTabbedPane tabs = findComponent(panel, JTabbedPane.class);
                check(tabs.getTitleAt(1).equals("MCP Interfaces") && tabs.getTitleAt(2).equals("Scan Results"),
                        "requested tab captions");
                catalogLayout(tabs.getComponentAt(1));
                JTree tree = findComponent(panel, JTree.class);
                check(tree.getRowCount() == 3, "interface branches visible immediately after host theming, before connection");
                List<Protocol.Entry> entries = List.of(
                        new Protocol.Entry("Template", "item", new JsonObject()),
                        new Protocol.Entry("Tool", "lookup", new JsonObject()),
                        new Protocol.Entry("Resource", "config", new JsonObject()),
                        new Protocol.Entry("Tool", "echo", new JsonObject()));
                tree.collapsePath(new TreePath(tree.getModel().getRoot()));
                panel.setCatalog(entries);
                check(tree.getRowCount() == 7, "first catalog load expands the hidden root and every interface branch");
                DefaultMutableTreeNode root = (DefaultMutableTreeNode) tree.getModel().getRoot();
                check(root.getChildCount() == 3 && !tree.isRootVisible(), "three interface branches");
                DefaultMutableTreeNode tools = (DefaultMutableTreeNode) root.getChildAt(0);
                check(tools.toString().equals("Tool") && tools.getChildCount() == 2, "tools grouped together");
                check(((DefaultMutableTreeNode) tools.getChildAt(0)).getUserObject() == entries.get(1),
                        "grouping preserves the exact interface");
                for (Protocol.Entry entry : entries) {
                    var request = LoaderSmokeTest.mock(burp.api.montoya.http.message.requests.HttpRequest.class);
                    JPopupMenu menu = panel.interfaceMenu(Map.of(entry, request));
                    check(menu.getComponentCount() == 3, "all interface types have context actions");
                    check(((JMenuItem) menu.getComponent(0)).getText().equals("Send to Repeater")
                            && ((JMenuItem) menu.getComponent(1)).getText().equals("Send to Intruder")
                            && ((JMenuItem) menu.getComponent(2)).getText().equals("Launch Active Scan")
                            && menu.getComponent(2).isEnabled(), "native tool actions available in Professional");
                    ((JMenuItem) menu.getComponent(0)).doClick();
                    ((JMenuItem) menu.getComponent(1)).doClick();
                    check(LoaderSmokeTest.messageValues.get("sendToRepeater") == request
                            && LoaderSmokeTest.messageValues.get("sendToIntruder") == request,
                            "context actions dispatch the exact interface draft without regenerating it");
                }
                panel.setCatalog(List.of(entries.get(0)));
                root = (DefaultMutableTreeNode) tree.getModel().getRoot();
                check(root.getChildAt(0).getChildCount() == 0 && root.getChildAt(2).getChildCount() == 1,
                        "refresh removes stale entries and retains empty branches");

                HttpRequestResponse high = evidencePair();
                HttpRequestResponse low = evidencePair();
                panel.addIssue(issue("First finding", AuditIssueSeverity.HIGH, high));
                panel.addIssue(issue("Second finding", AuditIssueSeverity.LOW, low));
                JList<?> results = findComponent(panel, JList.class);
                JLabel row = rendered(results, 0, false);
                check(row.getText().contains("[High]") && row.getText().contains("First finding"),
                        "severity accompanies the correct finding");
                int highColor = iconColor(row.getIcon());
                row = rendered(results, 1, true);
                check(row.getText().contains("[Low]") && row.getText().contains("Second finding")
                        && iconColor(row.getIcon()) != highColor, "selected results retain distinct severity colors");
                results.setSelectedIndex(1);
                check(LoaderSmokeTest.messageValues.get("setRequest") == low.request()
                        && LoaderSmokeTest.messageValues.get("setResponse") == low.response(),
                        "severity rendering preserves the selected request/response evidence pair");
            } finally { extension.close(); }
        });
    }

    private static void catalogLayout(Component interfaces) {
        JSplitPane split = findComponent(interfaces, JSplitPane.class);
        JButton repeater = findButton(interfaces, "Send draft to Repeater");
        JButton refresh = findButton(interfaces, "Refresh catalog");
        check(SwingUtilities.isDescendingFrom(repeater, split.getRightComponent()),
                "request actions belong to the request column, not the full-width footer");
        for (int width : List.of(1400, 1100)) {
            interfaces.setSize(width, 700);
            layoutComponents(interfaces);
            int requestX = SwingUtilities.convertPoint(split.getRightComponent(), 0, 0, interfaces).x;
            int actionX = SwingUtilities.convertPoint(repeater, 0, 0, interfaces).x;
            check(actionX >= requestX && actionX - requestX <= 8,
                    "request buttons start at the request column after resizing");
            int refreshBottom = SwingUtilities.convertPoint(refresh, 0, refresh.getHeight(), interfaces).y;
            check(refreshBottom >= interfaces.getHeight() - 3,
                    "tree and Refresh catalog reach the bottom of the Interfaces view");
        }
    }
    private static JButton findButton(Component component, String text) {
        if (component instanceof JButton button && button.getText().equals(text)) return button;
        if (component instanceof Container container)
            for (Component child : container.getComponents()) {
                JButton found = findButton(child, text);
                if (found != null) return found;
            }
        return null;
    }
    private static void layoutComponents(Component component) {
        if (component instanceof Container container) {
            container.doLayout();
            for (Component child : container.getComponents()) layoutComponents(child);
        }
    }

    private static HttpRequestResponse evidencePair() {
        var request = LoaderSmokeTest.mock(burp.api.montoya.http.message.requests.HttpRequest.class);
        var response = LoaderSmokeTest.mock(burp.api.montoya.http.message.responses.HttpResponse.class);
        return HttpRequestResponse.class.cast(Proxy.newProxyInstance(HttpRequestResponse.class.getClassLoader(),
                new Class<?>[]{HttpRequestResponse.class}, (proxy, method, args) -> switch (method.getName()) {
                    case "request" -> request;
                    case "response" -> response;
                    case "hasResponse" -> true;
                    default -> throw new UnsupportedOperationException(method.getName());
                }));
    }
    private static AuditIssue issue(String name, AuditIssueSeverity severity, HttpRequestResponse pair) {
        return AuditIssue.class.cast(Proxy.newProxyInstance(AuditIssue.class.getClassLoader(),
                new Class<?>[]{AuditIssue.class}, (proxy, method, args) -> switch (method.getName()) {
                    case "name" -> name;
                    case "severity" -> severity;
                    case "requestResponses" -> List.of(pair);
                    default -> throw new UnsupportedOperationException(method.getName());
                }));
    }
    private static <E> JLabel rendered(JList<E> list, int index, boolean selected) {
        return (JLabel) list.getCellRenderer().getListCellRendererComponent(
                list, list.getModel().getElementAt(index), index, selected, false);
    }
    private static int iconColor(Icon icon) {
        check(icon != null, "severity icon");
        BufferedImage image = new BufferedImage(icon.getIconWidth(), icon.getIconHeight(), BufferedImage.TYPE_INT_ARGB);
        Graphics graphics = image.getGraphics();
        try { icon.paintIcon(null, graphics, 0, 0); }
        finally { graphics.dispose(); }
        return image.getRGB(image.getWidth() / 2, image.getHeight() / 2);
    }
    private static <T extends Component> T findComponent(Component component, Class<T> type) {
        if (type.isInstance(component)) return type.cast(component);
        if (component instanceof Container container) {
            for (Component child : container.getComponents()) {
                T found = findComponent(child, type);
                if (found != null) return found;
            }
        }
        return null;
    }

    private static void demoRoundTrip() throws Exception {
        HttpServer server = VulnerableDemoServer.start(0);
        try (HttpClient http = HttpClient.newHttpClient()) {
            HttpTransport transport = httpTransport(http, URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/mcp"));
            Protocol protocol = new Protocol(transport);
            protocol.initialize();
            List<Protocol.Entry> entries = protocol.catalog();
            check(entries.size() == 2, "demo catalog");
            JsonObject call = protocol.invocation(entries.get(0));
            call.getAsJsonObject("params").getAsJsonObject("arguments").addProperty("text", "manual payload");
            JsonObject response = Protocol.response(transport.exchange(call.toString()), call.get("id"));
            check(response.toString().contains("manual payload"), "demo tool call");
            JsonObject read = protocol.invocation(entries.get(1));
            response = Protocol.response(transport.exchange(read.toString()), read.get("id"));
            check(ReadableResponse.render(response.toString()).contains("Second line."), "demo resource read");
            JsonObject disabled = new JsonObject();
            disabled.addProperty("name", "lookup_user");
            check(protocol.call("tools/call", disabled).get("isError").getAsBoolean(), "SQL tool disabled by default");
        } finally { server.stop(0); }
    }

    private static void streamingHttpBridge() throws Exception {
        ExecutorService workers = Executors.newVirtualThreadPerTaskExecutor();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        CountDownLatch releaseStreams = new CountDownLatch(1);
        AtomicInteger streamed = new AtomicInteger();
        AtomicInteger initializations = new AtomicInteger();
        List<Throwable> errors = new CopyOnWriteArrayList<>();
        server.setExecutor(workers);
        server.createContext("/mcp", exchange -> {
            try (exchange) {
                if (!"Bearer fixture".equals(exchange.getRequestHeaders().getFirst("Authorization"))) {
                    exchange.getResponseHeaders().set("WWW-Authenticate", "Bearer");
                    exchange.sendResponseHeaders(401, -1);
                    return;
                }
                JsonObject request = JsonParser.parseString(new String(exchange.getRequestBody().readAllBytes(),
                        StandardCharsets.UTF_8)).getAsJsonObject();
                String method = request.get("method").getAsString();
                if (method.equals("initialize")) {
                    initializations.incrementAndGet();
                    exchange.getResponseHeaders().set("Mcp-Session-Id", "stream-session");
                    exchange.getResponseHeaders().set("Content-Type", "application/json");
                    byte[] response = reply(request, JsonParser.parseString(
                            "{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{\"tools\":{}}}").getAsJsonObject())
                            .getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(200, response.length);
                    exchange.getResponseBody().write(response);
                    return;
                }
                check("stream-session".equals(exchange.getRequestHeaders().getFirst("Mcp-Session-Id")),
                        "streaming HTTP session header");
                check("2025-03-26".equals(exchange.getRequestHeaders().getFirst("MCP-Protocol-Version")),
                        "streaming HTTP version header");
                if (method.equals("notifications/initialized")) {
                    exchange.sendResponseHeaders(202, -1);
                    return;
                }
                JsonObject result;
                if (method.equals("tools/list"))
                    result = JsonParser.parseString("{\"tools\":[{\"name\":\"echo\",\"inputSchema\":{\"type\":\"object\"}}]}")
                            .getAsJsonObject();
                else {
                    result = new JsonObject();
                    result.add("echo", request.getAsJsonObject("params").get("value"));
                }
                exchange.getResponseHeaders().set("Content-Type", "text/event-stream; charset=utf-8");
                exchange.sendResponseHeaders(200, 0);
                String frames = ": keepalive\n\n"
                        + "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n"
                        + "data: {\"jsonrpc\":\"2.0\",\"id\":\"unrelated\",\"result\":{}}\n\n"
                        + "event: message\ndata: " + reply(request, result).replace("\n", "") + "\n\n";
                streamed.incrementAndGet();
                exchange.getResponseBody().write(frames.getBytes(StandardCharsets.UTF_8));
                exchange.getResponseBody().flush();
                releaseStreams.await(10, TimeUnit.SECONDS);
            } catch (Exception | AssertionError e) { errors.add(e); }
        });
        server.start();
        URI endpoint = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/mcp");
        try (StreamingHttpTransport transport = new StreamingHttpTransport(endpoint, Map.of("Authorization", "Bearer fixture"));
             Bridge bridge = new Bridge(transport, errors::add);
             HttpClient client = HttpClient.newHttpClient()) {
            Future<?> connected = workers.submit(() -> {
                try {
                    Protocol protocol = new Protocol(transport);
                    protocol.initialize();
                    check(protocol.catalog().size() == 1, "streaming HTTP catalog");
                } catch (Exception e) { throw new CompletionException(e); }
            });
            connected.get(5, TimeUnit.SECONDS);
            CompletableFuture<HttpResponse<String>> first = post(client, bridge.endpoint(), request("replay", "first"));
            CompletableFuture<HttpResponse<String>> second = post(client, bridge.endpoint(), request("replay", "second"));
            checkEcho(first.get(5, TimeUnit.SECONDS), "replay", "first");
            checkEcho(second.get(5, TimeUnit.SECONDS), "replay", "second");
            check(streamed.get() == 3 && initializations.get() == 1,
                    "open SSE streams complete without retrying initialization");
            try (StreamingHttpTransport unauthorized = new StreamingHttpTransport(endpoint, Map.of())) {
                expectFailure(() -> unauthorized.exchange(request("unauthorized", "payload")), "401");
            }
            automaticStreamingFallback(endpoint, initializations);
        } finally {
            releaseStreams.countDown();
            server.stop(0);
            workers.shutdownNow();
        }
        check(errors.isEmpty(), "streaming HTTP fixture errors: " + errors);
    }

    private static void automaticStreamingFallback(URI endpoint, AtomicInteger initializations) throws Exception {
        MontoyaObjectFactory previous = ObjectFactoryLocator.FACTORY;
        ObjectFactoryLocator.FACTORY = requestFactory();
        List<String> nativeMethods = new CopyOnWriteArrayList<>();
        AtomicReference<String> failure = new AtomicReference<>("Streaming response received");
        var http = (burp.api.montoya.http.Http) Proxy.newProxyInstance(
                burp.api.montoya.http.Http.class.getClassLoader(), new Class<?>[]{burp.api.montoya.http.Http.class},
                (proxy, method, args) -> {
                    if (!method.getName().equals("sendRequest")) throw new UnsupportedOperationException(method.getName());
                    var request = (burp.api.montoya.http.message.requests.HttpRequest) args[0];
                    JsonObject message = JsonParser.parseString(request.bodyToString()).getAsJsonObject();
                    String name = message.get("method").getAsString();
                    nativeMethods.add(name);
                    if (name.equals("tools/list")) throw new RuntimeException(failure.get());
                    String body = name.equals("initialize") ? reply(message, JsonParser.parseString(
                            "{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{\"tools\":{}}}").getAsJsonObject()) : "";
                    return responseStub(name.equals("initialize") ? 200 : 202, body);
                });
        MontoyaApi delegate = LoaderSmokeTest.mock(MontoyaApi.class);
        MontoyaApi api = (MontoyaApi) Proxy.newProxyInstance(MontoyaApi.class.getClassLoader(),
                new Class<?>[]{MontoyaApi.class}, (proxy, method, args) -> {
                    if (method.getName().equals("http")) return http;
                    try { return method.invoke(delegate, args); }
                    catch (InvocationTargetException e) { throw e.getCause(); }
                });
        AtomicReference<ModulatorExtension> extension = new AtomicReference<>();
        AtomicReference<ModulatorPanel> panel = new AtomicReference<>();
        try {
            SwingUtilities.invokeAndWait(() -> {
                ModulatorExtension instance = new ModulatorExtension();
                extension.set(instance);
                instance.initialize(api);
                panel.set((ModulatorPanel) LoaderSmokeTest.implementationTab);
            });
            int before = initializations.get();
            panel.get().open("Streamable HTTP", endpoint.toString(), Map.of("Authorization", "Bearer fixture"), List.of());
            SwingUtilities.invokeAndWait(() -> {});
            SwingUtilities.invokeAndWait(() -> {});
            var mode = ModulatorPanel.class.getDeclaredField("mode");
            mode.setAccessible(true);
            check(((JComboBox<?>) mode.get(panel.get())).getSelectedItem().equals("Streamable HTTP (streaming bridge)"),
                    "streaming failure selects bridge mode");
            var transport = ModulatorPanel.class.getDeclaredField("transport");
            transport.setAccessible(true);
            check(transport.get(panel.get()) instanceof StreamingHttpTransport && initializations.get() == before + 1,
                    "native catalog streaming failure reconnects via bridge");
            check(nativeMethods.equals(List.of("initialize", "notifications/initialized", "tools/list")),
                    "native fallback occurs during catalog without executing a tool");
            failure.set("other failure");
            expectFailure(() -> panel.get().open("Streamable HTTP", endpoint.toString(),
                    Map.of("Authorization", "Bearer fixture"), List.of()), "other failure");
            check(initializations.get() == before + 1, "unrelated native failures do not trigger fallback");
        } finally {
            SwingUtilities.invokeAndWait(() -> { if (extension.get() != null) extension.get().close(); });
            ObjectFactoryLocator.FACTORY = previous;
        }
    }

    private static HttpRequestResponse responseStub(int status, String body) {
        var responseType = burp.api.montoya.http.message.responses.HttpResponse.class;
        var response = responseType.cast(Proxy.newProxyInstance(responseType.getClassLoader(),
                new Class<?>[]{responseType}, (proxy, method, args) -> switch (method.getName()) {
                    case "headers" -> List.of();
                    case "statusCode" -> (short) status;
                    case "body" -> bytesStub(body.getBytes(StandardCharsets.UTF_8));
                    default -> throw new UnsupportedOperationException(method.getName());
                }));
        return HttpRequestResponse.class.cast(Proxy.newProxyInstance(HttpRequestResponse.class.getClassLoader(),
                new Class<?>[]{HttpRequestResponse.class}, (proxy, method, args) -> switch (method.getName()) {
                    case "hasResponse" -> true;
                    case "response" -> response;
                    default -> throw new UnsupportedOperationException(method.getName());
                }));
    }

    private static HttpTransport httpTransport(HttpClient http, URI endpoint) {
        return new HttpTransport(endpoint, Map.of(), (uri, headers, body) -> {
            HttpRequest.Builder request = HttpRequest.newBuilder(uri).POST(HttpRequest.BodyPublishers.ofString(body));
            headers.forEach(request::header);
            HttpResponse<String> reply = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
            Map<String, String> fields = new HashMap<>();
            reply.headers().map().forEach((key, values) -> fields.put(key, values.getFirst()));
            return new HttpTransport.Reply(reply.statusCode(), fields, reply.body());
        });
    }

    private static void sqlInjectionRoundTrip() throws Exception {
        HttpServer server = VulnerableDemoServer.start(0, true);
        try (HttpClient http = HttpClient.newHttpClient()) {
            verifySqlInjection(httpTransport(http, URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/mcp")));
        } finally { server.stop(0); }
        String java = Path.of(System.getProperty("java.home"), "bin", "java.exe").toString();
        List<Throwable> errors = new CopyOnWriteArrayList<>();
        try (StdioTransport stdio = new StdioTransport(List.of(java, "-cp", System.getProperty("java.class.path"),
                VulnerableDemoServer.class.getName(), "--stdio", "--vulnerable"), errors::add, line -> {});
             Bridge bridge = new Bridge(stdio, errors::add);
             HttpClient http = HttpClient.newHttpClient()) {
            verifySqlInjection(httpTransport(http, bridge.endpoint()));
            check(errors.isEmpty(), "SQL stdio bridge errors: " + errors);
        }
    }

    private static void verifySqlInjection(Protocol.Transport transport) throws Exception {
        Protocol protocol = new Protocol(transport);
        protocol.initialize();
        Protocol.Entry tool = protocol.catalog().stream().filter(e -> e.name().equals("lookup_user")).findFirst().orElseThrow();
        JsonObject request = protocol.invocation(tool);
        check(request.getAsJsonObject("params").getAsJsonObject("arguments").get("username").getAsString()
                .equals("alice"), "generated SQL baseline is valid");
        for (var test : Map.of("alice", 1, "alice' AND '1'='1", 1, "alice' AND '1'='2", 0,
                "alice' OR '1'='1", 3).entrySet()) {
            JsonObject result = sqlRequest(transport, request, test.getKey());
            check(!result.get("isError").getAsBoolean(), "SQL lookup failed: " + result);
            String text = result.getAsJsonArray("content").get(0).getAsJsonObject().get("text").getAsString();
            check(JsonParser.parseString(text).getAsJsonObject().get("rowCount").getAsInt() == test.getValue(),
                    "SQL boolean result for " + test.getKey());
        }
        JsonObject error = sqlRequest(transport, request, "alice'");
        check(error.get("isError").getAsBoolean() && error.toString().contains("org.h2.jdbc.JdbcSQLSyntaxErrorException"),
                "real H2 SQL syntax error");
        JsonObject replay = sqlRequest(transport, request, "alice' OR '1'='1");
        check(replay.toString().contains("admin") && !replay.get("isError").getAsBoolean(),
                "replay injected request after an SQL error");
    }

    private static JsonObject sqlRequest(Protocol.Transport transport, JsonObject request, String payload) throws Exception {
        request.getAsJsonObject("params").getAsJsonObject("arguments").addProperty("username", payload);
        return Protocol.response(transport.exchange(request.toString()), request.get("id")).getAsJsonObject("result");
    }

    private static void protocolAndHttp() throws Exception {
        AtomicInteger initialized = new AtomicInteger();
        AtomicInteger pages = new AtomicInteger();
        HttpTransport transport = new HttpTransport(URI.create("https://example.test/mcp"),
                Map.of("Authorization", "Bearer test"), (uri, headers, body) -> {
            JsonObject request = JsonParser.parseString(body).getAsJsonObject();
            check(headers.get("Authorization").equals("Bearer test"), "auth header");
            String method = request.get("method").getAsString();
            JsonObject result = new JsonObject();
            if (method.equals("initialize")) {
                check(!headers.containsKey("Mcp-Session-Id"), "no session before initialize");
                result = JsonParser.parseString("""
                        {"protocolVersion":"2025-03-26","capabilities":{"tools":{},"resources":{}},
                         "serverInfo":{"name":"fixture","version":"1"}}
                        """).getAsJsonObject();
            } else {
                check(headers.get("Mcp-Session-Id").equals("test-session"), "session header");
                check(headers.get("MCP-Protocol-Version").equals("2025-03-26"), "negotiated version");
                switch (method) {
                    case "notifications/initialized" -> {
                        initialized.incrementAndGet();
                        check(!request.has("id"), "notification has no ID");
                        return new HttpTransport.Reply(202, Map.of(), "");
                    }
                    case "tools/list" -> {
                        pages.incrementAndGet();
                        if (!request.getAsJsonObject("params").has("cursor"))
                            result = JsonParser.parseString("""
                                    {"tools":[{"name":"lookup","inputSchema":{"type":"object","properties":
                                    {"query":{"type":"string"},"count":{"type":"integer"}}}}],"nextCursor":"page2"}
                                    """).getAsJsonObject();
                        else {
                            check(request.getAsJsonObject("params").get("cursor").getAsString().equals("page2"), "cursor");
                            result = JsonParser.parseString("{\"tools\":[]}").getAsJsonObject();
                        }
                    }
                    case "resources/list" -> result = JsonParser.parseString(
                            "{\"resources\":[{\"name\":\"config\",\"uri\":\"file:///config\"}]}").getAsJsonObject();
                    case "resources/templates/list" -> result = JsonParser.parseString(
                            "{\"resourceTemplates\":[{\"name\":\"item\",\"uriTemplate\":\"item://{id}\"}]}").getAsJsonObject();
                    default -> throw new AssertionError(method);
                }
            }
            return new HttpTransport.Reply(200, Map.of("mcp-session-id", "test-session"), reply(request, result));
        });
        Protocol protocol = new Protocol(transport);
        protocol.initialize();
        List<Protocol.Entry> entries = protocol.catalog();
        check(initialized.get() == 1 && pages.get() == 2 && entries.size() == 3, "catalog pagination");
        JsonObject invocation = protocol.invocation(entries.get(0));
        check(invocation.get("method").getAsString().equals("tools/call"), "tool method");
        check(invocation.getAsJsonObject("params").getAsJsonObject("arguments").get("query")
                .getAsString().equals("REPLACE_ME"), "editable arguments");
        check(protocol.invocation(entries.get(1)).getAsJsonObject("params").get("uri")
                .getAsString().equals("file:///config"), "resource read");
        check(protocol.invocation(entries.get(2)).getAsJsonObject("params").get("uri")
                .getAsString().equals("item://{id}"), "template draft");
        String sse = ": keepalive\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/test\"}\r\n\r\n"
                + "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\r\ndata: \"id\":42,\"result\":{\"text\":\"ok\"}}\r\n\r\n";
        check(Protocol.response(sse, new JsonPrimitive(42)).getAsJsonObject("result").get("text")
                .getAsString().equals("ok"), "multiline SSE response correlation");
    }

    private static void sseCorrelationAndBridge() throws Exception {
        ExecutorService workers = Executors.newVirtualThreadPerTaskExecutor();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        BlockingQueue<String> outbound = new LinkedBlockingQueue<>();
        CountDownLatch ended = new CountDownLatch(1);
        AtomicBoolean authSeen = new AtomicBoolean();
        List<Throwable> errors = new CopyOnWriteArrayList<>();
        server.setExecutor(workers);
        server.createContext("/sse", exchange -> {
            authSeen.set("Bearer fixture".equals(exchange.getRequestHeaders().getFirst("Authorization")));
            exchange.getResponseHeaders().set("Content-Type", "text/event-stream");
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write("event: endpoint\ndata: /messages\n\n".getBytes(StandardCharsets.UTF_8));
                out.flush();
                while (true) {
                    String frame = outbound.take();
                    if (frame.equals("END")) break;
                    out.write(("event: message\ndata: " + frame + "\n\n").getBytes(StandardCharsets.UTF_8));
                    out.flush();
                }
            } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
            finally { ended.countDown(); }
        });
        server.createContext("/messages", exchange -> {
            check("Bearer fixture".equals(exchange.getRequestHeaders().getFirst("Authorization")), "SSE POST auth");
            JsonObject message = JsonParser.parseString(new String(exchange.getRequestBody().readAllBytes(),
                    StandardCharsets.UTF_8)).getAsJsonObject();
            exchange.sendResponseHeaders(202, -1);
            exchange.close();
            if (message.has("id")) workers.submit(() -> {
                try {
                    if (message.get("id").getAsString().equals("slow")) Thread.sleep(150);
                    JsonObject result = new JsonObject();
                    result.add("echo", message.getAsJsonObject("params").get("value"));
                    outbound.add(reply(message, result).replace("\n", ""));
                } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
            });
        });
        server.start();
        try (SseTransport sse = new SseTransport(URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/sse"),
                Map.of("Authorization", "Bearer fixture"), errors::add);
             Bridge bridge = new Bridge(sse, errors::add);
             HttpClient client = HttpClient.newHttpClient()) {
            CompletableFuture<HttpResponse<String>> slow = post(client, bridge.endpoint(), request("slow", "first"));
            CompletableFuture<HttpResponse<String>> fast = post(client, bridge.endpoint(), request("fast", "second"));
            checkEcho(slow.get(10, TimeUnit.SECONDS), "slow", "first");
            checkEcho(fast.get(10, TimeUnit.SECONDS), "fast", "second");
            CompletableFuture<HttpResponse<String>> duplicate1 = post(client, bridge.endpoint(), request("slow", "payload1"));
            CompletableFuture<HttpResponse<String>> duplicate2 = post(client, bridge.endpoint(), request("slow", "payload2"));
            checkEcho(duplicate1.get(10, TimeUnit.SECONDS), "slow", "payload1");
            checkEcho(duplicate2.get(10, TimeUnit.SECONDS), "slow", "payload2");
            check(authSeen.get(), "SSE GET auth");
            URI wrong = bridge.endpoint().resolve("/wrong");
            check(post(client, wrong, request("x", "x")).get().statusCode() == 403, "bridge secret path");
            HttpResponse<String> origin = client.send(HttpRequest.newBuilder(bridge.endpoint())
                    .header("Origin", "https://untrusted.test").POST(HttpRequest.BodyPublishers.ofString("{}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            check(origin.statusCode() == 403, "bridge Origin denial");
            check(client.send(HttpRequest.newBuilder(bridge.endpoint()).GET().build(), HttpResponse.BodyHandlers.ofString())
                    .statusCode() == 405, "bridge method");
            check(errors.isEmpty(), "SSE errors: " + errors);
        } finally {
            outbound.add("END");
            ended.await(3, TimeUnit.SECONDS);
            server.stop(0);
            workers.shutdownNow();
        }
    }

    private static void stdioAndBridge() throws Exception {
        String java = Path.of(System.getProperty("java.home"), "bin", "java.exe").toString();
        List<Throwable> errors = new CopyOnWriteArrayList<>();
        try (StdioTransport stdio = new StdioTransport(List.of(java, "-cp", System.getProperty("java.class.path"),
                ProtocolTest.class.getName(), "stdio-server"), errors::add, line -> {});
             Bridge bridge = new Bridge(stdio, errors::add);
             HttpClient client = HttpClient.newHttpClient()) {
            String payload = "unicode \u00e4 / SQL ' OR '1'='1";
            checkEcho(post(client, bridge.endpoint(), request("stdio1", payload)).get(10, TimeUnit.SECONDS), "stdio1", payload);
            checkEcho(post(client, bridge.endpoint(), request("stdio1", payload)).get(10, TimeUnit.SECONDS), "stdio1", payload);
            check(errors.isEmpty(), "stdio errors: " + errors);
        }
    }
    private static void stdioServer() throws Exception {
        BufferedReader input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        PrintWriter output = new PrintWriter(new OutputStreamWriter(System.out, StandardCharsets.UTF_8), true);
        String line;
        while ((line = input.readLine()) != null) {
            JsonObject message = JsonParser.parseString(line).getAsJsonObject();
            JsonObject result = new JsonObject();
            result.add("echo", message.getAsJsonObject("params").get("value"));
            output.println(reply(message, result).replace("\n", ""));
        }
    }
    private static void failuresAndFormatting() throws Exception {
        expectFailure(() -> Protocol.response("{\"id\":99,\"result\":{}}", new JsonPrimitive(1)), "matching");
        expectFailure(() -> Protocol.httpUri("file:///tmp/test"), "HTTP");
        check(!Protocol.sameOrigin(URI.create("https://example.test"), URI.create("https://example.test:444")), "origin port");
        HttpTransport transport = new HttpTransport(URI.create("https://example.test"), Map.of(),
                (uri, headers, body) -> new HttpTransport.Reply(401, Map.of("WWW-Authenticate", "Bearer"), "{}"));
        expectFailure(() -> transport.exchange("{}"), "401");
        Protocol protocol = new Protocol(new Protocol.Transport() {
            @Override public String exchange(String body) {
                JsonObject request = JsonParser.parseString(body).getAsJsonObject();
                JsonObject response = new JsonObject();
                response.add("id", request.get("id"));
                response.add("error", JsonParser.parseString("{\"code\":-32601,\"message\":\"not supported\"}"));
                return response.toString();
            }
            @Override public URI endpoint() { return URI.create("http://localhost"); }
            @Override public void close() {}
        });
        expectFailure(() -> protocol.call("tools/list", new JsonObject()), "-32601");
        BlockingQueue<String> written = new LinkedBlockingQueue<>();
        try (RpcChannel channel = new RpcChannel(written::add, error -> {})) {
            ExecutorService worker = Executors.newVirtualThreadPerTaskExecutor();
            try {
                Future<?> pending = worker.submit(() -> {
                    try { channel.exchange(request("duplicate", "value")); }
                    catch (Exception e) { throw new CompletionException(e); }
                });
                check(written.poll(3, TimeUnit.SECONDS) != null, "first request written");
                Future<?> queued = worker.submit(() -> {
                    try { channel.exchange(request("duplicate", "second")); }
                    catch (Exception e) { throw new CompletionException(e); }
                });
                check(written.poll(100, TimeUnit.MILLISECONDS) == null, "same-ID requests are queued");
                channel.accept("{\"jsonrpc\":\"2.0\",\"id\":\"duplicate\",\"result\":{}}");
                pending.get(3, TimeUnit.SECONDS);
                check(written.poll(3, TimeUnit.SECONDS) != null, "queued request written");
                channel.accept("{\"jsonrpc\":\"2.0\",\"id\":\"duplicate\",\"result\":{}}");
                queued.get(3, TimeUnit.SECONDS);
            } finally { worker.shutdownNow(); }
        }
        String rendered = ReadableResponse.render("{\"jsonrpc\":\"2.0\",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"a\\nb\"}]}}");
        check(rendered.contains("--- Decoded text ---\na\nb"), "readable escaped text");
        check(ReadableResponse.render("data: not json\n\n").contains("not json"), "raw malformed SSE visible");
    }

    private static String request(String id, String value) {
        JsonObject params = new JsonObject();
        params.addProperty("value", value);
        return Protocol.JSON.toJson(Protocol.message("tools/call", params, new JsonPrimitive(id)));
    }
    private static String reply(JsonObject request, JsonObject result) {
        JsonObject response = new JsonObject();
        response.addProperty("jsonrpc", "2.0");
        response.add("id", request.get("id"));
        response.add("result", result);
        return Protocol.JSON.toJson(response);
    }
    private static CompletableFuture<HttpResponse<String>> post(HttpClient client, URI uri, String body) {
        return client.sendAsync(HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(10))
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8)).build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }
    private static void checkEcho(HttpResponse<String> response, String id, String value) throws Exception {
        check(response.statusCode() == 200, "bridge HTTP status: " + response.body());
        check(Protocol.response(response.body(), new JsonPrimitive(id)).getAsJsonObject("result")
                .get("echo").getAsString().equals(value), "request/response association");
    }
    @FunctionalInterface interface Action { void run() throws Exception; }
    private static void expectFailure(Action action, String text) throws Exception {
        try { action.run(); throw new AssertionError("Expected failure: " + text); }
        catch (Exception e) { check(e.getMessage().contains(text), "error message: " + e); }
    }
    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
