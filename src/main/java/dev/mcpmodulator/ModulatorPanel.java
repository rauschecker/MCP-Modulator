package dev.mcpmodulator;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.ui.editor.*;
import com.google.gson.*;
import javax.swing.*;
import javax.swing.tree.*;
import java.awt.*;
import java.awt.event.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.List;

final class ModulatorPanel extends JPanel {
    private final ModulatorExtension extension;
    private final JTextField url = new JTextField("http://127.0.0.1:8000/mcp", 40);
    private final JComboBox<String> mode = new JComboBox<>(new String[]{
            "Streamable HTTP", "Streamable HTTP (streaming bridge)", "Legacy SSE", "stdio"});
    private final JComboBox<String> authMode = new JComboBox<>(new String[]{"None", "Bearer token", "Basic"});
    private final JTextField username = new JTextField(12);
    private final JPasswordField secret = new JPasswordField(20);
    private final JTextArea headers = new JTextArea(3, 45);
    private final JTextField command = new JTextField("[\"npx.cmd\", \"-y\", \"your-mcp-server\"]", 45);
    private final JLabel status = new JLabel("Disconnected.");
    private final DefaultTreeModel catalog = new DefaultTreeModel(catalogRoot(List.of()));
    private final JTree catalogTree = new JTree(catalog);
    private final JTextArea description = new JTextArea();
    private final HttpRequestEditor draft;
    private final HttpRequestEditor evidenceRequest;
    private final HttpResponseEditor evidenceResponse;
    private final DefaultListModel<Evidence> evidence = new DefaultListModel<>();
    private final JList<Evidence> evidenceList = new JList<>(evidence);
    private final JTabbedPane tabs = new JTabbedPane();
    private Protocol protocol;
    private Protocol.Transport transport;
    private URI replayEndpoint;
    private Map<String, String> replayHeaders = Map.of();
    private Protocol.Entry draftEntry;
    private record Evidence(String issue, AuditIssueSeverity severity, HttpRequestResponse pair) {
        @Override public String toString() {
            return "[" + severityLabel(severity) + "] " + issue + " ["
                    + (pair.hasResponse() ? pair.response().statusCode() : "no response") + "]";
        }
    }
    private record SeverityIcon(Color color) implements Icon {
        @Override public int getIconWidth() { return 14; }
        @Override public int getIconHeight() { return 14; }
        @Override public void paintIcon(Component component, Graphics graphics, int x, int y) {
            Graphics copy = graphics.create();
            try {
                copy.setColor(color);
                copy.fillOval(x + 2, y + 2, 10, 10);
                copy.setColor(color.darker());
                copy.drawOval(x + 2, y + 2, 10, 10);
            } finally { copy.dispose(); }
        }
    }

    ModulatorPanel(ModulatorExtension extension, MontoyaApi api) {
        super(new BorderLayout(6, 6));
        this.extension = extension;
        draft = api.userInterface().createHttpRequestEditor();
        evidenceRequest = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        evidenceResponse = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);
        tabs.addTab("Connect", connectionPanel());
        tabs.addTab("MCP Interfaces", catalogPanel());
        tabs.addTab("Scan Results", evidencePanel());
        add(tabs, BorderLayout.CENTER);
        add(status, BorderLayout.SOUTH);
        api.userInterface().applyThemeToComponent(this);
        installRenderers();
        expandCatalog();
    }
    private void installRenderers() {
        catalogTree.setCellRenderer(new DefaultTreeCellRenderer() {
            @Override public Component getTreeCellRendererComponent(JTree tree, Object value, boolean selected,
                    boolean expanded, boolean leaf, int row, boolean hasFocus) {
                super.getTreeCellRendererComponent(tree, value, selected, expanded, leaf, row, hasFocus);
                if (value instanceof DefaultMutableTreeNode node && node.getUserObject() instanceof Protocol.Entry entry)
                    setText(entry.name());
                return this;
            }
        });
        evidenceList.setCellRenderer(new DefaultListCellRenderer() {
            @Override public Component getListCellRendererComponent(JList<?> list, Object value, int index,
                    boolean selected, boolean hasFocus) {
                super.getListCellRendererComponent(list, value, index, selected, hasFocus);
                if (value instanceof Evidence item) {
                    Color color = switch (item.severity()) {
                        case HIGH -> new Color(0xE05252);
                        case MEDIUM -> new Color(0xED9B40);
                        case LOW -> new Color(0xD6B946);
                        case INFORMATION -> new Color(0x559CD6);
                        case FALSE_POSITIVE -> new Color(0x939393);
                    };
                    setIcon(new SeverityIcon(color));
                    setToolTipText("Severity: " + severityLabel(item.severity()));
                } else {
                    setIcon(null);
                    setToolTipText(null);
                }
                return this;
            }
        });
    }
    private JPanel connectionPanel() {
        JPanel form = new JPanel(new GridBagLayout());
        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(5, 6, 5, 6);
        c.anchor = GridBagConstraints.WEST;
        c.fill = GridBagConstraints.HORIZONTAL;
        addRow(form, c, 0, "Remote URL", url);
        addRow(form, c, 1, "Transport", mode);
        addRow(form, c, 2, "Authentication", authMode);
        addRow(form, c, 3, "Basic username", username);
        addRow(form, c, 4, "Token / Basic password", secret);
        addRow(form, c, 5, "Extra headers (Name: value)", new JScrollPane(headers));
        addRow(form, c, 6, "stdio command (JSON argument array)", command);
        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT));
        actions.add(button("Discover URL", this::discover));
        actions.add(button("Connect & list", this::connect));
        addRow(form, c, 7, "", actions);
        JTextArea help = new JTextArea(
                "Discovery probes the exact URL, /mcp, /sse, /api/mcp, and /api/sse on the same origin.\n"
                + "It negotiates MCP version, session and capabilities; it does not crawl or execute tools.\n"
                + "Bearer supports pasted OAuth access tokens. API keys and cookies go in extra headers.\n"
                + "Query credentials can be included in the URL. No OAuth login/refresh is performed.\n"
                + "stdio launches a local process without a shell. Only run commands you trust.\n"
                + "SSE/stdio replay uses a loopback bridge; keep this extension loaded while testing.\n"
                + "Existing connections stay alive until unload/reload so their Repeater tabs still work.");
        help.setEditable(false);
        help.setOpaque(false);
        addRow(form, c, 8, "", help);
        JPanel wrapper = new JPanel(new BorderLayout());
        wrapper.add(form, BorderLayout.NORTH);
        return wrapper;
    }
    private static void addRow(JPanel panel, GridBagConstraints c, int row, String label, Component field) {
        c.gridy = row; c.gridx = 0; c.weightx = 0;
        panel.add(new JLabel(label), c);
        c.gridx = 1; c.weightx = 1;
        panel.add(field, c);
    }
    private JPanel catalogPanel() {
        description.setEditable(false);
        catalogTree.setRootVisible(false);
        catalogTree.setShowsRootHandles(true);
        catalogTree.getSelectionModel().setSelectionMode(TreeSelectionModel.DISCONTIGUOUS_TREE_SELECTION);
        catalogTree.addTreeSelectionListener(event -> {
            TreePath lead = event.getNewLeadSelectionPath();
            Object selected = lead == null ? null : lead.getLastPathComponent();
            if (!(selected instanceof DefaultMutableTreeNode node)
                    || !(node.getUserObject() instanceof Protocol.Entry entry)
                    || protocol == null || entry == draftEntry) return;
            try {
                description.setText(Protocol.JSON.toJson(entry.definition()));
                draft.setRequest(interfaceRequest(entry));
                draftEntry = entry;
            } catch (RuntimeException e) {
                draftEntry = null;
                draft.setRequest(null);
                extension.error(e);
            }
        });
        catalogTree.addMouseListener(new MouseAdapter() {
            @Override public void mousePressed(MouseEvent event) { popup(event); }
            @Override public void mouseReleased(MouseEvent event) { popup(event); }
            private void popup(MouseEvent event) {
                if (!event.isPopupTrigger()) return;
                TreePath path = catalogTree.getPathForLocation(event.getX(), event.getY());
                try {
                    List<Protocol.Entry> entries = contextEntries(path);
                    if (entries.isEmpty()) return;
                    interfaceMenu(interfaceRequests(entries)).show(catalogTree, event.getX(), event.getY());
                } catch (RuntimeException e) { extension.error(e); }
            }
        });
        JPanel left = new JPanel(new BorderLayout());
        left.add(new JScrollPane(catalogTree), BorderLayout.CENTER);
        left.add(button("Refresh catalog", () -> {
            requireConnection();
            Protocol selected = protocol;
            extension.submit(() -> {
                List<Protocol.Entry> entries = selected.catalog();
                SwingUtilities.invokeLater(() -> setCatalog(entries));
            });
        }), BorderLayout.SOUTH);
        JSplitPane right = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(description), draft.uiComponent());
        right.setResizeWeight(0.35);
        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT));
        actions.add(button("Send draft to Repeater", () -> extension.repeater(requireDraft(), "manual")));
        actions.add(button("Send draft to Intruder", () -> extension.intruder(requireDraft(), "manual")));
        actions.add(button("Active Scan: entire request", () -> extension.audit(requireDraft(), null)));
        actions.add(button("Active Scan: selected bytes", () -> extension.audit(requireDraft(),
                draft.selection().orElseThrow(() -> new IllegalArgumentException("Select bytes in the raw request editor")).offsets())));
        JPanel requestPane = new JPanel(new BorderLayout());
        requestPane.add(right, BorderLayout.CENTER);
        requestPane.add(actions, BorderLayout.SOUTH);
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, left, requestPane);
        split.setResizeWeight(0.25);
        JPanel panel = new JPanel(new BorderLayout());
        panel.add(split);
        return panel;
    }
    List<Protocol.Entry> contextEntries(TreePath clickedPath) {
        if (clickedPath == null || !(clickedPath.getLastPathComponent() instanceof DefaultMutableTreeNode clicked)
                || (!(clicked.getUserObject() instanceof Protocol.Entry) && clicked.getChildCount() == 0))
            return List.of();
        if (!catalogTree.isPathSelected(clickedPath)) catalogTree.setSelectionPath(clickedPath);
        Set<Protocol.Entry> entries = new LinkedHashSet<>();
        for (TreePath path : catalogTree.getSelectionPaths()) {
            DefaultMutableTreeNode node = (DefaultMutableTreeNode) path.getLastPathComponent();
            var descendants = node.depthFirstEnumeration();
            while (descendants.hasMoreElements()) {
                DefaultMutableTreeNode descendant = (DefaultMutableTreeNode) descendants.nextElement();
                if (descendant.getUserObject() instanceof Protocol.Entry entry) entries.add(entry);
            }
        }
        return List.copyOf(entries);
    }
    private HttpRequest interfaceRequest(Protocol.Entry entry) {
        return extension.request(replayEndpoint, currentHeaders(), Protocol.JSON.toJson(protocol.invocation(entry)));
    }
    Map<Protocol.Entry, HttpRequest> interfaceRequests(List<Protocol.Entry> entries) {
        requireConnection();
        Map<Protocol.Entry, HttpRequest> requests = new LinkedHashMap<>();
        for (Protocol.Entry entry : entries)
            requests.computeIfAbsent(entry, value -> value == draftEntry ? requireDraft() : interfaceRequest(value));
        return requests;
    }
    JPopupMenu interfaceMenu(Map<Protocol.Entry, HttpRequest> requests) {
        if (requests.isEmpty()) throw new IllegalArgumentException("Select at least one MCP interface");
        Map<Protocol.Entry, HttpRequest> targets = Collections.unmodifiableMap(new LinkedHashMap<>(requests));
        String suffix = targets.size() == 1 ? "" : " (" + targets.size() + ")";
        JPopupMenu menu = new JPopupMenu();
        menu.add(extension.item("Send to Repeater" + suffix,
                () -> targets.forEach((entry, request) -> extension.repeater(request, entry.name()))));
        menu.add(extension.item("Send to Intruder" + suffix,
                () -> targets.forEach((entry, request) -> extension.intruder(request, entry.name()))));
        JMenuItem scan = extension.item("Launch Active Scan" + suffix,
                () -> extension.audit(new ArrayList<>(targets.values())));
        scan.setEnabled(extension.professional());
        if (!scan.isEnabled()) scan.setToolTipText("Burp Active Scan requires Professional");
        menu.add(scan);
        return menu;
    }
    private JPanel evidencePanel() {
        evidenceList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        evidenceList.addListSelectionListener(event -> {
            Evidence item = evidenceList.getSelectedValue();
            if (item == null) return;
            evidenceRequest.setRequest(item.pair().request());
            evidenceResponse.setResponse(item.pair().response());
        });
        JSplitPane messages = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                evidenceRequest.uiComponent(), evidenceResponse.uiComponent());
        messages.setResizeWeight(0.5);
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(evidenceList), messages);
        split.setResizeWeight(0.25);
        JPanel panel = new JPanel(new BorderLayout());
        panel.add(split);
        panel.add(button("Replay selected evidence in Repeater", () -> {
            Evidence item = evidenceList.getSelectedValue();
            if (item == null) throw new IllegalArgumentException("Select an evidence pair first");
            extension.repeater(item.pair().request(), item.issue());
        }), BorderLayout.SOUTH);
        return panel;
    }
    void addIssue(AuditIssue issue) {
        for (HttpRequestResponse pair : issue.requestResponses())
            evidence.addElement(new Evidence(issue.name(), issue.severity(), pair));
        tabs.setSelectedIndex(2);
        status("Captured evidence for " + issue.name() + ". Select a pair to inspect or replay.");
    }
    private static String severityLabel(AuditIssueSeverity severity) {
        return switch (severity) {
            case HIGH -> "High";
            case MEDIUM -> "Medium";
            case LOW -> "Low";
            case INFORMATION -> "Information";
            case FALSE_POSITIVE -> "False positive";
        };
    }
    void status(String message) { status.setText(message); status.setToolTipText(message); }
    private JButton button(String label, Runnable action) {
        JButton button = new JButton(label);
        button.addActionListener(event -> {
            try { action.run(); } catch (RuntimeException e) { extension.error(e); }
        });
        return button;
    }
    private Map<String, String> auth() {
        Map<String, String> result = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        for (String line : headers.getText().split("\\R")) {
            if (line.isBlank()) continue;
            int colon = line.indexOf(':');
            if (colon < 1) throw new IllegalArgumentException("Header must be Name: value");
            String name = line.substring(0, colon).trim();
            String value = line.substring(colon + 1).trim();
            if (!name.matches("[!#$%&'*+.^_`|~0-9A-Za-z-]+") || value.contains("\r") || value.contains("\n"))
                throw new IllegalArgumentException("Invalid header name/value");
            if (Set.of("host", "content-length", "transfer-encoding", "connection", "accept", "content-type",
                    "mcp-session-id", "mcp-protocol-version").contains(name.toLowerCase(Locale.ROOT)))
                throw new IllegalArgumentException("Transport-managed header: " + name);
            result.put(name, value);
        }
        String password = new String(secret.getPassword());
        if (authMode.getSelectedIndex() == 1) result.put("Authorization", "Bearer " + password);
        if (authMode.getSelectedIndex() == 2) result.put("Authorization", "Basic " + Base64.getEncoder()
                .encodeToString((username.getText() + ":" + password).getBytes(StandardCharsets.UTF_8)));
        for (String value : result.values())
            if (value.contains("\r") || value.contains("\n"))
                throw new IllegalArgumentException("Authentication headers cannot contain newlines");
        return result;
    }
    private void connect() {
        String selectedMode = Objects.toString(mode.getSelectedItem());
        Map<String, String> auth = auth();
        String target = url.getText().trim();
        List<String> arguments = new ArrayList<>();
        if (selectedMode.equals("stdio")) {
            JsonArray array = JsonParser.parseString(command.getText()).getAsJsonArray();
            for (JsonElement element : array) {
                if (!element.isJsonPrimitive() || !element.getAsJsonPrimitive().isString())
                    throw new IllegalArgumentException("Command arguments must be JSON strings");
                arguments.add(element.getAsString());
            }
            if (JOptionPane.showConfirmDialog(this, "Launch this local command?\n" + command.getText(),
                    "stdio process", JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) return;
        } else Protocol.httpUri(target);
        status("Connecting...");
        extension.submit(() -> open(selectedMode, target, auth, arguments));
    }
    void open(String mode, String target, Map<String, String> auth, List<String> arguments) throws Exception {
        try {
            openOnce(mode, target, auth, arguments);
        } catch (ModulatorExtension.StreamingResponseException e) {
            if (!mode.equals("Streamable HTTP")) throw e;
            extension.log("Burp cannot buffer the MCP streaming response; reconnecting via the streaming HTTP bridge. "
                    + "Upstream requests will bypass Burp's HTTP stack.");
            openOnce("Streamable HTTP (streaming bridge)", target, auth, arguments);
        }
    }
    private void openOnce(String mode, String target, Map<String, String> auth, List<String> arguments) throws Exception {
        Protocol.Transport connection = switch (mode) {
            case "stdio" -> new StdioTransport(arguments, extension::error, extension::log);
            case "Legacy SSE" -> new SseTransport(Protocol.httpUri(target), auth, extension::error);
            case "Streamable HTTP (streaming bridge)" -> new StreamingHttpTransport(Protocol.httpUri(target), auth);
            default -> new HttpTransport(Protocol.httpUri(target), auth, extension::send);
        };
        Bridge bridge = null;
        boolean retained = false;
        try {
            Protocol client = new Protocol(connection);
            JsonObject settings = client.initialize();
            List<Protocol.Entry> entries = client.catalog();
            URI endpoint;
            if (connection instanceof HttpTransport) endpoint = connection.endpoint();
            else { bridge = new Bridge(connection, extension::error); endpoint = bridge.endpoint(); }
            Bridge ownedBridge = bridge;
            extension.retain(() -> {
                if (ownedBridge != null) ownedBridge.close();
                connection.close();
            });
            retained = true;
            extension.track(endpoint);
            SwingUtilities.invokeLater(() -> {
                this.mode.setSelectedItem(mode);
                protocol = client;
                transport = connection;
                draftEntry = null;
                replayEndpoint = endpoint;
                replayHeaders = connection instanceof HttpTransport ? Map.of() :
                        Map.of("Content-Type", "application/json", "Accept", "application/json");
                description.setText(Protocol.JSON.toJson(settings));
                draft.setRequest(extension.request(endpoint, currentHeaders(),
                        Protocol.JSON.toJson(client.request("ping", new JsonObject()))));
                showConnectedCatalog(entries, "Connected: " + mode + " | " + endpoint + " | "
                        + entries.size() + " catalog entries");
            });
        } finally {
            if (!retained) { if (bridge != null) bridge.close(); connection.close(); }
        }
    }
    private static DefaultMutableTreeNode catalogRoot(List<Protocol.Entry> entries) {
        DefaultMutableTreeNode root = new DefaultMutableTreeNode("MCP Interfaces");
        Map<String, DefaultMutableTreeNode> groups = new LinkedHashMap<>();
        for (String kind : List.of("Tool", "Resource", "Template")) {
            DefaultMutableTreeNode group = new DefaultMutableTreeNode(kind);
            groups.put(kind, group);
            root.add(group);
        }
        for (Protocol.Entry entry : entries) {
            DefaultMutableTreeNode group = groups.get(entry.kind());
            if (group == null) throw new IllegalArgumentException("Unknown MCP interface kind: " + entry.kind());
            group.add(new DefaultMutableTreeNode(entry, false));
        }
        return root;
    }
    void setCatalog(List<Protocol.Entry> entries) {
        draftEntry = null;
        catalog.setRoot(catalogRoot(entries));
        expandCatalog();
        status("Listed " + entries.size() + " entries. Review generated values before sending; templates need concrete URIs.");
    }
    void showConnectedCatalog(List<Protocol.Entry> entries, String connectionStatus) {
        tabs.setSelectedIndex(1);
        // Let the host initialize the visible tab's tree UI before building its layout.
        SwingUtilities.invokeLater(() -> {
            setCatalog(entries);
            status(connectionStatus);
        });
    }
    private void expandCatalog() {
        catalogTree.expandPath(new TreePath(catalog.getRoot()));
        for (int row = 0; row < catalogTree.getRowCount(); row++) catalogTree.expandRow(row);
    }
    private Map<String, String> currentHeaders() {
        return transport instanceof HttpTransport ? transport.headers() : replayHeaders;
    }
    private void requireConnection() {
        if (protocol == null) throw new IllegalStateException("Connect to a server first");
    }
    private HttpRequest requireDraft() {
        requireConnection();
        HttpRequest request = draft.getRequest();
        if (request == null) throw new IllegalArgumentException("Select a catalog entry or create a request first");
        return request;
    }
    private void discover() {
        URI base = Protocol.httpUri(url.getText().trim());
        Map<String, String> auth = auth();
        status("Discovering known MCP endpoints on " + base.getHost() + "...");
        extension.submit(() -> {
            LinkedHashSet<URI> candidates = new LinkedHashSet<>();
            candidates.add(base);
            for (String path : List.of("/mcp", "/sse", "/api/mcp", "/api/sse")) {
                URI candidate = base.resolve(path);
                // Preserve query authentication only on the exact supplied URL.
                candidates.add(candidate);
            }
            StringBuilder failures = new StringBuilder();
            for (URI candidate : candidates) {
                for (String transportMode : List.of("Streamable HTTP", "Legacy SSE")) {
                    if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                    Protocol.Transport probe = transportMode.equals("Streamable HTTP")
                            ? new HttpTransport(candidate, auth, extension::send)
                            : new SseTransport(candidate, auth, e -> extension.log("Discovery SSE: " + e.getMessage()));
                    try (probe) {
                        JsonObject settings = new Protocol(probe).initialize();
                        SwingUtilities.invokeLater(() -> {
                            url.setText(candidate.toString());
                            mode.setSelectedItem(transportMode);
                            JOptionPane.showMessageDialog(this, new JScrollPane(new JTextArea(
                                    Protocol.JSON.toJson(settings), 20, 70)), "MCP discovered", JOptionPane.INFORMATION_MESSAGE);
                            status("Discovered " + transportMode + " at " + candidate + ". Click Connect & list.");
                        });
                        return;
                    } catch (Exception e) {
                        if (e instanceof InterruptedException) throw e;
                        failures.append(candidate).append(" (").append(transportMode).append("): ")
                                .append(e.getMessage()).append('\n');
                    }
                }
            }
            extension.log(failures.toString());
            throw new IllegalStateException("No MCP server found at known paths. See extension output for probe failures; specify a custom path if needed.");
        });
    }
}
