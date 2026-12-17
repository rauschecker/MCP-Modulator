package dev.mcpmodulator;

import burp.api.montoya.*;
import burp.api.montoya.core.*;
import dev.mcpmodulator.loader.HotReloadExtension;
import javax.swing.*;
import javax.swing.tree.*;
import java.awt.Component;
import java.awt.Container;
import java.lang.reflect.*;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/** Runs without implementation classes on the parent class path. */
public final class LoaderSmokeTest {
    private static final Map<String, AtomicInteger> registrations = new ConcurrentHashMap<>();
    private static final AtomicInteger loads = new AtomicInteger();
    private static final List<Throwable> errors = new CopyOnWriteArrayList<>();
    private static volatile Component loaderTab;
    static volatile Component implementationTab;
    static final Map<String, Object> messageValues = new ConcurrentHashMap<>();
    static final Map<String, BlockingQueue<Object>> messageQueues = new ConcurrentHashMap<>();
    private static Path loaderPath;

    public static void main(String[] args) throws Exception {
        loaderPath = Path.of(args[0]).toAbsolutePath();
        HotReloadExtension loader = new HotReloadExtension();
        SwingUtilities.invokeAndWait(() -> loader.initialize(mock(MontoyaApi.class)));
        try {
            await(() -> loads.get() >= 1);
            check(count("suite:MCP Modulator") == 1, "implementation tab loaded");
            JButton reload = findButton(loaderTab);
            check(reload != null, "reload button");
            SwingUtilities.invokeAndWait(reload::doClick);
            await(() -> loads.get() >= 2);
            check(count("suite:MCP Modulator") == 1, "no duplicate implementation tabs");
            check(count("registerHttpResponseEditorProvider") == 1, "no leaked editor providers");
            check(count("registerContextMenuItemsProvider") == 1, "no leaked context menus");
            check(count("registerAuditIssueHandler") == 1, "no leaked issue handlers");
            check(count("registerUnloadingHandler") == 2, "loader and implementation unload handlers");
        } finally { SwingUtilities.invokeAndWait(loader::close); }
        check(registrations.values().stream().allMatch(n -> n.get() == 0), "all registrations removed on unload");
        check(errors.isEmpty(), "errors: " + errors);
        System.out.println("PASS: packaged JAR isolated loading, hot reload, and registration cleanup");
    }
    private static int count(String key) { return registrations.getOrDefault(key, new AtomicInteger()).get(); }
    private static Registration registration(String key) {
        registrations.computeIfAbsent(key, k -> new AtomicInteger()).incrementAndGet();
        AtomicBoolean active = new AtomicBoolean(true);
        return new Registration() {
            @Override public boolean isRegistered() { return active.get(); }
            @Override public void deregister() {
                if (active.compareAndSet(true, false)) registrations.get(key).decrementAndGet();
            }
        };
    }
    static <T> T mock(Class<T> type) {
        Map<String, Object> editorState = new HashMap<>();
        Object proxy = Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, (object, method, args) -> {
            String name = method.getName();
            if (name.equals("toString")) return "Mock " + type.getSimpleName();
            if (name.equals("hashCode")) return System.identityHashCode(object);
            if (name.equals("equals")) return object == args[0];
            if (name.equals("filename")) return loaderPath.toString();
            if (name.equals("edition")) return BurpSuiteEdition.PROFESSIONAL;
            if (name.equals("applyThemeToComponent")) {
                applyTheme((Component) args[0]);
                return null;
            }
            if (name.equals("logToError")) {
                errors.add(args[0] instanceof Throwable t ? t : new RuntimeException(args[0].toString()));
                return null;
            }
            if (name.equals("logToOutput") && args[0].toString().startsWith("MCP Modulator implementation reloaded"))
                loads.incrementAndGet();
            if (name.equals("registerSuiteTab")) {
                if (args[0].equals("MCP loader")) loaderTab = (Component) args[1];
                if (args[0].equals("MCP Modulator")) implementationTab = (Component) args[1];
                return registration("suite:" + args[0]);
            }
            if (name.equals("setRequest") || name.equals("setResponse")) {
                editorState.put(name, args[0]);
            }
            if (name.equals("getRequest") && editorState.containsKey("setRequest")) return editorState.get("setRequest");
            if (name.equals("getResponse") && editorState.containsKey("setResponse")) return editorState.get("setResponse");
            if ((name.equals("setRequest") || name.equals("setResponse")
                    || name.equals("sendToRepeater") || name.equals("sendToIntruder")
                    || name.equals("startAudit") || name.equals("addRequest")) && args[0] != null) {
                messageValues.put(name, args[0]);
                messageValues.put(name + ".arguments", args.clone());
                messageQueues.computeIfAbsent(name, key -> new LinkedBlockingQueue<>()).add(args[0]);
            }
            if (method.getReturnType() == Registration.class) return registration(name);
            Class<?> result = method.getReturnType();
            if (result == void.class) return null;
            if (result == boolean.class) return false;
            if (result == int.class) return 0;
            if (result == long.class) return 0L;
            if (result == short.class) return (short) 0;
            if (result == String.class) return "";
            if (result == Optional.class) return Optional.empty();
            if (result == List.class) return List.of();
            if (result.isInterface()) return mock(result);
            return null;
        });
        return type.cast(proxy);
    }
    private static void applyTheme(Component component) {
        if (component instanceof JList<?> list) list.setCellRenderer(new DefaultListCellRenderer());
        if (component instanceof JTree tree) {
            tree.setCellRenderer(new DefaultTreeCellRenderer());
            tree.collapsePath(new TreePath(tree.getModel().getRoot()));
        }
        if (component instanceof Container container)
            for (Component child : container.getComponents()) applyTheme(child);
    }
    private static JButton findButton(Component component) {
        if (component instanceof JButton button) return button;
        if (component instanceof Container container)
            for (Component child : container.getComponents()) {
                JButton found = findButton(child);
                if (found != null) return found;
            }
        return null;
    }
    private static void await(Callable<Boolean> condition) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (!condition.call() && System.nanoTime() < deadline) Thread.sleep(30);
        SwingUtilities.invokeAndWait(() -> {});
        check(condition.call(), "loader timed out");
    }
    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
