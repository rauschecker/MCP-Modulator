package dev.mcpmodulator.loader;

import burp.api.montoya.*;
import burp.api.montoya.core.Registration;
import javax.swing.*;
import java.awt.BorderLayout;
import java.net.URLClassLoader;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.concurrent.*;

public final class HotReloadExtension implements BurpExtension, AutoCloseable {
    private final ScheduledExecutorService watcher = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread thread = new Thread(r, "mcp-modulator-reload");
        thread.setDaemon(true);
        return thread;
    });
    private MontoyaApi api;
    private Path implementation;
    private Path loadedCopy;
    private URLClassLoader classLoader;
    private AutoCloseable running;
    private Registration tab;
    private Registration unload;
    private final JLabel status = new JLabel("Waiting for implementation");
    private volatile boolean closed;
    private String fingerprint;
    private String lastError;

    @Override public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName("MCP Modulator (hot reload)");
        implementation = Path.of(api.extension().filename()).toAbsolutePath().getParent().resolve("mcp-modulator.jar");
        JPanel panel = new JPanel(new BorderLayout(8, 8));
        panel.add(new JLabel("Watching " + implementation), BorderLayout.NORTH);
        panel.add(status, BorderLayout.CENTER);
        JButton reload = new JButton("Reload now (closes current MCP sessions)");
        reload.addActionListener(event -> watcher.execute(() -> check(true)));
        panel.add(reload, BorderLayout.SOUTH);
        tab = api.userInterface().registerSuiteTab("MCP loader", panel);
        unload = api.extension().registerUnloadingHandler(this::close);
        watcher.scheduleWithFixedDelay(() -> check(false), 0, 1, TimeUnit.SECONDS);
    }

    private void check(boolean force) {
        Path copy = null;
        try {
            if (closed) return;
            byte[] bytes = Files.readAllBytes(implementation);
            String next = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
            if (!force && next.equals(fingerprint)) return;
            copy = Files.createTempFile("mcp-modulator-", ".jar");
            Files.write(copy, bytes);
            Path ready = copy;
            fingerprint = next;
            lastError = null;
            SwingUtilities.invokeLater(() -> reload(ready));
        } catch (Exception e) {
            if (copy != null) delete(copy);
            String message = e.toString();
            if (!message.equals(lastError)) { api.logging().logToError(e); lastError = message; }
            SwingUtilities.invokeLater(() -> status.setText("Reload failed: " + message));
        }
    }

    private void reload(Path copy) {
        if (closed) { delete(copy); return; }
        try {
            stopImplementation();
            loadedCopy = copy;
            classLoader = new URLClassLoader(new java.net.URL[]{copy.toUri().toURL()}, getClass().getClassLoader());
            Class<?> type = classLoader.loadClass("dev.mcpmodulator.ModulatorExtension");
            Object instance = type.getConstructor().newInstance();
            if (!(instance instanceof BurpExtension extension) || !(instance instanceof AutoCloseable closeable))
                throw new IllegalStateException("Implementation must implement BurpExtension and AutoCloseable");
            running = closeable;
            extension.initialize(api);
            status.setText("Loaded " + java.time.LocalTime.now().withNano(0) + " | rebuild to reload");
            api.logging().logToOutput("MCP Modulator implementation reloaded from " + implementation);
        } catch (Exception | LinkageError e) {
            api.logging().logToError(e);
            status.setText("Implementation failed: " + e + " | rebuild or click Reload now");
            stopImplementation();
        }
    }
    private void stopImplementation() {
        if (running != null) {
            try { running.close(); } catch (Exception e) { api.logging().logToError(e); }
            running = null;
        }
        if (classLoader != null) {
            try { classLoader.close(); } catch (Exception e) { api.logging().logToError(e); }
            classLoader = null;
        }
        if (loadedCopy != null) { delete(loadedCopy); loadedCopy = null; }
    }
    private void delete(Path path) {
        try { Files.deleteIfExists(path); } catch (Exception e) { api.logging().logToError(e); }
    }
    @Override public void close() {
        closed = true;
        watcher.shutdownNow();
        Runnable cleanup = () -> {
            stopImplementation();
            if (tab != null) tab.deregister();
            if (unload != null) unload.deregister();
        };
        if (SwingUtilities.isEventDispatchThread()) cleanup.run();
        else SwingUtilities.invokeLater(cleanup);
    }
}
