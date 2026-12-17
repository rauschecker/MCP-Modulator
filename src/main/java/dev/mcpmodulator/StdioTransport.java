package dev.mcpmodulator;

import com.google.gson.JsonParser;
import java.io.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.*;
import java.util.function.Consumer;

public final class StdioTransport implements Protocol.Transport {
    private final Process process;
    private final RpcChannel channel;
    private final ExecutorService readers = Executors.newVirtualThreadPerTaskExecutor();
    private volatile boolean closed;

    public StdioTransport(List<String> command, Consumer<Throwable> errors, Consumer<String> log) throws IOException {
        if (command.isEmpty()) throw new IllegalArgumentException("stdio command cannot be empty");
        process = new ProcessBuilder(command).start();
        BufferedWriter input = process.outputWriter(StandardCharsets.UTF_8);
        channel = new RpcChannel(body -> {
            synchronized (input) {
                input.write(JsonParser.parseString(body).toString());
                input.newLine();
                input.flush();
            }
        }, errors);
        readers.submit(() -> {
            try (BufferedReader output = process.inputReader(StandardCharsets.UTF_8)) {
                String line;
                while ((line = output.readLine()) != null) channel.accept(line);
                if (!closed) channel.fail(new EOFException("MCP stdio process exited"));
            } catch (Exception e) { if (!closed) channel.fail(e); }
        });
        readers.submit(() -> {
            try (BufferedReader stderr = process.errorReader(StandardCharsets.UTF_8)) {
                String line;
                while ((line = stderr.readLine()) != null) log.accept("stdio stderr: " + line);
            } catch (IOException e) { if (!closed) errors.accept(e); }
        });
    }
    @Override public String exchange(String body) throws Exception { return channel.exchange(body); }
    @Override public URI endpoint() { throw new IllegalStateException("Use the stdio HTTP bridge endpoint"); }
    @Override public void close() {
        closed = true;
        channel.close();
        process.destroy();
        try {
            if (!process.waitFor(2, TimeUnit.SECONDS)) process.destroyForcibly();
        } catch (InterruptedException e) { Thread.currentThread().interrupt(); process.destroyForcibly(); }
        readers.shutdownNow();
    }
}
