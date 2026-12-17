package dev.mcpmodulator;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpResponseEditor;
import com.google.gson.*;
import javax.swing.*;
import java.awt.Component;
import java.nio.charset.StandardCharsets;

public final class ReadableResponse implements ExtensionProvidedHttpResponseEditor {
    private final JTextArea text = new JTextArea();
    private final JScrollPane component = new JScrollPane(text);
    private HttpResponse response;

    public ReadableResponse() {
        text.setEditable(false);
        text.setLineWrap(true);
        text.setWrapStyleWord(true);
    }

    public static String render(String body) {
        StringBuilder result = new StringBuilder();
        if (body.stripLeading().startsWith("{") || body.stripLeading().startsWith("[")) {
            append(result, body);
        } else {
            for (Protocol.Event event : Protocol.events(body)) {
                result.append("Event: ").append(event.type()).append('\n');
                append(result, event.data());
                result.append("\n\n");
            }
        }
        return result.isEmpty() ? body : result.toString();
    }
    private static void append(StringBuilder output, String value) {
        try {
            JsonElement json = JsonParser.parseString(value);
            output.append(Protocol.JSON.toJson(json));
            decoded(output, json);
        } catch (JsonParseException e) { output.append(value); }
    }
    private static void decoded(StringBuilder output, JsonElement json) {
        if (json.isJsonArray()) json.getAsJsonArray().forEach(e -> decoded(output, e));
        if (json.isJsonObject()) {
            JsonObject object = json.getAsJsonObject();
            if (object.has("text") && object.get("text").isJsonPrimitive()
                    && object.get("text").getAsJsonPrimitive().isString())
                output.append("\n\n--- Decoded text ---\n").append(object.get("text").getAsString());
            object.entrySet().stream().filter(e -> !e.getKey().equals("text"))
                    .forEach(e -> decoded(output, e.getValue()));
        }
    }
    @Override public HttpResponse getResponse() { return response; }
    @Override public void setRequestResponse(HttpRequestResponse pair) {
        response = pair == null ? null : pair.response();
        text.setText(response == null ? "" : render(new String(response.body().getBytes(), StandardCharsets.UTF_8)));
        text.setCaretPosition(0);
    }
    @Override public boolean isEnabledFor(HttpRequestResponse pair) {
        if (pair == null || !pair.hasResponse()) return false;
        String body = pair.response().bodyToString();
        return body.contains("\"jsonrpc\"") || body.contains("event:") || body.contains("data:");
    }
    @Override public String caption() { return "MCP readable"; }
    @Override public Component uiComponent() { return component; }
    @Override public Selection selectedData() { return null; }
    @Override public boolean isModified() { return false; }
}
