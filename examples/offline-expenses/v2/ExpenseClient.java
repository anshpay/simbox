package org.simbox.offlineexpenses;

import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

final class ExpenseClient {
    static boolean post(int port, String[] parts) {
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URL("http://127.0.0.1:" + port + "/expenses").openConnection();
            connection.setConnectTimeout(1500); connection.setReadTimeout(1500); connection.setRequestMethod("POST"); connection.setDoOutput(true);
            connection.setRequestProperty("Content-Type", "application/json");
            String body = "{\"id\":\"" + parts[0] + "\",\"description\":\"" + parts[1] + "\",\"amount\":" + parts[2] + ",\"currency\":\"" + parts[3] + "\"}";
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            connection.setFixedLengthStreamingMode(bytes.length);
            try (java.io.OutputStream out = connection.getOutputStream()) { out.write(bytes); }
            int code = connection.getResponseCode();
            return code == 200 || code == 201 || code == 204;
        } catch (Exception ignored) {
            return false;
        } finally {
            if (connection != null) connection.disconnect();
        }
    }
}
