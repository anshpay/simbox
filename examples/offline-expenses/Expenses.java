package org.simbox.offlineexpenses;

import android.app.Activity;
import android.os.Bundle;
import android.graphics.Color;
import android.content.SharedPreferences;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Offline-first fixture. Rows are persisted locally and retained as sync history. */
public final class Expenses extends Activity {
    private static final String PREFS = "expenses";
    private static final String ROWS = "rows";
    private static final String LAST_VARIANT = "last_variant";
    private static final String INITIALIZED = "initialized";
    private static final String DROP = "drop_on_reconnect";
    // Serialize Activity recreation with outstanding sends. SharedPreferences
    // updates its memory cache even on commit failure, so keep the last good
    // snapshot until process exit. A fresh process reads the durable copy.
    private static final ExecutorService IO = Executors.newSingleThreadExecutor();
    private static ExpenseState committed;
    private Button retry;
    private TextView listing;
    private TextView status;
    private String variant;
    private SharedPreferences prefs;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        variant = readVariant();
        prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        render();
        submit(false);
    }

    private String readVariant() {
        try (InputStream in = getAssets().open("fixture.txt");
             BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.startsWith("variant=")) return line.substring(8);
            }
        } catch (Exception ignored) { }
        return "fixed";
    }

    private boolean save(ExpenseState next) {
        // Force an actual disk retry even if the failed edit is still cached.
        return prefs.edit().putString(ROWS, next.rows).putString(LAST_VARIANT, next.variant)
                .putBoolean(INITIALIZED, true).putBoolean(DROP, next.dropOnReconnect)
                .putString("write_id", UUID.randomUUID().toString()).commit();
    }

    private void render() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(32, 28, 32, 28);
        TextView title = new TextView(this);
        title.setText("Offline Expenses (" + variant + ")");
        title.setTextSize(24);
        title.setTextColor(Color.rgb(25, 35, 55));
        listing = new TextView(this);
        listing.setTextSize(18);
        listing.setPadding(0, 24, 0, 24);
        retry = new Button(this);
        retry.setText("Reconnect and sync");
        retry.setOnClickListener(v -> submit(true));
        status = new TextView(this);
        root.addView(title); root.addView(listing); root.addView(retry); root.addView(status);
        setContentView(root);
    }

    private void submit(boolean reconnect) {
        retry.setEnabled(false);
        status.setText(reconnect ? "Syncing…" : "Loading…");
        IO.execute(() -> {
            if (committed == null) {
                committed = new ExpenseState(prefs.getString(LAST_VARIANT, ""),
                        prefs.getString(ROWS, ""), prefs.getBoolean(INITIALIZED, false),
                        prefs.getBoolean(DROP, false));
            }
            ExpenseState.Result launch = committed.launch(variant, this::save);
            ExpenseState.Result result = reconnect && launch.saved
                    ? launch.state.reconnect(this::save, payload -> ExpenseClient.post(8765, payload))
                    : launch;
            committed = result.state;
            runOnUiThread(() -> {
                if (isDestroyed() || isFinishing()) return;
                listing.setText(result.listing());
                status.setText(result.status());
                retry.setEnabled(true);
            });
        });
    }
}
