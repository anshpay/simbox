package org.example.simboxparity;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.Intent;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.DisplayMetrics;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

/** Runs the same small checks on a real phone and on a simulator, and saves what happened. */
public final class Probe extends Activity implements SensorEventListener {
    private static final int SAMPLE_PERIOD_MICROSECONDS = 20_000;
    private static final int COUNTDOWN_MILLISECONDS = 3_000;
    private static final int MAX_EVENTS = 50;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final List<Button> buttons = new ArrayList<>();
    private SensorManager sensors;
    private Sensor accelerometer;
    private Sensor gyroscope;
    private TextView status;
    private ScrollView scroll;
    private Recording recording;
    /** Set while a motion step counts down or records. */
    private Recording.Motion motion;
    /** Set when run by the computer instead of by hand. */
    private boolean automatic;
    private String firstResetId;
    private boolean watchingLifecycle;
    private boolean leftApp;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        sensors = getSystemService(SensorManager.class);
        accelerometer = sensors.getDefaultSensor(Sensor.TYPE_ACCELEROMETER);
        gyroscope = sensors.getDefaultSensor(Sensor.TYPE_GYROSCOPE);
        buildScreen();

        String token = getIntent().getStringExtra("auto");
        boolean fromRecents =
                (getIntent().getFlags() & Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) != 0;
        // Android hands the first intent back later, when the automatic run may be long over.
        automatic = !getIntent().hasExtra("manual") && token != null && token.matches("[0-9a-f]{32}")
                && (state == null ? !fromRecents : state.getBoolean("automatic"));
        startOver(automatic ? token : null);
        if (state == null && !fromRecents && !getIntent().hasExtra("auto")) {
            String manual = getIntent().getStringExtra("manual");
            if (manual != null && manual.matches("[0-9a-f]{32}")) {
                firstResetId = manual;
            }
        }
        if (automatic && getSystemService(KeyguardManager.class).isKeyguardLocked()) {
            // The lock screen covers the app, which would add events that nobody caused.
            show("Unlock the phone, then start the run again from the computer.");
        } else if (state != null) {
            // Android closed the app while it was away, so what it had recorded is gone.
            show("Android restarted the app. Please do the steps again.");
            if (automatic) {
                countDown("still", 10_000);
            }
        } else if (automatic) {
            watchLifecycle();
        }
    }

    private void buildScreen() {
        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        int padding = Math.round(20 * getResources().getDisplayMetrics().density);
        column.setPadding(padding, padding, padding, padding);
        status = new TextView(this);
        status.setTextSize(18);
        status.setPadding(0, 0, 0, padding);
        column.addView(status);
        addButton(column, "1. Leave and come back", this::watchLifecycle);
        addButton(column, "2. Hold still (10 seconds)", () -> countDown("still", 10_000));
        addButton(column, "3. Tilt (10 seconds)", () -> countDown("tilt", 10_000));
        addButton(column, "4. Walk (20 seconds)", () -> countDown("walk", 20_000));
        addButton(column, "5. Save", () -> save(""));
        addButton(column, "Start over",
                () -> {
                    automatic = false;
                    startOver(firstResetId);
                    firstResetId = null;
                });
        scroll = new ScrollView(this);
        scroll.setFitsSystemWindows(true);
        scroll.addView(column);
        setContentView(scroll);
        if (Build.VERSION.SDK_INT >= 35) {
            // The app is drawn behind the clock and battery here, so they need to be dark.
            int dark = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS;
            getWindow().getInsetsController().setSystemBarsAppearance(dark, dark);
        }
    }

    private void addButton(LinearLayout column, String label, Runnable action) {
        Button button = new Button(this);
        button.setText(label);
        button.setAllCaps(false);
        button.setOnClickListener(view -> action.run());
        buttons.add(button);
        column.addView(button);
    }

    private void show(String text) {
        status.setText(text);
        // The buttons can fill a small window, and the text is above them.
        scroll.scrollTo(0, 0);
    }

    private void setButtonsEnabled(boolean enabled) {
        for (Button button : buttons) {
            button.setEnabled(enabled);
        }
    }

    private void startOver(String id) {
        watchingLifecycle = false;
        if (id == null) {
            id = UUID.randomUUID().toString().replace("-", "");
        }
        recording = new Recording("android", isSimulator() ? "simulator" : "phone",
                readBuild(), id, model());
        recordFacts();
        show("Ready. Do the steps in order. Save works even if you skip some.");
    }

    // Leaving and coming back

    private void watchLifecycle() {
        recording.lifecycle.clear();
        watchingLifecycle = true;
        leftApp = false;
        show("Go to the home screen, then open this app again.");
    }

    private void note(String event) {
        if (watchingLifecycle && recording.lifecycle.size() < MAX_EVENTS) {
            recording.lifecycle.add(event);
        }
    }

    @Override
    protected void onPause() {
        super.onPause();
        note("pause");
        if (motion != null) {
            failMotion("That step stopped because the app was left. Please do it again.");
        }
    }

    @Override
    protected void onStop() {
        super.onStop();
        note("stop");
        leftApp = true;
    }

    @Override
    protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putBoolean("automatic", automatic);
        note("save");
    }

    @Override
    protected void onRestart() {
        super.onRestart();
        note("restart");
    }

    @Override
    protected void onStart() {
        super.onStart();
        note("start");
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (!watchingLifecycle) {
            return;
        }
        if (!leftApp) {
            // Still opening, or something only covered the app for a moment: not left yet.
            recording.lifecycle.clear();
            return;
        }
        note("resume");
        watchingLifecycle = false;
        show("Leave and come back: done." + stillToDo());
        if (automatic) {
            countDown("still", 10_000);
        }
    }

    // Motion

    private void countDown(String step, int milliseconds) {
        String getReady = Recording.getReady(step, watchingLifecycle);
        watchingLifecycle = false;
        recording.motions.remove(step);
        motion = new Recording.Motion(step, accelerometer == null ? null : "m/s2",
                gyroscope == null ? null : "rad/s");
        setButtonsEnabled(false);
        show(getReady);
        handler.postDelayed(() -> listen(milliseconds), COUNTDOWN_MILLISECONDS);
    }

    private void listen(int milliseconds) {
        show("Recording: " + motion.step + " ...");
        for (Sensor sensor : new Sensor[] {accelerometer, gyroscope}) {
            if (sensor != null) {
                sensors.registerListener(this, sensor, SAMPLE_PERIOD_MICROSECONDS, handler);
            }
        }
        handler.postDelayed(this::finishMotion, milliseconds);
    }

    @Override
    public void onSensorChanged(SensorEvent event) {
        if (motion != null && !motion.add(
                event.sensor.getType() == Sensor.TYPE_ACCELEROMETER, event.timestamp,
                event.values[0], event.values[1], event.values[2])) {
            failMotion("That step stopped because the sensor data was not usable.");
        }
    }

    @Override
    public void onAccuracyChanged(Sensor sensor, int accuracy) {}

    private void finishMotion() {
        Recording.Motion finished = motion;
        String silent = finished.silentSensor();
        String message = silent == null ? "Done: " + finished.step + "."
                : "The " + silent + " sent nothing. You can do that step again.";
        recording.motions.put(finished.step, finished);
        stopMotion(message + stillToDo());
        if (automatic) {
            save(message + "\n");
        }
    }

    /** Leaves the step out. An automatic run still saves, so the card shows it as not tested. */
    private void failMotion(String message) {
        stopMotion(message);
        if (automatic) {
            save(message + "\n");
        }
    }

    private void stopMotion(String message) {
        handler.removeCallbacksAndMessages(null);
        sensors.unregisterListener(this);
        motion = null;
        setButtonsEnabled(true);
        show(message);
    }

    /** An automatic run never does every step, so it has nothing to remind anyone of. */
    private String stillToDo() {
        String missing = recording.missing();
        return automatic || missing.isEmpty() ? "" : "\nStill to do: " + missing + ".";
    }

    private void save(String before) {
        try {
            // Separate names, so an automatic run never replaces a walk recorded by hand.
            recording.write(new File(getFilesDir(), automatic ? "auto.jsonl" : "recording.jsonl"));
            String missing = stillToDo();
            show(before + "Saved. The computer can fetch it now."
                    + (missing.isEmpty() ? "" : missing + " Then save again."));
            // Whatever is done next is done by hand.
            automatic = false;
        } catch (IOException error) {
            show(before + "Could not save: " + error.getMessage());
        }
    }

    // Facts

    private void recordFacts() {
        recording.facts.put("os_version",
                Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT + ")");
        recording.facts.put("processor", Build.SUPPORTED_ABIS[0]);
        DisplayMetrics screen = new DisplayMetrics();
        getWindowManager().getDefaultDisplay().getRealMetrics(screen);
        recording.facts.put("screen_pixels",
                Math.min(screen.widthPixels, screen.heightPixels) + " x "
                        + Math.max(screen.widthPixels, screen.heightPixels));
        recording.facts.put("screen_density", screen.densityDpi + " dpi");
        recording.facts.put("sensors", sensorNames());
        recording.checkFiles(getCacheDir());
        recording.facts.put("sqlite_version", Recording.attempt(() -> {
            try (SQLiteDatabase database = SQLiteDatabase.create(null)) {
                return queryText(database, "select sqlite_version()");
            }
        }));
        recording.facts.put("database_round_trip", Recording.attempt(this::checkDatabase));
    }

    private String sensorNames() {
        List<String> found = new ArrayList<>();
        addSensor(found, Sensor.TYPE_ACCELEROMETER, "accelerometer");
        addSensor(found, Sensor.TYPE_PRESSURE, "barometer");
        addSensor(found, Sensor.TYPE_MAGNETIC_FIELD, "compass");
        addSensor(found, Sensor.TYPE_GYROSCOPE, "gyroscope");
        addSensor(found, Sensor.TYPE_LIGHT, "light");
        addSensor(found, Sensor.TYPE_PROXIMITY, "proximity");
        addSensor(found, Sensor.TYPE_STEP_COUNTER, "step counter");
        return found.isEmpty() ? "none" : String.join(", ", found);
    }

    private void addSensor(List<String> found, int type, String name) {
        if (sensors.getDefaultSensor(type) != null) {
            found.add(name);
        }
    }

    private String checkDatabase() {
        File file = new File(getCacheDir(), "round-trip.db");
        SQLiteDatabase.deleteDatabase(file);
        try {
            String expected = "Simbox \u00e9 \u4f60\u597d";
            try (SQLiteDatabase database = SQLiteDatabase.openOrCreateDatabase(file, null)) {
                database.execSQL("create table notes (body text not null)");
                database.execSQL("insert into notes values (?)", new Object[] {expected});
            }
            // Opening it again proves the row reached the file and not only memory.
            try (SQLiteDatabase database = SQLiteDatabase.openOrCreateDatabase(file, null)) {
                String actual = queryText(database, "select body from notes");
                return expected.equals(actual) ? "ok" : "failed: different contents";
            }
        } finally {
            SQLiteDatabase.deleteDatabase(file);
        }
    }

    private static String queryText(SQLiteDatabase database, String query) {
        try (Cursor cursor = database.rawQuery(query, null)) {
            cursor.moveToFirst();
            return cursor.getString(0);
        }
    }

    private String readBuild() {
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                getAssets().open("build.txt"), StandardCharsets.UTF_8))) {
            return reader.readLine();
        } catch (IOException error) {
            throw new IllegalStateException("The app was built without its build id", error);
        }
    }

    /** The product name only. Serial numbers and other device identifiers are never read. */
    private static String model() {
        String name = (Build.MANUFACTURER + " " + Build.MODEL).trim();
        return name.length() > 80 ? name.substring(0, 80) : name;
    }

    private static boolean isSimulator() {
        String about = (Build.HARDWARE + " " + Build.PRODUCT + " " + Build.MODEL + " "
                + Build.FINGERPRINT).toLowerCase(Locale.ROOT);
        for (String marker : new String[] {"goldfish", "ranchu", "sdk_gphone", "emulator",
                "cuttlefish", "cutf_", "vsoc", "redroid", "genymotion", "vbox", "waydroid"}) {
            if (about.contains(marker)) {
                return true;
            }
        }
        return Build.SUPPORTED_ABIS[0].startsWith("x86");
    }
}
