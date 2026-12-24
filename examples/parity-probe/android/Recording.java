package org.example.simboxparity;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** One device's results. Uses no Android classes, so a desktop test can run it too. */
final class Recording {
    static final int MAX_SAMPLES = 50_000;

    /** Raw samples for one motion step, in the order the device delivered them. */
    static final class Motion {
        final String step;
        final String accelerometerUnit;
        final String gyroscopeUnit;
        private final List<Sample> samples = new ArrayList<>();
        private long earliest = Long.MAX_VALUE;

        /** A null unit means that the device does not have that sensor. */
        Motion(String step, String accelerometerUnit, String gyroscopeUnit) {
            this.step = step;
            this.accelerometerUnit = accelerometerUnit;
            this.gyroscopeUnit = gyroscopeUnit;
        }

        /** Returns false if the sample cannot be kept, which makes the step unusable. */
        boolean add(boolean accelerometer, long nanoseconds, float x, float y, float z) {
            if (samples.size() >= MAX_SAMPLES || !finite(x) || !finite(y) || !finite(z)) {
                return false;
            }
            samples.add(new Sample(accelerometer, nanoseconds, x, y, z));
            earliest = Math.min(earliest, nanoseconds);
            return true;
        }

        private boolean has(boolean accelerometer) {
            return samples.stream().anyMatch(sample -> sample.accelerometer == accelerometer);
        }

        /** The sensor that the device has but that sent nothing, or null. */
        String silentSensor() {
            return accelerometerUnit != null && !has(true) ? "accelerometer"
                    : gyroscopeUnit != null && !has(false) ? "gyroscope" : null;
        }

        private static boolean finite(float value) {
            return !Float.isNaN(value) && !Float.isInfinite(value);
        }
    }

    private static final class Sample {
        final boolean accelerometer;
        final long nanoseconds;
        final float x;
        final float y;
        final float z;

        Sample(boolean accelerometer, long nanoseconds, float x, float y, float z) {
            this.accelerometer = accelerometer;
            this.nanoseconds = nanoseconds;
            this.x = x;
            this.y = y;
            this.z = z;
        }
    }

    final Map<String, String> facts = new LinkedHashMap<>();
    final List<String> lifecycle = new ArrayList<>();
    final Map<String, Motion> motions = new LinkedHashMap<>();
    private final String platform;
    private final String source;
    private final String build;
    private final String id;
    private final String model;
    private int records;

    Recording(String platform, String source, String build, String id, String model) {
        this.platform = platform;
        this.source = source;
        this.build = build;
        this.id = id;
        this.model = model;
    }

    /** The steps still to do, as named on the buttons, or "" if none. */
    String missing() {
        List<String> steps = new ArrayList<>();
        if (lifecycle.isEmpty()) {
            steps.add("1. Leave and come back");
        }
        String[][] names = {{"still", "2. Hold still"}, {"tilt", "3. Tilt"}, {"walk", "4. Walk"}};
        for (String[] name : names) {
            Motion motion = motions.get(name[0]);
            if (motion == null || motion.silentSensor() != null) {
                steps.add(name[1]);
            }
        }
        return String.join(", ", steps);
    }

    /** What to show before a motion step. Starting one gives up on an unfinished step 1. */
    static String getReady(String step, boolean leaving) {
        return (leaving ? "Step 1 is not finished. Do it again later.\n" : "")
                + (step.equals("still") ? "Put the phone flat on a table and let go."
                        : "Get ready to " + step + ".")
                + " Starting in 3 seconds.";
    }

    /** Writes beside the destination first, so a half-written file never has the final name. */
    void write(File destination) throws IOException {
        File partial = new File(destination.getPath() + ".part");
        records = 0;
        try (FileOutputStream file = new FileOutputStream(partial);
                Writer out = new BufferedWriter(
                        new OutputStreamWriter(file, StandardCharsets.UTF_8))) {
            line(out, "{\"type\":\"start\",\"format\":1,\"platform\":" + quote(platform)
                    + ",\"source\":" + quote(source) + ",\"build\":" + quote(build)
                    + ",\"recording\":" + quote(id) + ",\"model\":" + quote(model) + "}");
            for (Map.Entry<String, String> fact : facts.entrySet()) {
                line(out, "{\"type\":\"fact\",\"name\":" + quote(fact.getKey())
                        + ",\"value\":" + quote(fact.getValue()) + "}");
            }
            for (String event : lifecycle) {
                line(out, "{\"type\":\"lifecycle\",\"event\":" + quote(event) + "}");
            }
            for (Motion motion : motions.values()) {
                writeMotion(out, motion);
            }
            line(out, "{\"type\":\"end\",\"records\":" + (records + 1) + "}");
            out.flush();
            file.getFD().sync();
            Files.move(partial.toPath(), destination.toPath(),
                    StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            // Still there only if saving failed, for example because the storage is full.
            partial.delete();
        }
    }

    private void writeMotion(Writer out, Motion motion) throws IOException {
        line(out, "{\"type\":\"motion\",\"step\":" + quote(motion.step)
                + ",\"accelerometer\":" + quote(motion.accelerometerUnit)
                + ",\"gyroscope\":" + quote(motion.gyroscopeUnit) + "}");
        for (Sample sample : motion.samples) {
            // Float.toString keeps the exact sensor value, which a later replay needs.
            line(out, "{\"type\":\"sample\",\"sensor\":\""
                    + (sample.accelerometer ? "accelerometer" : "gyroscope")
                    + "\",\"t\":" + (sample.nanoseconds - motion.earliest)
                    + ",\"v\":[" + sample.x + "," + sample.y + "," + sample.z + "]}");
        }
        line(out, "{\"type\":\"motion_end\",\"samples\":" + motion.samples.size() + "}");
    }

    private void line(Writer out, String text) throws IOException {
        out.write(text);
        out.write('\n');
        records++;
    }

    private static String quote(String text) {
        if (text == null) {
            return "null";
        }
        StringBuilder quoted = new StringBuilder("\"");
        for (int index = 0; index < text.length(); index++) {
            char letter = text.charAt(index);
            if (letter == '"' || letter == '\\') {
                quoted.append('\\').append(letter);
            } else if (letter < 0x20 || letter > 0x7e) {
                quoted.append(String.format("\\u%04x", (int) letter));
            } else {
                quoted.append(letter);
            }
        }
        return quoted.append('"').toString();
    }

    /** Saves, renames and reads back a file, then checks how the storage treats file names. */
    void checkFiles(File directory) {
        facts.put("file_round_trip", attempt(() -> {
            File first = new File(directory, "round-trip.tmp");
            File second = new File(directory, "round-trip.txt");
            byte[] expected = "Simbox \u00e9 \u4f60\u597d\n".getBytes(StandardCharsets.UTF_8);
            try {
                Files.write(first.toPath(), expected);
                Files.move(first.toPath(), second.toPath(), StandardCopyOption.ATOMIC_MOVE);
                boolean same = Arrays.equals(expected, Files.readAllBytes(second.toPath()));
                return same && !first.exists() ? "ok" : "failed: different contents";
            } finally {
                Files.deleteIfExists(first.toPath());
                Files.deleteIfExists(second.toPath());
            }
        }));
        facts.put("case_names", attempt(() -> names(directory, "Case.txt", "case.txt")));
        facts.put("accent_names", attempt(() -> names(directory, "\u00e9.txt", "e\u0301.txt")));
    }

    private static String names(File directory, String one, String two) throws IOException {
        File first = new File(directory, one);
        File second = new File(directory, two);
        try {
            Files.write(first.toPath(), new byte[] {1});
            Files.write(second.toPath(), new byte[] {2});
            return Files.readAllBytes(first.toPath())[0] == 1 ? "separate files" : "same file";
        } finally {
            Files.deleteIfExists(first.toPath());
            Files.deleteIfExists(second.toPath());
        }
    }

    interface Check {
        String run() throws Exception;
    }

    /** A check that breaks is written down as failed, so it cannot pass as a match. */
    static String attempt(Check check) {
        try {
            return check.run();
        } catch (Exception error) {
            return "failed: " + error.getClass().getSimpleName();
        }
    }
}
