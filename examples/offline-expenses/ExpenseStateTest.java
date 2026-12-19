package org.simbox.offlineexpenses;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Run with assertions enabled. Reconstruct each launch from persisted values only. */
public final class ExpenseStateTest {
    private static final String COFFEE = "e-coffee|coffee|4.50|EUR";
    private static final String LUNCH = "e-lunch|lunch|12.00|EUR";
    private static final String BOTH = COFFEE + "|pending\n" + LUNCH + "|pending";
    private ExpenseState disk = new ExpenseState("", "", false, false);
    private final List<String> calls = new ArrayList<>();

    private boolean save(ExpenseState next) {
        disk = next;
        return true;
    }

    private ExpenseState launch(String variant) {
        ExpenseState loaded = new ExpenseState(disk.variant, disk.rows, disk.initialized,
                disk.dropOnReconnect);
        ExpenseState.Result result = loaded.launch(variant, this::save);
        assert result.saved && result.state.rows.equals(disk.rows);
        if (result.state.rows.equals(BOTH)) {
            assert result.listing().equals("e-coffee  coffee  4.50  EUR  pending\n"
                    + "e-lunch  lunch  12.00  EUR  pending");
            assert result.status().equals("0 of 2 synced, 2 pending");
        }
        return result.state;
    }

    private boolean post(String[] payload) {
        calls.add(String.join("|", payload));
        return true;
    }

    private void upgrade(String origin, String target, boolean loseLunch) {
        if (!origin.isEmpty()) assert launch(origin).rows.equals(BOTH);
        assert launch(target).rows.equals(BOTH);
        ExpenseState restarted = launch(target);
        assert restarted.rows.equals(BOTH) && calls.isEmpty();
        ExpenseState.Result sync = restarted.reconnect(this::save, this::post);
        String expected = loseLunch ? COFFEE + "|acked" : BOTH.replace("pending", "acked");
        assert sync.saved && sync.state.rows.equals(expected);
        assert calls.equals(loseLunch ? Arrays.asList(COFFEE) : Arrays.asList(COFFEE, LUNCH));
        assert launch(target).rows.equals(expected);
        ExpenseState.Result retry = disk.reconnect(this::save, this::post);
        assert retry.status().equals("Synced " + (loseLunch ? 1 : 2) + " expense(s), history retained");
        assert calls.size() == (loseLunch ? 1 : 2);
    }

    private void partial() {
        disk = new ExpenseState("old", COFFEE + "\n" + LUNCH, true, false);
        ExpenseState legacy = launch("fixed");
        assert legacy.rows.equals(BOTH);
        ExpenseState.Result failed = legacy.reconnect(this::save, p -> false);
        assert failed.status().equals("0 of 2 synced, 2 pending");
        ExpenseState.Result partial = disk.reconnect(this::save, p -> post(p) && calls.size() == 1);
        assert partial.status().equals("1 of 2 synced, 1 pending");
        assert launch("fixed").rows.equals(COFFEE + "|acked\n" + LUNCH + "|pending");
        assert disk.reconnect(this::save, p -> false).status().equals(partial.status());
        assert disk.reconnect(this::save, this::post).status().startsWith("Synced 2 ");
        assert calls.equals(Arrays.asList(COFFEE, LUNCH, LUNCH));
        assert disk.rows.equals(BOTH.replace("pending", "acked"));
    }

    private void rejectedWrites() {
        ExpenseState.Store reject = next -> false;
        ExpenseState.Result seed = disk.launch("old", reject);
        assert !seed.saved && seed.state.rows.isEmpty();
        ExpenseState old = launch("old");
        assert !old.launch("broken", reject).saved;
        ExpenseState broken = launch("broken");
        ExpenseState.Result drop = broken.reconnect(reject, this::post);
        assert !drop.saved && drop.state.rows.equals(BOTH) && calls.isEmpty();
        assert launch("broken").dropOnReconnect;
        ExpenseState.Result ack = disk.reconnect(next -> next.rows.endsWith("|pending") && save(next),
                this::post);
        assert !ack.saved && ack.status().contains("Storage failure");
        assert ack.state.rows.equals(COFFEE + "|pending") && !disk.dropOnReconnect;
        assert launch("broken").reconnect(this::save, this::post).saved;
        assert calls.equals(Arrays.asList(COFFEE, COFFEE));
        assert disk.rows.equals(COFFEE + "|acked");
    }

    // One Activity action per JVM. Only the four persisted fields survive.
    private static void step(String variant, int port) throws IOException {
        Path file = Paths.get("client");
        ExpenseState state = new ExpenseState("", "", false, false);
        if (Files.exists(file)) {
            List<String> lines = Files.readAllLines(file);
            state = new ExpenseState(lines.get(0), String.join("\n", lines.subList(3, lines.size())),
                    Boolean.parseBoolean(lines.get(1)), Boolean.parseBoolean(lines.get(2)));
        }
        ExpenseState.Store store = next -> {
            Path temp = Paths.get("client.tmp");
            try {
                Files.write(temp, Arrays.asList(next.variant, String.valueOf(next.initialized),
                        String.valueOf(next.dropOnReconnect), next.rows));
                Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                return true;
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        };
        ExpenseState.Result launch = state.launch(variant, store);
        assert launch.saved;
        if (port != 0) {
            ExpenseState.Result sync = launch.state.reconnect(store, p -> ExpenseClient.post(port, p));
            assert sync.saved;
        }
    }

    public static void main(String[] args) throws IOException {
        if (args.length == 2) {
            step(args[0], Integer.parseInt(args[1]));
            return;
        }
        if (!ExpenseStateTest.class.desiredAssertionStatus()) throw new AssertionError("use -ea");
        new ExpenseStateTest().upgrade("", "broken", false);
        new ExpenseStateTest().upgrade("stable", "broken", false);
        new ExpenseStateTest().upgrade("old", "stable", false);
        new ExpenseStateTest().upgrade("old", "broken", true);
        new ExpenseStateTest().upgrade("old", "fixed", false);
        new ExpenseStateTest().partial();
        new ExpenseStateTest().rejectedWrites();
        ExpenseStateTest repaired = new ExpenseStateTest();
        repaired.launch("old");
        repaired.launch("broken");
        repaired.upgrade("", "fixed", false);
    }
}
