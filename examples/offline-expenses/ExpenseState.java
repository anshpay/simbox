package org.simbox.offlineexpenses;

import java.util.ArrayList;
import java.util.List;

/** Immutable snapshot of the fixture preferences. Only publish committed changes. */
final class ExpenseState {
    interface Store { boolean save(ExpenseState next); }
    interface Sender { boolean post(String[] payload); }

    final String variant;
    final String rows;
    final boolean initialized;
    final boolean dropOnReconnect;

    ExpenseState(String variant, String rows, boolean initialized, boolean dropOnReconnect) {
        this.variant = variant;
        this.rows = rows;
        this.initialized = initialized;
        this.dropOnReconnect = dropOnReconnect;
    }

    static final class Result {
        final ExpenseState state;
        final boolean saved;

        Result(ExpenseState state, boolean saved) {
            this.state = state;
            this.saved = saved;
        }

        String listing() {
            return state.rows.replace("|", "  ");
        }

        String status() {
            if (!saved) return "Storage failure, retry to reconcile";
            int total = 0;
            int synced = 0;
            for (String row : state.records()) {
                total++;
                if (row.endsWith("|acked")) synced++;
            }
            if (total == synced) return "Synced " + total + " expense(s), history retained";
            return synced + " of " + total + " synced, " + (total - synced) + " pending";
        }
    }

    private List<String> records() {
        List<String> result = new ArrayList<>();
        for (String row : rows.split("\n")) {
            if (row.isEmpty()) continue;
            if (row.split("\\|", -1).length == 4) row += "|pending";
            result.add(row);
        }
        return result;
    }

    Result launch(String build, Store store) {
        List<String> items = records();
        if (!initialized && items.isEmpty()) {
            items.add("e-coffee|coffee|4.50|EUR|pending");
            items.add("e-lunch|lunch|12.00|EUR|pending");
        }
        boolean drop = build.equals("broken") && (variant.equals("old") ||
                (variant.equals("broken") && dropOnReconnect));
        ExpenseState next = new ExpenseState(build, String.join("\n", items), true, drop);
        if (initialized && variant.equals(build) && rows.equals(next.rows) && drop == dropOnReconnect)
            return new Result(this, true);
        return store.save(next) ? new Result(next, true) : new Result(this, false);
    }

    Result reconnect(Store store, Sender sender) {
        List<String> items = records();
        ExpenseState current = this;
        if (dropOnReconnect) {
            items.removeIf(row -> row.startsWith("e-lunch|") && row.endsWith("|pending"));
            ExpenseState next = new ExpenseState(variant, String.join("\n", items), true, false);
            if (!store.save(next)) return new Result(current, false);
            current = next;
        }
        for (int i = 0; i < items.size(); i++) {
            String row = items.get(i);
            if (row.endsWith("|acked")) continue;
            String[] fields = row.split("\\|", -1);
            if (fields.length != 5 || !fields[4].equals("pending")) break;
            if (!sender.post(new String[]{fields[0], fields[1], fields[2], fields[3]})) break;
            items.set(i, row.substring(0, row.lastIndexOf('|')) + "|acked");
            ExpenseState next = new ExpenseState(variant, String.join("\n", items), true, false);
            if (!store.save(next)) return new Result(current, false);
            current = next;
        }
        return new Result(current, true);
    }
}
