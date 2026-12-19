package org.simbox.offlineexpenses;

public final class Replay {
    public static void main(String[] args) {
        int port = Integer.parseInt(args[0]);
        String[] row = {"e-coffee", "coffee", "4.50", "EUR"};
        System.out.println(ExpenseClient.post(port, row));
    }
}
