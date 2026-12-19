import SwiftUI

@main
struct Expenses: App {
    @State private var rows: [Expense] = []
    @State private var status = "Offline"

    var body: some Scene {
        WindowGroup {
            VStack(alignment: .leading, spacing: 20) {
                Text("Expenses").font(.largeTitle.bold())
                ForEach(rows) { row in
                    HStack {
                        Text(row.id)
                        Spacer()
                        Text(row.amount).monospacedDigit()
                        Text(row.pending ? "Pending" : "Synced")
                    }
                }
                Text(status).font(.caption)
            }
            .padding(24)
            .statusBarHidden()
            .task {
                do { try await execute() }
                catch { status = "Operation failed" }
            }
        }
    }

    @MainActor
    private func execute() async throws {
        let args = CommandLine.arguments
        guard let index = args.firstIndex(of: "--expense"), args.count >= index + 3 else { return }
        let action = args[index + 1]
        let nonce = args[index + 2]
        guard UUID(uuidString: nonce) != nil else { return }
        let file = URL.documentsDirectory.appending(path: "expenses.json")
        var store: ExpenseStore
        if action == "seed", Variant.current == .seed {
            store = ExpenseStore()
        } else {
            store = try ExpenseStore.load(file)
            store.migrate(to: .current)
            switch action {
            case "change": store.expenses.removeAll()
            case "inspect": break
            case "reconnect", "retry":
                guard args.count > index + 3, let url = URL(string: args[index + 3]),
                      url.scheme == "http", url.host == "127.0.0.1" else { return }
                try await store.sync(to: url)
            default: return
            }
        }
        try store.save(file)
        let observed = try ExpenseStore.load(file)
        rows = observed.expenses
        status = observed.variant.rawValue + " · " + action
        try observed.save(URL.documentsDirectory.appending(path: nonce + ".json"))
    }
}
