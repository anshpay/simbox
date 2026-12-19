import Foundation

struct Expense: Codable, Equatable, Identifiable {
    let id: String
    let amount: String
    var pending: Bool
}

enum Variant: String, Codable {
    case seed, stable, broken, fixed

    static var current: Variant {
        #if BROKEN
        return .broken
        #elseif FIXED
        return .fixed
        #elseif STABLE
        return .stable
        #elseif SEED
        return .seed
        #else
        #error("Select an expense variant")
        #endif
    }
}

struct ExpenseStore: Codable, Equatable {
    var variant: Variant = .seed
    var expenses = [
        Expense(id: "coffee", amount: "4.50", pending: true),
        Expense(id: "lunch", amount: "12.00", pending: true)
    ]

    static func load(_ url: URL) throws -> Self {
        try JSONDecoder().decode(Self.self, from: Data(contentsOf: url))
    }

    func save(_ url: URL) throws {
        try JSONEncoder().encode(self).write(to: url, options: .atomic)
    }

    mutating func migrate(to next: Variant) {
        if variant == .seed && next == .broken {
            expenses.removeAll { $0.id == "lunch" && $0.pending }
        }
        variant = next
    }

    mutating func sync(
        to endpoint: URL,
        send: (URLRequest) async throws -> (Data, URLResponse) = {
            try await URLSession.shared.data(for: $0)
        }
    ) async throws {
        var request = URLRequest(url: endpoint, timeoutInterval: 10)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        // Re-send the same logical payload even after a successful acknowledgement.
        let payload = expenses.map { ["id": $0.id, "amount": $0.amount] }
        request.httpBody = try JSONEncoder().encode(payload)
        let (data, response) = try await send(request)
        guard (response as? HTTPURLResponse)?.statusCode == 200,
              try JSONDecoder().decode([[String: String]].self, from: data) == payload
        else { throw URLError(.badServerResponse) }
        for index in expenses.indices { expenses[index].pending = false }
    }
}
