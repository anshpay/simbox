import XCTest
@testable import Expenses

final class ExpenseStoreTests: XCTestCase {
    func testPersistedSeed() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        try ExpenseStore().save(file)
        let stored = try ExpenseStore.load(file)
        XCTAssertEqual(stored.variant, .seed)
        XCTAssertEqual(stored.expenses.map(\.id), ["coffee", "lunch"])
        XCTAssertEqual(stored.expenses.map(\.amount), ["4.50", "12.00"])
        XCTAssertTrue(stored.expenses.allSatisfy(\.pending))
    }

    func testSkippedUpgrades() throws {
        for variant in [Variant.stable, .broken, .fixed] {
            var store = ExpenseStore()
            store.migrate(to: variant)
            let expected = variant == .broken ? Array(ExpenseStore().expenses.prefix(1)) : ExpenseStore().expenses
            XCTAssertEqual(store.expenses, expected)
            XCTAssertEqual(store.variant, variant)
        }
    }

    func testSyncRequiresAcknowledgementAndRetryResendsBoth() async throws {
        var store = ExpenseStore()
        let endpoint = try XCTUnwrap(URL(string: "http://127.0.0.1/expenses"))
        let response = try XCTUnwrap(HTTPURLResponse(
            url: endpoint, statusCode: 200, httpVersion: nil, headerFields: nil
        ))
        do {
            try await store.sync(to: endpoint) { _ in (Data("[]".utf8), response) }
            XCTFail("An incomplete acknowledgement must fail")
        } catch {
            XCTAssertEqual(store, ExpenseStore())
        }
        for _ in 0..<2 {
            try await store.sync(to: endpoint) { request in
                let body = try XCTUnwrap(request.httpBody)
                let rows = try JSONDecoder().decode([[String: String]].self, from: body)
                XCTAssertEqual(rows, [
                    ["id": "coffee", "amount": "4.50"],
                    ["id": "lunch", "amount": "12.00"]
                ])
                return (body, response)
            }
            XCTAssertTrue(store.expenses.allSatisfy { !$0.pending })
            XCTAssertEqual(store.expenses.map(\.id), ["coffee", "lunch"])
            XCTAssertEqual(store.expenses.map(\.amount), ["4.50", "12.00"])
        }
    }
}
