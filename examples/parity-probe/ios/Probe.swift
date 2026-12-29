import CoreMotion
import SQLite3
import UIKit

@main
final class App: UIResponder, UIApplicationDelegate {}

final class Probe: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    private let status = UILabel()
    private let scroll = UIScrollView()
    private var buttons: [UIButton] = []
    private let manager = CMMotionManager()
    private var recording: Recording?
    private var automatic = false
    private var firstResetID: String?
    private static var manualLaunchAvailable = true
    private var watching = false
    private var motion: Recording.Motion?
    private var timer: Task<Void, Never>?

    func scene(_ scene: UIScene, willConnectTo session: UISceneSession,
               options connectionOptions: UIScene.ConnectionOptions) {
        guard let scene = scene as? UIWindowScene else { return }
        let window = UIWindow(windowScene: scene)
        self.window = window
        let controller = UIViewController()
        window.rootViewController = controller
        buildScreen(controller.view)
        window.makeKeyAndVisible()
        UIApplication.shared.isIdleTimerDisabled = true

        let args = CommandLine.arguments
        let modes = args.indices.filter { index in
            let option = args[index].prefix { $0 != "=" }
            return option == "--auto" || option == "--manual"
        }
        guard let index = modes.first else {
            startOver()
            return
        }
        let manual = args[index] == "--manual"
        let rest = args.dropFirst(index + 1)
        guard modes.count == 1, manual || args[index] == "--auto",
              let id = rest.first, isHex(id, length: 32), !manual || id == id.lowercased(),
              rest.count == 1 || args[index + 2].hasPrefix("-") else {
            show("Invalid or conflicting recording IDs.")
            return
        }
        if manual {
            // A replacement scene sees the same process arguments.
            firstResetID = Self.manualLaunchAvailable ? id : nil
            Self.manualLaunchAvailable = false
            startOver()
        } else {
            automatic = true
            startOver(id: id.lowercased())
        }
    }

    private func buildScreen(_ view: UIView) {
        view.backgroundColor = .systemBackground
        let stack = UIStackView(arrangedSubviews: [status])
        stack.axis = .vertical
        stack.spacing = 16
        status.font = .preferredFont(forTextStyle: .body)
        status.adjustsFontForContentSizeCategory = true
        status.numberOfLines = 0
        status.textAlignment = .center

        func button(_ title: String, action: @escaping (Probe) -> Void) {
            let button = UIButton(type: .system)
            button.setTitle(title, for: .normal)
            button.titleLabel?.font = .preferredFont(forTextStyle: .headline)
            button.titleLabel?.adjustsFontForContentSizeCategory = true
            button.titleLabel?.lineBreakMode = .byWordWrapping
            button.titleLabel?.numberOfLines = 0
            button.titleLabel?.textAlignment = .center
            button.addAction(UIAction { [weak self] _ in
                if let self { action(self) }
            }, for: .touchUpInside)
            button.heightAnchor.constraint(greaterThanOrEqualToConstant: 44).isActive = true
            buttons.append(button)
            stack.addArrangedSubview(button)
        }
        button("1. Leave and come back") { $0.watchLifecycle() }
        button("2. Hold still (10 seconds)") { $0.countDown("still", seconds: 10) }
        button("3. Tilt (10 seconds)") { $0.countDown("tilt", seconds: 10) }
        button("4. Walk (20 seconds)") { $0.countDown("walk", seconds: 20) }
        button("5. Save") { $0.save() }
        button("Start over") {
            $0.automatic = false
            $0.startOver(id: $0.firstResetID)
            $0.firstResetID = nil
        }

        view.addSubview(scroll)
        scroll.addSubview(stack)
        scroll.translatesAutoresizingMaskIntoConstraints = false
        stack.translatesAutoresizingMaskIntoConstraints = false
        let safe = view.safeAreaLayoutGuide
        let content = scroll.contentLayoutGuide
        NSLayoutConstraint.activate([
            scroll.topAnchor.constraint(equalTo: safe.topAnchor),
            scroll.bottomAnchor.constraint(equalTo: safe.bottomAnchor),
            scroll.leadingAnchor.constraint(equalTo: safe.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: safe.trailingAnchor),
            stack.topAnchor.constraint(equalTo: content.topAnchor, constant: 20),
            stack.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -20),
            stack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 20),
            stack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -20),
            stack.widthAnchor.constraint(equalTo: scroll.frameLayoutGuide.widthAnchor, constant: -40),
        ])
    }

    private func show(_ text: String) {
        status.text = text
        // The buttons can fill a small screen, and the text is above them.
        scroll.setContentOffset(.zero, animated: false)
    }

    private func startOver(id: String? = nil) {
        watching = false
        guard let url = Bundle.main.url(forResource: "build", withExtension: "txt"),
              let build = try? String(contentsOf: url, encoding: .utf8).trimmingCharacters(in: .newlines),
              isHex(build, length: 64), let screen = window?.windowScene?.screen,
              let device = identifyDevice() else {
            show("Missing build ID or device information.")
            buttons.forEach { $0.isEnabled = false }
            return
        }
        let recording = Recording(source: device.source, build: build,
            id: id ?? UUID().uuidString.lowercased().replacingOccurrences(of: "-", with: ""),
            model: device.model)
        self.recording = recording
        recordFacts(recording, screen)
        show("Ready. Do the steps in order. You can save even if you skip some.")
        if automatic { watchLifecycle() }
    }

    private func watchLifecycle() {
        recording?.resetLifecycle()
        watching = true
        show("Go to the home screen, then open this app again.")
    }

    func sceneWillResignActive(_ scene: UIScene) {
        if watching { recording?.note("resign") }
        if motion != nil { failMotion("You left the app. Please repeat the step.") }
    }

    func sceneDidEnterBackground(_ scene: UIScene) {
        if watching { recording?.note("background") }
    }

    func sceneWillEnterForeground(_ scene: UIScene) {
        if watching, recording?.lifecycle.isEmpty == false { recording?.note("foreground") }
    }

    func sceneDidBecomeActive(_ scene: UIScene) {
        guard watching, let recording else { return }
        guard recording.lifecycle.contains("background") else {
            // Still opening, or something only covered the app for a moment: not left yet.
            recording.resetLifecycle()
            return
        }
        recording.note("active")
        watching = false
        show("Leave and come back complete." + stillToDo())
        if automatic { countDown("still", seconds: 10) }
    }

    private func countDown(_ step: String, seconds: Int) {
        let getReady = Recording.getReady(step, leaving: watching)
        watching = false
        recording?.motions.removeAll { $0.step == step }
        let current = Recording.Motion(step, accelerometer: manager.isAccelerometerAvailable,
                                       gyroscope: manager.isGyroAvailable)
        motion = current
        buttons.forEach { $0.isEnabled = false }
        show(getReady)
        timer = Task {
            do {
                try await Task.sleep(for: .seconds(3))
                try Task.checkCancellation()
                show("Recording \(step)…")
                listen(current)
                try await Task.sleep(for: .seconds(seconds))
                try Task.checkCancellation()
                recording?.motions.append(current)
                let message = current.silentSensor.map { "The \($0) sent nothing. You can do that step again." }
                    ?? "Finished \(step)."
                stopMotion(message + stillToDo())
                if automatic { save(after: message + "\n") }
            } catch { return }
        }
    }

    private func listen(_ current: Recording.Motion) {
        if current.accelerometer {
            manager.accelerometerUpdateInterval = 1.0 / 50
            manager.startAccelerometerUpdates(to: .main) { [weak self] data, error in
                guard let self, motion === current else { return }
                guard error == nil, let data,
                      current.add("accelerometer", seconds: data.timestamp, data.acceleration.x,
                                  data.acceleration.y, data.acceleration.z) else {
                    failMotion("Unusable accelerometer data. Please repeat the step.")
                    return
                }
            }
        }
        if current.gyroscope {
            manager.gyroUpdateInterval = 1.0 / 50
            manager.startGyroUpdates(to: .main) { [weak self] data, error in
                guard let self, motion === current else { return }
                guard error == nil, let data,
                      current.add("gyroscope", seconds: data.timestamp, data.rotationRate.x,
                                  data.rotationRate.y, data.rotationRate.z) else {
                    failMotion("Unusable gyroscope data. Please repeat the step.")
                    return
                }
            }
        }
    }

    /// Leaves the step out. An automatic run still saves, so the card shows it as not tested.
    private func failMotion(_ message: String) {
        stopMotion(message)
        if automatic { save(after: message + "\n") }
    }

    private func stopMotion(_ message: String) {
        timer?.cancel()
        timer = nil
        motion = nil
        manager.stopAccelerometerUpdates()
        manager.stopGyroUpdates()
        buttons.forEach { $0.isEnabled = true }
        show(message)
    }

    /// An automatic run never does every step, so it has nothing to remind anyone of.
    private func stillToDo() -> String {
        guard !automatic, let missing = recording?.missing(), !missing.isEmpty else { return "" }
        return "\nStill to do: \(missing)."
    }

    private func save(after message: String = "") {
        guard let recording else { return }
        let name = automatic ? "auto.jsonl" : "recording.jsonl"
        do {
            try recording.write(to: URL.documentsDirectory.appendingPathComponent(name))
            let missing = stillToDo()
            show(message + "Saved \(name) in Documents."
                + (missing.isEmpty ? "" : missing + " Then save again."))
            automatic = false  // Whatever is done next is done by hand.
        } catch {
            show(message + "Could not save the recording. Please try again.")
        }
    }

    private func recordFacts(_ recording: Recording, _ screen: UIScreen) {
        let bounds = screen.nativeBounds
        let width = Int(bounds.width), height = Int(bounds.height)
        var sensors: [String] = []
        if manager.isAccelerometerAvailable { sensors.append("accelerometer") }
        if CMAltimeter.isRelativeAltitudeAvailable() { sensors.append("barometer") }
        if manager.isMagnetometerAvailable { sensors.append("compass") }
        if manager.isGyroAvailable { sensors.append("gyroscope") }
        if CMPedometer.isStepCountingAvailable() { sensors.append("step counter") }
        #if arch(arm64)
        let processor = "arm64"
        #else
        let processor = "x86_64"
        #endif
        recording.facts = [
            ("os_version", UIDevice.current.systemVersion),
            ("processor", processor),
            ("screen_pixels", "\(min(width, height)) x \(max(width, height))"),
            ("screen_density", String(format: "%gx", Double(screen.scale))),
            ("sensors", sensors.isEmpty ? "none" : sensors.joined(separator: ", ")),
        ]
        recording.checkFiles(in: .cachesDirectory)
        recording.facts.append(("sqlite_version", String(cString: sqlite3_libversion())))
        recording.facts.append(("database_round_trip", checkDatabase()))
    }
}

private func isHex(_ text: String, length: Int) -> Bool {
    text.utf8.count == length && text.allSatisfy { $0.isASCII && $0.isHexDigit }
}

private func identifyDevice() -> (source: String, model: String)? {
    let env = ProcessInfo.processInfo.environment
    #if targetEnvironment(simulator)
    return ("simulator", env["SIMULATOR_MODEL_IDENTIFIER"] ?? "unknown")
    #else
    if env.keys.contains(where: { $0.hasPrefix("SIMULATOR_") }) {
        return ("simulator", env["SIMULATOR_MODEL_IDENTIFIER"] ?? "unknown")
    }
    var buffer = [UInt8](repeating: 0, count: 128)
    var size = buffer.count
    guard sysctlbyname("hw.machine", &buffer, &size, nil, 0) == 0 else { return nil }
    let model = String(decoding: buffer.prefix { $0 != 0 }, as: UTF8.self)
    guard model.hasPrefix("iPhone") || model.hasPrefix("iPad") else { return nil }
    return ("phone", model)
    #endif
}

private func checkDatabase() -> String {
    let url = URL.cachesDirectory.appendingPathComponent(UUID().uuidString + ".db")
    defer { try? FileManager.default.removeItem(at: url) }
    var db: OpaquePointer?
    do {
        defer { sqlite3_close(db) }
        guard sqlite3_open(url.path, &db) == SQLITE_OK,
              sqlite3_exec(db, "create table notes (body text not null); insert into notes values ('Simbox é 你好')",
                           nil, nil, nil) == SQLITE_OK else { return "failed: write" }
    }
    defer { sqlite3_close(db) }
    guard sqlite3_open_v2(url.path, &db, SQLITE_OPEN_READONLY, nil) == SQLITE_OK else {
        return "failed: reopen"
    }
    var statement: OpaquePointer?
    defer { sqlite3_finalize(statement) }
    guard sqlite3_prepare_v2(db, "select body from notes", -1, &statement, nil) == SQLITE_OK,
          sqlite3_step(statement) == SQLITE_ROW, let text = sqlite3_column_text(statement, 0)
    else { return "failed: read" }
    return String(cString: text) == "Simbox é 你好" ? "ok" : "failed: different contents"
}
