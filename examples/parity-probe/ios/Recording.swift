import Foundation

final class Recording {
    final class Motion {
        let step: String
        let accelerometer: Bool
        let gyroscope: Bool
        private(set) var samples: [(sensor: String, time: Int64, x: Double, y: Double, z: Double)] = []
        private(set) var earliest = Int64.max

        init(_ step: String, accelerometer: Bool, gyroscope: Bool) {
            self.step = step
            self.accelerometer = accelerometer
            self.gyroscope = gyroscope
        }

        func add(_ sensor: String, seconds: Double, _ x: Double, _ y: Double, _ z: Double) -> Bool {
            guard samples.count < 50_000, x.isFinite, y.isFinite, z.isFinite, seconds >= 0,
                  let time = Int64(exactly: (seconds * 1_000_000_000).rounded()) else { return false }
            samples.append((sensor, time, x, y, z))
            earliest = min(earliest, time)
            return true
        }

        /// The sensor that the device has but that sent nothing.
        var silentSensor: String? {
            [("accelerometer", accelerometer), ("gyroscope", gyroscope)]
                .first { name, present in present && !samples.contains { $0.sensor == name } }?.0
        }
    }

    private let start: String
    var facts: [(String, String)] = []
    private(set) var lifecycle: [String] = []
    var motions: [Motion] = []

    init(source: String, build: String, id: String, model: String) {
        start = #"{"type":"start","format":1,"platform":"ios","source":\#(quote(source)),"build":\#(quote(build)),"recording":\#(quote(id)),"model":\#(quote(model))}"#
    }

    func resetLifecycle() {
        lifecycle.removeAll()
    }

    func note(_ event: String) {
        if lifecycle.count < 50 { lifecycle.append(event) }
    }

    /// The steps still to do, as named on the buttons, or "" if none.
    func missing() -> String {
        let steps = [("still", "2. Hold still"), ("tilt", "3. Tilt"), ("walk", "4. Walk")]
            .filter { step, _ in !motions.contains { $0.step == step && $0.silentSensor == nil } }
            .map(\.1)
        return ((lifecycle.isEmpty ? ["1. Leave and come back"] : []) + steps).joined(separator: ", ")
    }

    /// What to show before a motion step. Starting one gives up on an unfinished step 1.
    static func getReady(_ step: String, leaving: Bool) -> String {
        (leaving ? "Step 1 is not finished. Do it again later.\n" : "")
            + (step == "still" ? "Put the device flat on a table and let go." : "Get ready to \(step).")
            + " Starting in 3 seconds."
    }

    func write(to destination: URL) throws {
        var data = Data()
        var count = 0
        func line(_ text: String) {
            data.append(contentsOf: text.utf8)
            data.append(10)
            count += 1
        }
        line(start)
        for (name, value) in facts {
            line(#"{"type":"fact","name":\#(quote(name)),"value":\#(quote(value))}"#)
        }
        for event in lifecycle {
            line(#"{"type":"lifecycle","event":\#(quote(event))}"#)
        }
        for motion in motions {
            let acceleration = motion.accelerometer ? #""g""# : "null"
            let rotation = motion.gyroscope ? #""rad/s""# : "null"
            line(#"{"type":"motion","step":\#(quote(motion.step)),"accelerometer":\#(acceleration),"gyroscope":\#(rotation)}"#)
            for sample in motion.samples {
                let t = sample.time - motion.earliest
                line(#"{"type":"sample","sensor":\#(quote(sample.sensor)),"t":\#(t),"v":[\#(sample.x),\#(sample.y),\#(sample.z)]}"#)
            }
            line(#"{"type":"motion_end","samples":\#(motion.samples.count)}"#)
        }
        line(#"{"type":"end","records":\#(count + 1)}"#)

        let partial = destination.deletingLastPathComponent().appendingPathComponent(UUID().uuidString)
        let fd = open(partial.path, O_CREAT | O_EXCL | O_WRONLY, 0o600)
        guard fd >= 0 else { throw CocoaError(.fileWriteUnknown) }
        defer { try? FileManager.default.removeItem(at: partial) }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        try file.write(contentsOf: data)
        try file.synchronize()
        try file.close()
        guard rename(partial.path, destination.path) == 0 else { throw CocoaError(.fileWriteUnknown) }
    }

    func checkFiles(in directory: URL) {
        let prefix = directory.appendingPathComponent(UUID().uuidString)
        facts.append(("file_round_trip", check {
            let first = prefix.appendingPathExtension("tmp")
            let second = prefix.appendingPathExtension("txt")
            defer {
                try? FileManager.default.removeItem(at: first)
                try? FileManager.default.removeItem(at: second)
            }
            let expected = Data("Simbox é 你好\n".utf8)
            try expected.write(to: first)
            guard rename(first.path, second.path) == 0 else { return "failed: rename" }
            let actual = try Data(contentsOf: second)
            return actual == expected && !FileManager.default.fileExists(atPath: first.path)
                ? "ok" : "failed: different contents"
        }))
        facts.append(("case_names", names(prefix.path, "Case.txt", "case.txt")))
        facts.append(("accent_names", names(prefix.path, "é.txt", "e\u{301}.txt")))
    }
}

private func names(_ prefix: String, _ one: String, _ two: String) -> String {
    // Pass the original UTF-8 spellings to the filesystem, without Foundation normalizing them.
    let first = prefix + one
    let second = prefix + two
    let fd = open(first, O_CREAT | O_EXCL | O_WRONLY, 0o600)
    guard fd >= 0 else { return "failed: create first file" }
    defer {
        close(fd)
        unlink(first)
    }
    let other = open(second, O_CREAT | O_EXCL | O_WRONLY, 0o600)
    guard other >= 0 else {
        return errno == EEXIST ? "same file" : "failed: create second file"
    }
    close(other)
    unlink(second)
    return "separate files"
}

private func check(_ run: () throws -> String) -> String {
    do { return try run() } catch { return "failed: \(type(of: error))" }
}

private func quote(_ text: String) -> String {
    var result = "\""
    for unit in text.utf16 {
        switch unit {
        case 34, 92: result += "\\" + String(UnicodeScalar(UInt8(unit)))
        case 32...126: result.unicodeScalars.append(UnicodeScalar(UInt8(unit)))
        default: result += String(format: "\\u%04x", unit)
        }
    }
    return result + "\""
}
