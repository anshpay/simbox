import SwiftUI

@main
struct Demo: App {
    var body: some Scene {
        WindowGroup {
            ZStack {
                Color(red: 0.06, green: 0.10, blue: 0.17).ignoresSafeArea()
                VStack(spacing: 20) {
                    RoundedRectangle(cornerRadius: 16)
                        .fill(Color(red: 0.26, green: 0.88, blue: 0.73))
                        .frame(width: 72, height: 72)
                    Text(verbatim: "Simbox Demo")
                        .font(.system(size: 28, weight: .bold, design: .monospaced))
                        .foregroundStyle(.white)
                }
            }
            .statusBarHidden()
            .persistentSystemOverlays(.hidden)
        }
    }
}
