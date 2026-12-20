import SwiftUI
import UIKit

/// The first launch's screen: what Local Network access is for, before iOS asks for it. Continue
/// makes iOS ask, see `LocalNetworkIntro`.
struct LocalNetworkIntroView: View {
    @ObservedObject var model: Model

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text("Ferry needs Local Network")
                    .font(.largeTitle.bold())
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityAddTraits(.isHeader)
                    .accessibilityIdentifier("intro.title")
                Text("Your devices connect to Ferry over the hotspot.")
                    .font(.title3)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("intro.why")
                Text("iOS may ask if Ferry can find and connect to devices on your local network. Tap Allow. Without it, no device can connect.")
                    .font(.body)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("intro.ask")
            }
            .padding(.horizontal, 24)
            .padding(.top, 48)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        // The button stays in reach at every text size, the text scrolls under it.
        .safeAreaInset(edge: .bottom) {
            Button { model.finishLocalNetworkIntro() } label: {
                Text("Continue").frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .padding(.horizontal, 24)
            .padding(.vertical, 8)
            .background(Color(.systemBackground))
            .accessibilityIdentifier("intro.continue")
        }
        .interactiveDismissDisabled()
    }
}

/// Why no device can connect while Local Network is off for Ferry, and the way to Settings.
struct LocalNetworkWarning: View {
    /// The start of its accessibility identifiers, so two of these can be in the tree at once.
    let id: String

    /// The text and the button, darker than the system orange so they pass the contrast audit.
    static let text = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 1.0, green: 0.72, blue: 0.40, alpha: 1)
            : UIColor(red: 0.60, green: 0.29, blue: 0.0, alpha: 1)
    })
    static let fill = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 1.0, green: 0.58, blue: 0.0, alpha: 0.22)
            : UIColor(red: 1.0, green: 0.94, blue: 0.85, alpha: 1)
    })

    var body: some View {
        Text("iOS blocks Ferry's answers to your devices until it's on.")
            .font(.subheadline)
            .accessibilityIdentifier("\(id).problem")
        Button {
            UIApplication.shared.open(URL(string: UIApplication.openSettingsURLString)!)
        } label: {
            // iOS Settings, where Local Network lives, not Ferry's own settings.
            Text("Turn on in iOS Settings")
                .font(.headline)
                .frame(maxWidth: .infinity, minHeight: 44)
                .foregroundStyle(Self.text)
                .background(Self.fill, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("\(id).open")
    }
}
