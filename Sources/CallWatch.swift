import CallKit
import CoreTelephony
import Foundation

/// Whether a phone call is on, asked of CallKit. Model keeps the keep-alive sound (and with it
/// sharing) going through a call: iOS suspends Ferry while a call holds the audio, and the
/// hotspot goes with it, so the wait for the hotspot starts again when the call ends instead of
/// running out during it. Nothing about the call itself is read or logged.
@MainActor
final class SystemCalls: NSObject, CXCallObserverDelegate {
    private let observer = CXCallObserver()
    /// A call is on, ringing or connected, that hasn't ended.
    private(set) var callOn = false

    override init() {
        super.init()
        observer.setDelegate(self, queue: .main)
        callOn = observer.calls.contains { !$0.hasEnded }
    }

    nonisolated func callObserver(_ callObserver: CXCallObserver, callChanged call: CXCall) {
        let on = callObserver.calls.contains { !$0.hasEnded }
        MainActor.assumeIsolated { callOn = on }
    }
}

/// The cellular radio the data line uses, for the carrier link card (see CarrierQuality).
/// Only the radio technology's name is read, never the carrier or the SIM.
enum SystemRadio {
    @MainActor static func current() -> String? {
        let info = CTTelephonyNetworkInfo()
        // The data line's radio where iOS names it, else any line's: the card says which
        // network the pings went over, and a second line's radio would name the wrong one.
        if let data = info.dataServiceIdentifier, let radio = info.serviceCurrentRadioAccessTechnology?[data] {
            return radio
        }
        return info.serviceCurrentRadioAccessTechnology?.values.first
    }
}
