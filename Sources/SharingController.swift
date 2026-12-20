import Foundation

/// The one writer of sharing state. Everything that starts or stops sharing from
/// outside the main screen (the Control Center control, the widget's buttons, the
/// watch, Shortcuts) goes through here, so the start and stop paths can't drift
/// apart, and a request made while the app was suspended is applied once, in order.
/// The actor only sequences; the work itself is Model's, on the main actor.
///
/// Starts and stops carry a generation: the actor is re-entrant across the start
/// poll's sleeps, so a Stop (or a newer Start) during a pending start bumps the
/// generation and the older attempt gives up instead of finishing after it and
/// undoing it, or cleaning up after a run it no longer owns.
actor SharingController {
    private let model: Model
    private var generation = 0

    init(model: Model) {
        self.model = model
    }

    /// Wakes Ferry (the same as opening it) and waits until the server has had its
    /// chance to bind, looking at the hotspot again on each round: in the
    /// background the watcher only looks every 15 seconds, and a hotspot that
    /// finishes coming up a second after the wake shouldn't wait for it. True
    /// when Ferry is sharing afterwards. With `waitingCounts` (the Shortcuts
    /// flow: Set Personal Hotspot, then Start Ferry, and a device joins after)
    /// ready and waiting with the keep-alive sounding counts too.
    func requestStart(waitingCounts: Bool = false) async -> Bool {
        generation += 1
        let mine = generation
        await model.wake()
        for _ in 0..<10 {
            if await model.sharing { return true }
            try? await Task.sleep(for: .milliseconds(500))
            guard mine == generation else { return await model.sharing }
            await model.syncWithHotspot()
        }
        if await model.sharing { return true }
        // Ready and waiting counts only while this attempt is still the current
        // one: a Stop since means the wait was cancelled.
        let sounding = await model.keepAliveSounding
        return waitingCounts && mine == generation && sounding
    }

    /// Stops sharing now, with the full end-of-session sequence (see Model).
    /// With nothing running it still records the stop, so a pending start's
    /// wait ends and a hotspot appearing later doesn't start sharing after an
    /// acknowledged stop.
    func requestStop() async {
        generation += 1
        await model.stopRequested()
    }

    func isSharing() async -> Bool {
        await model.sharing
    }
}
