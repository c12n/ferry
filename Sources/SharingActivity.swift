import ActivityKit
import Foundation
import WidgetKit

/// Keeps the Live Activity and the widget's snapshot in step with the model. Called on the
/// traffic sampler's cadence (every second on screen, slower in the background) and keeps
/// its own throttles, since ActivityKit updates are budgeted by iOS: the widget snapshot is
/// rewritten only when what it shows changes, and a Live Activity update is sent at most
/// every 30 seconds unless the sharing state or the device count changed, which goes at
/// once. Compiled into the app only.
@MainActor
final class SharingActivity {
    private var activity: Activity<TetherActivityAttributes>?
    /// The state the widget snapshot shows.
    private var shown: TetherActivityAttributes.ContentState?
    /// The waiting count the snapshot shows, tracked apart from `shown`: the Live
    /// Activity's state has no waiting count, and a change in it alone still has to
    /// reach the widget.
    private var shownWaiting: Int?
    /// Orphans from an earlier run are reconciled on the first update, once.
    private var reconciled = false
    private var lastActivityPush = Date.distantPast
    private let activityPushInterval: TimeInterval = 30

    /// Called with the model's current state. Starts the Live Activity when sharing starts
    /// and ends it when sharing stops.
    func update(sharing: Bool, connectedDevices: Int, downSpeed: Double, upSpeed: Double,
                usageToday: UInt64, waitingCount: Int = 0, now: Date = Date()) {
        let state = TetherActivityAttributes.ContentState(
            isSharing: sharing, connectedDevices: connectedDevices,
            downSpeed: downSpeed, upSpeed: upSpeed, usageToday: usageToday)
        reconcileOrphans(sharing: sharing)
        let changed = state != shown || waitingCount != shownWaiting
        // The snapshot is also the control's heartbeat: it is rewritten at least every
        // 10 seconds while the app runs, so a fresh one means the app is alive now.
        let heartbeatDue = lastSnapshotWrite.map { now.timeIntervalSince($0) >= 10 } ?? true
        if changed || heartbeatDue {
            let sharingChanged = shown?.isSharing != state.isSharing
            shown = state
            shownWaiting = waitingCount
            lastSnapshotWrite = now
            WidgetSnapshotStore.save(WidgetSnapshot(
                isSharing: state.isSharing, connectedDevices: state.connectedDevices,
                downSpeed: state.downSpeed, upSpeed: state.upSpeed,
                usageToday: state.usageToday, updatedAt: now,
                heartbeatAt: now, waitingCount: waitingCount))
            WidgetCenter.shared.reloadAllTimelines()
            // The control reads the snapshot only when iOS asks it to: a sharing
            // change reloads it, or it keeps showing the old state.
            if sharingChanged { reloadControls() }
        }
        updateActivity(state: state, now: now)
    }

    /// Ends the Live Activity with the session summary as its final state, left on
    /// the Lock Screen (and in the watch's Smart Stack) for 15 minutes: how the
    /// session went is worth a glance after it ends, not a permanent fixture.
    func endWithSummary(_ summary: String, state finalState: TetherActivityAttributes.ContentState, now: Date = Date()) {
        var final = finalState
        final.summary = summary
        shown = final
        shownWaiting = 0
        lastSnapshotWrite = now
        WidgetSnapshotStore.save(WidgetSnapshot(
            isSharing: false, connectedDevices: 0, downSpeed: 0, upSpeed: 0,
            usageToday: final.usageToday, updatedAt: now, heartbeatAt: now, waitingCount: 0))
        WidgetCenter.shared.reloadAllTimelines()
        reloadControls()
        guard let ending = activity else { return }
        activity = nil
        lastPushedState = nil
        let content = ActivityContent(state: final, staleDate: nil)
        Task { await ending.end(content, dismissalPolicy: .after(now.addingTimeInterval(15 * 60))) }
    }

    private var lastSnapshotWrite: Date?

    private func reloadControls() {
        if #available(iOS 18.0, *) {
            ControlCenter.shared.reloadAllControls()
        }
    }

    /// A Live Activity from an earlier run (the app was killed while sharing) is
    /// adopted when sharing goes on, and ended when it doesn't, so it never sits
    /// frozen beside a new one saying Ferry is sharing.
    private func reconcileOrphans(sharing: Bool) {
        guard !reconciled else { return }
        reconciled = true
        let existing = Activity<TetherActivityAttributes>.activities
        guard activity == nil, !existing.isEmpty else { return }
        if sharing, let first = existing.first {
            activity = first
            lastPushedState = first.content.state
            for extra in existing.dropFirst() {
                Task { await extra.end(nil, dismissalPolicy: .immediate) }
            }
        } else {
            for orphan in existing {
                Task { await orphan.end(nil, dismissalPolicy: .immediate) }
            }
        }
    }

    private func updateActivity(state: TetherActivityAttributes.ContentState, now: Date) {
        guard ActivityAuthorizationInfo().areActivitiesEnabled else { return }
        if state.isSharing {
            // A stale date past the update throttle and the background cadence: if
            // the app dies, iOS marks the activity stale instead of leaving a
            // frozen speed claiming to be live.
            let content = ActivityContent(state: state, staleDate: now.addingTimeInterval(90))
            if let activity {
                // Compared with what was last pushed, not what the snapshot shows: a
                // speed that fell to zero inside the throttle is pushed once the
                // throttle passes, even when nothing changed since.
                guard state != lastPushedState else { return }
                let material = lastPushedState.map {
                    $0.isSharing != state.isSharing || $0.connectedDevices != state.connectedDevices
                } ?? true
                guard material || now.timeIntervalSince(lastActivityPush) >= activityPushInterval else { return }
                lastActivityPush = now
                lastPushedState = state
                Task { await activity.update(content) }
            } else {
                do {
                    activity = try Activity.request(attributes: TetherActivityAttributes(),
                                                    content: content, pushType: nil)
                    lastActivityPush = now
                    lastPushedState = state
                } catch {
                    // Live Activities off for Ferry, or the system's limit reached: the
                    // widget still works, and the next sample tries again only if the
                    // activity is still missing — request failures are cheap to retry
                    // here because `activity` stays nil and state keeps changing hands.
                    activity = nil
                }
            }
        } else if let ending = activity {
            activity = nil
            lastPushedState = nil
            let content = ActivityContent(state: state, staleDate: nil)
            Task { await ending.end(content, dismissalPolicy: .immediate) }
        }
    }

    private var lastPushedState: TetherActivityAttributes.ContentState?
}
