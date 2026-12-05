import Foundation

// What the Settings screen says about the status light. It lives here, away
// from the views, so tests can hold it to two rules: each choice is described
// in one plain line, and the limits are stated where the person meets them
// (turning the light off completely, and the light in update mode, which
// these settings do not reach).

public extension StatusLightMode {
    var title: String {
        switch self {
        case .normal: return "Normal"
        case .dim: return "Dim"
        case .quiet: return "Quiet"
        case .dark: return "Dark"
        }
    }

    /// One line on what the dongle shows in this mode.
    var summary: String {
        switch self {
        case .normal: return "A steady, low light. It moves only when it needs you."
        case .dim: return "The same lights, much fainter."
        case .quiet: return "No light in normal use. Lights only for pairing, a button press, or a problem."
        case .dark: return "No light at all, even when the dongle is waiting for you."
        }
    }
}

public enum StatusLightWording {
    public static let sectionTitle = "Status light"
    public static let modeLabel = "Light"
    public static let reduceMotionLabel = "Reduce motion"

    public static let reduceMotionNote =
        "With Reduce motion on, the light never blinks or fades. Each state is a steady light instead."

    /// Shown under the controls at all times.
    public static let updateModeNote =
        "In update mode the dongle's white light stays fully on whatever is chosen here. "
        + "That light comes from the updater, which these settings do not reach."

    public static let darkConfirmTitle = "Turn the light off completely?"

    /// Shown at the moment Dark is chosen, before anything is sent.
    public static let darkConfirmMessage =
        "The dongle will show no light when it is waiting for you to press its button, "
        + "and none while it is ready to pair. Both still work; you just won't see them. "
        + "The white light in update mode stays."

    public static let darkConfirmButton = "Turn Light Off"

    /// One line for a change the dongle did not make; nil when it was made.
    public static func problem(_ outcome: StatusLightChangeOutcome) -> String? {
        switch outcome {
        case .applied: return nil
        case .notApplied(.notSaved): return "The dongle could not save the change. Nothing was changed."
        case .notApplied: return "The dongle did not accept the change. Nothing was changed."
        }
    }

    public static let noAnswer = "The dongle did not answer. Showing its last reported setting."
}
