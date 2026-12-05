import Foundation

public enum FillField: String, Codable, Hashable, Sendable, CaseIterable {
    case username, password, otp
}

/// A browser message after the phone has checked it and looked up its site.
public struct ResolvedContext: Equatable, Sendable {
    public var pairingID: UUID
    public var kind: BrowserFieldKind
    public var flags: ContextFlags
    public var state: ContextState
    public var element: UInt16
    public var tab: UInt16
    public var matches: [ContextMatch]
    public var receivedAt: Date

    public init(pairingID: UUID, kind: BrowserFieldKind, flags: ContextFlags = [], state: ContextState = [],
                element: UInt16, tab: UInt16 = 0, matches: [ContextMatch], receivedAt: Date) {
        self.pairingID = pairingID; self.kind = kind; self.flags = flags; self.state = state; self.element = element
        self.tab = tab; self.matches = matches; self.receivedAt = receivedAt
    }

    /// The vault field the focused browser field takes, if it is a login field.
    public var field: FillField? {
        switch kind {
        case .username: return .username
        case .password: return .password
        case .oneTimeCode: return .otp
        case .newPassword, .none, .hello: return nil
        }
    }
}

public struct FillPolicy: Equatable, Sendable {
    /// Start a sign-in without a tap, for logins that allow it. Off unless
    /// the user turns it on: a browser message is evidence of where focus
    /// is, not permission to type.
    public var automatic = false
    /// Press Tab after the username when the form shows a password field.
    public var tabToPassword = true
    /// How long one approval lasts. It is not extended by typing.
    public var approvalWindow: TimeInterval = 30
    /// Sign-ins that may start without a tap between two unlocks.
    public var automaticPerUnlock = 3
    /// Least time between two tap-free sign-ins with the same login.
    public var automaticPerItem: TimeInterval = 300

    public init() {}
}

public enum FillDecision: Equatable, Sendable {
    public enum Reason: Equatable, Sendable {
        case notALoginField, newPasswordField, hiddenField, noMatch, noValue, alreadyTyped
    }

    /// Nothing to type.
    case nothing(Reason)
    /// Show these logins; typing needs a tap.
    case offer(items: [UUID], field: FillField)
    /// Type now, under the approval in force.
    case type(item: UUID, field: FillField, thenTab: Bool)
}

/// Decides what the phone does when the browser reports a focused field.
///
/// A message from the browser says where focus is. It never, by itself,
/// makes the phone type a password or a code: the key that authenticates the
/// message lives in the browser's profile on the computer, where other
/// software can read it. Typing a secret starts with a person: a tap on the
/// login in the app, or on the notification.
///
/// One approval then covers one sign-in and no more:
/// - one username, one password and one code, each once and in that order:
///   typing the password retires the username, and typing the code ends it,
///   so a page reached after signing in cannot collect what was left over;
/// - for the login that was approved, from the same browser and the same tab.
///   The browser's tab token changes with the origin, so an approval does not
///   follow the tab to another host, even one of the same site. On a host
///   that is not the saved one, fields follow only for a login saved for the
///   site as a whole (its own name or `www.`), not for one named host;
/// - for 30 seconds from the tap, and typing does not extend it;
/// - each element is typed into once, whatever it later claims to be.
///
/// Even under an approval nothing is typed, only offered, when:
/// - the app is not in front or the vault is locked;
/// - the field is in a frame from another origin;
/// - the field already has content (a page redrawing its form must not get
///   the secret twice);
/// - a "password" field is not a real password input, so it would show what
///   is typed.
/// A hidden field and a new-password field are never typed into at all.
///
/// A sign-in may start without a tap only when the user turned that on, the
/// login allows it, and the evidence is at its strongest: the exact saved
/// host over https, a field the user clicked or tabbed into and the browser
/// confirms is in view, a single matching login, and no more than a few
/// times per unlock.
public struct FillPlanner: Equatable, Sendable {
    public struct Approval: Equatable, Sendable {
        public var itemID: UUID
        public var pairingID: UUID
        public var tab: UInt16
        public var until: Date
        public var remaining: Set<FillField>
        public var typed: Set<UInt16>
        /// What this approval has typed so far.
        public var typedFields: Set<FillField> = []
        /// A person started it. One the phone started by itself never presses Enter.
        public var tapped = true
        public var enters = 0
    }

    /// Why a field that matches is being offered and not typed.
    public enum Hold: Equatable, Sendable {
        /// Nobody has approved a sign-in here yet.
        case needsTap
        /// The app is not in front, or the vault is locked.
        case notInFront
        case framedByAnotherOrigin
        case fieldHasContent
        /// It would show what is typed.
        case notARealPasswordField
        /// This approval has already typed that kind of field once.
        case alreadyUsed
        /// The login is saved for one named host and this is another.
        case otherAddress
    }

    public var policy: FillPolicy
    public private(set) var approval: Approval?
    /// Set whenever `decide` returns an offer.
    public private(set) var lastHold: Hold?
    private var automaticStarts = 0
    private var automaticLast: [UUID: Date] = [:]

    public init(policy: FillPolicy = FillPolicy()) { self.policy = policy }

    /// - Parameters:
    ///   - ready: the app is in front and the vault is unlocked.
    ///   - hasValue: whether a login has something to type for a field.
    ///   - allowsAutomatic: whether a login is marked to fill without a tap.
    public mutating func decide(_ context: ResolvedContext, ready: Bool, now: Date = Date(),
                                hasValue: (UUID, FillField) -> Bool,
                                allowsAutomatic: (UUID) -> Bool = { _ in false }) -> FillDecision {
        if let a = approval, now >= a.until { approval = nil }
        lastHold = nil
        guard let field = context.field else {
            return .nothing(context.kind == .newPassword ? .newPasswordField : .notALoginField)
        }
        if context.flags.contains(.hidden) { return .nothing(.hiddenField) }
        guard !context.matches.isEmpty else { return .nothing(.noMatch) }
        let candidates = context.matches.filter { hasValue($0.itemID, field) }
        guard !candidates.isEmpty else { return .nothing(.noValue) }

        // What must hold for anything to be typed without a fresh tap.
        let clean = ready && !context.flags.contains(.crossSiteFrame) && !context.flags.contains(.focusedFieldFilled)
            && (field != .password || context.state.contains(.nativePassword))

        if approval == nil, policy.automatic, clean, candidates.count == 1, let match = candidates.first,
           match.exactHost, match.secure, context.state.isSuperset(of: [.userDirected, .seenVisible]),
           allowsAutomatic(match.itemID),
           automaticStarts < policy.automaticPerUnlock,
           automaticLast[match.itemID].map({ now.timeIntervalSince($0) >= policy.automaticPerItem }) ?? true {
            automaticStarts += 1
            automaticLast[match.itemID] = now
            approve(item: match.itemID, context: context, now: now, tapped: false)
        }

        if let a = approval, a.pairingID == context.pairingID, a.tab == context.tab,
           let match = candidates.first(where: { $0.itemID == a.itemID }) {
            if a.typed.contains(context.element) { return .nothing(.alreadyTyped) }
            let sameAddress = match.exactHost || match.siteWide
            if a.remaining.contains(field), clean, sameAddress {
                let tab = field == .username && policy.tabToPassword && context.flags.contains(.hasPasswordField)
                    && a.remaining.contains(.password) && hasValue(a.itemID, .password)
                return .type(item: a.itemID, field: field, thenTab: tab)
            }
            lastHold = !a.remaining.contains(field) ? .alreadyUsed
                : !ready ? .notInFront
                : context.flags.contains(.crossSiteFrame) ? .framedByAnotherOrigin
                : context.flags.contains(.focusedFieldFilled) ? .fieldHasContent
                : field == .password && !context.state.contains(.nativePassword) ? .notARealPasswordField : .otherAddress
            return .offer(items: [a.itemID], field: field)
        }
        lastHold = ready ? .needsTap : .notInFront
        return .offer(items: candidates.map(\.itemID), field: field)
    }

    /// A person approved signing in with `item` on the page in `context`.
    public mutating func approve(item: UUID, context: ResolvedContext, now: Date = Date(), tapped: Bool = true) {
        approval = Approval(itemID: item, pairingID: context.pairingID, tab: context.tab,
                            until: now.addingTimeInterval(policy.approvalWindow), remaining: Set(FillField.allCases), typed: [],
                            tapped: tapped)
    }

    /// `field` of `item` was typed into the element of `context`. Uses up
    /// that field of the approval; it does not lengthen it.
    public mutating func didType(item: UUID, field: FillField, context: ResolvedContext) {
        guard approval?.itemID == item, approval?.pairingID == context.pairingID else { return }
        approval?.typed.insert(context.element)
        approval?.typedFields.insert(field)
        // Sign-in order: once the password has gone in there is no more use
        // for the username, and the code is the last step.
        switch field {
        case .username: approval?.remaining.remove(.username)
        case .password: approval?.remaining.subtract([.username, .password])
        case .otp: approval?.remaining = []
        }
    }

    /// Enter was sent for this approval.
    public mutating func didPressEnter() { approval?.enters += 1 }

    /// End the approval early: something happened that it should not survive.
    public mutating func endApproval() { approval = nil }

    /// Forget any approval: the vault locked, or the user cancelled.
    public mutating func reset() {
        approval = nil
        automaticStarts = 0
    }
}

/// Decides when Enter may follow a field the phone has just typed.
///
/// Enter in the wrong place publishes whatever was typed, or confirms
/// something nobody meant to confirm. So it is never sent on the strength of
/// the phone's own belief about where the text went.
///
/// The gate is armed when a field has been typed to the end under an approval
/// a person started. It opens once, on a browser report that arrives after
/// that, and only if the report is for the same element in the same tab,
/// which holds content, in a form whose own button would be pressed and that
/// looks like a sign-in (flag 8), and the browser has reported that field's
/// content changing since the typing began. Any other report (focus moved,
/// another tab, a hidden or framed field) closes it unused, and so does time.
///
/// What Enter may follow also depends on the sign-in so far, so that a lone
/// "confirm your password" form is typed into but never confirmed:
/// - after a username, only when the form shows no password field;
/// - after a password, only when this approval typed the username or the
///   form shows one;
/// - after a code, only when this approval typed the password.
public struct SubmitGate: Equatable, Sendable {
    private struct Armed: Equatable, Sendable {
        var pairingID: UUID
        var tab: UInt16
        var element: UInt16
        var kind: BrowserFieldKind
        var armedAt: Date
        var sawChange: Bool
        var needsUsernameField: Bool
        var needsNoPasswordField: Bool
    }

    private var armed: Armed?
    /// How long after typing the browser's confirmation may take.
    public static let window: TimeInterval = 2
    /// Enter keystrokes one approval may cause.
    public static let limitPerApproval = 3

    public init() {}

    public var isArmed: Bool { armed != nil }

    /// Arms the gate if Enter may follow `field` at all.
    /// - Parameters:
    ///   - context: the report the typing was started on.
    ///   - approval: the approval it was typed under, after the field was recorded.
    ///   - tabbed: Tab was sent after the field.
    ///   - changed: the browser has reported that element's content changing since typing began.
    public mutating func arm(after context: ResolvedContext, field: FillField, approval: FillPlanner.Approval?, tabbed: Bool,
                             changed: Bool, now: Date = Date()) {
        armed = nil
        guard let approval, approval.tapped, approval.pairingID == context.pairingID, approval.tab == context.tab,
              approval.enters < Self.limitPerApproval, !tabbed,
              // A field that held something before the phone typed is not one to submit.
              !context.flags.contains(.focusedFieldFilled) else { return }
        if field == .otp, !approval.typedFields.contains(.password) { return }
        armed = Armed(pairingID: context.pairingID, tab: context.tab, element: context.element, kind: context.kind,
                      armedAt: now, sawChange: changed,
                      needsUsernameField: field == .password && !approval.typedFields.contains(.username),
                      needsNoPasswordField: field == .username)
    }

    public mutating func disarm() { armed = nil }

    /// Give every report to the gate. True once, for the report that confirms
    /// the typed text is sitting in the field of a form that can be submitted.
    public mutating func shouldSubmit(_ context: ResolvedContext, now: Date = Date()) -> Bool {
        guard var a = armed else { return false }
        guard now.timeIntervalSince(a.armedAt) < Self.window, context.pairingID == a.pairingID, context.tab == a.tab,
              context.element == a.element, context.kind == a.kind,
              !context.flags.contains(.crossSiteFrame), !context.flags.contains(.hidden) else {
            armed = nil
            return false
        }
        if context.state.contains(.contentChanged) { a.sawChange = true }
        armed = a
        // Only a report from after the last keys were acknowledged counts: one
        // from before may describe a page that has since gone.
        guard context.receivedAt > a.armedAt, a.sawChange,
              context.flags.contains(.focusedFieldFilled), context.flags.contains(.canSubmit),
              !a.needsUsernameField || context.flags.contains(.hasUsernameField),
              !a.needsNoPasswordField || !context.flags.contains(.hasPasswordField) else { return false }
        armed = nil
        return true
    }
}
