import XCTest
@testable import HIDHopVault

final class FillPlannerTests: XCTestCase {
    let pairing = UUID(), github = UUID(), second = UUID()
    let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    let everything: (UUID, FillField) -> Bool = { _, _ in true }
    let optedIn: (UUID) -> Bool = { _ in true }

    /// A message with the strongest evidence there is: the exact saved host
    /// over https, a real password input, a field the user clicked.
    func context(_ kind: BrowserFieldKind, element: UInt16, flags: ContextFlags = [.hasUsernameField, .hasPasswordField],
                 state: ContextState = [.userDirected, .nativePassword, .seenVisible], tab: UInt16 = 7, items: [UUID]? = nil,
                 exact: Bool = true, secure: Bool = true, wide: Bool = true) -> ResolvedContext {
        ResolvedContext(pairingID: pairing, kind: kind, flags: flags, state: state, element: element, tab: tab,
                        matches: (items ?? [github]).map { ContextMatch(itemID: $0, exactHost: exact, secure: secure, siteWide: wide) },
                        receivedAt: t0)
    }

    func decide(_ p: inout FillPlanner, _ c: ResolvedContext, ready: Bool = true, after seconds: TimeInterval = 0) -> FillDecision {
        p.decide(c, ready: ready, now: t0.addingTimeInterval(seconds), hasValue: everything, allowsAutomatic: optedIn)
    }

    func testABrowserMessageAloneNeverStartsTyping() {
        // Everything favourable, and still only an offer: typing starts with a person.
        var p = FillPlanner()
        XCTAssertFalse(p.policy.automatic)
        XCTAssertEqual(decide(&p, context(.password, element: 1)), .offer(items: [github], field: .password))
        XCTAssertEqual(decide(&p, context(.username, element: 2)), .offer(items: [github], field: .username))
        XCTAssertEqual(decide(&p, context(.oneTimeCode, element: 3)), .offer(items: [github], field: .otp))
        XCTAssertNil(p.approval)
    }

    func testOneTapCoversOneSignIn() {
        var p = FillPlanner()
        let user = context(.username, element: 1)
        p.approve(item: github, context: user, now: t0)
        XCTAssertEqual(decide(&p, user), .type(item: github, field: .username, thenTab: true))
        p.didType(item: github, field: .username, context: user)
        // The browser repeating the same field does not type again.
        XCTAssertEqual(decide(&p, user, after: 1), .nothing(.alreadyTyped))
        let pass = context(.password, element: 2)
        XCTAssertEqual(decide(&p, pass, after: 2), .type(item: github, field: .password, thenTab: false))
        p.didType(item: github, field: .password, context: pass)
        let code = context(.oneTimeCode, element: 3, flags: [.hasOneTimeCodeField])
        XCTAssertEqual(decide(&p, code, after: 12), .type(item: github, field: .otp, thenTab: false))
        p.didType(item: github, field: .otp, context: code)
        // Each field once: a second password field, or another code, is only offered.
        XCTAssertEqual(decide(&p, context(.password, element: 4), after: 14), .offer(items: [github], field: .password))
        XCTAssertEqual(decide(&p, context(.oneTimeCode, element: 5), after: 15), .offer(items: [github], field: .otp))
        XCTAssertEqual(decide(&p, context(.username, element: 6), after: 16), .offer(items: [github], field: .username))
    }

    func testTheApprovalEndsThirtySecondsAfterTheTapAndTypingDoesNotExtendIt() {
        var p = FillPlanner()
        let user = context(.username, element: 1)
        p.approve(item: github, context: user, now: t0)
        let until = p.approval?.until
        XCTAssertEqual(until, t0.addingTimeInterval(30))
        p.didType(item: github, field: .username, context: user)
        XCTAssertEqual(p.approval?.until, until)
        XCTAssertEqual(decide(&p, context(.password, element: 2), after: 29), .type(item: github, field: .password, thenTab: false))
        XCTAssertEqual(decide(&p, context(.password, element: 2), after: 30), .offer(items: [github], field: .password))
        XCTAssertNil(p.approval)
    }

    func testAnElementIsTypedIntoOnceWhateverItLaterClaimsToBe() {
        var p = FillPlanner()
        let user = context(.username, element: 1)
        p.approve(item: github, context: user, now: t0)
        p.didType(item: github, field: .username, context: user)
        XCTAssertEqual(decide(&p, context(.password, element: 1), after: 1), .nothing(.alreadyTyped))
        XCTAssertEqual(decide(&p, context(.oneTimeCode, element: 1), after: 2), .nothing(.alreadyTyped))
    }

    func testAnApprovalStaysWithItsTabBrowserAndLogin() {
        var p = FillPlanner()
        p.approve(item: github, context: context(.username, element: 1), now: t0)
        // Another tab of the same site.
        XCTAssertEqual(decide(&p, context(.password, element: 2, tab: 8), after: 1), .offer(items: [github], field: .password))
        // Another paired browser.
        var other = context(.password, element: 2)
        other.pairingID = UUID()
        XCTAssertEqual(decide(&p, other, after: 1), .offer(items: [github], field: .password))
        // Another site's login.
        XCTAssertEqual(decide(&p, context(.password, element: 9, items: [second]), after: 1), .offer(items: [second], field: .password))
        // Still good where it was given.
        XCTAssertEqual(decide(&p, context(.password, element: 2), after: 1), .type(item: github, field: .password, thenTab: false))
        p.reset()
        XCTAssertEqual(decide(&p, context(.password, element: 2), after: 1), .offer(items: [github], field: .password))
    }

    func testUnderAnApprovalSomeFieldsAreStillOnlyOffered() {
        var p = FillPlanner()
        p.approve(item: github, context: context(.username, element: 1), now: t0)
        let offer = FillDecision.offer(items: [github], field: .password)
        XCTAssertEqual(decide(&p, context(.password, element: 2), ready: false), offer)                                   // locked or in the background
        XCTAssertEqual(decide(&p, context(.password, element: 2, flags: [.crossSiteFrame])), offer)                      // a frame from elsewhere
        XCTAssertEqual(decide(&p, context(.password, element: 2, flags: [.focusedFieldFilled])), offer)                  // already has content
        XCTAssertEqual(p.lastHold, .fieldHasContent)
        XCTAssertEqual(decide(&p, context(.password, element: 2, state: [.userDirected])), offer)                        // would show what is typed
        XCTAssertEqual(p.lastHold, .notARealPasswordField)
        XCTAssertEqual(decide(&p, context(.password, element: 2), ready: false), offer)
        XCTAssertEqual(p.lastHold, .notInFront)
        XCTAssertEqual(decide(&p, context(.password, element: 2, flags: [.crossSiteFrame])), offer)
        XCTAssertEqual(p.lastHold, .framedByAnotherOrigin)
        // A username in a plain text field is normal.
        XCTAssertEqual(decide(&p, context(.username, element: 3, state: [])), .type(item: github, field: .username, thenTab: true))
    }

    func testAnApprovalCoversOtherHostsOfTheSiteButOnlyInItsOwnTabAndOrigin() {
        // Saved for www, signed in on auth: the tap was made on that page, so its fields follow.
        var p = FillPlanner()
        let user = context(.username, element: 1, exact: false)
        XCTAssertEqual(decide(&p, user), .offer(items: [github], field: .username))
        XCTAssertEqual(p.lastHold, .needsTap)
        p.approve(item: github, context: user, now: t0)
        XCTAssertEqual(decide(&p, user), .type(item: github, field: .username, thenTab: true))
        p.didType(item: github, field: .username, context: user)
        XCTAssertEqual(decide(&p, context(.password, element: 2, exact: false), after: 1), .type(item: github, field: .password, thenTab: false))
        // The browser gives a tab a new token when it moves to another origin,
        // so on another host of the site the approval no longer applies.
        XCTAssertEqual(decide(&p, context(.password, element: 3, tab: 99, exact: false), after: 2), .offer(items: [github], field: .password))
        XCTAssertEqual(p.lastHold, .needsTap)
        p.didType(item: github, field: .password, context: context(.password, element: 2, exact: false))
        XCTAssertEqual(decide(&p, context(.password, element: 4, exact: false), after: 3), .offer(items: [github], field: .password))
        XCTAssertEqual(p.lastHold, .alreadyUsed)
    }

    func testALoginForOneNamedHostDoesNotFollowOntoAnotherHost() {
        // Saved for mytenant.service.com; this page is someone-else.service.com.
        // A tap types the field asked for. The next field is offered, not typed.
        var p = FillPlanner()
        let user = context(.username, element: 1, exact: false, wide: false)
        p.approve(item: github, context: user, now: t0)
        XCTAssertEqual(decide(&p, context(.password, element: 2, exact: false, wide: false), after: 1), .offer(items: [github], field: .password))
        XCTAssertEqual(p.lastHold, .otherAddress)
        // On the saved host itself it follows.
        XCTAssertEqual(decide(&p, context(.password, element: 2, exact: true, wide: false), after: 1), .type(item: github, field: .password, thenTab: false))
    }

    func testFieldsGoInSignInOrder() {
        // Approved on a password: once it is typed, a username field on the
        // page that follows is not fed, and a code ends the approval's use.
        var p = FillPlanner()
        let pass = context(.password, element: 1)
        p.approve(item: github, context: pass, now: t0)
        p.didType(item: github, field: .password, context: pass)
        XCTAssertEqual(p.approval?.remaining, [.otp])
        XCTAssertEqual(decide(&p, context(.username, element: 2), after: 1), .offer(items: [github], field: .username))
        XCTAssertEqual(p.lastHold, .alreadyUsed)
        let code = context(.oneTimeCode, element: 3)
        XCTAssertEqual(decide(&p, code, after: 2), .type(item: github, field: .otp, thenTab: false))
        p.didType(item: github, field: .otp, context: code)
        XCTAssertEqual(p.approval?.remaining, [])
        XCTAssertEqual(p.approval?.typedFields, [.password, .otp])
        XCTAssertEqual(decide(&p, context(.password, element: 4), after: 3), .offer(items: [github], field: .password))
    }

    func testNoTabWithoutAVisiblePasswordField() {
        var p = FillPlanner()
        let user = context(.username, element: 1, flags: [.hasUsernameField])
        p.approve(item: github, context: user, now: t0)
        XCTAssertEqual(decide(&p, user), .type(item: github, field: .username, thenTab: false))
        p.policy.tabToPassword = false
        XCTAssertEqual(decide(&p, context(.username, element: 1)), .type(item: github, field: .username, thenTab: false))
    }

    func testNeverTypedAtAll() {
        var p = FillPlanner()
        p.approve(item: github, context: context(.username, element: 1), now: t0)
        XCTAssertEqual(decide(&p, context(.password, element: 2, flags: [.hidden])), .nothing(.hiddenField))
        XCTAssertEqual(decide(&p, context(.newPassword, element: 2)), .nothing(.newPasswordField))
        XCTAssertEqual(decide(&p, context(.none, element: 0)), .nothing(.notALoginField))
        XCTAssertEqual(decide(&p, context(.hello, element: 0)), .nothing(.notALoginField))
        XCTAssertEqual(decide(&p, context(.password, element: 2, items: [])), .nothing(.noMatch))
        XCTAssertEqual(p.decide(context(.oneTimeCode, element: 2), ready: true, now: t0, hasValue: { _, f in f != .otp }), .nothing(.noValue))
    }

    func testStartingWithoutATapNeedsEveryCondition() {
        func planner() -> FillPlanner {
            var p = FillPlanner()
            p.policy.automatic = true
            return p
        }
        var p = planner()
        let pass = context(.password, element: 1)
        XCTAssertEqual(decide(&p, pass), .type(item: github, field: .password, thenTab: false))
        XCTAssertNotNil(p.approval)        // and it is bounded like any other approval
        XCTAssertEqual(p.approval?.tapped, false)

        let offer = FillDecision.offer(items: [github], field: .password)
        var q = planner()
        XCTAssertEqual(decide(&q, context(.password, element: 1, state: [.nativePassword, .seenVisible])), offer)   // focus taken by script
        q = planner()
        XCTAssertEqual(decide(&q, context(.password, element: 1, state: [.userDirected, .nativePassword])), offer)   // not confirmed in view
        q = planner()
        XCTAssertEqual(decide(&q, context(.password, element: 1, exact: false)), offer)                        // same site, another host
        q = planner()
        XCTAssertEqual(decide(&q, context(.password, element: 1, secure: false)), offer)                       // http
        q = planner()
        XCTAssertEqual(decide(&q, context(.password, element: 1, items: [github, second])), .offer(items: [github, second], field: .password))
        q = planner()
        XCTAssertEqual(decide(&q, context(.password, element: 1, flags: [.focusedFieldFilled])), offer)
        q = planner()
        XCTAssertEqual(decide(&q, context(.password, element: 1, flags: [.crossSiteFrame])), offer)
        q = planner()
        XCTAssertEqual(decide(&q, context(.password, element: 1), ready: false), offer)
        q = planner()
        XCTAssertEqual(q.decide(pass, ready: true, now: t0, hasValue: everything, allowsAutomatic: { _ in false }), offer)   // this login did not opt in
        q = planner()
        XCTAssertEqual(q.decide(pass, ready: true, now: t0, hasValue: everything), offer)
        XCTAssertNil(q.approval)
    }

    func testStartingWithoutATapIsRationed() {
        var p = FillPlanner()
        p.policy.automatic = true
        let ids = (0..<4).map { _ in UUID() }
        for (i, id) in ids.prefix(3).enumerated() {
            let c = context(.password, element: UInt16(10 + i), items: [id])
            XCTAssertEqual(decide(&p, c, after: TimeInterval(i * 40)), .type(item: id, field: .password, thenTab: false))
            p.didType(item: id, field: .password, context: c)
        }
        // A fourth sign-in between two unlocks needs a tap.
        XCTAssertEqual(decide(&p, context(.password, element: 20, items: [ids[3]]), after: 160), .offer(items: [ids[3]], field: .password))
        // The same login again within five minutes needs a tap, even after an unlock.
        p.reset()
        XCTAssertEqual(decide(&p, context(.password, element: 21, items: [ids[0]]), after: 200), .offer(items: [ids[0]], field: .password))
        XCTAssertEqual(decide(&p, context(.password, element: 22, items: [ids[0]]), after: 301), .type(item: ids[0], field: .password, thenTab: false))
    }
}

final class SubmitGateTests: XCTestCase {
    let pairing = UUID(), item = UUID()
    let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    var later: Date { t0.addingTimeInterval(0.5) }

    func report(_ kind: BrowserFieldKind = .password, element: UInt16 = 2, tab: UInt16 = 7,
                flags: ContextFlags = [.focusedFieldFilled, .canSubmit, .hasUsernameField, .hasPasswordField],
                state: ContextState = [.nativePassword], at: Date? = nil) -> ResolvedContext {
        ResolvedContext(pairingID: pairing, kind: kind, flags: flags, state: state, element: element, tab: tab,
                        matches: [], receivedAt: at ?? later)
    }

    /// The report a field was typed on: empty field, a person's approval.
    func typedOn(_ kind: BrowserFieldKind = .password, flags: ContextFlags = [.hasUsernameField, .hasPasswordField]) -> ResolvedContext {
        report(kind, flags: flags, at: t0.addingTimeInterval(-1))
    }

    func approval(typed: Set<FillField>, tapped: Bool = true, enters: Int = 0, tab: UInt16 = 7) -> FillPlanner.Approval {
        FillPlanner.Approval(itemID: item, pairingID: pairing, tab: tab, until: t0.addingTimeInterval(30), remaining: [], typed: [],
                             typedFields: typed, tapped: tapped, enters: enters)
    }

    func armed(_ field: FillField = .password, on context: ResolvedContext? = nil, typed: Set<FillField> = [.username, .password],
               tabbed: Bool = false, changed: Bool = true) -> SubmitGate {
        var gate = SubmitGate()
        gate.arm(after: context ?? typedOn(), field: field, approval: approval(typed: typed), tabbed: tabbed, changed: changed, now: t0)
        return gate
    }

    func testEnterOnlyOnAReportFromAfterTheTypingThatShowsTheTextInASignInForm() {
        var gate = SubmitGate()
        XCTAssertFalse(gate.shouldSubmit(report(), now: later))                                   // never armed
        gate = armed()
        // A report stored from before the last keys were acknowledged never opens it,
        // however good it looks: the page it describes may be gone.
        XCTAssertFalse(gate.shouldSubmit(report(at: t0.addingTimeInterval(-0.1)), now: later))
        XCTAssertTrue(gate.isArmed)
        // A report from before the text registered: wait.
        XCTAssertFalse(gate.shouldSubmit(report(flags: [.canSubmit, .hasUsernameField]), now: later))
        XCTAssertTrue(gate.shouldSubmit(report(), now: later))
        XCTAssertFalse(gate.shouldSubmit(report(), now: later))                                   // once
    }

    func testTheBrowserMustHaveSeenTheFieldChange() {
        var gate = armed(changed: false)
        XCTAssertFalse(gate.shouldSubmit(report(), now: later))                                   // filled, but never seen changing
        XCTAssertTrue(gate.shouldSubmit(report(state: [.nativePassword, .contentChanged]), now: later))
    }

    func testAnyOtherReportClosesItUnused() {
        var g = armed()
        XCTAssertFalse(g.shouldSubmit(report(element: 3), now: later))                            // focus moved
        XCTAssertFalse(g.shouldSubmit(report(), now: later))                                      // and it stays closed
        g = armed()
        XCTAssertFalse(g.shouldSubmit(report(tab: 8), now: later))                                // another tab or origin
        XCTAssertFalse(g.isArmed)
        g = armed()
        XCTAssertFalse(g.shouldSubmit(report(.username), now: later))                             // the element changed kind
        XCTAssertFalse(g.isArmed)
        g = armed()
        XCTAssertFalse(g.shouldSubmit(report(flags: [.focusedFieldFilled, .canSubmit, .hasUsernameField, .hidden]), now: later))
        XCTAssertFalse(g.isArmed)
        g = armed()
        XCTAssertFalse(g.shouldSubmit(report(flags: [.focusedFieldFilled, .canSubmit, .hasUsernameField, .crossSiteFrame]), now: later))
        XCTAssertFalse(g.isArmed)
        g = armed()
        XCTAssertFalse(g.shouldSubmit(report(at: t0.addingTimeInterval(2.1)), now: t0.addingTimeInterval(2.1)))   // too late
        XCTAssertFalse(g.isArmed)
        g = armed()
        XCTAssertFalse(g.shouldSubmit(report(flags: [.focusedFieldFilled, .hasUsernameField]), now: later))        // not a form Enter signs in with
        var other = report()
        other.pairingID = UUID()
        g = armed()
        XCTAssertFalse(g.shouldSubmit(other, now: later))
        g = armed()
        g.disarm()
        XCTAssertFalse(g.shouldSubmit(report(), now: later))
    }

    func testWhatEnterMayFollow() {
        // A lone "confirm your password" form: typed into, never confirmed.
        var g = armed(typed: [.password])
        XCTAssertFalse(g.shouldSubmit(report(flags: [.focusedFieldFilled, .canSubmit, .hasPasswordField]), now: later))
        // The same password with a username field in the form is a sign-in.
        g = armed(typed: [.password])
        XCTAssertTrue(g.shouldSubmit(report(), now: later))
        // A password-only page after this approval typed the username (a two-page sign-in).
        g = armed(typed: [.username, .password])
        XCTAssertTrue(g.shouldSubmit(report(flags: [.focusedFieldFilled, .canSubmit, .hasPasswordField]), now: later))
        // A code only after this approval typed the password.
        g = armed(.otp, on: typedOn(.oneTimeCode, flags: [.hasOneTimeCodeField]), typed: [.otp])
        XCTAssertFalse(g.isArmed)
        g = armed(.otp, on: typedOn(.oneTimeCode, flags: [.hasOneTimeCodeField]), typed: [.password, .otp])
        XCTAssertTrue(g.shouldSubmit(report(.oneTimeCode, flags: [.focusedFieldFilled, .canSubmit, .hasOneTimeCodeField]), now: later))
        // A username only on a username-only step.
        g = armed(.username, on: typedOn(.username, flags: [.hasUsernameField]), typed: [.username])
        XCTAssertFalse(g.shouldSubmit(report(.username, flags: [.focusedFieldFilled, .canSubmit, .hasUsernameField, .hasPasswordField]), now: later))
        g = armed(.username, on: typedOn(.username, flags: [.hasUsernameField]), typed: [.username])
        XCTAssertTrue(g.shouldSubmit(report(.username, flags: [.focusedFieldFilled, .canSubmit, .hasUsernameField]), now: later))
    }

    func testNeverArmed() {
        func gate(_ approval: FillPlanner.Approval?, on context: ResolvedContext? = nil, tabbed: Bool = false) -> SubmitGate {
            var g = SubmitGate()
            g.arm(after: context ?? typedOn(), field: .password, approval: approval, tabbed: tabbed, changed: true, now: t0)
            return g
        }
        XCTAssertTrue(gate(approval(typed: [.username, .password])).isArmed)
        XCTAssertFalse(gate(nil).isArmed)                                                           // no approval: no Enter
        XCTAssertFalse(gate(approval(typed: [.password], tapped: false)).isArmed)                   // the phone started it by itself
        XCTAssertFalse(gate(approval(typed: [.password]), tabbed: true).isArmed)                    // Tab was the next step
        XCTAssertFalse(gate(approval(typed: [.password], enters: 3)).isArmed)                       // three per approval
        XCTAssertFalse(gate(approval(typed: [.password], tab: 9)).isArmed)                          // approval is for another tab
        // The field held something before the phone typed into it.
        XCTAssertFalse(gate(approval(typed: [.password]), on: typedOn(flags: [.focusedFieldFilled, .hasUsernameField])).isArmed)
    }
}
