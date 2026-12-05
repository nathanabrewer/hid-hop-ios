import SwiftUI

struct SecurityKeysView: View {
    private enum KeySource { case generate, exact }
    private enum ContributionSource { case none, iphone, custom }
    @ObservedObject var keys: SecurityKeyManager
    @EnvironmentObject var bleManager: BLEManager
    @Environment(\.scenePhase) private var scenePhase
    @State private var selectedSlot = 0
    @State private var masterKey = ""
    @State private var source: KeySource = .generate
    @State private var contributionSource: ContributionSource = .iphone
    @State private var contributionHex = ""
    @State private var deleting: Int?
    @State private var regenerating: Int?
    #if targetEnvironment(simulator)
    // Opens the secure-element screen on its stand-in data at launch, for
    // looking at it without a dongle (see BLEManager.secureElementDemo).
    @State private var showSecureElementDemo = BLEManager.secureElementDemo
        && (ProcessInfo.processInfo.arguments.contains("-secureElementDemoOpen")
            || ProcessInfo.processInfo.arguments.contains("-secureElementDemoChallenge"))
    #endif

    /// The active key's status light is set to dark: no text promises it
    /// will show anything.
    private var lightDark: Bool {
        guard let id = bleManager.activeDongleID else { return false }
        return bleManager.statusLights[id]?.mode == .dark
    }

    var body: some View {
        Form {
            Section {
                Text(
                    "Every website gets its own key, made on the stick. Today a HID-HOP stick keeps those keys in ordinary memory, not in a secure element."
                )
                Label(
                    "Backup tip: treat the stick as a second key next to one you already trust, and register a spare. The HID-HOP Pro has a secure element chip; it does not hold your sign-in keys yet.",
                    systemImage: "lightbulb"
                )
                .font(.caption).foregroundStyle(.secondary)
            }
            SecureElementSection()
            // Identity (key-slot) management, including importing an exact key,
            // talks to a Bluetooth service that no HID-HOP firmware offers today.
            // Offering controls that can never succeed, or text that promises
            // them, misstates what the stick can do, so the whole area appears
            // only when the connected stick actually exposes that service.
            if keys.available {
                Section {
                    Text(
                        "This stick can hold up to 8 separate identities, like \u{201C}Work\u{201D} and \u{201C}Personal.\u{201D} Only the identity you mark Active is used to sign in."
                    )
                }
                Section("Secure connection") {
                    // A press while another program's request waits goes to that
                    // request. The hold that opens pairing is the only step that needs
                    // the button, so the text has the light checked first (or, with the
                    // light set to dark, which shows nothing, waiting requests closed).
                    // The key types the pairing code on its own; no second press.
                    Text(
                        "For first pairing, open a blank text editor on a trusted USB computer. If the key's light shows a request waiting for a press, don't touch the button: another program is asking the key for something. If you've set the key's light to dark, it can't show this: close any browser or program on that computer that may be asking for a security key before you hold the button. When nothing is waiting, hold the button for two seconds, release it, then tap Connect within 30 seconds. When iOS asks for the pairing code, don't press the button: the key types the six-digit code into that editor by itself. Enter it on your phone."
                    )
                    Button("Connect / refresh slots") { keys.refresh() }.disabled(keys.busy)
                }
                if let metadata = keys.metadata {
                    Section {
                        Label("Choose which identity is Active — that's the one new sign-ups use. "
                              + (lightDark ? "The key's light is set to dark, so it won't show whether a change here needs a press."
                                           : "For any change here, the key shows on its light if it needs a press."),
                              systemImage: "info.circle")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Section("Your identities") {
                        ForEach(0..<8) { slot in
                            HStack {
                                VStack(alignment: .leading) {
                                    Text("Slot \(slot + 1)")
                                    Text(
                                        metadata.contains(slot)
                                            ? (metadata.active == UInt8(slot) ? "Active" : "Loaded")
                                            : "Empty"
                                    )
                                    .font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer()
                                if metadata.contains(slot) {
                                    if metadata.active != UInt8(slot) {
                                        Button("Use") { keys.start(.select, slot: slot, lightDark: lightDark) }
                                            .buttonStyle(.borderless)
                                    }
                                    Button("Regenerate") { regenerating = slot }
                                        .buttonStyle(.borderless)
                                    Button("Erase", role: .destructive) { deleting = slot }
                                        .buttonStyle(.borderless)
                                }
                            }
                        }
                    }.disabled(keys.busy || metadata.storageError)
                    if metadata.occupied != 255 {
                        Section("Add an identity") {
                            Picker("Empty slot", selection: $selectedSlot) {
                                ForEach((0..<8).filter { !metadata.contains($0) }, id: \.self) {
                                    Text("Slot \($0 + 1)").tag($0)
                                }
                            }
                            Picker("Key source", selection: $source) {
                                Text("Generate on dongle").tag(KeySource.generate)
                                Text("Import exact key").tag(KeySource.exact)
                            }
                            if source == .generate {
                                if !metadata.supportsGeneration {
                                    Text("Update the dongle firmware to enable key generation.")
                                        .foregroundStyle(.secondary)
                                }
                                Picker("Extra random input", selection: $contributionSource) {
                                    Text("Dongle only").tag(ContributionSource.none)
                                    Text("Add iPhone randomness").tag(ContributionSource.iphone)
                                    Text("Provide my own bytes").tag(ContributionSource.custom)
                                }
                                if contributionSource == .custom {
                                    SecureField(
                                        "32 bytes as 64 hexadecimal characters",
                                        text: $contributionHex
                                    )
                                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                                }
                                Text(
                                    "The dongle always uses its own fresh randomness. Extra input is mixed in; it cannot recreate or choose the generated key."
                                )
                                .font(.caption)
                                Text(
                                    "Generated keys never return to the iPhone and cannot be backed up. Keep another way to sign in."
                                )
                                .font(.caption)
                                Button("Generate key on dongle") {
                                    let input: KeySlotProtocol.AdditionalInput
                                    switch contributionSource {
                                    case .none: input = .none
                                    case .iphone: input = .iphoneRandom
                                    case .custom: input = .provided(contributionHex)
                                    }
                                    keys.start(
                                        .generate, slot: selectedSlot, additionalInput: input,
                                        lightDark: lightDark)
                                    clearInputs()
                                }.disabled(
                                    !metadata.supportsGeneration || metadata.contains(selectedSlot)
                                        || (contributionSource == .custom
                                            && KeySlotProtocol.decodeContribution(contributionHex)
                                                == nil)
                                )
                            } else {
                                DisclosureGroup("Advanced: import an exact key") {
                                    SecureField("64 hexadecimal characters", text: $masterKey)
                                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                                    Text(
                                        "Your exact 32 bytes are stored unchanged and the dongle cannot read them back. Use a cryptographically random key, not a password, and keep your original backup."
                                    )
                                    .font(.caption)
                                    Button("Import exact key into slot") {
                                        keys.start(.load, slot: selectedSlot, masterKey: masterKey, lightDark: lightDark)
                                        clearInputs()
                                    }.disabled(
                                        KeySlotProtocol.decodeMasterKey(masterKey) == nil
                                            || metadata.contains(selectedSlot))
                                }
                            }
                        }.disabled(keys.busy || metadata.storageError)
                    }
                }
                if let message = keys.message { Section { Text(message) } }
                if keys.busy {
                    Section {
                        ProgressView("Waiting for dongle")
                        Button("Cancel", role: .cancel) { keys.cancel() }
                    }
                }
            }
        }
        // Matches the label of the tab that opens it.
        .navigationTitle("Security key")
        #if targetEnvironment(simulator)
        .navigationDestination(isPresented: $showSecureElementDemo) {
            SecureElementView(dongleID: BLEManager.secureElementDemoID)
        }
        #endif
        .onChange(of: keys.metadata?.occupied, initial: true) { _, _ in
            selectedSlot = (0..<8).first { !(keys.metadata?.contains($0) ?? false) } ?? 0
        }
        .confirmationDialog(
            "Erase slot \((deleting ?? 0) + 1)?",
            isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } })
        ) {
            Button("Erase this identity", role: .destructive) {
                if let slot = deleting { keys.start(.erase, slot: slot, lightDark: lightDark) }
                deleting = nil
            }
        } message: {
            Text(
                "Credentials created with this slot will stop working. You can restore an imported key only if you kept its original backup. The key stops using this identity at once. Its bytes stay in the key's flash until that space is reused."
            )
        }
        .confirmationDialog(
            "Regenerate slot \((regenerating ?? 0) + 1)?",
            isPresented: Binding(get: { regenerating != nil }, set: { if !$0 { regenerating = nil } })
        ) {
            Button("Erase, then I'll add a fresh key", role: .destructive) {
                if let slot = regenerating { keys.start(.erase, slot: slot, lightDark: lightDark) }
                regenerating = nil
            }
        } message: {
            Text(
                "This erases the slot so you can make a fresh identity for it. Every site registered with the old one stops working. "
                    + (lightDark ? "The key's light is set to dark, so it won't show whether it needs a press."
                                 : "Once it's sent, the key shows on its light if it needs a press.")
            )
        }
        .onDisappear {
            clearInputs()
            if keys.busy { keys.cancel() }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active {
                clearInputs()
                if keys.busy { keys.cancel() }
            }
        }
        .onChange(of: source) { _, _ in clearInputs() }
        .onChange(of: contributionSource) { _, _ in contributionHex = "" }
    }
    private func clearInputs() {
        masterKey = ""
        contributionHex = ""
    }
}
