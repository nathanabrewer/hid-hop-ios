// swift-tools-version: 5.9
import PackageDescription

// Logic the app needs that has no UI and no Bluetooth, so it builds and tests
// on macOS with `swift test` as well as inside the iOS app.
//
//   HIDHopVault        the password vault: model, storage, import, matching
//   HIDHopCard         talking to a FIDO2 card (CTAP2 over ISO 7816 / NFC)
//   HIDHopSecureElement  the dongle's secure element: reply parsing, the
//                      challenge digest and signature check, status wording
//   HIDHopStatusLight  the dongle's status light settings: the reply, the
//                      rule for confirming "dark", and the screen's wording
//   hidhop-card-check  macOS only: runs the card check on a card in a USB reader
let package = Package(
    name: "HIDHopVault",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "HIDHopVault", targets: ["HIDHopVault"]),
        .library(name: "HIDHopCard", targets: ["HIDHopCard"]),
        .library(name: "HIDHopSecureElement", targets: ["HIDHopSecureElement"]),
        .library(name: "HIDHopStatusLight", targets: ["HIDHopStatusLight"]),
    ],
    targets: [
        .target(
            name: "HIDHopVault",
            resources: [.copy("Resources/public_suffix_list.dat")]
        ),
        .target(name: "HIDHopCard"),
        .target(name: "HIDHopSecureElement"),
        .target(name: "HIDHopStatusLight"),
        .target(name: "CPCSC", linkerSettings: [.linkedFramework("PCSC", .when(platforms: [.macOS]))]),
        .executableTarget(name: "hidhop-card-check", dependencies: ["HIDHopCard", "CPCSC"]),
        .testTarget(name: "HIDHopVaultTests", dependencies: ["HIDHopVault"],
                    exclude: ["Fixtures/make_fixtures.py"], resources: [.copy("Fixtures/sample.1pux"), .copy("Fixtures/legacy-vault")]),
        .testTarget(name: "HIDHopCardTests", dependencies: ["HIDHopCard"]),
        .testTarget(name: "HIDHopSecureElementTests", dependencies: ["HIDHopSecureElement"]),
        .testTarget(name: "HIDHopStatusLightTests", dependencies: ["HIDHopStatusLight"]),
    ],
    swiftLanguageVersions: [.v5]
)
