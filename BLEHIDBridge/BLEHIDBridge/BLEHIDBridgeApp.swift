/*
 * HID-HOP - iOS app entry point
 */

import SwiftUI
import UIKit

// MARK: - App Delegate for Orientation Control
class AppDelegate: NSObject, UIApplicationDelegate {
    static var orientationLock: UIInterfaceOrientationMask = .all

    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        // Create the Bluetooth manager now, not when a view first appears: on a
        // background relaunch for a dongle event there may be no view at all.
        _ = BLEManager.shared
        PhoneVerifier.shared.register()
        // The vault listens for what a paired browser reports through the
        // dongle, which can arrive on a background launch too.
        _ = VaultSession.shared
        return true
    }

    func application(_ application: UIApplication, supportedInterfaceOrientationsFor window: UIWindow?) -> UIInterfaceOrientationMask {
        return AppDelegate.orientationLock
    }
}

@main
struct BLEHIDBridgeApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) var appDelegate
    @StateObject private var bleManager = BLEManager.shared
    @StateObject private var motionManager = MotionManager()
    @StateObject private var vault = VaultSession.shared

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(bleManager)
                .environmentObject(motionManager)
                .environmentObject(vault)
                // A 1Password export sent by AirDrop or opened from Files, or a
                // one-time-code setup link iOS hands to the app chosen for them.
                .onOpenURL { url in
                    if url.isFileURL { vault.pendingImportURL = url }
                    else if url.scheme?.lowercased() == "otpauth" { vault.receiveSetupLink(url) }
                }
        }
    }
}
