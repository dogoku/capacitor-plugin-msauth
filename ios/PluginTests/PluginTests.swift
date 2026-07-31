import XCTest
import Capacitor
#if SWIFT_PACKAGE
@testable import RecognizebvCapacitorPluginMsauth
#else
@testable import Plugin
#endif

final class PluginTests: XCTestCase {
    func testPluginMetadata() {
        let plugin = MsAuthPlugin()

        XCTAssertEqual(plugin.identifier, "MsAuthPlugin")
        XCTAssertEqual(plugin.jsName, "MsAuthPlugin")
        XCTAssertEqual(plugin.pluginMethods.map(\.name), ["login", "logout", "logoutAll"])
    }

    func testCapacitorOpenURLPayload() throws {
        let url = try XCTUnwrap(URL(string: "msauth.example://auth"))
        let options: [UIApplication.OpenURLOptionsKey: Any] = [
            .sourceApplication: "com.apple.SafariViewService"
        ]
        let notification = Notification(
            name: .capacitorOpenURL,
            object: ["url": url, "options": options]
        )

        let (parsedURL, parsedOptions) = try XCTUnwrap(MsAuthPlugin.appOpenParameters(from: notification))

        XCTAssertEqual(parsedURL, url)
        XCTAssertEqual(parsedOptions[.sourceApplication] as? String, "com.apple.SafariViewService")
    }

    func testCapacitorOpenURLPayloadRequiresURL() {
        let notification = Notification(
            name: .capacitorOpenURL,
            object: ["options": [UIApplication.OpenURLOptionsKey: Any]()]
        )

        XCTAssertNil(MsAuthPlugin.appOpenParameters(from: notification))
    }

    func testPluginHandlesCapacitorOpenURLOnce() throws {
        let plugin = MsAuthPlugin()
        let url = try XCTUnwrap(URL(string: "msauth.example://auth"))
        let didHandleURL = expectation(description: "MSAL redirect handled")
        var handledCount = 0

        plugin.appOpenHandler = { handledURL, _ in
            handledCount += 1
            XCTAssertEqual(handledURL, url)
            didHandleURL.fulfill()
            return true
        }

        plugin.load()
        plugin.load()
        NotificationCenter.default.post(
            name: .capacitorOpenURL,
            object: ["url": url, "options": [UIApplication.OpenURLOptionsKey: Any]()]
        )

        wait(for: [didHandleURL], timeout: 1)
        XCTAssertEqual(handledCount, 1)
    }
}
