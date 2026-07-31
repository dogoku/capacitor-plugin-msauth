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
}
