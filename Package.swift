// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "RecognizebvCapacitorPluginMsauth",
    platforms: [.iOS(.v15)],
    products: [
        .library(
            name: "RecognizebvCapacitorPluginMsauth",
            targets: ["RecognizebvCapacitorPluginMsauth"])
    ],
    dependencies: [
        .package(url: "https://github.com/ionic-team/capacitor-swift-pm.git", from: "8.0.0"),
        .package(url: "https://github.com/AzureAD/microsoft-authentication-library-for-objc.git", from: "1.7.0")
    ],
    targets: [
        .target(
            name: "RecognizebvCapacitorPluginMsauth",
            dependencies: [
                .product(name: "Capacitor", package: "capacitor-swift-pm"),
                .product(name: "Cordova", package: "capacitor-swift-pm"),
                .product(name: "MSAL", package: "microsoft-authentication-library-for-objc")
            ],
            path: "ios/Plugin",
            exclude: ["Info.plist", "Plugin.h"]),
        .testTarget(
            name: "RecognizebvCapacitorPluginMsauthTests",
            dependencies: ["RecognizebvCapacitorPluginMsauth"],
            path: "ios/PluginTests",
            exclude: ["Info.plist"])
    ]
)
