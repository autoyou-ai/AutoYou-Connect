// swift-tools-version:5.9
// Copied next to the generated sources by build-xcframework.sh.
import PackageDescription

let package = Package(
    name: "AutoYouConnect",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [.library(name: "AutoYouConnect", targets: ["AutoYouConnect"])],
    targets: [
        .binaryTarget(name: "AutoYouConnectFFI", path: "AutoYouConnectFFI.xcframework"),
        .target(
            name: "AutoYouConnect",
            dependencies: ["AutoYouConnectFFI"],
            path: "Sources/AutoYouConnect",
            linkerSettings: [
                .linkedFramework("CoreBluetooth"),
                .linkedFramework("SystemConfiguration"),
            ]
        ),
    ]
)
