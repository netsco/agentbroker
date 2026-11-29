// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "PasswordSafeCore",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "PasswordSafeCore", targets: ["PasswordSafeCore"]),
        .executable(name: "pwsafe-swift", targets: ["pwsafe-swift"]),
        .executable(name: "pwsafe-agent", targets: ["pwsafe-agent"]),
        .executable(name: "pwsafe-browser-host", targets: ["pwsafe-browser-host"]),
    ],
    targets: [
        .target(name: "PasswordSafeCore"),
        .executableTarget(name: "pwsafe-swift", dependencies: ["PasswordSafeCore"]),
        .executableTarget(name: "pwsafe-agent", dependencies: ["PasswordSafeCore"]),
        .executableTarget(name: "pwsafe-browser-host", dependencies: ["PasswordSafeCore"]),
        .testTarget(
            name: "PasswordSafeCoreTests",
            dependencies: ["PasswordSafeCore"],
            resources: [.copy("Vectors")]
        ),
    ]
)
