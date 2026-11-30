// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "AgentBrokerCore",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "AgentBrokerCore", targets: ["AgentBrokerCore"]),
        .executable(name: "pwsafe-swift", targets: ["pwsafe-swift"]),
        .executable(name: "agentbroker-cli", targets: ["agentbroker-cli"]),
        .executable(name: "agentbroker-browser-host", targets: ["agentbroker-browser-host"]),
    ],
    targets: [
        .target(name: "AgentBrokerCore"),
        .executableTarget(name: "pwsafe-swift", dependencies: ["AgentBrokerCore"]),
        .executableTarget(name: "agentbroker-cli", dependencies: ["AgentBrokerCore"]),
        .executableTarget(name: "agentbroker-browser-host", dependencies: ["AgentBrokerCore"]),
        .testTarget(
            name: "AgentBrokerCoreTests",
            dependencies: ["AgentBrokerCore"],
            resources: [.copy("Vectors")]
        ),
    ]
)
