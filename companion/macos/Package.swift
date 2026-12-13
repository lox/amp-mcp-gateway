// swift-tools-version:6.0
import PackageDescription

let mcp: Target.Dependency = .product(name: "MCP", package: "swift-sdk")
let logging: Target.Dependency = .product(name: "Logging", package: "swift-log")

let package = Package(
    name: "AmpRelay",
    platforms: [.macOS(.v15)],
    products: [
        .executable(name: "AmpRelay", targets: ["AmpRelay"]),
        .executable(name: "relay-fixture", targets: ["RelayFixtureTool"]),
    ],
    dependencies: [
        .package(url: "https://github.com/modelcontextprotocol/swift-sdk", exact: "1.0.0-rc.1"),
        .package(url: "https://github.com/apple/swift-log.git", from: "1.5.0"),
        .package(url: "https://github.com/PhoneNumberKit/PhoneNumberKit.git", exact: "5.0.16"),
    ],
    targets: [
        // Pairing, the outbound relay socket and MCP sessions. No listener.
        .target(name: "RelayCore", dependencies: [mcp, logging]),
        // Read-only Messages and Contacts access. Contains no send code.
        .target(name: "MessagesReader", dependencies: ["RelayCore", mcp, "PhoneNumberKit"]),
        // Contacts search, get, create and update. No delete.
        .target(name: "ContactsBook", dependencies: ["RelayCore", "MessagesReader", mcp]),
        // Synthetic chat.db for tests and demos. Never reads real data.
        .target(name: "MessagesFixture"),
        .target(name: "PersonalTools", dependencies: ["RelayCore", mcp]),
        .executableTarget(name: "AmpRelay", dependencies: ["RelayCore", "MessagesReader", "ContactsBook", "PersonalTools"]),
        .executableTarget(name: "RelayFixtureTool", dependencies: ["MessagesFixture"]),
        .testTarget(name: "MessagesReaderTests", dependencies: ["MessagesReader", "MessagesFixture", mcp]),
        .testTarget(name: "ContactsBookTests", dependencies: ["ContactsBook", "RelayCore", mcp]),
        .testTarget(name: "RelayCoreTests", dependencies: ["RelayCore", "PersonalTools", "MessagesReader", "MessagesFixture", mcp, logging]),
    ]
)
