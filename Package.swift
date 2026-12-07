// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "ssh-enclave-agent",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "ssh-enclave-agent", targets: ["ssh-enclave-agent"]),
    ],
    targets: [
        .target(name: "EnclaveAgent"),
        .executableTarget(
            name: "ssh-enclave-agent",
            dependencies: ["EnclaveAgent"]
        ),
        .testTarget(
            name: "EnclaveAgentTests",
            dependencies: ["EnclaveAgent"]
        ),
    ]
)
