// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "batten-core",
    platforms: [
        .macOS(.v15)
    ],
    products: [
        .library(
            name: "BattenCore",
            targets: ["BattenCore"]
        ),
        .executable(
            name: "batten",
            targets: ["BattenCLI"]
        )
    ],
    targets: [
        .target(
            name: "BattenCore",
            resources: [
                .copy("Rules")
            ]
        ),
        .executableTarget(
            name: "BattenCLI",
            dependencies: ["BattenCore"]
        ),
        .testTarget(
            name: "BattenCoreTests",
            dependencies: ["BattenCore"]
        )
    ]
)
