import Foundation
import MessagesFixture

// Writes the synthetic Messages database used by tests and the local demo.
guard CommandLine.arguments.count == 2 else {
    FileHandle.standardError.write(Data("usage: relay-fixture <path/to/chat.db>\n".utf8))
    exit(2)
}
do {
    try MessagesFixture.write(to: CommandLine.arguments[1])
    print("Wrote synthetic chat.db with \(MessagesFixture.messages.count) messages to \(CommandLine.arguments[1])")
} catch {
    FileHandle.standardError.write(Data("\(error)\n".utf8))
    exit(1)
}
