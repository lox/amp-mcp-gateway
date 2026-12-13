import Foundation
import CoreServices

struct Note: Encodable {
    let id: String
    let title: String
    let text: String
}

protocol NoteStore: Sendable {
    func ids() throws -> [String]
    func isProtected(_ id: String) throws -> Bool
    func read(_ id: String) throws -> Note
}

/// Use Notes' scripting dictionary directly. The only event is core/getd;
/// IDs are text descriptors, never script source or object paths.
public struct AppleNotes: NoteStore {
    private typealias Descriptor = NSAppleEventDescriptor
    private static var target: Descriptor { Descriptor(bundleIdentifier: "com.apple.Notes") }

    public static func requestAccess() -> Bool {
        withExtendedLifetime(target) { descriptor in
            AEDeterminePermissionToAutomateTarget(descriptor.aeDesc, AEEventClass(kAECoreSuite), AEEventID(kAEGetData), true) == noErr
        }
    }

    func ids() throws -> [String] {
        let list = try get(pID, id: nil)
        guard list.descriptorType == typeAEList else { throw AccessError.notes }
        return (0..<list.numberOfItems).compactMap { list.atIndex($0 + 1)?.stringValue }
    }

    func isProtected(_ id: String) throws -> Bool {
        let flag = try get(0x70777072, id: id) // pwpr
        guard let value = flag.coerce(toDescriptorType: DescType(typeBoolean)) else { throw AccessError.notes }
        return value.booleanValue
    }

    func read(_ id: String) throws -> Note {
        guard let title = try get(pName, id: id).stringValue,
              let text = try get(0x74657874, id: id).stringValue else { throw AccessError.notes } // text
        return Note(id: id, title: title, text: text)
    }

    private func get(_ property: OSType, id: String?) throws -> Descriptor {
        func specifier(_ kind: OSType, _ form: Int, _ key: Descriptor, in container: Descriptor) throws -> Descriptor {
            let record = Descriptor.record()
            record.setDescriptor(Descriptor(typeCode: OSType(kind)), forKeyword: AEKeyword(keyAEDesiredClass))
            record.setDescriptor(Descriptor(enumCode: OSType(form)), forKeyword: AEKeyword(keyAEKeyForm))
            record.setDescriptor(key, forKeyword: AEKeyword(keyAEKeyData))
            record.setDescriptor(container, forKeyword: AEKeyword(keyAEContainer))
            guard let object = record.coerce(toDescriptorType: DescType(typeObjectSpecifier)) else { throw AccessError.notes }
            return object
        }
        var all = OSType(kAEAll)
        let key = id.map { Descriptor(string: $0) } ?? Descriptor(descriptorType: DescType(typeAbsoluteOrdinal), bytes: &all, length: 4)
        guard let key else { throw AccessError.notes }
        let note = try specifier(0x6e6f7465, id == nil ? formAbsolutePosition : formUniqueID, key, in: .null()) // note
        let field = try specifier(cProperty, formPropertyID, Descriptor(typeCode: OSType(property)), in: note)
        let event = Descriptor(eventClass: AEEventClass(kAECoreSuite), eventID: AEEventID(kAEGetData),
            targetDescriptor: Self.target, returnID: AEReturnID(kAutoGenerateReturnID), transactionID: AETransactionID(kAnyTransactionID))
        event.setParam(field, forKeyword: AEKeyword(keyDirectObject))
        try Task.checkCancellation()
        let reply: Descriptor
        do {
            reply = try event.sendEvent(options: [.waitForReply, .neverInteract, .init(rawValue: UInt(kAEDoNotPromptForUserConsent))], timeout: 3)
        } catch let error as NSError where error.code == errAENoSuchObject {
            throw AccessError.missingNote
        } catch { throw AccessError.notes }
        if let code = reply.paramDescriptor(forKeyword: AEKeyword(keyErrorNumber))?.int32Value, code != 0 {
            throw Int(code) == errAENoSuchObject ? AccessError.missingNote : AccessError.notes
        }
        guard let value = reply.paramDescriptor(forKeyword: AEKeyword(keyDirectObject)) else { throw AccessError.notes }
        return value
    }
}
