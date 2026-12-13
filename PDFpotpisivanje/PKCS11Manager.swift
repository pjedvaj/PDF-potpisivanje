import Foundation
import CryptoKit
import Security

struct CertCandidate: Identifiable, Hashable {
    let id: Data
    let slotId: UInt
    let isEC: Bool
    let ime: String
    let istjece: Date
    let izdavatelj: String
    let opis: String
    let derData: Data
}

enum PKCS11Error: LocalizedError {
    case driverNotFound(String)
    case symbolLoadFailed
    case initFailed(UInt)
    case noCardInserted
    case pinIncorrect
    case pinLocked
    case noQualifiedCertificate
    case pkcs11Code(String, UInt)

    var errorDescription: String? {
        switch self {
        case .driverNotFound(let paths):
            return "Driver nije pronađen ni na jednoj putanji:\n\(paths)"
        case .symbolLoadFailed:
            return "Neuspjelo učitavanje C_GetFunctionList iz drivera."
        case .initFailed(let rv):
            return "Greška pri inicijalizaciji PKCS#11 drivera (kod: \(rv))."
        case .noCardInserted:
            return "Nije pronađena nijedna umetnuta kartica ili USB."
        case .pinIncorrect:
            return "Pogrešan potpisni PIN."
        case .pinLocked:
            return "Kartica je zaključana!"
        case .noQualifiedCertificate:
            return "Nije pronađen kvalificirani potpisni certifikat (non_repudiation)."
        case .pkcs11Code(let step, let rv):
            return "PKCS#11 greška u koraku \(step) (kod: 0x\(String(rv, radix: 16)))."
        }
    }
}

final class PKCS11Session {
    private static let serialQueue = DispatchQueue(label: "hr.pkcs11.serial.queue")
    private static var sharedDylibHandle: UnsafeMutableRawPointer?
    private static var sharedFnList: UnsafeMutablePointer<CK_FUNCTION_LIST>?
    private static var isInitialized = false

    private var fnList: UnsafeMutablePointer<CK_FUNCTION_LIST>!
    private var sessionHandle: CK_SESSION_HANDLE = 0
    private var activeSlotId: UInt = 1
    private let savedPin: String

    init(driverPaths: [String], pin: String) throws {
        self.savedPin = pin

        try Self.serialQueue.sync {
            if let existingFn = Self.sharedFnList, Self.isInitialized {
                self.fnList = existingFn
            } else {
                guard let validPath = driverPaths.first(where: { FileManager.default.fileExists(atPath: $0) }) else {
                    throw PKCS11Error.driverNotFound(driverPaths.joined(separator: "\n"))
                }

                guard let handle = dlopen(validPath, RTLD_NOW | RTLD_LOCAL) else {
                    throw PKCS11Error.driverNotFound(validPath)
                }
                Self.sharedDylibHandle = handle

                guard let sym = dlsym(handle, "C_GetFunctionList") else {
                    throw PKCS11Error.symbolLoadFailed
                }

                let getFunctionList = unsafeBitCast(sym, to: CK_C_GetFunctionList.self)
                var listPtr: CK_FUNCTION_LIST_PTR?
                guard getFunctionList(&listPtr) == CKR_OK, let validList = listPtr else {
                    throw PKCS11Error.symbolLoadFailed
                }

                var initArgs = CK_C_INITIALIZE_ARGS(
                    CreateMutex: nil,
                    DestroyMutex: nil,
                    LockMutex: nil,
                    UnlockMutex: nil,
                    flags: CKF_OS_LOCKING_OK,
                    pReserved: nil
                )
                let initRv = withUnsafeMutablePointer(to: &initArgs) { ptr in
                    validList.pointee.C_Initialize(ptr)
                }

                if initRv != CKR_OK && initRv != 0x00000191 {
                    throw PKCS11Error.initFailed(initRv)
                }

                Self.sharedFnList = validList
                Self.isInitialized = true
                self.fnList = validList
            }

            var slotCount: CK_ULONG = 0
            guard fnList.pointee.C_GetSlotList(1, nil, &slotCount) == CKR_OK, slotCount > 0 else {
                throw PKCS11Error.noCardInserted
            }

            var slots = [CK_SLOT_ID](repeating: 0, count: Int(slotCount))
            guard fnList.pointee.C_GetSlotList(1, &slots, &slotCount) == CKR_OK else {
                throw PKCS11Error.noCardInserted
            }

            var targetSlot = slots[0]
            for slot in slots {
                var tokenInfo = CK_TOKEN_INFO()
                if fnList.pointee.C_GetTokenInfo(slot, &tokenInfo) == CKR_OK {
                    let label = withUnsafeBytes(of: tokenInfo.label) { raw -> String in
                        String(bytes: raw, encoding: .utf8)?
                            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                    }
                    let low = label.lowercased()
                    if low.contains("sign") || low.contains("potpis") {
                        targetSlot = slot
                        break
                    }
                }
            }

            self.activeSlotId = UInt(targetSlot)
            _ = fnList.pointee.C_CloseAllSessions(targetSlot)

            let openRv = fnList.pointee.C_OpenSession(
                targetSlot,
                CKF_SERIAL_SESSION,
                nil,
                nil,
                &sessionHandle
            )
            guard openRv == CKR_OK else {
                throw PKCS11Error.pkcs11Code("C_OpenSession", openRv)
            }

            var pinBytes = Array(pin.utf8)
            let loginRv = pinBytes.withUnsafeMutableBufferPointer { ptr in
                fnList.pointee.C_Login(sessionHandle, CKU_USER, ptr.baseAddress, CK_ULONG(ptr.count))
            }

            if loginRv == CKR_PIN_INCORRECT {
                throw PKCS11Error.pinIncorrect
            } else if loginRv == CKR_PIN_LOCKED {
                throw PKCS11Error.pinLocked
            } else if loginRv != CKR_OK && loginRv != CKR_USER_ALREADY_LOGGED_IN {
                throw PKCS11Error.pkcs11Code("C_Login", loginRv)
            }
        }
    }
    private static func isECDSACertificate(derData: Data) -> Bool {
        guard let secCert = SecCertificateCreateWithData(nil, derData as CFData),
              let secKey = SecCertificateCopyKey(secCert),
              let attrs = SecKeyCopyAttributes(secKey) as? [CFString: Any],
              let keyType = attrs[kSecAttrKeyType] as? String else {
            return false
        }
        return keyType == (kSecAttrKeyTypeECSECPrimeRandom as String)
    }

    func fetchQualifiedCertificates() throws -> [CertCandidate] {
        return try Self.serialQueue.sync {
            var certClass = CKO_CERTIFICATE
            var template = [
                CK_ATTRIBUTE(
                    type: CKA_CLASS,
                    pValue: &certClass,
                    ulValueLen: CK_ULONG(MemoryLayout<CK_OBJECT_CLASS>.size)
                )
            ]

            guard fnList.pointee.C_FindObjectsInit(sessionHandle, &template, 1) == CKR_OK else {
                throw PKCS11Error.noQualifiedCertificate
            }

            var handles = [CK_OBJECT_HANDLE]()
            var found: CK_ULONG = 0
            repeat {
                var batch = [CK_OBJECT_HANDLE](repeating: 0, count: 16)
                if fnList.pointee.C_FindObjects(sessionHandle, &batch, 16, &found) == CKR_OK, found > 0 {
                    handles.append(contentsOf: batch.prefix(Int(found)))
                }
            } while found > 0

            _ = fnList.pointee.C_FindObjectsFinal(sessionHandle)

            var candidates: [CertCandidate] = []
            let df = DateFormatter()
            df.dateFormat = "dd.MM.yyyy."

            for obj in handles {
                var attrs = [
                    CK_ATTRIBUTE(type: CKA_ID, pValue: nil, ulValueLen: 0),
                    CK_ATTRIBUTE(type: CKA_VALUE, pValue: nil, ulValueLen: 0)
                ]
                guard fnList.pointee.C_GetAttributeValue(sessionHandle, obj, &attrs, 2) == CKR_OK else { continue }

                var idBuf = [UInt8](repeating: 0, count: Int(attrs[0].ulValueLen))
                var valBuf = [UInt8](repeating: 0, count: Int(attrs[1].ulValueLen))

                idBuf.withUnsafeMutableBytes { idPtr in
                    valBuf.withUnsafeMutableBytes { valPtr in
                        attrs[0].pValue = idPtr.baseAddress
                        attrs[1].pValue = valPtr.baseAddress
                        _ = fnList.pointee.C_GetAttributeValue(sessionHandle, obj, &attrs, 2)
                    }
                }

                let derData = Data(valBuf)
                let idData = Data(idBuf)

                if let info = PAdESSignerBridge.inspectCertificateDER(derData), info.isNonRepudiation {
                    let ecFlag = Self.isECDSACertificate(derData: derData)
                    var parts = [info.commonName]
                    if !info.title.isEmpty { parts.append("(\(info.title))") }
                    if !info.organization.isEmpty { parts.append("- \(info.organization)") }
                    parts.append(ecFlag ? "[ECDSA]" : "[RSA]")
                    parts.append("[vrijedi do \(df.string(from: info.notAfter))]")

                    candidates.append(CertCandidate(
                        id: idData,
                        slotId: self.activeSlotId,
                        isEC: ecFlag,
                        ime: info.commonName,
                        istjece: info.notAfter,
                        izdavatelj: info.issuer,
                        opis: parts.joined(separator: " "),
                        derData: derData
                    ))
                }
            }

            if candidates.isEmpty {
                throw PKCS11Error.noQualifiedCertificate
            }

            return candidates.sorted { $0.istjece > $1.istjece }
        }
    }

    static func signWithTool(
        dataToSign: Data,
        cert: CertCandidate,
        driverPaths: [String],
        pin: String,
        isDryRun: Bool
    ) throws -> Data {
        if isDryRun {
            return Data(repeating: 0, count: cert.isEC ? 104 : 256)
        }

        let digest = dataToSign.count == 32 ? dataToSign : Data(SHA256.hash(data: dataToSign))
        let payload: Data
        let mechanism: String

        if cert.isEC {
            payload = digest
            mechanism = "ECDSA"
        } else {
            let sha256Prefix = Data([
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
                0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
                0x00, 0x04, 0x20
            ])
            payload = sha256Prefix + digest
            mechanism = "RSA-PKCS"
        }

        let toolPaths = ["/opt/homebrew/bin/pkcs11-tool", "/usr/local/bin/pkcs11-tool"]
        guard let toolPath = toolPaths.first(where: { FileManager.default.fileExists(atPath: $0) }) else {
            throw PKCS11Error.driverNotFound("pkcs11-tool nije pronađen (instaliraj: brew install opensc)")
        }

        guard let modulePath = driverPaths.first(where: { FileManager.default.fileExists(atPath: $0) }) else {
            throw PKCS11Error.driverNotFound(driverPaths.joined(separator: "\n"))
        }

        let idHex = cert.id.map { String(format: "%02x", $0) }.joined()
        let tempDir = FileManager.default.temporaryDirectory
        let inFile = tempDir.appendingPathComponent(UUID().uuidString + ".in")
        let outFile = tempDir.appendingPathComponent(UUID().uuidString + ".sig")

        defer {
            try? FileManager.default.removeItem(at: inFile)
            try? FileManager.default.removeItem(at: outFile)
        }

        try payload.write(to: inFile)

        var args = [
            "--module", modulePath,
            "--slot", String(cert.slotId),
            "--login",
            "--pin", pin,
            "--sign",
            "--id", idHex,
            "--mechanism", mechanism,
            "--input-file", inFile.path,
            "--output-file", outFile.path
        ]

        if cert.isEC {
            args.append(contentsOf: ["--signature-format", "openssl"])
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: toolPath)
        process.arguments = args

        let errPipe = Pipe()
        process.standardError = errPipe

        try process.run()
        process.waitUntilExit()

        guard process.terminationStatus == 0,
              let signature = try? Data(contentsOf: outFile),
              !signature.isEmpty else {
            let errText = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? "Nepoznata greška"
            throw PKCS11Error.pkcs11Code("pkcs11-tool: \(errText)", UInt(process.terminationStatus))
        }

        return signature
    }

    deinit {
        if sessionHandle != 0 {
            Self.serialQueue.sync {
                _ = fnList.pointee.C_Logout(sessionHandle)
                _ = fnList.pointee.C_CloseSession(sessionHandle)
            }
        }
    }
}

