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

    // Putanja do ugrađenog OpenSC drivera unutar .app paketa (Resources/opensc)
    private static var bundledOpenscDir: URL? {
        Bundle.main.resourceURL?.appendingPathComponent("opensc")
    }

    static var bundledDriverPath: String? {
        bundledOpenscDir?.appendingPathComponent("opensc-pkcs11.so").path
    }

    // Prvo provjerava službene drivere na sustavu, a zatim ugrađeni OpenSC
    private static func resolveDriverPaths(_ externalPaths: [String]) -> [String] {
        var allPaths = externalPaths
        if let bundled = bundledDriverPath {
            allPaths.append(bundled)
        }
        return allPaths
    }
    init(driverPaths: [String], pin: String) throws {
        self.savedPin = pin
        let resolvedPaths = Self.resolveDriverPaths(driverPaths)

        try Self.serialQueue.sync {
            if let existingFn = Self.sharedFnList, Self.isInitialized {
                self.fnList = existingFn
            } else {
                guard let validPath = resolvedPaths.first(where: { FileManager.default.fileExists(atPath: $0) }) else {
                    throw PKCS11Error.driverNotFound(resolvedPaths.joined(separator: "\n"))
                }

                guard let handle = dlopen(validPath, RTLD_NOW | RTLD_LOCAL) else {
                    let err = String(cString: dlerror())
                    throw PKCS11Error.driverNotFound("\(validPath)\n(dlopen greška: \(err))")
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

            let handles: [CK_OBJECT_HANDLE] = try withUnsafeMutableBytes(of: &certClass) { classPtr in
                var template = [
                    CK_ATTRIBUTE(
                        type: CKA_CLASS,
                        pValue: classPtr.baseAddress,
                        ulValueLen: CK_ULONG(MemoryLayout<CK_OBJECT_CLASS>.size)
                    )
                ]

                guard fnList.pointee.C_FindObjectsInit(sessionHandle, &template, 1) == CKR_OK else {
                    throw PKCS11Error.noQualifiedCertificate
                }

                var foundHandles = [CK_OBJECT_HANDLE]()
                var found: CK_ULONG = 0
                repeat {
                    var batch = [CK_OBJECT_HANDLE](repeating: 0, count: 16)
                    if fnList.pointee.C_FindObjects(sessionHandle, &batch, 16, &found) == CKR_OK, found > 0 {
                        foundHandles.append(contentsOf: batch.prefix(Int(found)))
                    }
                } while found > 0

                _ = fnList.pointee.C_FindObjectsFinal(sessionHandle)
                return foundHandles
            }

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
    func signData(dataToSign: Data, cert: CertCandidate, isDryRun: Bool) throws -> Data {
        if isDryRun {
            return Data(repeating: 0, count: cert.isEC ? 104 : 256)
        }

        return try Self.serialQueue.sync {
            // 1. Potpuni reset PKCS#11 drivera (eliminira 0x91 CKR_OPERATION_ACTIVE)
            _ = fnList.pointee.C_Finalize(nil)
            var initArgs = CK_C_INITIALIZE_ARGS(
                CreateMutex: nil,
                DestroyMutex: nil,
                LockMutex: nil,
                UnlockMutex: nil,
                flags: CKF_OS_LOCKING_OK,
                pReserved: nil
            )
            let initRv = withUnsafeMutablePointer(to: &initArgs) { ptr in
                fnList.pointee.C_Initialize(ptr)
            }
            guard initRv == CKR_OK || initRv == 0x00000191 else {
                throw PKCS11Error.initFailed(initRv)
            }

            let slot = CK_SLOT_ID(cert.slotId)
            var newSession: CK_SESSION_HANDLE = 0
            let openRv = fnList.pointee.C_OpenSession(slot, CKF_SERIAL_SESSION, nil, nil, &newSession)
            guard openRv == CKR_OK else {
                throw PKCS11Error.pkcs11Code("C_OpenSession(Sign)", openRv)
            }
            self.sessionHandle = newSession

            var pinBytes = Array(savedPin.utf8)
            let loginRv = pinBytes.withUnsafeMutableBufferPointer { ptr in
                fnList.pointee.C_Login(sessionHandle, CKU_USER, ptr.baseAddress, CK_ULONG(ptr.count))
            }
            guard loginRv == CKR_OK || loginRv == CKR_USER_ALREADY_LOGGED_IN else {
                throw PKCS11Error.pkcs11Code("C_Login(Sign)", loginRv)
            }

            // 2. Pronađi privatni ključ po CKA_ID (bez CKA_SIGN filtera koji ponekad blokira pretragu)
            var keyClass = CKO_PRIVATE_KEY
            var idBytes = Array(cert.id)

            let keyHandle: CK_OBJECT_HANDLE = try withUnsafeMutableBytes(of: &keyClass) { classPtr in
                try idBytes.withUnsafeMutableBytes { idPtr in
                    var template = [
                        CK_ATTRIBUTE(
                            type: CKA_CLASS,
                            pValue: classPtr.baseAddress,
                            ulValueLen: CK_ULONG(MemoryLayout<CK_OBJECT_CLASS>.size)
                        ),
                        CK_ATTRIBUTE(
                            type: CKA_ID,
                            pValue: idPtr.baseAddress,
                            ulValueLen: CK_ULONG(idPtr.count)
                        )
                    ]

                    guard fnList.pointee.C_FindObjectsInit(sessionHandle, &template, 2) == CKR_OK else {
                        throw PKCS11Error.pkcs11Code("C_FindObjectsInit(Key)", 0)
                    }

                    var foundKey: CK_OBJECT_HANDLE = 0
                    var foundCount: CK_ULONG = 0
                    let findRv = fnList.pointee.C_FindObjects(sessionHandle, &foundKey, 1, &foundCount)
                    _ = fnList.pointee.C_FindObjectsFinal(sessionHandle)

                    guard findRv == CKR_OK, foundCount > 0 else {
                        throw PKCS11Error.pkcs11Code("Potpisni ključ nije pronađen", findRv)
                    }
                    return foundKey
                }
            }

            // 3. Pripremi hash i mehanizam
            let digest = dataToSign.count == 32 ? dataToSign : Data(SHA256.hash(data: dataToSign))
            let payload: Data
            var mechanismType: CK_MECHANISM_TYPE

            if cert.isEC {
                payload = digest
                mechanismType = CK_MECHANISM_TYPE(CKM_ECDSA)
            } else {
                let sha256Prefix = Data([
                    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
                    0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
                    0x00, 0x04, 0x20
                ])
                payload = sha256Prefix + digest
                mechanismType = CK_MECHANISM_TYPE(CKM_RSA_PKCS)
            }

            print("DEBUG SIGN -> slot: \(cert.slotId), isEC: \(cert.isEC), keyHandle: \(keyHandle), mech: 0x\(String(mechanismType, radix: 16))")

            var mechanism = CK_MECHANISM(mechanism: mechanismType, pParameter: nil, ulParameterLen: 0)
            let signInitRv = fnList.pointee.C_SignInit(sessionHandle, &mechanism, keyHandle)
            guard signInitRv == CKR_OK else {
                throw PKCS11Error.pkcs11Code("C_SignInit", signInitRv)
            }

            // 4. Kontekstualni PIN za Certilia / eOI potpisni certifikat
            _ = pinBytes.withUnsafeMutableBufferPointer { ptr in
                fnList.pointee.C_Login(sessionHandle, CKU_CONTEXT_SPECIFIC, ptr.baseAddress, CK_ULONG(ptr.count))
            }

            var inBytes = Array(payload)
            var sigBuf = [UInt8](repeating: 0, count: 512)
            var sigLen: CK_ULONG = CK_ULONG(sigBuf.count)

            let signRv = inBytes.withUnsafeMutableBufferPointer { inPtr in
                sigBuf.withUnsafeMutableBufferPointer { outPtr in
                    fnList.pointee.C_Sign(sessionHandle, inPtr.baseAddress, CK_ULONG(inPtr.count), outPtr.baseAddress, &sigLen)
                }
            }
            guard signRv == CKR_OK else {
                throw PKCS11Error.pkcs11Code("C_Sign", signRv)
            }

            let rawSig = Data(sigBuf.prefix(Int(sigLen)))

            if cert.isEC {
                return Self.encodeECDSARawToDER(rawSig)
            }
            return rawSig
        }
    }


    private static func encodeECDSARawToDER(_ raw: Data) -> Data {
        let half = raw.count / 2
        guard half > 0, raw.count == half * 2 else { return raw }

        func derInt(_ bytes: Data) -> Data {
            var b = Array(bytes)
            while b.count > 1 && b[0] == 0 { b.removeFirst() }
            if let first = b.first, first & 0x80 != 0 { b.insert(0x00, at: 0) }
            return Data([0x02, UInt8(b.count)] + b)
        }

        let rDER = derInt(raw.prefix(half))
        let sDER = derInt(raw.suffix(half))
        let seq = rDER + sDER
        return Data([0x30, UInt8(seq.count)] + seq)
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

