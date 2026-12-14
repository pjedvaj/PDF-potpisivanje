import SwiftUI
import UniformTypeIdentifiers

enum CardDriverType: String, CaseIterable, Identifiable {
    case certilia = "AKD Certilia"
    case safenet = "Thales SafeNet"

    var id: String { rawValue }

    var dylibPaths: [String] {
        switch self {
        case .certilia:
            return [
                "/Applications/CertiliaMiddleware.app/Contents/pkcs11/libCertiliaPkcs11.dylib",
                "/usr/local/lib/libCertiliaPkcs11.dylib"
            ]
        case .safenet:
            return [
                "/usr/local/lib/libeTPkcs11.dylib",
                "/Library/Frameworks/eToken.framework/Versions/A/libeTPkcs11.dylib"
            ]
        }
    }
}

struct ContentView: View {
    @State private var selectedDriver: CardDriverType = .certilia
    @State private var pin: String = ""
    @State private var addVisualStamp: Bool = true
    @State private var useTSA: Bool = true

    @State private var selectedPDFURL: URL?
    @State private var activeSession: PKCS11Session?
    @State private var certificates: [CertCandidate] = []
    @State private var selectedCert: CertCandidate?

    @State private var isBusy: Bool = false
    @State private var statusMessage: String = "Dovuci ili odaberi PDF datoteku."
    @State private var isErrorStatus: Bool = false
    @State private var isTargeted: Bool = false

    var body: some View {
        VStack(spacing: 18) {
            Text("Potpisivanje PDF dokumenata")
                .font(.title2.bold())

            ZStack {
                RoundedRectangle(cornerRadius: 12)
                    .strokeBorder(
                        isTargeted ? Color.accentColor : Color.secondary.opacity(0.4),
                        style: StrokeStyle(lineWidth: 2, dash: Array(repeating: 6, count: 1))
                    )
                    .background(
                        RoundedRectangle(cornerRadius: 12)
                            .fill(isTargeted ? Color.accentColor.opacity(0.08) : Color.secondary.opacity(0.04))
                    )

                VStack(spacing: 8) {
                    Image(systemName: selectedPDFURL == nil ? "doc.badge.plus" : "doc.text.fill")
                        .font(.system(size: 32))
                        .foregroundStyle(selectedPDFURL == nil ? .secondary : Color.accentColor)

                    Text(selectedPDFURL?.lastPathComponent ?? "Dovuci PDF datoteku")
                        .font(.headline)

                    Button("Odaberi") {
                        pickPDFFile()
                    }
                    .buttonStyle(.bordered)
                }
                .padding()
            }
            .frame(height: 130)
            .onDrop(of: [.fileURL], isTargeted: $isTargeted) { providers in
                handleDrop(providers: providers)
            }

            Form {
                Picker("Uređaj:", selection: $selectedDriver) {
                    ForEach(CardDriverType.allCases) { driver in
                        Text(driver.rawValue).tag(driver)
                    }
                }
                .onChange(of: selectedDriver) { _ in
                    activeSession = nil
                    certificates = []
                    selectedCert = nil
                    statusMessage = "Odabran uređaj: \(selectedDriver.rawValue)"
                    isErrorStatus = false
                }

                HStack {
                    SecureField("Potpisni PIN", text: $pin)
                    Button("Učitaj certifikate") {
                        Task { await loadCertificates() }
                    }
                    .disabled(pin.isEmpty || isBusy)
                }

                if !certificates.isEmpty {
                    Picker("Certifikat:", selection: $selectedCert) {
                        ForEach(certificates) { cert in
                            Text(cert.opis).tag(Optional(cert))
                        }
                    }
                }

                Toggle("Dodaj potpis na novu stranicu", isOn: $addVisualStamp)
                Toggle("Uključi vremenski žig (PAdES-B-T)", isOn: $useTSA)
            }
            .formStyle(.grouped)

            HStack {
                if isBusy {
                    ProgressView()
                        .controlSize(.small)
                }

                Text(statusMessage)
                    .font(.callout)
                    .foregroundStyle(isErrorStatus ? .red : .secondary)
                    .lineLimit(2)

                Spacer()

                Button("Potpiši PDF") {
                    Task { await signDocument() }
                }
                .buttonStyle(.borderedProminent)
                .disabled(selectedPDFURL == nil || selectedCert == nil || pin.isEmpty || isBusy)
            }
        }
        .padding(20)
        .frame(width: 560, height: 480)
    }
    private func pickPDFFile() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.pdf]
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK {
            selectedPDFURL = panel.url
            statusMessage = "Spreman za potpisivanje: \(panel.url?.lastPathComponent ?? "")"
            isErrorStatus = false
        }
    }

    private func handleDrop(providers: [NSItemProvider]) -> Bool {
        guard let provider = providers.first else { return false }
        provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
            guard let data = item as? Data,
                  let url = URL(dataRepresentation: data, relativeTo: nil),
                  url.pathExtension.lowercased() == "pdf" else { return }
            DispatchQueue.main.async {
                self.selectedPDFURL = url
                self.statusMessage = "Učitan PDF: \(url.lastPathComponent)"
                self.isErrorStatus = false
            }
        }
        return true
    }

    @MainActor
    private func loadCertificates() async {
        isBusy = true
        isErrorStatus = false
        statusMessage = "Povezivanje s uređajem..."
        defer { isBusy = false }

        do {
            let driverPaths = selectedDriver.dylibPaths
            let currentPin = pin

            let result = try await Task.detached(priority: .userInitiated) {
                let session = try PKCS11Session(driverPaths: driverPaths, pin: currentPin)
                let certs = try session.fetchQualifiedCertificates()
                return (session, certs)
            }.value

            self.activeSession = result.0
            self.certificates = result.1
            self.selectedCert = result.1.first
            self.statusMessage = "Pronađeno certifikata: \(result.1.count)"
        } catch {
            self.activeSession = nil
            self.isErrorStatus = true
            self.statusMessage = error.localizedDescription
        }
    }

    @MainActor
    private func signDocument() async {
        guard let inputURL = selectedPDFURL, let cert = selectedCert else { return }

        let savePanel = NSSavePanel()
        savePanel.allowedContentTypes = [.pdf]
        let baseName = inputURL.deletingPathExtension().lastPathComponent
        savePanel.nameFieldStringValue = "\(baseName)_potpisano.pdf"

        guard savePanel.runModal() == .OK, let outputURL = savePanel.url else { return }

        isBusy = true
        isErrorStatus = false
        statusMessage = "Potpisivanje dokumenta u tijeku..."
        defer { isBusy = false }

        do {
            var activeTSA: TSAServer? = nil
            if useTSA {
                statusMessage = "Provjera TSA poslužitelja..."
                activeTSA = await TSAService.findActiveTSA()
            }

            statusMessage = "Potpisivanje na uređaju..."

            let stampPNG = StampGenerator.generateStampPNG(
                ime: cert.ime,
                izdavatelj: cert.izdavatelj,
                tsaUsed: activeTSA?.name,
                addStamp: addVisualStamp
            )

            let driverPaths = selectedDriver.dylibPaths
            let currentPin = pin
            let tsaURLString = activeTSA?.url
            let addStampFlag = addVisualStamp
            let existingSession = activeSession

            let updatedSession = try await Task.detached(priority: .userInitiated) {
                let session = try existingSession ?? PKCS11Session(driverPaths: driverPaths, pin: currentPin)
                var usedTSA: NSString? = nil

                try PAdESSignerBridge.signPDF(
                    atPath: inputURL.path,
                    outputPath: outputURL.path,
                    certificateDER: cert.derData,
                    addStamp: addStampFlag,
                    stampPNGData: stampPNG,
                    tsaURL: tsaURLString,
                    usedTSAOut: &usedTSA
                ) { dataToSign, isDryRun, errorPtr in
                    do {
                        return try session.signData(
                            dataToSign: dataToSign,
                            cert: cert,
                            isDryRun: isDryRun
                        )
                    } catch {
                        errorPtr?.pointee = error as NSError
                        return nil
                    }
                }

                return session
            }.value

            self.activeSession = updatedSession
            statusMessage = "Uspješno potpisano i spremljeno!"
            NSWorkspace.shared.activateFileViewerSelecting([outputURL])
        } catch {
            isErrorStatus = true
            statusMessage = error.localizedDescription
        }
    }
}

