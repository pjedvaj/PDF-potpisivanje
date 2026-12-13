import Foundation

struct TSAServer: Identifiable {
    let id = UUID()
    let name: String
    let url: String
}

enum TSAService {
    static let servers: [TSAServer] = [
        TSAServer(name: "Belgium eID TSA", url: "http://tsa.belgium.be/connect"),
        TSAServer(name: "ACCV TSA (ES)", url: "http://tss.accv.es:8318/tsa"),
        TSAServer(name: "Baltstamp TSA (LT)", url: "http://tsa.baltstamp.lt")
    ]

    // Minimalni valjani ASN.1 DER RFC 3161 TimeStampReq za SHA-256 (32 bajta nula)
    private static let testTSQ = Data([
        0x30, 0x39, 0x02, 0x01, 0x01, 0x30, 0x31, 0x30,
        0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
        0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x01, 0xff
    ])

    static func findActiveTSA() async -> TSAServer? {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 2.5
        config.timeoutIntervalForResource = 2.5
        let session = URLSession(configuration: config)

        for server in servers {
            guard let url = URL(string: server.url) else { continue }
            var request = URLRequest(url: url)
            request.httpMethod = "POST"
            request.setValue("application/timestamp-query", forHTTPHeaderField: "Content-Type")
            request.httpBody = testTSQ

            do {
                let (data, response) = try await session.data(for: request)
                if let http = response as? HTTPURLResponse,
                   http.statusCode == 200,
                   !data.isEmpty {
                    print("DEBUG TSA -> Aktivan TSA: \(server.name) (\(server.url))")
                    return server
                }
            } catch {
                print("DEBUG TSA -> \(server.name) nedostupan: \(error.localizedDescription)")
                continue
            }
        }
        return nil
    }
}

