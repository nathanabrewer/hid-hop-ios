import Foundation

/// A file that comes with an imported item. The bytes are read only when the
/// batch is applied, so a large export is never held in memory twice.
public struct ImportedAttachment {
    public let itemID: UUID
    public let name: String
    public let size: Int
    public let load: () throws -> Data
}

public struct ImportBatch {
    public var items: [VaultItem] = []
    public var attachments: [ImportedAttachment] = []
    public var warnings: [String] = []

    public init() {}

    public var vaultCounts: [(name: String, count: Int)] {
        Dictionary(grouping: items, by: \.vault).map { ($0.key, $0.value.count) }.sorted { $0.name < $1.name }
    }

    public var categoryCounts: [(category: ItemCategory, count: Int)] {
        Dictionary(grouping: items, by: \.category).map { ($0.key, $0.value.count) }
            .sorted { $0.count != $1.count ? $0.count > $1.count : $0.category.rawValue < $1.category.rawValue }
    }
}

public enum ImportError: Error, Equatable {
    case notAnExport(String)
}

/// Reads 1Password exports.
///
/// The `.1pux` format carries everything 1Password holds: every vault of every
/// account, all item categories, custom sections and fields, one-time-code
/// seeds, tags, favourites, archived items, password history and attached
/// files. All of it is kept. The CSV format is logins only; it is read too,
/// along with the CSV other managers and browsers write.
public enum OnePasswordImporter {
    public static let importerName = "1password"

    public static func read(fileURL: URL) throws -> ImportBatch {
        let data = try Data(contentsOf: fileURL, options: .mappedIfSafe)
        if fileURL.pathExtension.lowercased() == "csv" {
            return try readCSV(String(decoding: data, as: UTF8.self), vault: "Imported")
        }
        return try read1PUX(data)
    }

    // MARK: 1PUX

    private static let categories: [String: ItemCategory] = [
        "001": .login, "002": .creditCard, "003": .secureNote, "004": .identity, "005": .password,
        "006": .document, "100": .softwareLicense, "101": .bankAccount, "102": .database, "103": .driverLicense,
        "104": .outdoorLicense, "105": .membership, "106": .passport, "107": .rewardProgram,
        "108": .socialSecurityNumber, "109": .wirelessRouter, "110": .server, "111": .emailAccount,
        "112": .apiCredential, "113": .medicalRecord, "114": .sshKey, "115": .cryptoWallet,
    ]

    public static func read1PUX(_ data: Data) throws -> ImportBatch {
        let zip: ZipArchive
        do { zip = try ZipArchive(data: data) } catch { throw ImportError.notAnExport("This file is not a 1Password export.") }
        guard let entry = zip.entry(named: "export.data"),
              let root = try JSONSerialization.jsonObject(with: zip.extract(entry)) as? [String: Any],
              let accounts = root["accounts"] as? [[String: Any]] else {
            throw ImportError.notAnExport("This file has no 1Password data in it.")
        }

        var batch = ImportBatch()
        for account in accounts {
            let attrs = account["attrs"] as? [String: Any] ?? [:]
            let accountName = string(attrs["accountName"]).ifEmpty(string(attrs["name"])).ifEmpty(string(attrs["email"]))
            for vault in account["vaults"] as? [[String: Any]] ?? [] {
                var vaultName = string((vault["attrs"] as? [String: Any])?["name"]).ifEmpty("Imported")
                if accounts.count > 1, !accountName.isEmpty { vaultName += " (\(accountName))" }
                for raw in vault["items"] as? [[String: Any]] ?? [] {
                    read(item: raw, vault: vaultName, account: accountName, zip: zip, into: &batch)
                }
            }
        }
        return batch
    }

    private static func read(item raw: [String: Any], vault: String, account: String, zip: ZipArchive,
                             into batch: inout ImportBatch) {
        let overview = raw["overview"] as? [String: Any] ?? [:]
        let details = raw["details"] as? [String: Any] ?? [:]
        let uuid = string(raw["uuid"])
        let categoryID = string(raw["categoryUuid"])

        var item = VaultItem(vault: vault, category: categories[categoryID] ?? ItemCategory(rawValue: "1password-" + categoryID),
                             title: string(overview["title"]).ifEmpty("Untitled"))
        item.subtitle = string(overview["subtitle"])
        item.tags = (overview["tags"] as? [Any] ?? []).map { string($0) }.filter { !$0.isEmpty }
        item.favorite = number(raw["favIndex"]) != 0
        item.archived = string(raw["state"]) == "archived"
        item.createdAt = date(raw["createdAt"]) ?? Date()
        item.updatedAt = date(raw["updatedAt"]) ?? item.createdAt
        item.notes = string(details["notesPlain"])
        item.source = ItemSource(importer: importerName, uuid: uuid, account: account, vault: vault)

        // Websites: the primary one first, then the rest, without repeats.
        var urls: [ItemURL] = []
        let primary = string(overview["url"])
        if !primary.isEmpty { urls.append(ItemURL(url: primary)) }
        for u in overview["urls"] as? [[String: Any]] ?? [] {
            let url = string(u["url"])
            guard !url.isEmpty else { continue }
            if let i = urls.firstIndex(where: { $0.url == url }) {
                if urls[i].label.isEmpty { urls[i].label = string(u["label"]) }
            } else {
                urls.append(ItemURL(label: string(u["label"]), url: url))
            }
        }
        item.urls = urls

        // The saved web form: the username and password, and anything else
        // the form had, which is kept as its own section.
        var formFields: [ItemField] = []
        for f in details["loginFields"] as? [[String: Any]] ?? [] {
            let value = string(f["value"])
            let designation = string(f["designation"])
            if designation == "username", item.username.isEmpty { item.username = value; continue }
            if designation == "password", item.password.isEmpty { item.password = value; continue }
            guard !value.isEmpty else { continue }
            let title = string(f["name"]).ifEmpty(string(f["id"])).ifEmpty(designation)
            formFields.append(ItemField(title: title, value: value, kind: string(f["fieldType"]) == "P" ? .concealed : .text,
                                        sourceID: string(f["id"])))
        }
        if item.password.isEmpty { item.password = string(details["password"]) }   // Password items

        var files: [(name: String, documentID: String, size: Int)] = []
        if let doc = details["documentAttributes"] as? [String: Any] {
            files.append((string(doc["fileName"]), string(doc["documentId"]), number(doc["decryptedSize"])))
        }

        for s in details["sections"] as? [[String: Any]] ?? [] {
            var fields: [ItemField] = []
            for f in s["fields"] as? [[String: Any]] ?? [] {
                let title = string(f["title"])
                let sourceID = string(f["id"])
                guard let value = f["value"] as? [String: Any], let (type, v) = value.first else { continue }
                switch type {
                case "totp":
                    let seed = string(v)
                    if !seed.isEmpty, item.totp.isEmpty { item.totp = seed }
                    add(&fields, title.ifEmpty("one-time password"), seed, .totp, sourceID)
                case "concealed": add(&fields, title, string(v), .concealed, sourceID)
                case "url": add(&fields, title, string(v), .url, sourceID)
                case "email":
                    add(&fields, title, string((v as? [String: Any])?["email_address"] ?? v), .email, sourceID)
                case "phone": add(&fields, title, string(v), .phone, sourceID)
                case "date":
                    if let d = date(v) { add(&fields, title, dayFormatter.string(from: d), .date, sourceID) }
                case "monthYear":
                    let n = number(v)
                    if n > 0 { add(&fields, title, String(format: "%02d/%04d", n % 100, n / 100), .monthYear, sourceID) }
                case "address":
                    let a = v as? [String: Any] ?? [:]
                    let cityLine = [string(a["city"]), string(a["state"]), string(a["zip"])].filter { !$0.isEmpty }.joined(separator: " ")
                    let text = [string(a["street"]), cityLine, string(a["country"]).uppercased()]
                        .filter { !$0.isEmpty }.joined(separator: "\n")
                    add(&fields, title, text, .address, sourceID)
                case "sshKey":
                    let k = v as? [String: Any] ?? [:]
                    let meta = k["metadata"] as? [String: Any] ?? [:]
                    add(&fields, title.ifEmpty("private key"), string(k["privateKey"]).ifEmpty(string(meta["privateKey"])), .sshKey, sourceID)
                    add(&fields, "public key", string(meta["publicKey"]), .text, sourceID + ".public")
                    add(&fields, "fingerprint", string(meta["fingerprint"]), .text, sourceID + ".fingerprint")
                    add(&fields, "key type", string(meta["keyType"]), .text, sourceID + ".type")
                case "file":
                    let file = v as? [String: Any] ?? [:]
                    let name = string(file["fileName"])
                    files.append((name, string(file["documentId"]), number(file["decryptedSize"])))
                    add(&fields, title.ifEmpty("file"), name, .file, sourceID)
                case "creditCardNumber": add(&fields, title, string(v), .creditCardNumber, sourceID)
                case "creditCardType": add(&fields, title, string(v), .creditCardType, sourceID)
                case "menu", "gender": add(&fields, title, string(v), .menu, sourceID)
                case "reference": add(&fields, title, string(v), .reference, sourceID)
                case "string": add(&fields, title, string(v), .text, sourceID)
                default:
                    // A value type this build has not seen: keep its text.
                    add(&fields, title, string(v), FieldKind(rawValue: type), sourceID)
                }
            }
            if !fields.isEmpty { item.sections.append(ItemSection(title: string(s["title"]), fields: fields)) }
        }
        if !formFields.isEmpty { item.sections.append(ItemSection(title: "Saved form details", fields: formFields)) }

        for h in details["passwordHistory"] as? [[String: Any]] ?? [] {
            let value = string(h["value"])
            if !value.isEmpty { item.passwordHistory.append(PasswordHistoryEntry(value: value, date: date(h["time"]) ?? item.updatedAt)) }
        }

        for file in files where !file.documentID.isEmpty {
            // Files are stored as files/<documentId>__<fileName>.
            guard let entry = zip.entries.first(where: { $0.name.hasPrefix("files/\(file.documentID)__") }) else {
                batch.warnings.append("The file \"\(file.name)\" of \"\(item.title)\" is not in the export.")
                continue
            }
            let name = file.name.ifEmpty(String(entry.name.dropFirst("files/\(file.documentID)__".count)))
            batch.attachments.append(ImportedAttachment(itemID: item.id, name: name, size: entry.uncompressedSize,
                                                        load: { try zip.extract(entry) }))
        }
        batch.items.append(item)
    }

    private static func add(_ fields: inout [ItemField], _ title: String, _ value: String, _ kind: FieldKind, _ sourceID: String) {
        guard !value.isEmpty else { return }
        fields.append(ItemField(title: title, value: value, kind: kind, sourceID: sourceID))
    }

    // MARK: CSV

    /// Reads a login CSV. Columns are found by their header names, so the
    /// exports of 1Password, Chrome, Bitwarden and LastPass all work.
    public static func readCSV(_ text: String, vault: String) throws -> ImportBatch {
        var rows = CSV.parse(text)
        guard rows.count >= 1 else { throw ImportError.notAnExport("This file is empty.") }
        let header = rows.removeFirst().map { $0.lowercased().trimmingCharacters(in: .whitespaces) }
        func column(_ names: String...) -> Int? { names.lazy.compactMap { header.firstIndex(of: $0) }.first }
        let title = column("title", "name"), url = column("url", "website", "login_uri", "urls")
        let username = column("username", "login_username", "user"), password = column("password", "login_password")
        let totp = column("otpauth", "totp", "login_totp", "one-time password"), notes = column("notes", "note", "extra")
        let tags = column("tags", "grouping", "folder"), favorite = column("favorite", "fav"), archived = column("archived")
        guard password != nil || username != nil else {
            throw ImportError.notAnExport("This CSV has no username or password column.")
        }

        var batch = ImportBatch()
        for row in rows where row.contains(where: { !$0.isEmpty }) {
            func cell(_ i: Int?) -> String { i.flatMap { $0 < row.count ? row[$0] : nil } ?? "" }
            let address = cell(url)
            var item = VaultItem(vault: vault, title: cell(title).ifEmpty(SiteAddress(address)?.host ?? "Untitled"))
            item.urls = address.isEmpty ? [] : [ItemURL(url: address)]
            item.username = cell(username)
            item.password = cell(password)
            item.totp = cell(totp)
            item.notes = cell(notes)
            item.tags = cell(tags).split(whereSeparator: { $0 == "," || $0 == ";" })
                .map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            item.favorite = ["true", "1", "yes"].contains(cell(favorite).lowercased())
            item.archived = ["true", "1", "yes"].contains(cell(archived).lowercased())
            item.category = item.password.isEmpty && item.username.isEmpty ? .secureNote : .login
            // No stable id in a CSV: the same title, username and website is the same login.
            item.source = ItemSource(importer: "csv", uuid: [item.title, item.username, address].joined(separator: "\u{1}"),
                                     vault: vault)
            batch.items.append(item)
        }
        return batch
    }

    // MARK: Loose JSON values

    private static func string(_ v: Any?) -> String {
        switch v {
        case let s as String: return s
        case let n as NSNumber: return n.stringValue
        case let d as [String: Any]:
            return (try? JSONSerialization.data(withJSONObject: d, options: [.sortedKeys]))
                .map { String(decoding: $0, as: UTF8.self) } ?? ""
        default: return ""
        }
    }

    private static func number(_ v: Any?) -> Int {
        switch v {
        case let n as NSNumber: return n.intValue
        case let s as String: return Int(s) ?? 0
        default: return 0
        }
    }

    private static func date(_ v: Any?) -> Date? {
        let n = number(v)
        return n > 0 ? Date(timeIntervalSince1970: TimeInterval(n)) : nil
    }

    private static let dayFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "UTC")
        f.dateFormat = "yyyy-MM-dd"
        return f
    }()
}

private extension String {
    func ifEmpty(_ other: @autoclosure () -> String) -> String { isEmpty ? other() : self }
}

/// RFC 4180 CSV: quoted cells, doubled quotes, and line breaks inside quotes.
public enum CSV {
    public static func parse(_ text: String) -> [[String]] {
        var rows: [[String]] = []
        var row: [String] = []
        var cell = ""
        var quoted = false
        var chars = Array(text.unicodeScalars)
        if chars.first == "\u{FEFF}" { chars.removeFirst() }
        var i = 0
        while i < chars.count {
            let c = chars[i]
            if quoted {
                if c == "\"" {
                    if i + 1 < chars.count, chars[i + 1] == "\"" { cell.unicodeScalars.append("\""); i += 1 }
                    else { quoted = false }
                } else {
                    cell.unicodeScalars.append(c)
                }
            } else if c == "\"" {
                quoted = true
            } else if c == "," {
                row.append(cell); cell = ""
            } else if c == "\n" || c == "\r" {
                if c == "\r", i + 1 < chars.count, chars[i + 1] == "\n" { i += 1 }
                row.append(cell); cell = ""
                rows.append(row); row = []
            } else {
                cell.unicodeScalars.append(c)
            }
            i += 1
        }
        if !cell.isEmpty || !row.isEmpty { row.append(cell); rows.append(row) }
        return rows
    }
}
