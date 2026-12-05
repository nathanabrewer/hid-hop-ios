import Foundation

/// What kind of record an item is. Stored as a string so a category this
/// build does not know (from a newer app or an import) survives a rewrite.
public struct ItemCategory: RawRepresentable, Codable, Hashable, Sendable {
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }

    public static let login = ItemCategory(rawValue: "login")
    public static let password = ItemCategory(rawValue: "password")
    public static let secureNote = ItemCategory(rawValue: "secure-note")
    public static let creditCard = ItemCategory(rawValue: "credit-card")
    public static let identity = ItemCategory(rawValue: "identity")
    public static let document = ItemCategory(rawValue: "document")
    public static let bankAccount = ItemCategory(rawValue: "bank-account")
    public static let database = ItemCategory(rawValue: "database")
    public static let driverLicense = ItemCategory(rawValue: "driver-license")
    public static let emailAccount = ItemCategory(rawValue: "email-account")
    public static let membership = ItemCategory(rawValue: "membership")
    public static let outdoorLicense = ItemCategory(rawValue: "outdoor-license")
    public static let passport = ItemCategory(rawValue: "passport")
    public static let rewardProgram = ItemCategory(rawValue: "reward-program")
    public static let server = ItemCategory(rawValue: "server")
    public static let socialSecurityNumber = ItemCategory(rawValue: "social-security-number")
    public static let softwareLicense = ItemCategory(rawValue: "software-license")
    public static let wirelessRouter = ItemCategory(rawValue: "wireless-router")
    public static let apiCredential = ItemCategory(rawValue: "api-credential")
    public static let medicalRecord = ItemCategory(rawValue: "medical-record")
    public static let sshKey = ItemCategory(rawValue: "ssh-key")
    public static let cryptoWallet = ItemCategory(rawValue: "crypto-wallet")
    public static let other = ItemCategory(rawValue: "other")

    public var displayName: String {
        switch self {
        case .login: return "Login"
        case .password: return "Password"
        case .secureNote: return "Secure Note"
        case .creditCard: return "Credit Card"
        case .identity: return "Identity"
        case .document: return "Document"
        case .bankAccount: return "Bank Account"
        case .database: return "Database"
        case .driverLicense: return "Driver License"
        case .emailAccount: return "Email Account"
        case .membership: return "Membership"
        case .outdoorLicense: return "Outdoor License"
        case .passport: return "Passport"
        case .rewardProgram: return "Rewards"
        case .server: return "Server"
        case .socialSecurityNumber: return "Social Security Number"
        case .softwareLicense: return "Software License"
        case .wirelessRouter: return "Wireless Router"
        case .apiCredential: return "API Credential"
        case .medicalRecord: return "Medical Record"
        case .sshKey: return "SSH Key"
        case .cryptoWallet: return "Crypto Wallet"
        default: return rawValue.replacingOccurrences(of: "-", with: " ").capitalized
        }
    }
}

public struct ItemURL: Codable, Hashable, Sendable {
    public var label: String
    public var url: String
    public init(label: String = "", url: String) { self.label = label; self.url = url }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        label = try c.decodeIfPresent(String.self, forKey: .label) ?? ""
        url = try c.decodeIfPresent(String.self, forKey: .url) ?? ""
    }
}

/// How a field's value should be shown and handled.
public struct FieldKind: RawRepresentable, Codable, Hashable, Sendable {
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }

    public static let text = FieldKind(rawValue: "text")
    public static let concealed = FieldKind(rawValue: "concealed")
    public static let totp = FieldKind(rawValue: "totp")
    public static let url = FieldKind(rawValue: "url")
    public static let email = FieldKind(rawValue: "email")
    public static let phone = FieldKind(rawValue: "phone")
    public static let date = FieldKind(rawValue: "date")
    public static let monthYear = FieldKind(rawValue: "month-year")
    public static let address = FieldKind(rawValue: "address")
    public static let menu = FieldKind(rawValue: "menu")
    public static let reference = FieldKind(rawValue: "reference")
    public static let sshKey = FieldKind(rawValue: "ssh-key")
    public static let file = FieldKind(rawValue: "file")
    public static let creditCardNumber = FieldKind(rawValue: "credit-card-number")
    public static let creditCardType = FieldKind(rawValue: "credit-card-type")

    /// Hidden until the user asks to see it.
    public var isSecret: Bool { self == .concealed || self == .totp || self == .sshKey || self == .creditCardNumber }
}

public struct ItemField: Codable, Hashable, Identifiable, Sendable {
    public var id: UUID
    public var title: String
    public var value: String
    public var kind: FieldKind
    /// The field's identifier in the system it was imported from, if any.
    public var sourceID: String

    public init(id: UUID = UUID(), title: String, value: String, kind: FieldKind = .text, sourceID: String = "") {
        self.id = id; self.title = title; self.value = value; self.kind = kind; self.sourceID = sourceID
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        title = try c.decodeIfPresent(String.self, forKey: .title) ?? ""
        value = try c.decodeIfPresent(String.self, forKey: .value) ?? ""
        kind = try c.decodeIfPresent(FieldKind.self, forKey: .kind) ?? .text
        sourceID = try c.decodeIfPresent(String.self, forKey: .sourceID) ?? ""
    }
}

public struct ItemSection: Codable, Hashable, Identifiable, Sendable {
    public var id: UUID
    public var title: String
    public var fields: [ItemField]

    public init(id: UUID = UUID(), title: String, fields: [ItemField]) {
        self.id = id; self.title = title; self.fields = fields
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        title = try c.decodeIfPresent(String.self, forKey: .title) ?? ""
        fields = try c.decodeIfPresent([ItemField].self, forKey: .fields) ?? []
    }
}

public struct PasswordHistoryEntry: Codable, Hashable, Sendable {
    public var value: String
    public var date: Date
    public init(value: String, date: Date) { self.value = value; self.date = date }
}

/// A file kept with an item. The bytes live in their own encrypted file,
/// sealed under `key`, which only exists inside the item's encrypted payload.
public struct ItemAttachment: Codable, Hashable, Identifiable, Sendable {
    public var id: UUID
    public var name: String
    public var size: Int
    public var key: Data

    public init(id: UUID = UUID(), name: String, size: Int, key: Data) {
        self.id = id; self.name = name; self.size = size; self.key = key
    }
}

/// Where an imported item came from, so importing the same export again
/// updates items instead of duplicating them.
public struct ItemSource: Codable, Hashable, Sendable {
    public var importer: String
    public var uuid: String
    public var account: String
    public var vault: String

    public init(importer: String, uuid: String, account: String = "", vault: String = "") {
        self.importer = importer; self.uuid = uuid; self.account = account; self.vault = vault
    }
}

public struct VaultItem: Codable, Identifiable, Hashable, Sendable {
    public var id: UUID
    /// Name of the vault the item belongs to ("Personal", "Family", ...).
    public var vault: String
    public var category: ItemCategory
    public var title: String
    public var subtitle: String
    public var urls: [ItemURL]
    public var username: String
    public var password: String
    /// An `otpauth://` URI or a bare base32 secret. Empty when there is none.
    public var totp: String
    public var notes: String
    public var tags: [String]
    public var favorite: Bool
    public var archived: Bool
    public var sections: [ItemSection]
    public var passwordHistory: [PasswordHistoryEntry]
    public var attachments: [ItemAttachment]
    public var createdAt: Date
    public var updatedAt: Date
    public var lastUsedAt: Date?
    public var source: ItemSource?
    /// A paired browser may start a sign-in with this login without a tap on
    /// the phone. Off unless the user turns it on for this login.
    public var fillWithoutTap: Bool = false

    public init(id: UUID = UUID(), vault: String = "Personal", category: ItemCategory = .login, title: String,
                subtitle: String = "", urls: [ItemURL] = [], username: String = "", password: String = "",
                totp: String = "", notes: String = "", tags: [String] = [], favorite: Bool = false,
                archived: Bool = false, sections: [ItemSection] = [], passwordHistory: [PasswordHistoryEntry] = [],
                attachments: [ItemAttachment] = [], createdAt: Date = Date(), updatedAt: Date = Date(),
                lastUsedAt: Date? = nil, source: ItemSource? = nil) {
        self.id = id; self.vault = vault; self.category = category; self.title = title; self.subtitle = subtitle
        self.urls = urls; self.username = username; self.password = password; self.totp = totp; self.notes = notes
        self.tags = tags; self.favorite = favorite; self.archived = archived; self.sections = sections
        self.passwordHistory = passwordHistory; self.attachments = attachments; self.createdAt = createdAt
        self.updatedAt = updatedAt; self.lastUsedAt = lastUsedAt; self.source = source
    }

    // Every key is optional on read, so a payload written by an older or newer
    // build still opens.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        vault = try c.decodeIfPresent(String.self, forKey: .vault) ?? "Personal"
        category = try c.decodeIfPresent(ItemCategory.self, forKey: .category) ?? .login
        title = try c.decodeIfPresent(String.self, forKey: .title) ?? ""
        subtitle = try c.decodeIfPresent(String.self, forKey: .subtitle) ?? ""
        urls = try c.decodeIfPresent([ItemURL].self, forKey: .urls) ?? []
        username = try c.decodeIfPresent(String.self, forKey: .username) ?? ""
        password = try c.decodeIfPresent(String.self, forKey: .password) ?? ""
        totp = try c.decodeIfPresent(String.self, forKey: .totp) ?? ""
        notes = try c.decodeIfPresent(String.self, forKey: .notes) ?? ""
        tags = try c.decodeIfPresent([String].self, forKey: .tags) ?? []
        favorite = try c.decodeIfPresent(Bool.self, forKey: .favorite) ?? false
        archived = try c.decodeIfPresent(Bool.self, forKey: .archived) ?? false
        sections = try c.decodeIfPresent([ItemSection].self, forKey: .sections) ?? []
        passwordHistory = try c.decodeIfPresent([PasswordHistoryEntry].self, forKey: .passwordHistory) ?? []
        attachments = try c.decodeIfPresent([ItemAttachment].self, forKey: .attachments) ?? []
        createdAt = try c.decodeIfPresent(Date.self, forKey: .createdAt) ?? Date(timeIntervalSince1970: 0)
        updatedAt = try c.decodeIfPresent(Date.self, forKey: .updatedAt) ?? createdAt
        lastUsedAt = try c.decodeIfPresent(Date.self, forKey: .lastUsedAt)
        source = try c.decodeIfPresent(ItemSource.self, forKey: .source)
        fillWithoutTap = try c.decodeIfPresent(Bool.self, forKey: .fillWithoutTap) ?? false
    }

    public var hasTOTP: Bool { !totp.isEmpty }

    /// The line shown under the title in a list.
    public var listSubtitle: String {
        if !username.isEmpty { return username }
        if !subtitle.isEmpty { return subtitle }
        if let host = urls.lazy.compactMap({ SiteAddress($0.url)?.host }).first { return host }
        return category.displayName
    }
}
