import Foundation

public enum FallbackDNSOption: String, CaseIterable, Identifiable, Codable {
    case disabled = "disabled"
    case system = "system"
    case yandex = "yandex"
    case cloudflare = "cloudflare"
    case google = "google"
    case custom = "custom"

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .disabled:
            return "Отключить (без фоллбэка)"
        case .system:
            return "Системный (DHCP роутера)"
        case .yandex:
            return "Яндекс.DNS (77.88.8.8)"
        case .cloudflare:
            return "Cloudflare (1.1.1.1)"
        case .google:
            return "Google (8.8.8.8)"
        case .custom:
            return "Указать свой IPv4…"
        }
    }

    public var staticIP: String? {
        switch self {
        case .disabled:
            return nil
        case .system:
            return nil
        case .yandex:
            return "77.88.8.8"
        case .cloudflare:
            return "1.1.1.1"
        case .google:
            return "8.8.8.8"
        case .custom:
            return nil
        }
    }
}

public enum ResolutionSource: String, Codable, CaseIterable {
    case doh = "DoH"
    case cache = "Кэш"
    case staleCache = "Кэш (stale)"
    case excluded = "Исключение"
    case fallback = "Фоллбэк"
    case error = "Ошибка"

    public var title: String {
        switch self {
        case .doh: return "DoH"
        case .cache: return "Кэш"
        case .staleCache: return "Кэш (резервный)"
        case .excluded: return "Исключение"
        case .fallback: return "Фоллбэк"
        case .error: return "Ошибка"
        }
    }
}

public struct DNSResolutionRecord: Identifiable, Codable {
    public let id: UUID
    public let timestamp: Date
    public let domain: String
    public let qtype: String
    public let source: ResolutionSource
    public let serverName: String
    public let latencyMs: Int
    public let resolvedIPs: [String]
    public let isSuccess: Bool

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        domain: String,
        qtype: String,
        source: ResolutionSource,
        serverName: String,
        latencyMs: Int,
        resolvedIPs: [String],
        isSuccess: Bool
    ) {
        self.id = id
        self.timestamp = timestamp
        self.domain = domain
        self.qtype = qtype
        self.source = source
        self.serverName = serverName
        self.latencyMs = latencyMs
        self.resolvedIPs = resolvedIPs
        self.isSuccess = isSuccess
    }
}

public struct DNSProvider: Identifiable, Codable, Equatable, Hashable {
    public var id: String
    public var name: String
    public var subtitle: String
    public var dohURL: String
    public var dotHost: String
    public var bootstrapIPs: [String]
    public var plainDNSSupported: Bool
    public var websiteURL: String
    public var isBuiltIn: Bool
    public var isEnabledInMenuBar: Bool

    enum CodingKeys: String, CodingKey {
        case id, name, subtitle, dohURL, dotHost, bootstrapIPs, plainDNSSupported, websiteURL, isBuiltIn, isEnabledInMenuBar
    }

    public init(
        id: String,
        name: String,
        subtitle: String,
        dohURL: String,
        dotHost: String,
        bootstrapIPs: [String],
        plainDNSSupported: Bool,
        websiteURL: String,
        isBuiltIn: Bool = false,
        isEnabledInMenuBar: Bool = true
    ) {
        self.id = id
        self.name = name
        self.subtitle = subtitle
        self.dohURL = dohURL
        self.dotHost = dotHost
        self.bootstrapIPs = bootstrapIPs
        self.plainDNSSupported = plainDNSSupported
        self.websiteURL = websiteURL
        self.isBuiltIn = isBuiltIn
        self.isEnabledInMenuBar = isEnabledInMenuBar
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decode(String.self, forKey: .id)
        self.name = try container.decode(String.self, forKey: .name)
        self.subtitle = try container.decode(String.self, forKey: .subtitle)
        self.dohURL = try container.decode(String.self, forKey: .dohURL)
        self.dotHost = try container.decode(String.self, forKey: .dotHost)
        self.bootstrapIPs = try container.decode([String].self, forKey: .bootstrapIPs)
        self.plainDNSSupported = try container.decode(Bool.self, forKey: .plainDNSSupported)
        self.websiteURL = try container.decode(String.self, forKey: .websiteURL)
        self.isBuiltIn = try container.decodeIfPresent(Bool.self, forKey: .isBuiltIn) ?? false
        self.isEnabledInMenuBar = try container.decodeIfPresent(Bool.self, forKey: .isEnabledInMenuBar) ?? true
    }

    public var dohHost: String {
        URL(string: dohURL)?.host ?? dotHost
    }

    public static let builtInProviders: [DNSProvider] = []
}

public enum ProviderHealth: Equatable {
    case unknown
    case checking
    case healthy(latencyMs: Int, resolvedIP: String)
    case degraded(latencyMs: Int, reason: String)
    case unreachable(reason: String)

    public var isHealthy: Bool {
        if case .healthy = self { return true }
        return false
    }

    public var latencyMs: Int? {
        switch self {
        case .healthy(let ms, _), .degraded(let ms, _):
            return ms
        default:
            return nil
        }
    }

    public var badgeText: String {
        switch self {
        case .unknown:
            return "Не проверен"
        case .checking:
            return "Проверка…"
        case .healthy(let ms, _):
            return "\(ms) мс"
        case .degraded(let ms, let reason):
            return "\(ms) мс • \(reason)"
        case .unreachable(let reason):
            return reason
        }
    }
}

public enum DNSSetupIssue: Equatable, Sendable {
    case conflictingProfile
    case bridgeNotRunning
    case bridgeOutdated
    case port53Hijacked(details: String)
    case systemDNSOverwritten(currentServers: [String])
    case resolverHijacked(activeServers: [String], isVPNActive: Bool)
    case resolverUnreachable
}

public struct ScutilResolverInfo: Equatable, Sendable {
    public let index: Int
    public let domain: String?
    public let nameservers: [String]
    public let flags: String
    public let reach: String
    public let order: Int?
    public let ifIndex: String?

    public init(
        index: Int,
        domain: String?,
        nameservers: [String],
        flags: String,
        reach: String,
        order: Int?,
        ifIndex: String?
    ) {
        self.index = index
        self.domain = domain
        self.nameservers = nameservers
        self.flags = flags
        self.reach = reach
        self.order = order
        self.ifIndex = ifIndex
    }

    public var isReachable: Bool {
        !reach.localizedCaseInsensitiveContains("Not Reachable") && !reach.contains("0x00000000")
    }

    public var isCatchAll: Bool {
        guard let domain = domain?.trimmingCharacters(in: .whitespacesAndNewlines) else { return true }
        return domain.isEmpty || domain == "."
    }
}

public struct ScutilDNSInspection: Equatable, Sendable {
    public let resolvers: [ScutilResolverInfo]
    public let hasEncryptedDNSProfile: Bool
    public let effectiveCatchAllResolver: ScutilResolverInfo?

    public init(
        resolvers: [ScutilResolverInfo],
        hasEncryptedDNSProfile: Bool,
        effectiveCatchAllResolver: ScutilResolverInfo?
    ) {
        self.resolvers = resolvers
        self.hasEncryptedDNSProfile = hasEncryptedDNSProfile
        self.effectiveCatchAllResolver = effectiveCatchAllResolver
    }
}

public struct DNSSetupVerificationResult: Equatable, Sendable {
    public let isBridgeRunning: Bool
    public let isBridgeUpToDate: Bool
    public let port53ReachedOurProxy: Bool
    public let systemResolverReachedOurProxy: Bool
    public let hasConflictingProfile: Bool
    public let currentSystemServers: [String]
    public let scutilInspection: ScutilDNSInspection
    public let isVPNActive: Bool

    public init(
        isBridgeRunning: Bool,
        isBridgeUpToDate: Bool,
        port53ReachedOurProxy: Bool,
        systemResolverReachedOurProxy: Bool,
        hasConflictingProfile: Bool,
        currentSystemServers: [String],
        scutilInspection: ScutilDNSInspection,
        isVPNActive: Bool
    ) {
        self.isBridgeRunning = isBridgeRunning
        self.isBridgeUpToDate = isBridgeUpToDate
        self.port53ReachedOurProxy = port53ReachedOurProxy
        self.systemResolverReachedOurProxy = systemResolverReachedOurProxy
        self.hasConflictingProfile = hasConflictingProfile
        self.currentSystemServers = currentSystemServers
        self.scutilInspection = scutilInspection
        self.isVPNActive = isVPNActive
    }
}
