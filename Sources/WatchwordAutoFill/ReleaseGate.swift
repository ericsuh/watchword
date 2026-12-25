import Foundation
import WatchwordMatching
import WatchwordModel

/// The items of one request, read from the vault once, with what the vault said of each vault they are in.
struct VaultSnapshot: Sendable {
    /// Everything readable, as stored, trashed and archived included. Secrets are read from these, and writes start
    /// from them.
    let all: [Item]
    /// What the gate ranks among: every item outside the trash, each with only the scopes the scope policy accepts.
    ///
    /// Archived items and items excluded from AutoFill stay in, so such an account still marks its host as its own
    /// and a less specific item is not offered there in its place; they are never released themselves
    /// (`Authorization` is only made for items in use). A scope the policy refuses (`com`, `co.uk`) cannot be
    /// created through the vault, but an item can arrive from another vault member or an import, and such a scope
    /// would match every site under it; here it matches nothing (PRD F11.2). The stored item is not rewritten.
    ///
    /// Never handed to `ItemRanker`, `AutoFillGate` or `PhishingDetector` directly: `candidates(on:)`, `decide`,
    /// `authorize` and `assess` below pass `sharedVaults` with it, and are the only callers. It is `SavedSites`'
    /// view, the one the item editor and the import preview judge hosts against too.
    var rankable: [Item] { sites.items }
    let sites: SavedSites
    /// IDs more than one readable item carries. No honest client writes two items with one ID, and everything here
    /// names an item by its ID alone (a choice, a record identifier, the ranker's "is this the match"), so with two
    /// candidates the gate could say yes about one and the secret be read from the other. Such items keep ranking,
    /// which can only narrow what is offered, and are never listed, released, written or published.
    let duplicatedIDs: Set<UUID>
    /// The vaults as the vault described them, by ID.
    let vaults: [UUID: CredentialVaultInfo]
    /// The vaults accounts other than this one may write: every vault of an item here that the vault did not
    /// describe as this account's alone (review finding Z60). An item of one of these says what a member said, so
    /// it never shadows an item of another vault, never vouches for a look-alike of another vault's site, and is
    /// never written to without the person.
    var sharedVaults: Set<UUID> { sites.sharedVaults }
    /// The vault a new item is created in.
    let defaultVaultID: UUID?
    /// How many items the vault could not read.
    let unreadableItems: Int

    init(_ snapshot: CredentialSnapshot) {
        var described: [UUID: CredentialVaultInfo] = [:]
        for vault in snapshot.vaults {
            // Two descriptions of one vault that disagree: shared wins.
            if let held = described[vault.id], held.isShared { continue }
            described[vault.id] = vault
        }
        self.init(
            items: snapshot.items, vaults: described, defaultVaultID: snapshot.defaultVaultID,
            unreadableItems: snapshot.unreadableItems)
    }

    /// Items taken to be the person's own, each in a vault nobody else writes: for `CredentialIdentityPlanner`'s
    /// entry points that are given items alone, and for asking what one item would be published as on its own.
    init(ownItems items: [Item]) {
        var described: [UUID: CredentialVaultInfo] = [:]
        for item in items {
            described[item.vaultID] = CredentialVaultInfo(id: item.vaultID, name: "", isShared: false)
        }
        self.init(items: items, vaults: described, defaultVaultID: nil)
    }

    private init(
        items: [Item], vaults: [UUID: CredentialVaultInfo], defaultVaultID: UUID?, unreadableItems: Int = 0
    ) {
        all = items
        sites = SavedSites(stored: items, ownVaults: Set(vaults.values.filter { !$0.isShared }.map(\.id)))
        var seen = Set<UUID>()
        var duplicated = Set<UUID>()
        for item in items where !seen.insert(item.id).inserted {
            duplicated.insert(item.id)
        }
        duplicatedIDs = duplicated
        self.vaults = vaults
        self.defaultVaultID = defaultVaultID
        self.unreadableItems = unreadableItems
    }

    /// This snapshot with one item alone in it, its vault as described here.
    func only(_ item: Item) -> VaultSnapshot {
        VaultSnapshot(items: [item], vaults: vaults, defaultVaultID: defaultVaultID)
    }

    /// Whether `item` is in a vault other accounts may write (or one the vault did not describe).
    func isShared(_ item: Item) -> Bool {
        sharedVaults.contains(item.vaultID)
    }

    /// Whether `item` and `other` are in different trust domains: different vaults, one of them shared. What one
    /// says is not the other's word, so where they meet the person chooses, knowing the vaults (review finding Z70).
    func crossesTrust(_ item: Item, _ other: Item) -> Bool {
        item.vaultID != other.vaultID && (isShared(item) || isShared(other))
    }

    /// Whether an item of a shared vault is offered on `host` beside an item of another vault: then a request that
    /// names no vault (a suggestion, the system's passkey sheet) must not lead to it without the person (Z70).
    func meetsAnotherTrustClass(_ item: Item, on host: NormalizedHost) -> Bool {
        isShared(item) && offered(on: host).contains { crossesTrust(item, $0.item) }
    }

    /// The vault of `item`, for a list or a sheet to name.
    func vault(of item: Item) -> EntryVault {
        vault(item.vaultID)
    }

    func vault(_ id: UUID) -> EntryVault {
        guard let info = vaults[id] else { return EntryVault(id: id, name: "", isShared: true) }
        return EntryVault(id: id, name: info.name, isShared: info.isShared)
    }

    // MARK: The gate, with the vaults' standing

    /// What the gate offers on `host`: the unshadowed matches, or why nothing is offered there.
    func candidates(on host: NormalizedHost) -> Result<ItemRanking, FillRefusal> {
        sites.candidates(on: host)
    }

    /// The matches the gate offers on `host`, none where it refuses the host.
    func offered(on host: NormalizedHost) -> [RankedMatch] {
        (try? candidates(on: host).get().primary) ?? []
    }

    /// The gate's decision for the one site of a save or a registration; a list of names is read by `offer(on:)`.
    func decide(for identifier: ServiceIdentifier) -> FillDecision {
        sites.decide(for: identifier)
    }

    func assess(_ host: NormalizedHost) -> PhishingAssessment {
        sites.assess(host)
    }

    /// Whether a credential may be released from `item`, or the item written to, by the extension: not in the
    /// trash, not archived, not marked "exclude from AutoFill suggestions" (PRD F6.8: reachable only by opening the
    /// app), and the only item with its ID.
    func isInUse(_ item: Item) -> Bool {
        !item.isTrashed && !item.archived && !item.excludedFromSuggestions && !duplicatedIDs.contains(item.id)
    }

    /// Items a credential may be released from, as stored.
    var inUse: [Item] {
        all.filter(isInUse)
    }

    /// The one stored item with this ID.
    func item(_ id: UUID) -> Result<Item, ProviderRefusal> {
        guard !duplicatedIDs.contains(id) else { return .failure(.duplicateRecord) }
        guard let item = all.first(where: { $0.id == id }) else { return .failure(.unknownRecord) }
        return .success(item)
    }

    /// The one stored item with this ID, if a credential may be released from it or it may be written to.
    func itemInUse(_ id: UUID) -> Result<Item, ProviderRefusal> {
        item(id).flatMap { isInUse($0) ? .success($0) : .failure(.itemNotInUse) }
    }
}

/// Proof that `AutoFillGate` authorised `item` for `host` in this request (PRD SEC6, F11.1).
///
/// The initialiser is private to this file and `ReleaseGate.authorize` is its only caller, and every function that
/// reads a secret out of an item is a method of this type. So in this module there is no way to hand a password, a
/// one-time code or a signing key to the operating system without the gate having said yes for that item and that
/// host, by construction rather than by convention; and because nothing constructs one from a refusal, there is no
/// override to add (F11.7).
struct Authorization: Sendable {
    let item: Item
    let host: NormalizedHost

    fileprivate init(item: Item, host: NormalizedHost) {
        self.item = item
        self.host = host
    }
}

/// An item the person picked by hand when the system named no site or app (the system's text-insertion request).
/// There is no host, so the gate has nothing to check, and this type can read only fields that are not secrets:
/// never a password, a one-time code, a passkey, a recovery code, an API key, a security answer or a PIN.
struct ManualChoice: Sendable {
    let item: Item

    fileprivate init(item: Item) {
        self.item = item
    }
}

enum ReleaseGate {
    enum Purpose {
        case credential
        case oneTimeCode
    }

    /// The single place a release is authorised. `itemID` must name the one item in use with that ID, it must be among
    /// what the gate offers on the sites of this request (`VaultSnapshot.offer(on:)`, which a list shows too), and
    /// `AutoFillGate` must authorise it for the name that offers it, among everything outside the trash.
    static func authorize(
        itemID: UUID, for identifiers: [ServiceIdentifier], in snapshot: VaultSnapshot, purpose: Purpose = .credential
    ) -> Result<Authorization, ProviderRefusal> {
        let requested: RequestedSites
        switch RequestedSites.read(identifiers) {
        case .success(let read): requested = read
        case .failure(let refusal): return .failure(refusal)
        }
        let item: Item
        switch snapshot.itemInUse(itemID) {
        case .success(let found): item = found
        case .failure(let refusal): return .failure(refusal)
        }
        // The gate is asked about the very item the secret will be read from, in the form it ranks: its ID is
        // unique in the snapshot, so "the match with this ID" can only be this item.
        guard let ranked = snapshot.rankable.first(where: { $0.id == itemID }) else { return .failure(.itemNotInUse) }

        func authorize(on name: RequestedSites.Name) -> Result<NormalizedHost, FillRefusal> {
            snapshot.sites.authorize(ranked, for: name.identifier, oneTimeCode: purpose == .oneTimeCode)
        }
        if case .success(let offer) = snapshot.offer(on: requested),
            let offering = offer.matches.first(where: { $0.match.item.id == itemID })?.name
        {
            return authorize(on: offering).map { Authorization(item: item, host: $0) }.mapError { .gate($0) }
        }
        // Not offered, so at least one of the names refuses it.
        let refusals = requested.names.compactMap { name -> FillRefusal? in
            if case .failure(let refusal) = authorize(on: name) { return refusal }
            return nil
        }
        return .failure(.gate(mostInformative(refusals)))
    }

    /// Every item in use the gate authorises for `identifier`: the candidates for a list, a registration or a
    /// report. Ranked once, then each most specific match is authorised like any single release.
    static func authorizedItems(for identifier: ServiceIdentifier, in snapshot: VaultSnapshot) -> [Authorization] {
        guard let host = try? HostNormalizer.normalize(identifier) else { return [] }
        return snapshot.offered(on: host).compactMap { match in
            try? authorize(itemID: match.item.id, for: [identifier], in: snapshot).get()
        }
    }

    /// The item for a hand-picked text insertion with no host. In use, and nothing else can be asked.
    static func manualChoice(itemID: UUID, in snapshot: VaultSnapshot) -> Result<ManualChoice, ProviderRefusal> {
        snapshot.itemInUse(itemID).map(ManualChoice.init(item:))
    }

    /// Of several refusals, the one that warns: a look-alike assessment beats a page loaded over plain `http`, which
    /// beats "nothing matches", which beats an identifier that could not be read.
    static func mostInformative(_ refusals: [FillRefusal]) -> FillRefusal {
        func weight(_ refusal: FillRefusal) -> Int {
            switch refusal {
            case .itemNotScopedToHost(let assessment), .noMatchingItem(let assessment),
                .resemblesSavedSite(let assessment):
                return assessment.isSuspicious ? 4 : 2
            case .insecurePage:
                return 3
            case .unusableIdentifier:
                return 1
            }
        }
        var best = refusals.first ?? .unusableIdentifier(.empty)
        for refusal in refusals where weight(refusal) > weight(best) {
            best = refusal
        }
        return best
    }
}

// MARK: - Reading secrets, gate first

extension Authorization {
    /// The password for one of the item's login names. `userName` must be one of them, or empty for an item with
    /// none; the password is the item's first password field.
    func password(userName: String) -> Result<PasswordCredential, ProviderRefusal> {
        let names = item.loginNames.filter { !$0.isEmpty }
        guard names.contains(userName) || (userName.isEmpty && names.isEmpty) else { return .failure(.unknownRecord) }
        guard let field = item.field(.password), !field.value.isEmpty else { return .failure(.nothingToRelease) }
        return .success(PasswordCredential(user: userName, password: field.value))
    }

    /// The current code of one of the item's one-time code fields.
    func oneTimeCode(fieldID: UUID, at date: Date) -> Result<OneTimeCode, ProviderRefusal> {
        guard let field = item.fields.first(where: { $0.id == fieldID && $0.kind == .totp }) else {
            return .failure(.unknownRecord)
        }
        return Authorization.code(of: field, at: date)
    }

    /// The credential in one of the item's passkey fields.
    func passkey(fieldID: UUID) -> Result<PasskeyCredential, ProviderRefusal> {
        guard let field = item.fields.first(where: { $0.id == fieldID && $0.kind == .passkey }) else {
            return .failure(.unknownRecord)
        }
        do {
            return .success(try field.passkeyCredential())
        } catch let error as PasskeyCodingError {
            return .failure(.passkey(.malformedCredential(error)))
        } catch {
            return .failure(.passkey(.malformedCredential(.malformed)))
        }
    }

    /// Text to insert from any field but a passkey, whose private key is never text.
    func text(fieldID: UUID, part: TextPart, at date: Date) -> Result<TextToInsert, ProviderRefusal> {
        guard let field = item.fields.first(where: { $0.id == fieldID }) else { return .failure(.unknownRecord) }
        switch field.kind {
        case .passkey:
            return .failure(.fieldWithheld(.passkey))
        case .totp:
            guard part == .whole else { return .failure(.nothingToRelease) }
            return Authorization.code(of: field, at: date).map { TextToInsert($0.code) }
        default:
            return plainText(of: field, part: part)
        }
    }

    private static func code(of field: Field, at date: Date) -> Result<OneTimeCode, ProviderRefusal> {
        do {
            return .success(try TOTP.code(for: try field.otpParameters(), at: date))
        } catch let error as OTPAuthError {
            return .failure(.oneTimeCode(error))
        } catch let error as OneTimeCodeError {
            return .failure(.clock(error))
        } catch {
            return .failure(.nothingToRelease)
        }
    }
}

extension ManualChoice {
    /// Whether a field of this kind may be inserted when the system named no site: only what is not a secret.
    ///
    /// A password, a one-time code and a passkey have host-checked requests of their own. A recovery code is a
    /// one-time code that needs no device, and an API key is a bearer credential: typed into a look-alike page they
    /// are replayed at once, which is why PRD F11.4 withholds codes on a mismatch instead of warning, and with no
    /// host there is no way to tell a mismatch. Security answers, PINs and custom secret fields are held to the same
    /// rule: each signs someone in, or recovers an account, somewhere. What remains is what a person reads off a
    /// card or a letter: user names, emails, phone, account and card numbers, dates, addresses.
    static func isInsertable(_ kind: FieldKind) -> Bool {
        !kind.isSecret
    }

    func text(fieldID: UUID, part: TextPart) -> Result<TextToInsert, ProviderRefusal> {
        guard let field = item.fields.first(where: { $0.id == fieldID }) else { return .failure(.unknownRecord) }
        guard ManualChoice.isInsertable(field.kind) else { return .failure(.fieldWithheld(field.kind)) }
        return plainText(of: field, part: part)
    }
}

/// A field's value as text, or one recovery code. Callers have already dealt with the kinds that are not plain text.
private func plainText(of field: Field, part: TextPart) -> Result<TextToInsert, ProviderRefusal> {
    switch (field.kind, part) {
    case (.recoveryCodes, .recoveryCode(let index)):
        let codes = field.recoveryCodes
        guard codes.indices.contains(index) else { return .failure(.nothingToRelease) }
        return .success(TextToInsert(codes[index]))
    case (.recoveryCodes, .whole), (_, .recoveryCode):
        // A whole list of recovery codes is never what one text field wants, and other fields have no codes.
        return .failure(.nothingToRelease)
    case (_, .whole):
        guard !field.value.isEmpty else { return .failure(.nothingToRelease) }
        return .success(TextToInsert(field.value))
    }
}
