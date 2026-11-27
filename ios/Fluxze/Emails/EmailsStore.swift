import Foundation
import Security
import SwiftUI

/// The inbox, read from the same `/api/emails` the web app uses, so the phone
/// shows the mail of every mailbox the user connected in the browser.
/// The inbox's store, for screens outside the inbox (Settings lists the
/// mailboxes). Nil where no inbox exists yet.
private struct EmailsStoreKey: EnvironmentKey {
    static let defaultValue: EmailsStore? = nil
}

extension EnvironmentValues {
    var emailsStore: EmailsStore? {
        get { self[EmailsStoreKey.self] }
        set { self[EmailsStoreKey.self] = newValue }
    }
}

@MainActor
final class EmailsStore: ObservableObject {
    /// The server's page size (`routes/email.rs::get_emails`).
    static let pageSize = 25

    @Published private(set) var emails: [EmailSummary] = []
    @Published private(set) var accounts: [MailAccount] = []
    @Published private(set) var isLoading = false
    @Published private(set) var isLoadingMore = false
    @Published private(set) var hasLoaded = false
    @Published private(set) var hasMore = false
    @Published var errorMessage: String?
    /// nil = every mailbox.
    @Published var accountID: Int?
    @Published var folder: MailFolder = .inbox
    /// A label being listed instead of `folder`.
    @Published var label: MailLabel?
    /// The labels of every mailbox, for the ☰ menu.
    @Published private(set) var labels: [MailLabel] = []
    @Published var query = ""

    let api: APIClient
    /// The signed-in user, for their slot in multi-recipient envelopes.
    let userID: Int?
    /// Personal accounts may connect any number of mailboxes. Organization and
    /// platform accounts only their sign-in address, which the empty inbox
    /// offers; the server enforces the same rule.
    let canAddMailboxes: Bool
    /// Bumped per reload, so a slow older response can't overwrite a newer one.
    private var generation = 0

    init(api: APIClient, userID: Int? = nil, canAddMailboxes: Bool = true) {
        self.api = api
        self.userID = userID
        self.canAddMailboxes = canAddMailboxes
    }

    /// All Mail leaves these out, so a search started in one of them stays
    /// there (as on the web, `frontend/src/emails/searchScope.ts`).
    static let searchedInPlace: Set<MailFolder> = [.spam, .drafts, .trash]

    /// Where a search from this folder or label looks: all mail, as in Gmail,
    /// except in Spam, Drafts and Trash, which only a search there can reach.
    static func searchScope(folder: MailFolder, label: MailLabel?) -> MailFolder {
        label == nil && searchedInPlace.contains(folder) ? folder : .all
    }

    static func listPath(folder: MailFolder, label: MailLabel? = nil, accountID: Int?, query: String, before: EmailSummary?) -> String {
        let shown = query.isEmpty
            ? label?.folderKey ?? folder.rawValue
            : searchScope(folder: folder, label: label).rawValue
        var items = [URLQueryItem(name: "folder", value: shown)]
        if let accountID { items.append(URLQueryItem(name: "account_id", value: String(accountID))) }
        if !query.isEmpty { items.append(URLQueryItem(name: "q", value: query)) }
        if let before, let date = before.listDate {
            // Milliseconds: a whole-second cursor skips mail sharing that second.
            items.append(URLQueryItem(name: "before", value: String(Int64((date.timeIntervalSince1970 * 1000).rounded()))))
            items.append(URLQueryItem(name: "before_id", value: String(before.id)))
        }
        var components = URLComponents()
        components.path = "/api/emails"
        components.queryItems = items
        return components.string ?? "/api/emails?folder=inbox"
    }

    /// The ☰ menu's labels only: `counts=false` spares the server the folder
    /// badges (one count per folder, run in turn), which the app doesn't show.
    static let sidebarPath = "/api/emails/sidebar?counts=false"

    /// A folder, label, mailbox or search switch is loading: the list on screen
    /// is the previous one until it lands.
    @Published private(set) var isSwitching = false
    /// The mailbox list and labels have been read once.
    private var menusLoaded = false

    /// Reloads the list and the ☰ menu's mailboxes and labels (launch, pull to
    /// refresh, a mailbox added or removed).
    func load() async {
        await load(refreshingMenus: true)
    }

    /// Lists what's picked. The list shows as soon as it arrives; the menus
    /// fill in after it, so the slower labels never hold the mail back. A view
    /// switch leaves the menus alone (they span every mailbox and folder).
    func load(refreshingMenus: Bool) async {
        generation += 1
        let mine = generation
        isLoading = true
        isSwitching = hasLoaded && !refreshingMenus
        defer {
            if mine == generation {
                isLoading = false
                isSwitching = false
            }
        }
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let menus = refreshingMenus || !menusLoaded
        async let accountList = menus ? fetchAccounts() : nil
        async let labelList = menus ? fetchLabels() : nil
        do {
            let page: [EmailSummary] = try await api.get(Self.listPath(folder: folder, label: label, accountID: accountID, query: q, before: nil))
            guard mine == generation else { return }
            emails = page
            hasMore = page.count >= Self.pageSize
            errorMessage = nil
            // The launch load stands in for the first new-mail check.
            if knownInbox == nil, isInbox, accountID == nil, q.isEmpty {
                knownInbox = Set(page.map(\.id))
            }
        } catch APIError.unauthorized {
            // AppState signs out.
        } catch {
            guard mine == generation else { return }
            errorMessage = error.localizedDescription
        }
        hasLoaded = true
        isLoading = false
        isSwitching = false
        guard menus else { return }
        // The menus only fill the ☰ panel and badges; a failure keeps the last.
        let fetchedAccounts = await accountList
        let fetchedLabels = await labelList
        if let fetchedAccounts { accounts = fetchedAccounts }
        if let fetchedLabels { labels = fetchedLabels }
        if fetchedAccounts != nil, fetchedLabels != nil { menusLoaded = true }
    }

    private func fetchAccounts() async -> [MailAccount]? {
        try? await api.get("/api/accounts")
    }

    private func fetchLabels() async -> [MailLabel]? {
        let sidebar: MailSidebar? = try? await api.get(Self.sidebarPath)
        return sidebar?.labels
    }

    func loadMore() async {
        guard hasMore, !isLoadingMore, !isLoading, let last = emails.last else { return }
        let mine = generation
        isLoadingMore = true
        defer { isLoadingMore = false }
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            let page: [EmailSummary] = try await api.get(Self.listPath(folder: folder, label: label, accountID: accountID, query: q, before: last))
            guard mine == generation else { return }
            let known = Set(emails.map(\.id))
            emails.append(contentsOf: page.filter { !known.contains($0.id) })
            hasMore = page.count >= Self.pageSize
        } catch {
            guard mine == generation else { return }
            errorMessage = error.localizedDescription
        }
    }

    // MARK: New mail, for notifications

    /// The inbox's newest ids at the last check; nil before the first one.
    private var knownInbox: Set<Int>?

    /// Unread mail on the inbox's first page that wasn't there before. Mail
    /// gets a higher id as it arrives, so an older message sliding onto the
    /// page (after others were trashed) doesn't count.
    static func arrived(in page: [EmailSummary], since known: Set<Int>) -> [EmailSummary] {
        guard let newest = known.max() else { return [] }
        return page.filter { !$0.isRead && $0.id > newest && !known.contains($0.id) }
    }

    /// Looks at the inbox of every mailbox and returns what arrived since the
    /// last look (nothing the first time). Also brings the unread counts up to
    /// date, and puts the new mail at the top of the inbox when it's showing.
    func checkForNewMail() async -> [EmailSummary] {
        // At launch the inbox's first load does this check's work (the list,
        // the mailboxes, the ids to compare against), so it isn't fetched twice.
        if knownInbox == nil, !hasLoaded {
            if !isLoading { await load() }
            if knownInbox != nil || isLoading { return [] }
        }
        let path = Self.listPath(folder: .inbox, accountID: nil, query: "", before: nil)
        guard let page: [EmailSummary] = try? await api.get(path) else { return [] }
        if let fresh: [MailAccount] = try? await api.get("/api/accounts") { accounts = fresh }
        guard let known = knownInbox else {
            knownInbox = Set(page.map(\.id))
            return []
        }
        knownInbox = known.union(page.map(\.id))
        let arrived = Self.arrived(in: page, since: known)
        if !arrived.isEmpty, isInbox, accountID == nil, query.isEmpty, !isLoading {
            let shown = Set(emails.map(\.id))
            emails.insert(contentsOf: arrived.filter { !shown.contains($0.id) }, at: 0)
        }
        return arrived
    }

    /// The message body, readable. Most stored bodies are sealed to the owner's
    /// end-to-end key: with that key on this phone it opens here, like in the
    /// browser. Otherwise `?live=true` has the server fetch the message from the
    /// mail provider. Returns nil when neither works (no key here and the
    /// provider refetch failed, or a Fluxze-to-Fluxze message).
    func body(of email: EmailSummary) async throws -> String? {
        let stored: EmailBodyResponse = try await api.get("/api/emails/\(email.id)/body")
        let text = stored.body ?? ""
        guard EmailText.isSealed(text) else { return text }
        if let opened = Self.open(text, userID: userID, key: KeyVault.privateKey()) {
            return opened
        }
        let live: EmailBodyResponse = try await api.get("/api/emails/\(email.id)/body?live=true")
        let liveText = live.body ?? ""
        guard EmailText.isSealed(liveText) else { return liveText }
        return Self.open(liveText, userID: userID, key: KeyVault.privateKey())
    }

    /// Opens a sealed body with this phone's key; nil if there's no key or it
    /// isn't the key the body was sealed to.
    static func open(_ text: String, userID: Int?, key: SecKey?) -> String? {
        guard let key else { return nil }
        return try? FluxzeCrypto.openSecure(text, userID: userID, key: key)
    }

    func markRead(_ email: EmailSummary) async {
        guard !email.isRead else { return }
        setRead(email.id, true)
        do {
            let _: Ignored = try await api.post("/api/emails/\(email.id)/read", body: [String: String]())
        } catch {
            setRead(email.id, false)
        }
    }

    /// What's being listed: the label's name, else the folder's.
    var viewTitle: String { label?.name ?? folder.title }

    /// The plain inbox (no label picked).
    var isInbox: Bool { folder == .inbox && label == nil }

    func show(_ folder: MailFolder) {
        self.folder = folder
        label = nil
        Task { await load(refreshingMenus: false) }
    }

    func show(_ label: MailLabel) {
        self.label = label
        Task { await load(refreshingMenus: false) }
    }

    /// Removes one of the user's own mailboxes from Hadal
    /// (`DELETE /api/accounts/{id}`), with the mail Hadal synced from it.
    /// Nothing changes at Gmail or Outlook.
    func disconnect(_ account: MailAccount) async throws {
        try await api.delete("/api/accounts/\(account.id)")
        accounts.removeAll { $0.id == account.id }
        labels.removeAll { $0.accountId == account.id }
        if accountID == account.id { accountID = nil }
        await load()
    }

    /// The user's own mailboxes can be removed here; an inbox someone shared
    /// with them can't (its owner manages it), and neither can the account's
    /// primary email. The server flags `is_primary` for personal accounts only,
    /// so the mailbox at the user's own sign-in address counts as primary too,
    /// for every account type.
    static func canDisconnect(_ account: MailAccount, signInEmail: String? = nil) -> Bool {
        if account.isShared == true || account.isPrimary == true { return false }
        if let signInEmail, account.email.caseInsensitiveCompare(signInEmail) == .orderedSame {
            return false
        }
        return true
    }

    /// Lists one mailbox's mail, or every mailbox's with nil. A label belongs to
    /// one mailbox, so switching drops it.
    func show(mailbox accountID: Int?) {
        guard accountID != self.accountID else { return }
        self.accountID = accountID
        label = nil
        Task { await load(refreshingMenus: false) }
    }

    /// The page where the user signs in to the provider to connect another
    /// mailbox, from the same endpoints the web's "Add account" uses. The
    /// server ties it to this account; when the sign-in finishes, `load()`
    /// picks the new mailbox up.
    func connectURL(for provider: MailProvider) async throws -> URL {
        struct Response: Decodable { let url: String }
        let response: Response = try await api.post(provider.connectPath, body: [String: String]())
        guard let url = URL(string: response.url) else { throw URLError(.badURL) }
        return url
    }

    /// Attaches the mailbox the provider just authorized. The server checks
    /// that this signed-in account is the one that started the connect.
    func confirmPendingMailbox(_ grant: String) async throws {
        let _: Ignored = try await api.post(MailboxConnect.confirmPath(for: grant), body: [String: String]())
    }

    /// Creates a label in one Gmail mailbox (`POST /api/emails/labels`) and
    /// adds it to the menu.
    func createLabel(named name: String, in accountID: Int) async throws -> MailLabel {
        struct Body: Encodable { let accountId: Int; let name: String }
        let created: MailLabel = try await api.post("/api/emails/labels", body: Body(accountId: accountID, name: name))
        labels = (labels.filter { $0.id != created.id } + [created])
            .sorted { ($0.accountEmail, $0.name.lowercased()) < ($1.accountEmail, $1.name.lowercased()) }
        return created
    }

    func detail(of email: EmailSummary) async throws -> EmailDetail {
        try await api.get("/api/emails/\(email.id)")
    }

    /// "to: a@x.com", or "to: a@x.com, b@x.com +2": the recipients' addresses.
    static func recipientSummary(_ receiver: String?) -> String {
        let addresses = EmailText.splitAddresses(receiver ?? "").map(EmailText.address(of:))
        guard !addresses.isEmpty else { return "to: (no recipient)" }
        let shown = addresses.prefix(2).joined(separator: ", ")
        return addresses.count > 2 ? "to: \(shown) +\(addresses.count - 2)" : "to: \(shown)"
    }

    func account(for id: Int?) -> MailAccount? {
        guard let id else { return nil }
        return accounts.first { $0.id == id }
    }

    // MARK: Actions on one email (the web inbox's, through the same endpoints)

    func isStarred(_ id: Int) -> Bool {
        emails.first { $0.id == id }?.isStarred == true
    }

    /// Stars or unstars it here and at the mail provider; puts it back if refused.
    func setStarred(_ email: EmailSummary, _ starred: Bool) async throws {
        setStar(email.id, starred)
        do {
            let _: Ignored = try await api.post(
                "/api/emails/\(email.id)/\(starred ? "star" : "unstar")", body: [String: String]())
        } catch {
            setStar(email.id, !starred)
            throw error
        }
    }

    func markUnread(_ email: EmailSummary) async throws {
        setRead(email.id, false)
        do {
            let _: Ignored = try await api.post("/api/emails/\(email.id)/unread", body: [String: String]())
        } catch {
            setRead(email.id, true)
            throw error
        }
    }

    /// Moves it to Trash, here and at the mail provider.
    func trash(_ email: EmailSummary) async throws {
        try await api.delete("/api/emails/\(email.id)")
        if folder != .trash { emails.removeAll { $0.id == email.id } }
    }

    /// Brings it back from Trash to the Inbox, here and at the mail provider.
    func restore(_ email: EmailSummary) async throws {
        let _: Ignored = try await api.post("/api/emails/\(email.id)/restore", body: [String: String]())
        if folder == .trash { emails.removeAll { $0.id == email.id } }
    }

    /// Hides it until `until` (Fluxze only; it returns to the top of the Inbox).
    func snooze(_ email: EmailSummary, until: Date) async throws {
        struct Body: Encodable { let until: String }
        let _: Ignored = try await api.post(
            "/api/emails/\(email.id)/snooze",
            body: Body(until: ISO8601DateFormatter().string(from: until)))
        if folder != .snoozed { emails.removeAll { $0.id == email.id } }
    }

    /// The snooze presets, as in Gmail: later today, tomorrow, this weekend
    /// and next week, at 8 am (later today: in three hours, or 6 pm).
    static func snoozeOptions(now: Date = .now, calendar: Calendar = .current) -> [(title: String, date: Date)] {
        func at(_ day: Date, hour: Int) -> Date {
            calendar.date(bySettingHour: hour, minute: 0, second: 0, of: day) ?? day
        }
        var options: [(String, Date)] = []
        let hour = calendar.component(.hour, from: now)
        if hour < 17 {
            options.append(("Later today", hour < 15 ? at(now, hour: 18) : now.addingTimeInterval(3 * 3600)))
        }
        if let tomorrow = calendar.date(byAdding: .day, value: 1, to: now) {
            options.append(("Tomorrow", at(tomorrow, hour: 8)))
        }
        let weekday = calendar.component(.weekday, from: now)  // 1 = Sunday … 7 = Saturday
        if weekday != 7, weekday != 1,
           let saturday = calendar.nextDate(after: now, matching: DateComponents(weekday: 7), matchingPolicy: .nextTime) {
            options.append(("This weekend", at(saturday, hour: 8)))
        }
        if let monday = calendar.nextDate(after: now, matching: DateComponents(weekday: 2), matchingPolicy: .nextTime) {
            options.append(("Next week", at(monday, hour: 8)))
        }
        return options
    }

    struct Outgoing: Encodable, Equatable {
        var accountId: Int
        var to: String
        var cc: [String]?
        var subject: String
        var body: String
        /// Reply only: threads it under the original at the recipient.
        var replyToEmailId: Int?
        /// Forward only: the original's stored attachments, sent along.
        var forwardAttachmentIds: [Int]?
    }

    /// Sends through the mailbox it's from (`POST /api/emails`, plain text).
    func send(_ message: Outgoing) async throws {
        let _: Ignored = try await api.post("/api/emails", body: message)
    }

    func attachmentIDs(of email: EmailSummary) async -> [Int] {
        struct Attachment: Decodable { let id: Int }
        let list: [Attachment] = (try? await api.get("/api/emails/\(email.id)/attachments")) ?? []
        return list.map(\.id)
    }

    /// Unread inbox mail across every connected mailbox, for the tab's badge.
    var unreadTotal: Int {
        accounts.reduce(0) { $0 + max($1.unreadCount ?? 0, 0) }
    }

    private func setRead(_ id: Int, _ read: Bool) {
        guard let index = emails.firstIndex(where: { $0.id == id }), emails[index].isRead != read else { return }
        emails[index].isRead = read
        // Keep the mailbox's count in step until the next reload brings the
        // server's. Promotions aren't in that count, so they leave it alone.
        if emails[index].isPromotion != true,
           let account = accounts.firstIndex(where: { $0.id == emails[index].accountId }) {
            accounts[account].unreadCount = max((accounts[account].unreadCount ?? 0) + (read ? -1 : 1), 0)
        }
    }

    private func setStar(_ id: Int, _ starred: Bool) {
        if let index = emails.firstIndex(where: { $0.id == id }) {
            emails[index].isStarred = starred
        }
    }
}
