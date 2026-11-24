import AuthenticationServices
import SwiftUI

/// The inbox of every mailbox the user connected on the web, newest first.
struct EmailListView: View {
    /// Owned by MainTabView, which badges the Inbox tab from it.
    @ObservedObject var store: EmailsStore
    @State private var showingSettings = false
    @State private var searchText = ""
    @State private var composing = false
    @State private var creatingLabel = false
    /// The ☰ side panel: mailboxes, folders and labels.
    @State private var showingDrawer = false
    /// "Add mailbox" was tapped: which provider to sign in with.
    @State private var choosingProvider = false
    @State private var connectError: String?
    /// iOS's sign-in sheet: it closes itself when the server returns to the
    /// app's `fluxze://` callback, so the web app never opens inside it.
    @Environment(\.webAuthenticationSession) private var webAuthentication
    /// The screen's width, so the search bar can fill the top bar.
    @State private var barWidth: CGFloat = 0

    var body: some View {
        NavigationStack {
            content
                // A folder, label, mailbox or search switch is on its way: the
                // list below is still the previous one.
                .overlay(alignment: .top) {
                    if store.isSwitching {
                        ProgressView()
                            .padding(10)
                            .background(.regularMaterial, in: Capsule())
                            .padding(.top, 8)
                            .transition(.opacity)
                            .accessibilityLabel("Loading")
                    }
                }
                .animation(.easeInOut(duration: 0.15), value: store.isSwitching)
                // The inbox has no title; other folders say where you are.
                .navigationTitle(title)
                .navigationBarTitleDisplayMode(.inline)
                .onChange(of: searchText) { _, new in
                    // Clearing the field goes back to the folder.
                    if new.isEmpty, !store.query.isEmpty { applySearch("") }
                }
                .refreshable { await store.load() }
                .toolbar {
                    ToolbarItem(placement: .topBarLeading) { folderMenu }
                    // Search sits in the top bar itself, between ☰ and the
                    // account button, rather than in a row of its own below.
                    ToolbarItem(placement: .principal) { searchField }
                    ToolbarItem(placement: .topBarTrailing) {
                        Button { showingSettings = true } label: {
                            Image(systemName: "person.crop.circle")
                        }
                        .accessibilityLabel("Account")
                    }
                }
                .sheet(isPresented: $showingSettings) { SettingsView() }
                .overlay(alignment: .bottomTrailing) { composeButton }
                .sheet(isPresented: $creatingLabel) { NewLabelView(store: store) }
                .confirmationDialog("Add a mailbox", isPresented: $choosingProvider) {
                    ForEach(MailProvider.allCases) { provider in
                        Button(provider.title) { connect(provider) }
                    }
                } message: {
                    Text("Sign in to the mailbox you want to add. Its mail shows here alongside your other mailboxes.")
                }
                .alert(
                    "Couldn't connect the mailbox",
                    isPresented: Binding(get: { connectError != nil }, set: { if !$0 { connectError = nil } })
                ) {
                    Button("OK", role: .cancel) { connectError = nil }
                } message: {
                    Text(connectError ?? "")
                }
                .sheet(isPresented: $composing) {
                    ComposeView(store: store, original: nil, mode: .new, originalText: nil)
                }
                .navigationDestination(for: EmailSummary.self) { email in
                    EmailDetailView(store: store, email: email)
                }
                .alert(
                    "Something went wrong",
                    isPresented: Binding(get: { store.errorMessage != nil && store.hasLoaded && !store.emails.isEmpty },
                                         set: { if !$0 { store.errorMessage = nil } })
                ) {
                    Button("OK", role: .cancel) { store.errorMessage = nil }
                } message: {
                    Text(store.errorMessage ?? "")
                }
        }
        // Over the whole screen, top bar included, like a side panel.
        .overlay { drawerOverlay }
        .background {
            GeometryReader { proxy in
                Color.clear
                    .onAppear { barWidth = proxy.size.width }
                    .onChange(of: proxy.size.width) { _, width in barWidth = width }
            }
        }
        // At launch the app's new-mail check may already be loading the inbox.
        .task { if !store.hasLoaded, !store.isLoading { await store.load() } }
    }

    /// The round ✎ button floating over the list, for a new email.
    private var composeButton: some View {
        Button { composing = true } label: {
            Image(systemName: "square.and.pencil")
                .font(.title2.weight(.medium))
                .foregroundStyle(.primary)
                .frame(width: 58, height: 58)
                .background(Color(.secondarySystemBackground), in: Circle())
                .shadow(color: .black.opacity(0.2), radius: 8, y: 3)
        }
        .accessibilityLabel("New email")
        .padding(.trailing, 20)
        .padding(.bottom, 16)
        .disabled(store.accounts.isEmpty)
        .opacity(store.accounts.isEmpty ? 0 : 1)
    }

    private var searchPrompt: String {
        let scope = EmailsStore.searchScope(folder: store.folder, label: store.label)
        return scope == .all ? "Search mail" : "Search in \(scope.title)"
    }

    private var searchField: some View {
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(.secondary)
            // Says where the search really looks: all mail, unless this is
            // Spam, Drafts or Trash (EmailsStore.searchScope).
            TextField(searchPrompt, text: $searchText)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .submitLabel(.search)
                .onSubmit { applySearch(searchText) }
            if !searchText.isEmpty {
                Button {
                    searchText = ""
                } label: {
                    Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
                }
                .accessibilityLabel("Clear search")
            }
        }
        .font(.subheadline)
        .padding(.horizontal, 12)
        .frame(height: 36)
        // Everything between ☰ and the account button (two 44pt buttons plus
        // the bar's margins); the toolbar would otherwise keep it narrow.
        .frame(width: max(200, barWidth - 128))
        .background(Color(.secondarySystemBackground), in: Capsule())
    }

    private var title: String {
        if !store.query.isEmpty { return "Search" }
        if store.isInbox, let mailbox = store.account(for: store.accountID) { return mailbox.label }
        return store.isInbox ? "" : store.viewTitle
    }

    /// Opens the provider's sign-in in iOS's sign-in sheet. The server ends
    /// it at the app's callback, which closes the sheet with a pending grant;
    /// the app confirms it as the signed-in account, then the mailboxes reload
    /// so the new one shows, or the server's refusal is shown.
    private func connect(_ provider: MailProvider) {
        Task {
            do {
                let url = try await store.connectURL(for: provider)
                let callback = try await webAuthentication.authenticate(
                    using: url, callbackURLScheme: MailboxConnect.callbackScheme)
                if let message = MailboxConnect.errorMessage(from: callback) {
                    connectError = message
                } else if let grant = MailboxConnect.pendingGrant(from: callback) {
                    try await store.confirmPendingMailbox(grant)
                }
            } catch let error as ASWebAuthenticationSessionError where error.code == .canceledLogin {
                // Closed before finishing: nothing to report.
            } catch {
                connectError = error.localizedDescription
            }
            await store.load()
        }
    }

    /// ☰: opens the side panel.
    private var folderMenu: some View {
        Button {
            withAnimation(.easeOut(duration: 0.22)) { showingDrawer = true }
        } label: {
            Image(systemName: "line.3.horizontal")
        }
        .accessibilityLabel("Mailboxes and folders")
    }

    @ViewBuilder
    private var drawerOverlay: some View {
        if showingDrawer {
            ZStack(alignment: .leading) {
                Color.black.opacity(0.25)
                    .ignoresSafeArea()
                    .onTapGesture { closeDrawer() }
                    .transition(.opacity)
                MailDrawer(
                    store: store,
                    onConnect: { closeDrawer(); choosingProvider = true },
                    onNewLabel: { closeDrawer(); creatingLabel = true },
                    onClose: closeDrawer
                )
                .frame(width: min(barWidth * 0.8, 340))
                .transition(.move(edge: .leading))
            }
        }
    }

    private func closeDrawer() {
        withAnimation(.easeIn(duration: 0.18)) { showingDrawer = false }
    }

    /// A label's name, with its mailbox when several are connected.
    private func labelTitle(_ label: MailLabel) -> String {
        store.accounts.count > 1 ? "\(label.name) · \(label.accountEmail)" : label.name
    }

    private func applySearch(_ text: String) {
        store.query = text.trimmingCharacters(in: .whitespacesAndNewlines)
        Task { await store.load(refreshingMenus: false) }
    }

    @ViewBuilder
    private var content: some View {
        if !store.hasLoaded {
            ProgressView()
        } else if store.emails.isEmpty, let message = store.errorMessage {
            ContentUnavailableView {
                Label("Couldn't load mail", systemImage: "wifi.exclamationmark")
            } description: {
                Text(message)
            } actions: {
                Button("Try again") { Task { await store.load() } }
            }
        } else if store.emails.isEmpty, store.accounts.isEmpty, store.query.isEmpty, store.isInbox {
            ContentUnavailableView {
                Label("No mailbox connected", systemImage: "envelope")
            } description: {
                Text("Connect Gmail or Outlook, and its mail shows up here. You can add more than one.")
            } actions: {
                ForEach(MailProvider.allCases) { provider in
                    Button("Connect \(provider.title)") { connect(provider) }
                        .buttonStyle(.borderedProminent)
                }
            }
        } else if store.emails.isEmpty {
            ContentUnavailableView(
                store.query.isEmpty ? "Nothing in \(store.viewTitle)" : "No results",
                systemImage: store.query.isEmpty ? (store.label == nil ? store.folder.systemImage : "tag") : "magnifyingglass",
                description: store.query.isEmpty ? nil : Text("Nothing matches “\(store.query)”.")
            )
        } else {
            List {
                ForEach(store.emails) { email in
                    NavigationLink(value: email) {
                        EmailRow(email: email,
                                 mailbox: store.accountID == nil && store.accounts.count > 1
                                    ? store.account(for: email.accountId)?.label : nil,
                                 showRecipient: store.query.isEmpty && store.label == nil && [.sent, .drafts].contains(store.folder))
                    }
                    .onAppear {
                        if email.id == store.emails.last?.id { Task { await store.loadMore() } }
                    }
                    // Tighter left margin than the list's default.
                    .listRowInsets(EdgeInsets(top: 8, leading: 8, bottom: 8, trailing: 12))
                }
                if store.isLoadingMore {
                    HStack { Spacer(); ProgressView(); Spacer() }
                        .listRowSeparator(.hidden)
                }
            }
            .listStyle(.plain)
        }
    }
}

struct EmailRow: View {
    let email: EmailSummary
    /// Which mailbox it came to, shown when listing several.
    let mailbox: String?
    /// Sent and Drafts name who the mail is to, not the sender (you).
    var showRecipient = false

    private var who: String {
        showRecipient ? "To: \(EmailText.name(of: email.receiver))" : EmailText.name(of: email.sender)
    }

    var body: some View {
        HStack(alignment: .top, spacing: 6) {
            Circle()
                .fill(email.isRead ? Color.clear : Color.accentColor)
                .frame(width: 7, height: 7)
                .padding(.top, 7)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                HStack(alignment: .firstTextBaseline) {
                    Text(who)
                        .font(.body.weight(email.isRead ? .regular : .semibold))
                        .lineLimit(1)
                    Spacer(minLength: 8)
                    if let date = email.listDate {
                        Text(Self.shortDate(date))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                HStack(spacing: 4) {
                    Text(email.displaySubject)
                        .font(.subheadline.weight(email.isRead ? .regular : .semibold))
                        .foregroundStyle(email.isRead ? .secondary : .primary)
                        .lineLimit(2)
                    Spacer(minLength: 0)
                    if email.hasAttachments == true {
                        Image(systemName: "paperclip").font(.caption).foregroundStyle(.secondary)
                    }
                    if email.isStarred == true {
                        Image(systemName: "star.fill").font(.caption).foregroundStyle(.yellow)
                    }
                }
                if let mailbox {
                    Text(mailbox).font(.caption2).foregroundStyle(.tertiary).lineLimit(1)
                }
            }
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
        .accessibilityHint(email.isRead ? "" : "Unread")
    }

    /// Time today, weekday this week, otherwise the date.
    static func shortDate(_ date: Date, now: Date = .now) -> String {
        let calendar = Calendar.current
        if calendar.isDate(date, inSameDayAs: now) {
            return date.formatted(date: .omitted, time: .shortened)
        }
        if let days = calendar.dateComponents([.day], from: date, to: now).day, days < 7 {
            return date.formatted(.dateTime.weekday(.abbreviated))
        }
        if calendar.isDate(date, equalTo: now, toGranularity: .year) {
            return date.formatted(.dateTime.month(.abbreviated).day())
        }
        return date.formatted(date: .numeric, time: .omitted)
    }
}

/// The ☰ side panel, like the web inbox's sidebar: the connected mailboxes
/// first (all of them or one), then the folders and the labels.
/// Rows span the panel, so a long address stays on one line.
private struct MailDrawer: View {
    @ObservedObject var store: EmailsStore
    let onConnect: () -> Void
    let onNewLabel: () -> Void
    let onClose: () -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 4) {
                Text("Email")
                    .font(.headline)
                    .padding(.horizontal, 12)
                    .padding(.bottom, 12)

                if store.accounts.count > 1 {
                    row("All mailboxes", icon: "tray.2", count: store.unreadTotal,
                        selected: store.accountID == nil) { pick(mailbox: nil) }
                }
                ForEach(store.accounts) { account in
                    row(account.label, icon: "envelope", count: account.unreadCount ?? 0,
                        selected: store.accountID == account.id
                            || (store.accountID == nil && store.accounts.count == 1),
                        middleTruncate: true) { pick(mailbox: account.id) }
                }
                if store.canAddMailboxes {
                    row(store.accounts.isEmpty ? "Connect a mailbox" : "Connect another account",
                        icon: "plus", action: onConnect)
                }

                Divider()
                    .padding(.vertical, 8)

                ForEach(MailFolder.allCases) { folder in
                    row(folder.title, icon: folder.systemImage,
                        selected: store.label == nil && store.folder == folder) {
                        store.show(folder)
                        onClose()
                    }
                }

                Text("Labels")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 12)
                    .padding(.top, 16)
                    .padding(.bottom, 4)
                if !store.accounts.isEmpty {
                    row("New label", icon: "plus", action: onNewLabel)
                }
                ForEach(store.labels) { label in
                    row(store.accounts.count > 1 ? "\(label.name) · \(label.accountEmail)" : label.name,
                        icon: "tag", selected: store.label == label) {
                        store.show(label)
                        onClose()
                    }
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 16)
        }
        .frame(maxHeight: .infinity)
        .background(Color(.systemBackground))
        .shadow(color: .black.opacity(0.15), radius: 12, x: 4)
    }

    private func pick(mailbox id: Int?) {
        store.show(mailbox: id)
        onClose()
    }

    /// One full-width row: icon, title on one line, unread count on the right.
    private func row(_ title: String, icon: String, count: Int = 0, selected: Bool = false,
                     middleTruncate: Bool = false, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 12) {
                Image(systemName: selected ? "checkmark" : icon)
                    .foregroundStyle(selected ? Color.accentColor : .secondary)
                    .frame(width: 22)
                Text(title)
                    .lineLimit(1)
                    .truncationMode(middleTruncate ? .middle : .tail)
                Spacer(minLength: 8)
                if count > 0 {
                    Text("\(count)")
                        .font(.footnote.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 12)
            .background(
                RoundedRectangle(cornerRadius: 12)
                    .fill(selected ? Color(.secondarySystemFill) : .clear))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}
