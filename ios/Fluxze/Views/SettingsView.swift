import SwiftUI

/// Settings, opened from the account button: a list of pages, each opening
/// with ›, and Sign out at the end.
struct SettingsView: View {
    @EnvironmentObject private var appState: AppState
    @Environment(\.dismiss) private var dismiss
    @Environment(\.emailsStore) private var emailsStore
    @Environment(\.chatStore) private var chatStore

    var body: some View {
        NavigationStack {
            List {
                Section("Personal") {
                    NavigationLink { AccountSettingsView() } label: {
                        Label("Account", systemImage: "person")
                    }
                    NavigationLink { NotificationSettingsView() } label: {
                        Label("Notifications", systemImage: "bell")
                    }
                    NavigationLink { AppearanceSettingsView() } label: {
                        Label("Appearance", systemImage: "circle.lefthalf.filled")
                    }
                    NavigationLink { EncryptionSettingsView() } label: {
                        Label("Encrypted mail", systemImage: "lock")
                    }
                }

                if let chatStore, chatStore.statusInSettings {
                    ChatStatusSection(store: chatStore)
                }

                if let emailsStore {
                    ConnectedMailboxesSection(store: emailsStore)
                }

                Section("About") {
                    Link(destination: Config.webURL("/")) {
                        LinkRow(title: "Hadal on the web", systemImage: "globe")
                    }
                    Link(destination: Config.webURL("/privacy")) {
                        LinkRow(title: "Privacy policy", systemImage: "hand.raised")
                    }
                    LabeledContent {
                        Text(Bundle.main.appVersion)
                    } label: {
                        Label("Version", systemImage: "info.circle")
                    }
                }

                Section {
                    Button("Sign out") { appState.logOut() }
                        .frame(maxWidth: .infinity)
                }
            }
            .tint(.primary)
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button { dismiss() } label: { Image(systemName: "xmark") }
                        .accessibilityLabel("Close")
                }
            }
        }
    }
}

/// Your chat status (Active, Do Not Disturb, Away), for personal accounts;
/// organization and platform accounts set it from the Chat tab instead.
private struct ChatStatusSection: View {
    @ObservedObject var store: ChatStore

    var body: some View {
        Section {
            Picker(selection: Binding(
                get: { store.myStatus },
                set: { status in Task { await store.setMyStatus(status) } }
            )) {
                ForEach(ChatListView.statuses, id: \.value) { option in
                    Text(option.label).tag(option.value)
                }
            } label: {
                HStack(spacing: 10) {
                    PresenceDot(presence: ChatPresence(online: true, lastSeen: nil, status: store.myStatus), size: 10)
                    Text("Status")
                }
            }
            .accessibilityLabel("Your chat status")
        } header: {
            Text("Chat")
        } footer: {
            Text("Shown to people you chat with.")
        }
        // The status may not be loaded yet if Chat hasn't been opened.
        .task { await store.refreshPresence() }
    }
}

/// The mailboxes the user connected, each with a 🗑 to remove it from Hadal
/// after a confirmation. Inboxes shared with the user, and the mailbox at the
/// user's own sign-in address (the primary), have no 🗑.
private struct ConnectedMailboxesSection: View {
    @EnvironmentObject private var appState: AppState
    @ObservedObject var store: EmailsStore
    @State private var pending: MailAccount?
    @State private var removing: Int?
    @State private var errorMessage: String?

    var body: some View {
        Section {
            if store.accounts.isEmpty {
                Text("No mailbox connected")
                    .foregroundStyle(.secondary)
            }
            ForEach(store.accounts) { account in
                HStack(spacing: 12) {
                    Image(systemName: "envelope")
                        .foregroundStyle(.secondary)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(account.label)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        if account.label != account.email {
                            Text(account.email)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                    }
                    Spacer(minLength: 8)
                    if removing == account.id {
                        ProgressView()
                    } else if EmailsStore.canDisconnect(account, signInEmail: appState.me?.email) {
                        Button { pending = account } label: {
                            Image(systemName: "trash")
                                .foregroundStyle(.red)
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel("Remove \(account.email)")
                    }
                }
            }
        } header: {
            Text("Connected mailboxes")
        } footer: {
            if let errorMessage {
                Text(errorMessage).foregroundStyle(.red)
            }
        }
        .task { if !store.hasLoaded, !store.isLoading { await store.load() } }
        .confirmationDialog(
            "Remove \(pending?.email ?? "this mailbox")?",
            isPresented: Binding(get: { pending != nil }, set: { if !$0 { pending = nil } }),
            titleVisibility: .visible
        ) {
            Button("Remove mailbox", role: .destructive) {
                if let account = pending { remove(account) }
            }
            Button("Cancel", role: .cancel) { pending = nil }
        } message: {
            Text("Its mail is removed from Hadal. Nothing is deleted in Gmail or Outlook, and you can connect it again later.")
        }
    }

    private func remove(_ account: MailAccount) {
        pending = nil
        removing = account.id
        errorMessage = nil
        Task {
            do {
                try await store.disconnect(account)
            } catch {
                errorMessage = "Couldn't remove \(account.email): \(error.localizedDescription)"
            }
            removing = nil
        }
    }
}

/// A row that leaves the app, marked with ↗ instead of ›.
private struct LinkRow: View {
    let title: String
    let systemImage: String

    var body: some View {
        HStack {
            Label(title, systemImage: systemImage)
            Spacer()
            Image(systemName: "arrow.up.right")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.tertiary)
        }
        .foregroundStyle(.primary)
    }
}

/// Who you're signed in as, and deleting the account.
/// The parts of `GET /api/profile` the Account page shows.
struct ProfileName: Decodable, Equatable {
    let firstName: String?
    let lastName: String?

    /// A name part to show, or nil when it is missing or blank.
    static func shown(_ part: String?) -> String? {
        guard let part = part?.trimmingCharacters(in: .whitespacesAndNewlines), !part.isEmpty
        else { return nil }
        return part
    }
}

struct AccountSettingsView: View {
    @EnvironmentObject private var appState: AppState
    /// First and last name, from the profile (the sign-in data has no name).
    @State private var profile: ProfileName?
    @State private var confirmDelete = false
    @State private var isDeleting = false
    @State private var errorMessage: String?

    var body: some View {
        Form {
            if let me = appState.me {
                Section {
                    LabeledContent("First name", value: ProfileName.shown(profile?.firstName) ?? "—")
                    LabeledContent("Last name", value: ProfileName.shown(profile?.lastName) ?? "—")
                    LabeledContent("Email", value: me.email)
                    if let username = me.username, !username.isEmpty {
                        LabeledContent("Username", value: username)
                    }
                }
            }

            Section {
                Button(role: .destructive) { confirmDelete = true } label: {
                    if isDeleting { ProgressView() } else { Text("Delete account") }
                }
                .disabled(isDeleting)
            } footer: {
                Text("Permanently deletes your Hadal account and its data. Organization accounts are managed by their organization.")
            }

            if let errorMessage {
                Section { Text(errorMessage).foregroundStyle(.red) }
            }
        }
        .navigationTitle("Account")
        .navigationBarTitleDisplayMode(.inline)
        // Best-effort: without it the rows show "—".
        .task { profile = try? await appState.api.get("/api/profile") }
        .alert("Delete your account?", isPresented: $confirmDelete) {
            Button("Delete", role: .destructive) { Task { await deleteAccount() } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This permanently deletes your account, tasks and other data. It can't be undone.")
        }
    }

    private func deleteAccount() async {
        isDeleting = true
        errorMessage = nil
        defer { isDeleting = false }
        do {
            try await appState.deleteAccount()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

/// Light, dark, or follow the phone. Applied app-wide in `FluxzeApp`.
enum AppearanceChoice: String, CaseIterable, Identifiable {
    case system, light, dark

    static let storageKey = "appearance"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .system: "System"
        case .light: "Light"
        case .dark: "Dark"
        }
    }
}

struct AppearanceSettingsView: View {
    @AppStorage(AppearanceChoice.storageKey) private var appearance = AppearanceChoice.system.rawValue

    var body: some View {
        Form {
            Section {
                Picker("Appearance", selection: $appearance) {
                    ForEach(AppearanceChoice.allCases) { choice in
                        Text(choice.title).tag(choice.rawValue)
                    }
                }
                .pickerStyle(.inline)
                .labelsHidden()
            } footer: {
                Text("System follows your iPhone's light or dark setting.")
            }
        }
        .navigationTitle("Appearance")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// Whether the end-to-end key is on this phone, and unlocking or removing it.
struct EncryptionSettingsView: View {
    @State private var hasKey = KeyVault.hasKey
    @State private var unlocking = false

    var body: some View {
        Form {
            Section {
                if hasKey {
                    Label("Unlocked on this iPhone", systemImage: "lock.open")
                    Button("Remove key from this iPhone", role: .destructive) {
                        KeyVault.delete()
                        hasKey = false
                    }
                } else {
                    Label("Locked on this iPhone", systemImage: "lock")
                    Button("Unlock with recovery phrase") { unlocking = true }
                }
            } footer: {
                Text("With your key on this iPhone, encrypted mail opens here like it does in your browser. The key stays on this device and is removed when you sign out.")
            }
        }
        .navigationTitle("Encrypted mail")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $unlocking) {
            UnlockKeyView { hasKey = true }
        }
    }
}

extension Bundle {
    var appVersion: String {
        let version = infoDictionary?["CFBundleShortVersionString"] as? String ?? "?"
        let build = infoDictionary?["CFBundleVersion"] as? String ?? "?"
        return "\(version) (\(build))"
    }
}
