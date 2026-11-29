import SwiftUI
import Translation
import WebKit

/// One email: its headers and body. Opening it marks it read.
struct EmailDetailView: View {
    @ObservedObject var store: EmailsStore
    let email: EmailSummary

    private enum BodyState {
        case loading
        case loaded(String)
        /// Sealed to the browser's key and the provider refetch failed (or a
        /// Fluxze-to-Fluxze E2E message): readable only on the web.
        case sealed
        case failed(String)
    }

    @State private var state: BodyState = .loading
    @State private var showDetails = false
    @State private var unlocking = false
    /// Loaded the first time the details open; "" when there is none.
    @State private var cc: String?
    @State private var composing: ComposeView.Mode?
    @State private var translating = false
    @State private var confirmDelete = false
    @State private var actionError: String?
    /// Remote images and styles stay off until the reader asks for them, so
    /// opening an email doesn't tell its sender it was read, or from where.
    @State private var allowRemote = false
    @Environment(\.dismiss) private var dismiss

    /// The body as plain text, for quoting, translating and sharing.
    private var bodyText: String? {
        if case .loaded(let text) = state { return EmailText.plainText(text) }
        return nil
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text(email.displaySubject)
                    .font(.title3.bold())
                    .textSelection(.enabled)
                header
                Divider()
                bodyView
                if email.accountId != nil { bottomActions }
            }
            // A small gap under the ‹ and 🗑 buttons, less than the default.
            .padding(.horizontal)
            .padding(.top, 8)
            .padding(.bottom)
        }
        // A slim bar of our own (small ‹ and 🗑) instead of the system bar
        // and its large round buttons. Swipe-back still works (SwipeBack.swift).
        .toolbar(.hidden, for: .navigationBar)
        .safeAreaInset(edge: .top, spacing: 0) { slimBar }
        .task {
            await store.markRead(email)
            await loadBody()
        }
        .sheet(isPresented: $unlocking) {
            UnlockKeyView { Task { await loadBody() } }
        }
        .sheet(item: $composing) { mode in
            ComposeView(store: store, original: email, mode: mode, originalText: bodyText)
        }
        .modifier(TranslateSheet(isPresented: $translating, text: bodyText ?? ""))
        .confirmationDialog("Move this email to Trash?", isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Delete", role: .destructive) { run { try await store.trash(email); dismiss() } }
        }
        .alert("Something went wrong",
               isPresented: Binding(get: { actionError != nil }, set: { if !$0 { actionError = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(actionError ?? "")
        }
    }

    private var slimBar: some View {
        HStack {
            Button { dismiss() } label: {
                Image(systemName: "chevron.left")
                    .font(.body.weight(.semibold))
                    .frame(width: 36, height: 36, alignment: .leading)
            }
            .accessibilityLabel("Back")
            Spacer()
            Button { confirmDelete = true } label: {
                Image(systemName: "trash")
                    .font(.body)
                    .frame(width: 36, height: 36, alignment: .trailing)
            }
            .accessibilityLabel("Delete")
            moveMenu
        }
        .foregroundStyle(.primary)
        .padding(.horizontal)
        .frame(height: 40)
        .background(.bar)
    }

    /// ⋮ in the slim bar: Move to and Snooze. Label isn't offered until the
    /// server can apply labels.
    private var moveMenu: some View {
        Menu {
            Menu {
                Button {
                    run { try await store.restore(email); dismiss() }
                } label: { Label("Inbox", systemImage: "tray") }
                .disabled(store.folder != .trash)
                Button(role: .destructive) { confirmDelete = true } label: {
                    Label("Trash", systemImage: "trash")
                }
                .disabled(store.folder == .trash)
            } label: {
                Label("Move to", systemImage: "folder")
            }
            Menu {
                ForEach(EmailsStore.snoozeOptions(), id: \.date) { option in
                    Button {
                        run { try await store.snooze(email, until: option.date); dismiss() }
                    } label: {
                        Text(option.title)
                        Text(option.date.formatted(.dateTime.weekday(.abbreviated).hour().minute()))
                    }
                }
            } label: {
                Label("Snooze", systemImage: "clock")
            }
        } label: {
            Image(systemName: "ellipsis")
                .rotationEffect(.degrees(90))
                .font(.body)
                .frame(width: 32, height: 36, alignment: .trailing)
        }
        .accessibilityLabel("More")
    }

    /// ☆ ↩ ⋮ beside the sender, like Gmail.
    private var actions: some View {
        HStack(spacing: 18) {
            let starred = store.isStarred(email.id)
            Button {
                run { try await store.setStarred(email, !starred) }
            } label: {
                Image(systemName: starred ? "star.fill" : "star")
                    .foregroundStyle(starred ? Color.yellow : Color.primary)
            }
            .accessibilityLabel(starred ? "Unstar" : "Star")

            Button { composing = .reply } label: { Image(systemName: "arrowshape.turn.up.left") }
                .accessibilityLabel("Reply")
                .disabled(email.accountId == nil)

            Menu {
                Section {
                    Button { composing = .reply } label: { Label("Reply", systemImage: "arrowshape.turn.up.left") }
                    Button { composing = .forward } label: { Label("Forward", systemImage: "arrowshape.turn.up.right") }
                }
                .disabled(email.accountId == nil)
                Section {
                    Button {
                        run { try await store.markUnread(email); dismiss() }
                    } label: { Label("Mark as unread", systemImage: "envelope.badge") }
                }
                Section {
                    if #available(iOS 17.4, *) {
                        Button { translating = true } label: { Label("Translate", systemImage: "translate") }
                            .disabled(bodyText == nil)
                    }
                    Button { print() } label: { Label("Print", systemImage: "printer") }
                        .disabled(bodyText == nil)
                    if let bodyText {
                        ShareLink(item: shareText(bodyText), subject: Text(email.displaySubject)) {
                            Label("Share", systemImage: "square.and.arrow.up")
                        }
                    }
                }
            } label: {
                Image(systemName: "ellipsis")
                    .rotationEffect(.degrees(90))
                    .frame(width: 24, height: 24)
            }
            .accessibilityLabel("More")
        }
        .font(.body)
        .foregroundStyle(.primary)
    }

    /// Reply and Forward under the message, like the end of a Gmail email.
    private var bottomActions: some View {
        HStack(spacing: 10) {
            Button { composing = .reply } label: {
                Label("Reply", systemImage: "arrowshape.turn.up.left")
                    .frame(maxWidth: .infinity)
            }
            Button { composing = .forward } label: {
                Label("Forward", systemImage: "arrowshape.turn.up.right")
                    .frame(maxWidth: .infinity)
            }
        }
        .font(.subheadline)
        .buttonStyle(.bordered)
        .buttonBorderShape(.capsule)
        .controlSize(.regular)
        .tint(.primary)
        .padding(.top, 16)
    }

    /// Runs an action, showing its error instead of failing silently.
    private func run(_ action: @escaping () async throws -> Void) {
        Task {
            do { try await action() } catch { actionError = error.localizedDescription }
        }
    }

    private func shareText(_ body: String) -> String {
        "From: \(email.sender ?? "")\nSubject: \(email.displaySubject)\n\n\(body)"
    }

    private func print() {
        guard case .loaded(let text) = state else { return }
        let header = "<h3>\(Self.escape(email.displaySubject))</h3><p><b>From:</b> \(Self.escape(email.sender ?? ""))<br><b>To:</b> \(Self.escape(email.receiver ?? ""))</p><hr>"
        let content = EmailText.isHTML(text) ? text : "<pre style=\"white-space:pre-wrap\">\(Self.escape(text))</pre>"
        let controller = UIPrintInteractionController.shared
        let info = UIPrintInfo.printInfo()
        info.jobName = email.displaySubject
        controller.printInfo = info
        // The same content policy as on screen: printing loads nothing the reader hasn't allowed.
        controller.printFormatter = UIMarkupTextPrintFormatter(
            markupText: HTMLView.document(header + content, allowRemote: allowRemote))
        controller.present(animated: true)
    }

    private static func escape(_ text: String) -> String {
        text.replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(EmailText.name(of: email.sender)).font(.headline)
                    if let sender = email.sender, sender.contains("<") {
                        Text(EmailText.address(of: sender))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    if let date = email.createdAt ?? email.listDate {
                        Text(date.formatted(date: .abbreviated, time: .shortened))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer(minLength: 8)
                actions
            }
            Button {
                withAnimation(.easeInOut(duration: 0.15)) { showDetails.toggle() }
                if showDetails, cc == nil { Task { await loadDetails() } }
            } label: {
                HStack(spacing: 3) {
                    Text(EmailsStore.recipientSummary(email.receiver))
                    Image(systemName: "chevron.down")
                        .font(.caption2.weight(.semibold))
                        .rotationEffect(.degrees(showDetails ? 180 : 0))
                }
                .font(.caption)
                .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(showDetails ? "Hide details" : "Show details")
            if showDetails { details }
        }
        .textSelection(.enabled)
    }

    /// Gmail-style header details: who, when, and which mailbox.
    private var details: some View {
        Grid(alignment: .topLeading, horizontalSpacing: 10, verticalSpacing: 6) {
            detailRow("from", email.sender)
            detailRow("to", email.receiver)
            detailRow("cc", cc?.isEmpty == false ? cc : nil)
            detailRow("date", (email.createdAt ?? email.listDate)?
                .formatted(date: .abbreviated, time: .shortened))
            detailRow("mailbox", store.account(for: email.accountId)?.email)
        }
        .font(.caption)
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 10))
    }

    @ViewBuilder
    private func detailRow(_ label: String, _ value: String?) -> some View {
        if let value, !value.isEmpty {
            GridRow {
                Text("\(label):")
                    .foregroundStyle(.secondary)
                    .gridColumnAlignment(.trailing)
                Text(value)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    /// Cc loads the first time the details open; a failure leaves it out.
    private func loadDetails() async {
        cc = (try? await store.detail(of: email))?.cc ?? ""
    }

    @ViewBuilder
    private var bodyView: some View {
        switch state {
        case .loading:
            HStack { Spacer(); ProgressView(); Spacer() }.padding(.top, 24)
        case .loaded(let text) where text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty:
            Text("This message has no text.").foregroundStyle(.secondary)
        case .loaded(let text):
            EmailBodyView(text: text, allowRemote: $allowRemote)
        case .sealed:
            ContentUnavailableView {
                Label("Encrypted message", systemImage: "lock")
            } description: {
                Text(KeyVault.hasKey
                     ? "This message is encrypted with a key that isn't on this iPhone. Read it in Hadal on the web."
                     : "This message is end-to-end encrypted. Unlock your key on this iPhone to read it here.")
            } actions: {
                if !KeyVault.hasKey {
                    Button("Unlock with recovery phrase") { unlocking = true }
                        .buttonStyle(.borderedProminent)
                }
                Link("Open in Hadal", destination: Config.webURL("/emails"))
            }
        case .failed(let message):
            ContentUnavailableView {
                Label("Couldn't load this message", systemImage: "exclamationmark.triangle")
            } description: {
                Text(message)
            } actions: {
                Button("Try again") { Task { await loadBody() } }
            }
        }
    }

    private func loadBody() async {
        state = .loading
        do {
            if let text = try await store.body(of: email) {
                state = .loaded(text)
            } else {
                state = .sealed
            }
        } catch {
            state = .failed(error.localizedDescription)
        }
    }
}

/// Renders an email body: HTML in a locked-down web view (see
/// `EmailContentPolicy`), plain text as text. Sizes itself to its content so
/// the whole screen scrolls as one.
struct EmailBodyView: View {
    let text: String
    @Binding var allowRemote: Bool
    @State private var height: CGFloat = 200
    /// A tapped link that opens another app (call, message, …), waiting for the reader to confirm.
    @State private var pendingLink: URL?

    var body: some View {
        if EmailText.isHTML(text) {
            VStack(alignment: .leading, spacing: 8) {
                if !allowRemote, EmailContentPolicy.hasRemoteContent(text) { remoteNotice }
                // The width is passed in so turning the phone re-fits the email.
                GeometryReader { geo in
                    HTMLView(html: text, allowRemote: allowRemote, width: geo.size.width,
                             height: $height, pendingLink: $pendingLink)
                }
                .frame(height: height)
            }
            .confirmationDialog(
                "Open this link?",
                isPresented: Binding(get: { pendingLink != nil }, set: { if !$0 { pendingLink = nil } }),
                titleVisibility: .visible,
                presenting: pendingLink
            ) { url in
                Button("Open") { UIApplication.shared.open(url) }
                Button("Cancel", role: .cancel) {}
            } message: { url in
                Text(url.absoluteString)
            }
        } else {
            Text(text)
                .font(.body)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var remoteNotice: some View {
        HStack(spacing: 10) {
            Image(systemName: "eye.slash")
                .foregroundStyle(.secondary)
            Text("Remote images are hidden. Loading them can tell the sender you opened this email.")
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer(minLength: 4)
            Button("Load images") { allowRemote = true }
                .font(.caption.weight(.semibold))
        }
        .padding(10)
        .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 10))
    }
}

/// What an email's HTML may do inside the app. Anyone can send an email, so
/// its body is untrusted: it may show itself and (once the reader allows it)
/// its remote images, and nothing else. It may not load another page in its
/// place, send a form, run scripts or open other apps without asking.
enum EmailContentPolicy {
    enum Decision: Equatable {
        /// The email itself.
        case load
        /// A tapped web or mail link: opens in Safari or Mail.
        case open(URL)
        /// A tapped link that opens another app (tel:, sms:, an app's own
        /// scheme): only after the reader sees the address and confirms.
        case confirm(URL)
        case block
    }

    static let openSchemes: Set<String> = ["https", "http", "mailto"]
    /// Never opened from an email, even when tapped.
    static let blockedSchemes: Set<String> = ["javascript", "vbscript", "data", "file", "blob", "about"]

    static func decide(_ type: WKNavigationType, url: URL?) -> Decision {
        let scheme = url?.scheme?.lowercased()
        if type == .linkActivated {
            guard let url, let scheme else { return .block }
            if openSchemes.contains(scheme) { return .open(url) }
            if blockedSchemes.contains(scheme) { return .block }
            return .confirm(url)
        }
        // The app loads the email as about:blank. Any other load the reader
        // didn't tap (a meta refresh, a form, a frame) would put someone
        // else's page, such as a fake sign-in, inside the app.
        return scheme == nil || scheme == "about" ? .load : .block
    }

    /// The Content-Security-Policy the email page carries. No scripts, no
    /// network requests, no forms and no `<base>`; inline styles and embedded
    /// (`data:`) images only, plus HTTPS images, styles and fonts once allowed.
    static func csp(allowRemote: Bool) -> String {
        let remote = allowRemote ? " https:" : ""
        return "default-src 'none'; img-src data:\(remote); style-src 'unsafe-inline'\(remote); "
            + "font-src data:\(remote); form-action 'none'; base-uri 'none'"
    }

    /// Whether the email would fetch anything from the internet to show itself
    /// (an image, a background, a stylesheet), so the "Load images" notice is
    /// worth showing. Plain links don't count: they load nothing until tapped.
    static func hasRemoteContent(_ html: String) -> Bool {
        let pattern = #"(?i)(\b(src|srcset|background|poster)\s*=\s*["']?\s*(https?:)?//)"#
            + #"|(url\(\s*["']?\s*(https?:)?//)"#
            + #"|(<link\b[^>]*\bhref\s*=\s*["']?\s*(https?:)?//)"#
        return html.range(of: pattern, options: .regularExpression) != nil
    }
}

struct HTMLView: UIViewRepresentable {
    let html: String
    /// Whether the email's remote images, styles and fonts may load.
    var allowRemote = false
    /// The space available; when it changes (the phone turns), the email is
    /// fitted again.
    var width: CGFloat = 0
    @Binding var height: CGFloat
    @Binding var pendingLink: URL?

    func makeCoordinator() -> Coordinator { Coordinator(height: $height, pendingLink: $pendingLink) }

    func makeUIView(context: Context) -> WKWebView {
        let view = EmailWebViews.take()
        view.navigationDelegate = context.coordinator
        return view
    }

    static func dismantleUIView(_ view: WKWebView, coordinator: Coordinator) {
        EmailWebViews.giveBack(view)
    }

    func updateUIView(_ view: WKWebView, context: Context) {
        let coordinator = context.coordinator
        let page = Coordinator.Loaded(html: html, allowRemote: allowRemote)
        if coordinator.loaded != page {
            coordinator.loaded = page
            coordinator.width = width
            view.loadHTMLString(Self.document(html, allowRemote: allowRemote), baseURL: nil)
        } else if abs(coordinator.width - width) > 1 {
            coordinator.width = width
            // Let the web view take its new size before measuring.
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) { [weak view] in
                if let view { coordinator.refit(view) }
            }
        }
    }

    /// Fits the email to the phone's width and follows light/dark mode, without
    /// overriding the email's own colours where it sets them. The content
    /// policy comes first in the page, ahead of anything the email contains.
    static func document(_ html: String, allowRemote: Bool = false) -> String {
        """
        <!doctype html><html><head>
        <meta http-equiv="Content-Security-Policy" content="\(EmailContentPolicy.csp(allowRemote: allowRemote))">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <meta name="color-scheme" content="light dark">
        <style>
        body { margin: 0; font: -apple-system-body; word-wrap: break-word; overflow-x: hidden; }
        img { max-width: 100%; height: auto; }
        pre { white-space: pre-wrap; }
        </style></head><body><div id="fz">\(html)</div></body></html>
        """
    }

    final class Coordinator: NSObject, WKNavigationDelegate {
        struct Loaded: Equatable {
            let html: String
            let allowRemote: Bool
        }

        var loaded: Loaded?
        var width: CGFloat = 0
        @Binding var height: CGFloat
        @Binding var pendingLink: URL?

        init(height: Binding<CGFloat>, pendingLink: Binding<URL?>) {
            _height = height
            _pendingLink = pendingLink
        }

        /// Fits a wide email to the screen, as Mail and Gmail do: most HTML
        /// mail is a fixed ~600px layout, so if the content is wider than the
        /// view it's scaled down to fit, then the view takes its new height.
        /// Run again shortly after load, for images that size themselves late.
        /// The email is laid out at its natural width inside #fz, then scaled
        /// as a whole (a transform, not zoom, so text keeps its own spacing).
        static let fitScript = """
        (function () {
          var wrap = document.getElementById('fz');
          wrap.style.transform = '';
          wrap.style.width = '';
          var view = window.innerWidth;
          var wide = Math.max(wrap.scrollWidth, document.documentElement.scrollWidth);
          if (wide > view + 1) {
            var scale = view / wide;
            wrap.style.width = wide + 'px';
            wrap.style.transformOrigin = '0 0';
            wrap.style.transform = 'scale(' + scale + ')';
            return Math.ceil(wrap.getBoundingClientRect().height) + 4;
          }
          return document.documentElement.scrollHeight;
        })()
        """

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            fit(webView)
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { [weak self, weak webView] in
                if let webView { self?.fit(webView) }
            }
        }

        func refit(_ webView: WKWebView) { fit(webView) }

        private func fit(_ webView: WKWebView) {
            // Scripts are off for the page, but the app may still evaluate. It
            // runs in the app's own isolated world, apart from the email's
            // page and its content policy.
            webView.evaluateJavaScript(Self.fitScript, in: nil, in: .defaultClient) { [weak self] result in
                if case .success(let value) = result, let h = value as? CGFloat, h > 0 {
                    DispatchQueue.main.async { self?.height = h }
                }
            }
        }

        /// Only the email itself loads in the view; a tapped link opens
        /// outside the app, and anything else is refused (`EmailContentPolicy`).
        func webView(_ webView: WKWebView,
                     decidePolicyFor action: WKNavigationAction,
                     decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
            switch EmailContentPolicy.decide(action.navigationType, url: action.request.url) {
            case .load:
                decisionHandler(.allow)
            case .open(let url):
                UIApplication.shared.open(url)
                decisionHandler(.cancel)
            case .confirm(let url):
                pendingLink = url
                decisionHandler(.cancel)
            case .block:
                decisionHandler(.cancel)
            }
        }
    }
}

/// The web view email bodies render in, kept between emails. A new WKWebView
/// starts its own WebKit process, about a second before anything shows (3 s
/// for the first one after launch); a kept one shows the next email in a few
/// milliseconds. One spare is kept, so a second body on screen at once (rare)
/// gets a new view.
@MainActor
enum EmailWebViews {
    private static var spare: WKWebView?

    /// Creates the spare and starts its WebKit process ahead of the first email.
    static func prewarm() {
        guard spare == nil else { return }
        let view = make()
        // The email page itself, empty: an empty string doesn't start WebKit,
        // and measured the first email still took 3 s.
        view.loadHTMLString(HTMLView.document(""), baseURL: nil)
        spare = view
    }

    static func take() -> WKWebView {
        if let view = spare {
            spare = nil
            return view
        }
        return make()
    }

    /// Takes a view back once its email closes, emptied so nothing of that
    /// email stays in it.
    static func giveBack(_ view: WKWebView) {
        view.stopLoading()
        view.navigationDelegate = nil
        view.loadHTMLString("", baseURL: nil)
        if spare == nil { spare = view }
    }

    /// Scripts stay off for every email; the app only measures the page. The
    /// data store is in memory only, so a cookie or cache entry a remote image
    /// sets is never written to disk and is gone when the app quits.
    private static func make() -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.defaultWebpagePreferences.allowsContentJavaScript = false
        config.dataDetectorTypes = [.link, .phoneNumber]
        let view = WKWebView(frame: .zero, configuration: config)
        view.scrollView.isScrollEnabled = false
        view.isOpaque = false
        view.backgroundColor = .clear
        return view
    }
}

extension ComposeView.Mode: Identifiable {
    var id: Self { self }
}

/// iOS's built-in Translate sheet (iOS 17.4+); nothing on older systems.
private struct TranslateSheet: ViewModifier {
    @Binding var isPresented: Bool
    let text: String

    func body(content: Content) -> some View {
        if #available(iOS 17.4, *) {
            content.translationPresentation(isPresented: $isPresented, text: text)
        } else {
            content
        }
    }
}
