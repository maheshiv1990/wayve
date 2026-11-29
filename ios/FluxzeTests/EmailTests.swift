import SwiftUI
import WebKit
import XCTest
@testable import Fluxze

@MainActor
final class EmailTests: XCTestCase {
    func testDecodesAnInboxRow() throws {
        let json = """
        [{"id": 42, "gmail_id": "abc", "account_id": 7, "subject": "Hello",
          "sender": "Ayana Rao <ayana@example.com>", "receiver": "me@example.com",
          "has_body": true, "has_attachments": true, "is_read": false, "is_starred": true,
          "is_invite": false, "created_at": "2026-11-13T09:30:00+00:00",
          "sort_at": "2026-11-13T09:30:00.250+00:00", "is_shared": false}]
        """
        let rows = try APIClient.decoder.decode([EmailSummary].self, from: Data(json.utf8))
        let row = try XCTUnwrap(rows.first)
        XCTAssertEqual(row.id, 42)
        XCTAssertEqual(row.accountId, 7)
        XCTAssertFalse(row.isRead)
        XCTAssertEqual(row.hasAttachments, true)
        XCTAssertEqual(row.listDate?.timeIntervalSince1970 ?? 0, 1_794_562_200.25, accuracy: 0.001)
    }

    func testConnectPathsMatchTheWebAddAccount() {
        XCTAssertEqual(MailProvider.gmail.connectPath, "/api/email-providers/gmail/connect?client=ios")
        XCTAssertEqual(MailProvider.outlook.connectPath, "/api/email-providers/outlook/connect?client=ios")
        XCTAssertEqual(MailProvider.allCases.map(\.title), ["Gmail", "Outlook"])
    }

    func testReadsTheConnectResultTheServerSendsBack() {
        XCTAssertNil(MailboxConnect.errorMessage(from: URL(string: "fluxze://mailbox-connected")!))
        XCTAssertEqual(
            MailboxConnect.errorMessage(from: URL(string: "fluxze://mailbox-connected?error=email_in_use")!),
            "This mailbox is already connected to another Hadal account.")
        XCTAssertNotNil(MailboxConnect.errorMessage(from: URL(string: "fluxze://mailbox-connected?error=new_code")!))
    }

    func testAPendingGrantIsConfirmedNotAssumed() {
        let callback = URL(string: "fluxze://mailbox-connected?pending=Ab-c_9")!
        XCTAssertNil(MailboxConnect.errorMessage(from: callback), "a pending grant is not an error")
        XCTAssertEqual(MailboxConnect.pendingGrant(from: callback), "Ab-c_9")
        XCTAssertEqual(MailboxConnect.confirmPath(for: "Ab-c_9"), "/api/email-providers/pending/Ab-c_9/confirm")
        XCTAssertNil(MailboxConnect.pendingGrant(from: URL(string: "fluxze://mailbox-connected")!))
        XCTAssertNil(MailboxConnect.pendingGrant(from: URL(string: "fluxze://mailbox-connected?pending=")!))
    }

    func testReadsTheNameFromTheProfile() throws {
        let json = #"{"id": 5, "email": "ada@x.test", "first_name": "Ada", "last_name": "  ", "has_password": true}"#
        let profile = try APIClient.decoder.decode(ProfileName.self, from: Data(json.utf8))
        XCTAssertEqual(ProfileName.shown(profile.firstName), "Ada")
        XCTAssertNil(ProfileName.shown(profile.lastName), "a blank part shows as missing")
        XCTAssertNil(ProfileName.shown(nil))
    }

    func testOnlyYourOwnMailboxesCanBeRemoved() {
        let own = MailAccount(id: 1, email: "me@x.test", displayName: nil, unreadCount: 0,
                              isShared: false, sharedLabel: nil)
        let unknown = MailAccount(id: 2, email: "old@x.test", displayName: nil, unreadCount: nil,
                                  isShared: nil, sharedLabel: nil)
        let shared = MailAccount(id: 3, email: "team@x.test", displayName: nil, unreadCount: 0,
                                 isShared: true, sharedLabel: "Support")
        XCTAssertTrue(EmailsStore.canDisconnect(own))
        XCTAssertTrue(EmailsStore.canDisconnect(unknown))
        XCTAssertFalse(EmailsStore.canDisconnect(shared))
        var primary = own
        primary.isPrimary = true
        XCTAssertFalse(EmailsStore.canDisconnect(primary), "the primary email is never removable")
    }

    /// The server flags is_primary only for personal accounts, so an org or
    /// platform account's own sign-in mailbox is recognised by its address.
    func testYourSignInMailboxHasNoRemove() {
        let signIn = MailAccount(id: 1, email: "Mahesh@Fluxze.com", displayName: nil, unreadCount: 0,
                                 isShared: false, sharedLabel: nil)
        let extra = MailAccount(id: 2, email: "other@gmail.com", displayName: nil, unreadCount: 0,
                                isShared: false, sharedLabel: nil)
        XCTAssertFalse(EmailsStore.canDisconnect(signIn, signInEmail: "mahesh@fluxze.com"),
                       "matched case-insensitively")
        XCTAssertTrue(EmailsStore.canDisconnect(extra, signInEmail: "mahesh@fluxze.com"))
        XCTAssertTrue(EmailsStore.canDisconnect(signIn), "unknown sign-in email: server flag decides")
    }

    func testOnlyPersonalAccountsAddMailboxesAndAllMailboxesIsTheDefault() {
        let api = APIClient(baseURL: URL(string: "https://example.test")!)
        let personal = EmailsStore(api: api, userID: 1, canAddMailboxes: true)
        XCTAssertTrue(personal.canAddMailboxes)
        XCTAssertNil(personal.accountID, "the inbox starts on every mailbox")
        XCTAssertFalse(EmailsStore(api: api, userID: 2, canAddMailboxes: false).canAddMailboxes)
    }

    func testListPathForInboxSearchAndPaging() throws {
        XCTAssertEqual(EmailsStore.listPath(folder: .inbox, accountID: nil, query: "", before: nil),
                       "/api/emails?folder=inbox")
        XCTAssertEqual(EmailsStore.listPath(folder: .sent, accountID: nil, query: "", before: nil),
                       "/api/emails?folder=sent")
        XCTAssertEqual(EmailsStore.listPath(folder: .important, accountID: nil, query: "", before: nil),
                       "/api/emails?folder=important")
        XCTAssertEqual(EmailsStore.listPath(folder: .sent, accountID: 3, query: "invoice may", before: nil),
                       "/api/emails?folder=all&account_id=3&q=invoice%20may")

        let last = EmailSummary(
            id: 9, accountId: 1, subject: nil, sender: nil, receiver: nil, isRead: true,
            isStarred: nil, hasAttachments: nil, createdAt: nil,
            sortAt: Date(timeIntervalSince1970: 1_794_562_200.25))
        XCTAssertEqual(EmailsStore.listPath(folder: .inbox, accountID: nil, query: "", before: last),
                       "/api/emails?folder=inbox&before=1794562200250&before_id=9")
    }

    func testSenderNamesAndAddresses() {
        XCTAssertEqual(EmailText.name(of: "Ayana Rao <ayana@example.com>"), "Ayana Rao")
        XCTAssertEqual(EmailText.name(of: "\"Rao, Ayana\" <ayana@example.com>"), "Rao, Ayana")
        XCTAssertEqual(EmailText.name(of: "<ayana@example.com>"), "ayana@example.com")
        XCTAssertEqual(EmailText.name(of: "ayana@example.com"), "ayana@example.com")
        XCTAssertEqual(EmailText.name(of: nil), "Unknown sender")
        XCTAssertEqual(EmailText.address(of: "Ayana <ayana@example.com>"), "ayana@example.com")
    }

    /// Against a running dev stack, as a user who has mail. Skipped unless
    ///   TEST_RUNNER_FLUXZE_LIVE_URL=http://localhost TEST_RUNNER_FLUXZE_LIVE_TOKEN=<jwt>
    /// Read-only: lists two pages and opens one body, marks nothing read.
    func testLiveInboxAgainstDevStack() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let base = env["FLUXZE_LIVE_URL"].flatMap(URL.init(string:)),
              let token = env["FLUXZE_LIVE_TOKEN"] else {
            throw XCTSkip("FLUXZE_LIVE_URL / FLUXZE_LIVE_TOKEN not set")
        }
        let store = EmailsStore(api: APIClient(baseURL: base, token: token))
        await store.load()
        XCTAssertNil(store.errorMessage)
        XCTAssertFalse(store.accounts.isEmpty)
        XCTAssertEqual(store.emails.count, EmailsStore.pageSize)

        let firstPage = store.emails.map(\.id)
        await store.loadMore()
        XCTAssertNil(store.errorMessage)
        XCTAssertGreaterThan(store.emails.count, firstPage.count)
        XCTAssertEqual(Set(store.emails.map(\.id)).count, store.emails.count, "no duplicates across pages")
        // Newest first across the page boundary.
        let dates = store.emails.compactMap(\.listDate)
        XCTAssertEqual(dates, dates.sorted(by: >))

        let email = try XCTUnwrap(store.emails.first)
        let body = try await store.body(of: email)
        if let body { XCTAssertFalse(EmailText.isSealed(body)) }
        print("LIVE: \(store.accounts.count) mailbox(es), \(store.emails.count) emails, first body \(body.map { "\($0.count) chars, html=\(EmailText.isHTML($0))" } ?? "sealed")")
    }

    func testRecipientSummaryShowsAddresses() {
        XCTAssertEqual(EmailsStore.recipientSummary("Mahesh <mahesh@fluxze.com>"), "to: mahesh@fluxze.com")
        XCTAssertEqual(
            EmailsStore.recipientSummary("\"Rao, Ayana\" <a@x.com>, mahesh@fluxze.com"),
            "to: a@x.com, mahesh@fluxze.com")
        XCTAssertEqual(
            EmailsStore.recipientSummary("a@x.com, b@x.com, c@x.com, d@x.com"),
            "to: a@x.com, b@x.com +2")
        XCTAssertEqual(EmailsStore.recipientSummary(nil), "to: (no recipient)")
    }

    func testPlainTextFromHTML() {
        let html = "<html><head><style>p{}</style></head><body><p>Hi Ana,</p><p>Line&nbsp;one<br>Line two &amp; more</p><ul><li>a</li><li>b</li></ul></body></html>"
        XCTAssertEqual(EmailText.plainText(html), "Hi Ana,\nLine one\nLine two & more\n• a\n• b")
        XCTAssertEqual(EmailText.plainText("  plain\ntext \n"), "plain\ntext")
    }

    func testReplyAndForwardBodies() {
        let original = EmailSummary(
            id: 1, accountId: 2, subject: "Lunch?", sender: "Ana <ana@x.com>", receiver: "me@x.com",
            isRead: true, isStarred: nil, hasAttachments: nil,
            createdAt: Date(timeIntervalSince1970: 0), sortAt: nil)
        XCTAssertEqual(ComposeView.prefixed("Lunch?", "Re:"), "Re: Lunch?")
        XCTAssertEqual(ComposeView.prefixed("RE: Lunch?", "Re:"), "RE: Lunch?")

        let reply = ComposeView.outgoingBody("Sure!", mode: .reply, original: original, originalText: "Noon?\nOr 1?")
        XCTAssertTrue(reply.hasPrefix("Sure!\n\nOn "))
        XCTAssertTrue(reply.hasSuffix("Ana <ana@x.com> wrote:\n> Noon?\n> Or 1?"))

        let forward = ComposeView.outgoingBody("FYI", mode: .forward, original: original, originalText: "Noon?")
        XCTAssertTrue(forward.contains("---------- Forwarded message ---------\nFrom: Ana <ana@x.com>"))
        XCTAssertTrue(forward.hasSuffix("Noon?"))

        XCTAssertEqual(ComposeView.outgoingBody("Hi", mode: .reply, original: original, originalText: nil), "Hi")
    }

    func testOutgoingEncodesTheServerFieldNames() throws {
        let message = EmailsStore.Outgoing(accountId: 2, to: "a@x.com", cc: ["b@x.com"], subject: "S",
                                           body: "B", replyToEmailId: 9, forwardAttachmentIds: nil)
        let json = try JSONSerialization.jsonObject(with: APIClient.encoder.encode(message)) as? [String: Any]
        XCTAssertEqual(json?["account_id"] as? Int, 2)
        XCTAssertEqual(json?["reply_to_email_id"] as? Int, 9)
        XCTAssertEqual(json?["cc"] as? [String], ["b@x.com"])
        XCTAssertNil(json?["forward_attachment_ids"])
    }

    func testSnoozeOptions() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "America/New_York")!
        // Wednesday 2026-11-11 10:00 New York.
        let wednesday = calendar.date(from: DateComponents(year: 2026, month: 11, day: 11, hour: 10))!
        let options = EmailsStore.snoozeOptions(now: wednesday, calendar: calendar)
        XCTAssertEqual(options.map(\.title), ["Later today", "Tomorrow", "This weekend", "Next week"])
        let parts = options.map { calendar.dateComponents([.day, .hour], from: $0.date) }
        XCTAssertEqual(parts.map(\.day), [11, 12, 14, 16])
        XCTAssertEqual(parts.map(\.hour), [18, 8, 8, 8])

        // Saturday evening: no "later today" or "this weekend".
        let saturday = calendar.date(from: DateComponents(year: 2026, month: 11, day: 14, hour: 19))!
        XCTAssertEqual(EmailsStore.snoozeOptions(now: saturday, calendar: calendar).map(\.title), ["Tomorrow", "Next week"])
    }

    func testLabelsDecodeAndListByFolderKey() throws {
        let sidebar = try APIClient.decoder.decode(MailSidebar.self, from: Data("""
        {"counts": {"inbox": 3}, "labels": [{"account_id": 4, "account_email": "me@x.com",
          "label_id": "Label_9", "name": "Clients/Acme", "color": "#16a766", "unread": 2}]}
        """.utf8))
        let label = try XCTUnwrap(sidebar.labels.first)
        XCTAssertEqual(label.name, "Clients/Acme")
        XCTAssertEqual(label.folderKey, "label:4:Label_9")
        XCTAssertEqual(EmailsStore.listPath(folder: .inbox, label: label, accountID: nil, query: "", before: nil),
                       "/api/emails?folder=label:4:Label_9")
        // A search still covers all mail.
        XCTAssertEqual(EmailsStore.listPath(folder: .inbox, label: label, accountID: nil, query: "x", before: nil),
                       "/api/emails?folder=all&q=x")
    }

    func testSearchScopeMatchesTheWeb() {
        // Most folders search all mail; Spam, Drafts and Trash search in place.
        XCTAssertEqual(EmailsStore.listPath(folder: .starred, accountID: nil, query: "x", before: nil),
                       "/api/emails?folder=all&q=x")
        for folder in [MailFolder.spam, .drafts, .trash] {
            XCTAssertEqual(EmailsStore.searchScope(folder: folder, label: nil), folder)
            XCTAssertEqual(EmailsStore.listPath(folder: folder, accountID: nil, query: "x", before: nil),
                           "/api/emails?folder=\(folder.rawValue)&q=x")
        }
        XCTAssertEqual(EmailsStore.searchScope(folder: .inbox, label: nil), .all)
    }

    func testReplyFromSentGoesToTheRecipients() {
        func email(sender: String, receiver: String?) -> EmailSummary {
            EmailSummary(id: 1, accountId: 2, subject: "Hi", sender: sender, receiver: receiver,
                         isRead: true, isStarred: nil, hasAttachments: nil, createdAt: nil, sortAt: nil)
        }
        // Someone else's email: reply to them.
        XCTAssertEqual(ComposeView.replyAddress(email(sender: "Ana <ana@x.com>", receiver: "me@x.com"),
                                                mailbox: "me@x.com"), "ana@x.com")
        // One you sent: reply to whoever you sent it to.
        XCTAssertEqual(ComposeView.replyAddress(email(sender: "Me <ME@x.com>", receiver: "Ana <ana@x.com>, bo@x.com"),
                                                mailbox: "me@x.com"), "ana@x.com, bo@x.com")
        // Unknown mailbox: the sender, as before.
        XCTAssertEqual(ComposeView.replyAddress(email(sender: "me@x.com", receiver: "ana@x.com"), mailbox: nil),
                       "me@x.com")
    }

    func testSealedAndHTMLDetection() {
        XCTAssertTrue(EmailText.isSealed("WAYVE_SECURE_V1\n{...}"))
        XCTAssertTrue(EmailText.isSealed("WAYVE_CHAT_E2E_V1\n{...}"))
        XCTAssertFalse(EmailText.isSealed("Hi there"))
        XCTAssertTrue(EmailText.isHTML("<div>Hi</div>"))
        XCTAssertTrue(EmailText.isHTML("<P class=x>Hi"))
        XCTAssertFalse(EmailText.isHTML("a < b and c > d"))
    }

    // MARK: Email content policy

    private func url(_ text: String) -> URL {
        URL(string: text) ?? URL(fileURLWithPath: "/")
    }

    func testEmailViewLoadsOnlyTheEmailItself() {
        // The app loads the email as about:blank.
        XCTAssertEqual(EmailContentPolicy.decide(.other, url: url("about:blank")), .load)
        XCTAssertEqual(EmailContentPolicy.decide(.reload, url: url("about:blank")), .load)
        // A meta refresh, a form or a frame would put another page (a fake
        // sign-in) inside the app.
        let page = url("https://evil.example/login")
        XCTAssertEqual(EmailContentPolicy.decide(.other, url: page), .block)
        XCTAssertEqual(EmailContentPolicy.decide(.formSubmitted, url: page), .block)
        XCTAssertEqual(EmailContentPolicy.decide(.formResubmitted, url: page), .block)
        XCTAssertEqual(EmailContentPolicy.decide(.backForward, url: page), .block)
        XCTAssertEqual(EmailContentPolicy.decide(.other, url: url("http://evil.example")), .block)
    }

    func testTappedEmailLinks() {
        for link in ["https://example.com/a", "HTTPS://example.com", "http://example.com", "mailto:ana@example.com"] {
            XCTAssertEqual(EmailContentPolicy.decide(.linkActivated, url: url(link)), .open(url(link)), link)
        }
        // Another app opens only after the reader sees the address.
        for link in ["tel:+15550100", "sms:+15550100", "facetime:ana@example.com", "zoommtg://zoom.us/join"] {
            XCTAssertEqual(EmailContentPolicy.decide(.linkActivated, url: url(link)), .confirm(url(link)), link)
        }
        for link in ["javascript:alert(1)", "data:text/html,hi", "file:///etc/hosts", "about:blank#top"] {
            XCTAssertEqual(EmailContentPolicy.decide(.linkActivated, url: url(link)), .block, link)
        }
        XCTAssertEqual(EmailContentPolicy.decide(.linkActivated, url: nil), .block)
    }

    func testEmailPageCarriesTheContentPolicyFirst() throws {
        let page = HTMLView.document(#"<img src="https://t.example/open.gif">"#)
        let policy = try XCTUnwrap(page.range(of: "Content-Security-Policy"))
        let email = try XCTUnwrap(page.range(of: "t.example"))
        XCTAssertLessThan(policy.lowerBound, email.lowerBound)

        let locked = EmailContentPolicy.csp(allowRemote: false)
        XCTAssertTrue(page.contains(locked))
        XCTAssertTrue(locked.hasPrefix("default-src 'none';"))
        XCTAssertTrue(locked.contains("form-action 'none'"))
        XCTAssertTrue(locked.contains("base-uri 'none'"))
        XCTAssertFalse(locked.contains("https:"))

        let open = EmailContentPolicy.csp(allowRemote: true)
        XCTAssertTrue(open.contains("img-src data: https:"))
        XCTAssertFalse(open.contains("script"))
        XCTAssertFalse(open.contains("http:"))
        XCTAssertTrue(HTMLView.document("", allowRemote: true).contains(open))
    }

    /// In a real web view: an email that redirects itself (no script needed)
    /// stays the email, and the app's fit script still measures it.
    func testEmailWebViewStaysOnTheEmailAndStillFits() async throws {
        var height: CGFloat = 0
        var pending: URL?
        let coordinator = HTMLView.Coordinator(
            height: Binding(get: { height }, set: { height = $0 }),
            pendingLink: Binding(get: { pending }, set: { pending = $0 }))
        let view = EmailWebViews.take()
        view.frame = CGRect(x: 0, y: 0, width: 320, height: 200)
        view.navigationDelegate = coordinator

        let html = #"<meta http-equiv="refresh" content="0;url=https://example.com/">"#
            + #"<form action="https://example.com/steal" method="post"><input name="p"></form>"#
            + #"<p style="height:900px">Hello</p>"#
        view.loadHTMLString(HTMLView.document(html), baseURL: nil)
        try await Task.sleep(for: .seconds(3))

        XCTAssertEqual(view.url?.scheme, "about", "the email was replaced by \(view.url?.absoluteString ?? "nil")")
        let text: Any? = try await view.callAsyncJavaScript(
            "return document.body.innerText", arguments: [:], in: nil, contentWorld: .defaultClient)
        XCTAssertEqual((text as? String)?.contains("Hello"), true)
        XCTAssertGreaterThan(height, 800, "the fit script didn't measure the email")
        XCTAssertNil(pending)
        EmailWebViews.giveBack(view)
    }

    func testRemoteContentDetection() {
        let remote = [
            #"<img src="https://t.example/p.gif">"#,
            "<IMG SRC=//cdn.example/x.png>",
            #"<div style="background:url('https://x.example/bg.png')">"#,
            #"<td background="http://x.example/bg.png">"#,
            #"<link rel="stylesheet" href="https://x.example/a.css">"#,
        ]
        for html in remote { XCTAssertTrue(EmailContentPolicy.hasRemoteContent(html), html) }
        let local = [
            #"<a href="https://example.com">a link</a>"#,
            #"<img src="data:image/png;base64,AAAA">"#,
            "<p>See https://example.com</p>",
        ]
        for html in local { XCTAssertFalse(EmailContentPolicy.hasRemoteContent(html), html) }
    }
}
