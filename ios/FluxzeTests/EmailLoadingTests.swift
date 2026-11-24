import XCTest
@testable import Fluxze

/// What the inbox asks the server for, and when: each launch reads the list,
/// the mailboxes and the labels once, and a folder switch reads only the list.
@MainActor
final class EmailLoadingTests: XCTestCase {
    private func makeStore() -> EmailsStore {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubProtocol.self]
        let api = APIClient(baseURL: URL(string: "https://test.local")!, token: "t", configuration: configuration)
        return EmailsStore(api: api, userID: 1)
    }

    override func setUp() {
        StubProtocol.requests = []
        StubProtocol.handler = { request in
            let path = request.url?.path ?? ""
            switch path {
            case "/api/accounts":
                return (200, Data(#"[{"id":60,"email":"me@x.com"}]"#.utf8))
            case "/api/emails/sidebar":
                return (200, Data(#"{"counts":{},"labels":[]}"#.utf8))
            default:
                return (200, Data(#"[{"id":7,"account_id":60,"subject":"Hi","is_read":false}]"#.utf8))
            }
        }
    }

    private var fetched: [String] {
        StubProtocol.requests.compactMap { request in
            guard let url = request.url else { return nil }
            return url.query.map { "\(url.path)?\($0)" } ?? url.path
        }
    }

    func testTheLaunchCheckLoadsTheInboxOnce() async {
        let store = makeStore()
        // The app's launch new-mail check, then the inbox screen appearing.
        let arrived = await store.checkForNewMail()
        if !store.hasLoaded, !store.isLoading { await store.load() }

        XCTAssertTrue(arrived.isEmpty, "nothing counts as new the first time")
        XCTAssertEqual(store.emails.map(\.id), [7])
        XCTAssertEqual(fetched.filter { $0.hasPrefix("/api/emails?") }, ["/api/emails?folder=inbox"])
        XCTAssertEqual(fetched.filter { $0 == "/api/accounts" }.count, 1)
        XCTAssertEqual(fetched.filter { $0.hasPrefix("/api/emails/sidebar") }, ["/api/emails/sidebar?counts=false"],
                       "the app only shows labels, so the folder counts are skipped")

        // The next minute's check looks at the inbox again.
        StubProtocol.requests = []
        _ = await store.checkForNewMail()
        XCTAssertEqual(fetched.filter { $0.hasPrefix("/api/emails?") }, ["/api/emails?folder=inbox"])
    }

    func testSwitchingFolderReadsOnlyTheList() async {
        let store = makeStore()
        await store.load()
        StubProtocol.requests = []

        store.folder = .sent
        await store.load(refreshingMenus: false)

        XCTAssertEqual(fetched, ["/api/emails?folder=sent"])
        XCTAssertFalse(store.isSwitching, "the loading pill goes once the list lands")
        XCTAssertEqual(store.accounts.map(\.id), [60], "the mailboxes stay")
    }

    func testPullToRefreshRereadsTheMenus() async {
        let store = makeStore()
        await store.load()
        StubProtocol.requests = []

        await store.load()

        XCTAssertEqual(Set(fetched), ["/api/emails?folder=inbox", "/api/accounts", "/api/emails/sidebar?counts=false"])
    }

    func testEmailBodiesReuseOneWebView() {
        let first = EmailWebViews.take()
        EmailWebViews.giveBack(first)
        let second = EmailWebViews.take()
        XCTAssertTrue(first === second, "the next email gets the kept web view")
        XCTAssertNil(second.navigationDelegate, "nothing of the last email's view stays wired")

        let another = EmailWebViews.take()
        XCTAssertFalse(another === second, "two bodies at once get two views")
        XCTAssertFalse(another.configuration.defaultWebpagePreferences.allowsContentJavaScript,
                       "email scripts stay off")
        EmailWebViews.giveBack(second)
        EmailWebViews.giveBack(another)
    }
}
