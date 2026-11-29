import { lazy } from "react";

// "call" is absent by design: the split-pane picker treats Call as part of Chat.
// The /call route stays reachable via App.tsx for legacy bookmarks.
export type AppKey =
  | "home"
  | "emails"
  | "chat"
  | "scheduler"
  | "drive"
  | "notes"
  | "tasks"
  | "userstories"
  | "tickets"
  | "documents"
  | "aichat"
  | "github"
  | "about"
  | "reminders"
  | "requests"
  | "test_access";

// Each app's code-split loader. Shared with routes/routePreload.ts, which calls
// the current page's loader at boot so its chunk downloads while the app waits
// on /api/config and /api/me; lazy() below then reuses that same import.
export const APP_LOADERS = {
  home: () => import("../home/Home"),
  emails: () => import("../emails/Emails"),
  chat: () => import("../chat/Chat"),
  scheduler: () => import("../scheduler/Scheduler"),
  drive: () => import("../drive/DriveBox"),
  notes: () => import("../notes/Notes"),
  tasks: () => import("../tasks/Tasks"),
  userstories: () => import("../userstories/UserStories"),
  tickets: () => import("../tickets/Tickets"),
  documents: () => import("../documents/DocumentsBox"),
  aichat: () => import("../aichat/AIChat"),
  github: () => import("../github/GitHubRepo"),
  about: () => import("../about/About"),
  reminders: () => import("../reminders/Reminders"),
  requests: () => import("../requests/RequestsPage"),
} satisfies Partial<Record<AppKey, () => Promise<unknown>>>;

const HomeView = lazy(APP_LOADERS.home);
const EmailsView = lazy(APP_LOADERS.emails);
const ChatView = lazy(APP_LOADERS.chat);
const SchedulerView = lazy(APP_LOADERS.scheduler);
const DriveView = lazy(APP_LOADERS.drive);
const NotesView = lazy(APP_LOADERS.notes);
// Exported so App's `/tasks/:taskNumber` route renders this same component as
// `/tasks`; a second lazy() wrapper would remount the board on every open.
export const TasksView = lazy(APP_LOADERS.tasks);
const UserStoriesView = lazy(APP_LOADERS.userstories);
const TicketsView = lazy(APP_LOADERS.tickets);
const DocumentsView = lazy(APP_LOADERS.documents);
const AIChatView = lazy(APP_LOADERS.aichat);
const GitHubRepoView = lazy(APP_LOADERS.github);
const AboutView = lazy(APP_LOADERS.about);
const RemindersView = lazy(APP_LOADERS.reminders);
const RequestsView = lazy(APP_LOADERS.requests);

// Single source of truth for the split-pane apps and their top-level routes:
// App.tsx auto-renders a route per entry, so a new sidebar app needs only one
// entry here and no parallel edit there.
export type SplitApp = {
  key: AppKey;
  label: string;
  path: string;
  icon: string;
  Comp: ReturnType<typeof lazy>;
  /** false → App.tsx owns the route (guard/redirect); default true. */
  autoRoute?: boolean;
};

export const SPLIT_APPS: SplitApp[] = [
  {
    key: "home",
    label: "Home",
    path: "/",
    icon: "🏠",
    Comp: HomeView,
    autoRoute: false,
  },
  {
    key: "emails",
    label: "Emails",
    path: "/emails",
    icon: "📧",
    Comp: EmailsView,
  },
  { key: "chat", label: "Chat", path: "/chat", icon: "💬", Comp: ChatView },
  {
    // `key` and `path` stay "scheduler": they are persisted in split-pane
    // layout state and used in deep links, so renaming them would drop saved
    // panes and break existing URLs. Only the visible label changes.
    key: "scheduler",
    label: "Calendar",
    path: "/scheduler",
    icon: "📅",
    Comp: SchedulerView,
  },
  { key: "drive", label: "Drive", path: "/drive", icon: "📁", Comp: DriveView },
  { key: "notes", label: "Notes", path: "/notes", icon: "📝", Comp: NotesView },
  { key: "tasks", label: "Tasks", path: "/tasks", icon: "☑", Comp: TasksView },
  {
    key: "userstories",
    label: "User stories",
    path: "/user-stories",
    icon: "📖",
    Comp: UserStoriesView,
  },
  {
    key: "tickets",
    label: "Tickets",
    path: "/tickets",
    icon: "🎫",
    Comp: TicketsView,
  },
  {
    key: "documents",
    label: "Library",
    path: "/documents",
    icon: "📄",
    // App.tsx already declares /documents; opt out of the generated route so it
    // isn't defined twice. The entry exists so the Library sidebar item can open
    // into the focused split pane.
    autoRoute: false,
    Comp: DocumentsView,
  },
  {
    key: "aichat",
    label: "AI Chat",
    path: "/ai-chat",
    icon: "✨",
    Comp: AIChatView,
  },
  {
    key: "github",
    label: "GitHub",
    path: "/github",
    icon: "GH",
    Comp: GitHubRepoView,
    autoRoute: false,
  },
  { key: "about", label: "About", path: "/about", icon: "ⓘ", Comp: AboutView },
  {
    key: "reminders",
    label: "Reminders",
    path: "/reminders",
    icon: "⏰",
    // App.tsx already declares /reminders; opt out of the generated route so
    // it isn't defined twice. The entry exists so the Reminders bell can open
    // into the focused split pane (resolved via SPLIT_APPS like any app).
    autoRoute: false,
    Comp: RemindersView,
  },
  {
    key: "requests",
    label: "Requests",
    path: "/requests",
    icon: "🔑",
    // App.tsx already declares /requests (with its ?tab redirects); opt out of
    // the generated route so it isn't defined twice. The entry exists so the
    // Requests sidebar item can open into the focused split pane.
    autoRoute: false,
    Comp: RequestsView,
  },
];
