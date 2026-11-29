// A task's URL is /tasks/<n> (its # number). Opening a task on the board puts
// that in the address bar and closing it takes it out. A task reached through
// an in-app link goes back to that page on close; one loaded straight from the
// URL (reload, pasted link) stays on the task list.
import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import {
  Link,
  MemoryRouter,
  Route,
  Routes,
  useLocation,
} from "react-router-dom";

vi.mock("../../api/tasks", () => ({
  getTasks: vi.fn().mockResolvedValue([
    {
      id: 42,
      task_number: 42,
      name: "Ship the thing",
      description: "The linked task.",
      priority: 2,
      status: "todo",
      assigned_by: null,
      assignee: null,
      assignee_id: null,
      project_id: null,
      project_key: null,
      created_at: "2026-07-01T00:00:00Z",
    },
    {
      id: 7,
      task_number: 3,
      name: "Numbered three",
      description: "Its id is not its number.",
      priority: 2,
      status: "todo",
      assigned_by: null,
      assignee: null,
      assignee_id: null,
      project_id: null,
      project_key: null,
      created_at: "2026-07-02T00:00:00Z",
    },
  ]),
  getProjects: vi.fn().mockResolvedValue([]),
  getAssignableUsers: vi.fn().mockResolvedValue([]),
  listTaskAttachments: vi.fn().mockResolvedValue([]),
  suggestAssignee: vi.fn().mockResolvedValue(null),
  createTaskApi: vi.fn(),
  updateTaskApi: vi.fn(),
  deleteTaskApi: vi.fn(),
  uploadTaskAttachments: vi.fn(),
  deleteTaskAttachment: vi.fn(),
  downloadTaskAttachment: vi.fn(),
}));

vi.mock("../../auth/useAuth", () => ({
  useAuth: () => ({
    user: { id: 1, email: "me@test.local", scope: "personal" },
  }),
}));

vi.mock("../../search/SearchContext", () => ({
  useGlobalSearch: () => ({ normalizedSearchQuery: "" }),
}));

import Tasks from "../../tasks/Tasks";

function LocationProbe() {
  const location = useLocation();
  return (
    <div data-testid="location">{location.pathname + location.search}</div>
  );
}

function renderAt(entry: string) {
  const tasksPage = (
    <>
      <Tasks />
      <LocationProbe />
    </>
  );
  render(
    <MemoryRouter initialEntries={[entry]}>
      <Routes>
        <Route path="/tasks" element={tasksPage} />
        <Route path="/tasks/:taskNumber" element={tasksPage} />
        <Route
          path="/chat"
          element={
            <div>
              Messages page <Link to="/tasks/42">#42 Ship the thing</Link>
            </div>
          }
        />
      </Routes>
    </MemoryRouter>
  );
}

const location = () => screen.getByTestId("location").textContent;
const closeModal = () =>
  userEvent.click(screen.getByRole("button", { name: "Close modal" }));

describe("task URLs", () => {
  beforeEach(() => vi.clearAllMocks());

  it("puts /tasks/<n> in the URL on open and removes it on close", async () => {
    renderAt("/tasks");
    const names = await screen.findAllByRole("button", {
      name: "Ship the thing",
    });
    await userEvent.click(names[0]);

    await waitFor(() => expect(screen.getByText("Edit Task")).toBeTruthy());
    expect(location()).toBe("/tasks/42");

    await closeModal();
    await waitFor(() => expect(location()).toBe("/tasks"));
    expect(screen.queryByText("Edit Task")).toBeNull();
  });

  it("opens /tasks/<n> loaded directly and stays on Tasks when closed", async () => {
    renderAt("/tasks/42");
    await waitFor(() => expect(screen.getByText("Edit Task")).toBeTruthy());
    expect(screen.getByDisplayValue("Ship the thing")).toBeTruthy();

    await closeModal();
    await waitFor(() => expect(location()).toBe("/tasks"));
    expect(screen.queryByText("Messages page")).toBeNull();
  });

  it("moves a legacy ?task= URL to /tasks/<n>", async () => {
    renderAt("/tasks?task=42");
    await waitFor(() => expect(screen.getByText("Edit Task")).toBeTruthy());
    await waitFor(() => expect(location()).toBe("/tasks/42"));
  });

  it("does not open a numbered task by its id", async () => {
    renderAt("/tasks/7");
    await waitFor(() => expect(location()).toBe("/tasks"));
    expect(screen.queryByText("Edit Task")).toBeNull();
  });

  it("drops an unknown task number from the URL and keeps the query", async () => {
    renderAt("/tasks/999?view=list");
    await waitFor(() => expect(location()).toBe("/tasks?view=list"));
    expect(screen.queryByText("Edit Task")).toBeNull();
  });

  it("goes back to the linking page when a task link is closed", async () => {
    renderAt("/chat");
    await userEvent.click(screen.getByRole("link", { name: /Ship the thing/ }));

    await waitFor(() => expect(screen.getByText("Edit Task")).toBeTruthy());
    expect(location()).toBe("/tasks/42");

    await closeModal();
    await waitFor(() => expect(screen.getByText("Messages page")).toBeTruthy());
  });
});
