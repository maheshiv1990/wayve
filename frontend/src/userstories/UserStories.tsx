import Tasks, { type TasksConfig } from "../tasks/Tasks";
import {
  getUserStories,
  createUserStoryApi,
  updateUserStoryApi,
  deleteUserStoryApi,
  listStoryAttachments,
  uploadStoryAttachments,
  deleteStoryAttachment,
  downloadStoryAttachment,
} from "../api/userStories";
import { storyAiFix } from "../api/aiFix";

// The Workspace "User Stories" board is the Tasks board with an org-shared data
// source and story-flavoured labels. Statuses, projects and assignable users are
// the same endpoints as Tasks (see api/userStories.ts); attachments have their
// own story-scoped endpoints.
const USER_STORIES_CONFIG: TasksConfig = {
  api: {
    list: getUserStories,
    create: createUserStoryApi,
    update: updateUserStoryApi,
    remove: deleteUserStoryApi,
    aiFixPanel: storyAiFix,
    listAttachments: listStoryAttachments,
    uploadAttachments: uploadStoryAttachments,
    deleteAttachment: deleteStoryAttachment,
    downloadAttachment: downloadStoryAttachment,
  },
  features: {
    attachments: true,
    statusSummary: true,
    reviewer: true,
    storyKeys: true,
    largeText: true,
    rowSelect: true,
    // Every priority may be auto-fixed (1 = no floor), same as tickets.
    aiFixMinPriority: 1,
  },
  storageKey: "userstories",
  // Name click opens the story in a right-side drawer; Edit opens the full page.
  detailDrawer: true,
  detailPath: (id) => `/user-stories/${id}`,
  labels: {
    title: "User stories",
    subtitle: "A shared backlog of user stories for your workspace.",
    singular: "Story",
    lowerSingular: "story",
    lowerPlural: "user stories",
    createButton: "+ Create story",
    createTitle: "Create Story",
    editTitle: "Edit Story",
    namePlaceholder: "Story title",
    numberBadgeTooltip: "Story key",
    filtersTooltip: "Filter user stories",
    filtersAria: "User story filters",
  },
};

export default function UserStories() {
  return <Tasks config={USER_STORIES_CONFIG} />;
}
