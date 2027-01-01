import { useRef, useState } from "preact/hooks";
import { BdiText } from "../bidi";
import { type MessageKey, t } from "../messages";
import { LOCAL_TIME } from "../time";
import type {
  HostedRepository,
  RepositoriesViewData,
  RepositoryAction,
  RepositoryRequestTuple,
} from "../types";

const REPO_STATES: Record<string, MessageKey> = {
  active: "repoStateActive",
  archived: "repoStateArchived",
  deleted: "repoStateDeleted",
};

export interface RepoSettingsSummary {
  repo: string;
  state: string;
  visibility: string;
  size: number;
  description: string;
}

export function repoSettings(repo: HostedRepository): RepoSettingsSummary {
  return {
    repo: `${repo.owner}/${repo.name}`,
    state: t(REPO_STATES[repo.state] ?? "unknown"),
    visibility: t(
      repo.visibility === "public"
        ? "repoVisibilityPublic"
        : "repoVisibilityPrivate",
    ),
    size: repo.size_bytes,
    description: repo.description ?? "",
  };
}

export interface FieldReader {
  get(name: string): unknown;
  has(name: string): boolean;
}

export interface RepoIdentity {
  id: string;
  owner: string;
  name: string;
}

export function repositoryRequest(
  action: RepositoryAction,
  fields: FieldReader,
  repo?: RepoIdentity,
): RepositoryRequestTuple | null {
  const base = "/api/repos";
  const path = (owner: string, name: string) =>
    `${base}/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`;

  if (action === "create") {
    return [
      base,
      "POST",
      {
        name: fields.get("name"),
        description: fields.get("description"),
        visibility: fields.has("public") ? "public" : "private",
      },
    ];
  }
  if (action === "show") {
    const rawAddress = fields.get("address");
    const address = typeof rawAddress === "string" ? rawAddress.trim() : "";
    const match = /^([^/]+)\/([^/]+)$/.exec(address);
    return match && match[1] && match[2] ? [path(match[1], match[2]), "GET"] : null;
  }
  if (!repo) return null;
  const target = path(repo.owner, repo.name);
  const expected = `?expected_id=${encodeURIComponent(repo.id)}`;
  if (action === "delete") return [target + expected, "DELETE"];
  const name = fields.get("new_name");
  if (action === "restore") {
    return [
      `${base}/id/${encodeURIComponent(repo.id)}/restore`,
      "POST",
      name ? { new_name: name } : {},
    ];
  }
  return [
    `${target}/${action}${expected}`,
    "POST",
    action === "rename" ? { new_name: name } : undefined,
  ];
}

export function RepositoriesList({
  data,
  onAction,
}: {
  data: RepositoriesViewData | null | undefined;
  onAction?: (
    event: Event,
    action: RepositoryAction,
    repo: RepoIdentity,
  ) => void;
}) {
  if (!data) return null;
  if (data.items.length === 0) return <p>{t("repoEmpty")}</p>;
  const actor = (data.actor ?? "").toLowerCase();

  return (
    <ul class="repo-list">
      {data.items.map(repo => {
        const settings = repoSettings(repo);
        const deleted = repo.state === "deleted";
        const own = repo.owner.toLowerCase() === actor;
        const identity: RepoIdentity = {
          id: repo.id,
          owner: repo.owner,
          name: repo.name,
        };
        const renderForm = (
          action: RepositoryAction,
          labelKey: MessageKey,
          input?: { prefix: string; labelKey: MessageKey; required: boolean },
        ) => (
          <form
            key={action}
            data-repo-action={action}
            data-owner={repo.owner}
            data-name={repo.name}
            data-id={repo.id}
            onSubmit={event => onAction?.(event, action, identity)}
          >
            {input ? (
              <>
                <label htmlFor={`${input.prefix}-${repo.id}`}>
                  {t(input.labelKey)}
                </label>
                <input
                  id={`${input.prefix}-${repo.id}`}
                  name="new_name"
                  maxLength={100}
                  required={input.required}
                />
              </>
            ) : null}
            <button
              id={`repo-${action}-${repo.id}`}
              type="submit"
              aria-label={`${t(labelKey)} ${settings.repo}`}
            >
              {t(labelKey)}
            </button>
          </form>
        );

        return (
          <li key={repo.id}>
            <h2>
              <BdiText value={settings.repo} />
            </h2>
            <p>{t("repoSettings", { ...settings })}</p>
            {repo.description ? (
              <p>
                <BdiText value={repo.description} />
              </p>
            ) : null}
            {deleted &&
            typeof repo.purge_after_ms === "number" &&
            Number.isFinite(repo.purge_after_ms) ? (
              <p>
                {t("repoRecoverUntil", {
                  date: LOCAL_TIME.format(repo.purge_after_ms),
                })}
              </p>
            ) : null}
            {!own
              ? null
              : deleted
                ? renderForm("restore", "repoRestore", {
                    prefix: "restore-name",
                    labelKey: "repoRestoreName",
                    required: false,
                  })
                : [
                    renderForm("rename", "repoRename", {
                      prefix: "rename-name",
                      labelKey: "repoNewName",
                      required: true,
                    }),
                    repo.state === "archived"
                      ? renderForm("unarchive", "repoUnarchive")
                      : renderForm("archive", "repoArchive"),
                    renderForm("delete", "repoDelete"),
                  ]}
          </li>
        );
      })}
    </ul>
  );
}

export interface RepositoriesViewProps {
  data: RepositoriesViewData | null | undefined;
  onRefresh: () => Promise<void>;
}

export function RepositoriesView({ data, onRefresh }: RepositoriesViewProps) {
  const [resultMessage, setResultMessage] = useState("");
  const pendingRef = useRef(false);

  const handleAction = async (
    event: Event,
    action: RepositoryAction,
    repo?: RepoIdentity,
  ) => {
    event.preventDefault();
    if (pendingRef.current) return;
    const form = event.currentTarget as HTMLFormElement;
    const req = repositoryRequest(action, new FormData(form), repo);
    if (!req) {
      setResultMessage(t("repoInvalidAddress"));
      return;
    }
    const [url, method, payload] = req;
    if (
      action === "delete" &&
      repo &&
      typeof window !== "undefined" &&
      !window.confirm(t("repoConfirmDelete", { repo: `${repo.owner}/${repo.name}` }))
    ) {
      return;
    }
    pendingRef.current = true;
    try {
      const options: RequestInit = { method, cache: "no-store" };
      if (payload !== undefined) {
        options.headers = { "Content-Type": "application/json" };
        options.body = JSON.stringify(payload);
      }
      const response = await fetch(url, options);
      const value = (await response.json()) as {
        error?: { message?: string };
        data?: HostedRepository & {
          repo?: HostedRepository;
          redirected_from?: string;
        };
      };
      if (!response.ok) {
        setResultMessage(value.error?.message ?? t("repoError"));
        return;
      }
      if (action === "show" && value.data?.repo) {
        const found = t("repoFound", { ...repoSettings(value.data.repo) });
        setResultMessage(
          value.data.redirected_from
            ? `${found} ${t("repoRedirected", { name: value.data.redirected_from })}`
            : found,
        );
      } else if (value.data) {
        form.reset?.();
        await onRefresh();
        setResultMessage(t("repoUpdated", { ...repoSettings(value.data) }));
      }
    } catch {
      setResultMessage(t("repoError"));
    } finally {
      pendingRef.current = false;
    }
  };

  return (
    <>
      <form
        data-repo-action="create"
        onSubmit={event => void handleAction(event, "create")}
      >
        <label htmlFor="repo-create-name">{t("repoName")}</label>
        <input id="repo-create-name" name="name" required maxLength={100} />
        <label htmlFor="repo-description">{t("repoDescription")}</label>
        <input id="repo-description" name="description" maxLength={1000} />
        <label>
          <input type="checkbox" name="public" /> <span>{t("repoPublic")}</span>
        </label>
        <button type="submit">{t("repoCreate")}</button>
      </form>
      <form
        data-repo-action="show"
        onSubmit={event => void handleAction(event, "show")}
      >
        <label htmlFor="repo-find">{t("repoAddress")}</label>
        <input id="repo-find" name="address" required maxLength={201} />
        <button type="submit">{t("repoShow")}</button>
      </form>
      <p
        class="repo-result"
        role="status"
        aria-live="polite"
        aria-atomic="true"
      >
        {resultMessage}
      </p>
      <div class="content">
        <RepositoriesList
          data={data}
          onAction={(event, action, repo) => void handleAction(event, action, repo)}
        />
      </div>
    </>
  );
}
