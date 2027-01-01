import { useRef, useState } from "preact/hooks";
import { BidiText } from "../components/BidiText";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { LOCAL_TIME } from "../components/Timestamp";
import { t, type MessageKey } from "../messages";
import type { HostedRepository, RepositoriesData } from "../types";

const REPO_STATES: Record<string, MessageKey> = {
  active: "repoStateActive",
  archived: "repoStateArchived",
  deleted: "repoStateDeleted",
};

export function repoSettings(repo: HostedRepository) {
  return {
    repo: `${repo.owner}/${repo.name}`,
    state: t(REPO_STATES[repo.state] ?? "unknown"),
    visibility: t(repo.visibility === "public" ? "repoVisibilityPublic" : "repoVisibilityPrivate"),
    size: repo.size_bytes,
    description: repo.description ?? "",
  };
}

export type RepoRequestTuple =
  | [url: string, method: string]
  | [url: string, method: string, payload: Record<string, unknown> | undefined];

export function repositoryRequest(
  action: string,
  fields: { get(key: string): FormDataEntryValue | string | null | undefined; has(key: string): boolean },
  repo?: { owner: string; name: string; id: string },
): RepoRequestTuple | null {
  const base = "/api/repos";
  const path = (owner: string, name: string) => `${base}/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`;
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
    const raw = fields.get("address");
    const match = typeof raw === "string" ? /^([^/]+)\/([^/]+)$/.exec(raw.trim()) : null;
    return match ? [path(match[1], match[2]), "GET"] : null;
  }
  if (!repo) return null;
  const target = path(repo.owner, repo.name);
  const expected = `?expected_id=${encodeURIComponent(repo.id)}`;
  if (action === "delete") return [target + expected, "DELETE"];
  const name = fields.get("new_name");
  if (action === "restore") {
    return [`${base}/id/${encodeURIComponent(repo.id)}/restore`, "POST", name ? { new_name: name } : {}];
  }
  return [`${target}/${action}${expected}`, "POST", action === "rename" ? { new_name: name } : undefined];
}

export interface RepositoriesViewProps {
  data: RepositoriesData | null | undefined;
  onRefresh: () => Promise<void>;
}

export function RepositoriesView({ data, onRefresh }: RepositoriesViewProps) {
  const [resultMessage, setResultMessage] = useState("");
  const pendingRef = useRef(false);

  async function submitAction(
    event: SubmitEvent,
    action: string,
    repo?: { owner: string; name: string; id: string },
  ) {
    event.preventDefault();
    const form = event.currentTarget as HTMLFormElement;
    if (pendingRef.current) return;
    const request = repositoryRequest(action, new FormData(form), repo);
    if (!request) {
      setResultMessage(t("repoInvalidAddress"));
      return;
    }
    const [url, method, payload] = request;
    if (
      action === "delete" &&
      repo &&
      typeof window !== "undefined" &&
      typeof window.confirm === "function" &&
      !window.confirm(t("repoConfirmDelete", { repo: `${repo.owner}/${repo.name}` }))
    ) {
      return;
    }
    pendingRef.current = true;
    try {
      const options: RequestInit = { method, cache: "no-store" };
      if (payload) {
        options.headers = { "Content-Type": "application/json" };
        options.body = JSON.stringify(payload);
      }
      const response = await fetch(url, options);
      const value = (await response.json()) as {
        error?: { message?: string };
        data?: { repo?: HostedRepository; redirected_from?: string } & HostedRepository;
      };
      if (!response.ok) {
        setResultMessage(value.error?.message ?? t("repoError"));
        return;
      }
      if (action === "show" && value.data?.repo) {
        const found = t("repoFound", repoSettings(value.data.repo));
        setResultMessage(
          value.data.redirected_from
            ? `${found} ${t("repoRedirected", { name: value.data.redirected_from })}`
            : found,
        );
      } else if (value.data) {
        form.reset();
        await onRefresh();
        setResultMessage(t("repoUpdated", repoSettings(value.data)));
      }
    } catch {
      setResultMessage(t("repoError"));
    } finally {
      pendingRef.current = false;
    }
  }

  return (
    <>
      <form data-repo-action="create" onSubmit={(event) => void submitAction(event, "create")}>
        <label for="repo-create-name">{t("repoName")}</label>
        <input id="repo-create-name" name="name" required maxLength={100} />
        <label for="repo-description">{t("repoDescription")}</label>
        <input id="repo-description" name="description" maxLength={1000} />
        <label>
          <input type="checkbox" name="public" /> <span>{t("repoPublic")}</span>
        </label>
        <Button type="submit">{t("repoCreate")}</Button>
      </form>

      <form data-repo-action="show" onSubmit={(event) => void submitAction(event, "show")}>
        <label for="repo-find">{t("repoAddress")}</label>
        <input id="repo-find" name="address" required maxLength={201} />
        <Button type="submit">{t("repoShow")}</Button>
      </form>

      <p class="repo-result" role="status" aria-live="polite" aria-atomic="true">
        {resultMessage}
      </p>

      <div class="content">
        {!data ? null : data.items.length === 0 ? (
          <p>{t("repoEmpty")}</p>
        ) : (
          <ul class="repo-list">
            {data.items.map((repo) => {
              const settings = repoSettings(repo);
              const deleted = repo.state === "deleted";
              const own = repo.owner.toLowerCase() === data.actor.toLowerCase();
              const target = { owner: repo.owner, name: repo.name, id: repo.id };
              return (
                <Card as="li" key={repo.id}>
                  <h2>
                    <BidiText value={settings.repo} />
                  </h2>
                  <p>{t("repoSettings", settings)}</p>
                  {repo.description ? (
                    <p>
                      <BidiText value={repo.description} />
                    </p>
                  ) : null}
                  {deleted && typeof repo.purge_after_ms === "number" && Number.isFinite(repo.purge_after_ms) ? (
                    <p>{t("repoRecoverUntil", { date: LOCAL_TIME.format(repo.purge_after_ms) })}</p>
                  ) : null}
                  {own ? (
                    deleted ? (
                      <form
                        data-repo-action="restore"
                        data-owner={repo.owner}
                        data-name={repo.name}
                        data-id={repo.id}
                        onSubmit={(event) => void submitAction(event, "restore", target)}
                      >
                        <label for={`restore-name-${repo.id}`}>{t("repoRestoreName")}</label>
                        <input id={`restore-name-${repo.id}`} name="new_name" maxLength={100} />
                        <Button
                          id={`repo-restore-${repo.id}`}
                          type="submit"
                          aria-label={`${t("repoRestore")} ${settings.repo}`}
                        >
                          {t("repoRestore")}
                        </Button>
                      </form>
                    ) : (
                      <>
                        <form
                          data-repo-action="rename"
                          data-owner={repo.owner}
                          data-name={repo.name}
                          data-id={repo.id}
                          onSubmit={(event) => void submitAction(event, "rename", target)}
                        >
                          <label for={`rename-name-${repo.id}`}>{t("repoNewName")}</label>
                          <input id={`rename-name-${repo.id}`} name="new_name" maxLength={100} required />
                          <Button
                            id={`repo-rename-${repo.id}`}
                            type="submit"
                            aria-label={`${t("repoRename")} ${settings.repo}`}
                          >
                            {t("repoRename")}
                          </Button>
                        </form>
                        <form
                          data-repo-action={repo.state === "archived" ? "unarchive" : "archive"}
                          data-owner={repo.owner}
                          data-name={repo.name}
                          data-id={repo.id}
                          onSubmit={(event) =>
                            void submitAction(event, repo.state === "archived" ? "unarchive" : "archive", target)
                          }
                        >
                          <Button
                            id={`repo-${repo.state === "archived" ? "unarchive" : "archive"}-${repo.id}`}
                            type="submit"
                            aria-label={`${t(repo.state === "archived" ? "repoUnarchive" : "repoArchive")} ${settings.repo}`}
                          >
                            {t(repo.state === "archived" ? "repoUnarchive" : "repoArchive")}
                          </Button>
                        </form>
                        <form
                          data-repo-action="delete"
                          data-owner={repo.owner}
                          data-name={repo.name}
                          data-id={repo.id}
                          onSubmit={(event) => void submitAction(event, "delete", target)}
                        >
                          <Button
                            id={`repo-delete-${repo.id}`}
                            type="submit"
                            aria-label={`${t("repoDelete")} ${settings.repo}`}
                          >
                            {t("repoDelete")}
                          </Button>
                        </form>
                      </>
                    )
                  ) : null}
                </Card>
              );
            })}
          </ul>
        )}
      </div>
    </>
  );
}
