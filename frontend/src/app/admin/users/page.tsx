"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { KeyRound, Pencil, Power, RefreshCw, Trash2, UserPlus } from "lucide-react";
import AppShell from "@/components/AppShell";
import {
  ENTERPRISE_FIELD_CLASS,
  EnterpriseButton,
  EnterpriseConfirmationDialog,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseField,
  EnterpriseIconButton,
  EnterpriseModal,
  EnterprisePageHeader,
  EnterpriseSection,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import { authFetch, fetchCurrentUser, type AuthUser } from "@/lib/auth";
import { formatDateTime, relativeTime } from "@/lib/format";
import { SOC_TABLE_CLASSES, SOC_TONE_CLASSES, cx } from "@/lib/semantic-styles";
import UserPasswordDialog from "./UserPasswordDialog";

type UsersResponse = { items: AuthUser[] };
type Confirmation = { operation: "delete" | "status"; user: AuthUser };
type AccountForm = {
  /** The account being edited; null for a new one. */
  user: AuthUser | null;
  username: string;
  displayName: string;
  role: string;
  password: string;
};

const ROLES = ["ADMIN", "ANALYST", "VIEWER"];
const ROLE_DESCRIPTIONS: Record<string, string> = {
  ADMIN: "Everything, including users, AI providers, detection rules and service restarts.",
  ANALYST: "Works on incidents and cases, uses the assistant and proposes changes.",
  VIEWER: "Reads incidents, cases and settings; changes nothing.",
};

function roleLabel(role: string) {
  return role.charAt(0) + role.slice(1).toLowerCase();
}

async function userRequestError(response: Response) {
  if (response.status === 401) return "Session expired. Please sign in again.";
  if (response.status === 403) return "You are not authorized to perform this account operation.";
  if (response.status === 404) return "User not found. Refresh the account list.";
  if (response.status === 409) {
    const body = await response.json().catch(() => null);
    const safeMessages = [
      "Username already exists.",
      "At least one enabled administrator must remain.",
    ];
    return safeMessages.includes(body?.detail)
      ? (body.detail as string)
      : "Account conflict. Refresh the account list and try again.";
  }
  if (response.status === 400 || response.status === 422) {
    const body = await response.json().catch(() => null);
    const safeMessages = [
      "Username is required.",
      "You cannot disable your own account.",
      "You cannot delete your own account.",
    ];
    return safeMessages.includes(body?.detail)
      ? (body.detail as string)
      : "Invalid account details. Check the fields and password length (minimum 8 characters).";
  }
  return "Account service unavailable. Please try again.";
}

export default function AdminUsersPage() {
  const [users, setUsers] = useState<AuthUser[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [mutating, setMutating] = useState(false);
  const mutationRunning = useRef(false);
  const loadSequence = useRef(0);
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [confirmation, setConfirmation] = useState<Confirmation | null>(null);
  const [passwordTarget, setPasswordTarget] = useState<AuthUser | null>(null);
  const [accountForm, setAccountForm] = useState<AccountForm | null>(null);
  const isAdmin = currentUser?.role === "ADMIN";

  const loadUsers = useCallback(async () => {
    const sequence = ++loadSequence.current;
    setRefreshing(true);
    setError(null);
    setCurrentUser(null);
    setUsers([]);
    try {
      const current = await fetchCurrentUser();
      if (sequence !== loadSequence.current) return;
      setCurrentUser(current);
      const response = await authFetch("/users");
      if (!response.ok) throw new Error(await userRequestError(response));
      const data = (await response.json()) as UsersResponse;
      if (sequence === loadSequence.current) setUsers(data.items);
    } catch (err) {
      if (sequence === loadSequence.current)
        setError(
          err instanceof TypeError || err instanceof SyntaxError
            ? "Account service unavailable. Please try again."
            : err instanceof Error
              ? err.message
              : "Unable to load accounts.",
        );
    } finally {
      if (sequence === loadSequence.current) {
        setLoading(false);
        setRefreshing(false);
      }
    }
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => void loadUsers(), 0);
    return () => {
      window.clearTimeout(timer);
      loadSequence.current += 1;
    };
  }, [loadUsers]);

  async function mutateUser(path: string, method: string, body: unknown, successMessage: string) {
    if (mutationRunning.current) return false;
    mutationRunning.current = true;
    setMutating(true);
    setError(null);
    setMessage(null);
    try {
      const response = await authFetch(path, {
        method,
        ...(body === undefined
          ? {}
          : { headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }),
      });
      if (!response.ok) throw new Error(await userRequestError(response));
      setMessage(successMessage);
      await loadUsers();
      return true;
    } catch (err) {
      setError(
        err instanceof TypeError || err instanceof SyntaxError
          ? "Account service unavailable. Please try again."
          : err instanceof Error
            ? err.message
            : "Account operation failed.",
      );
      return false;
    } finally {
      mutationRunning.current = false;
      setMutating(false);
    }
  }

  async function updateUser(userId: number, patch: Partial<AuthUser>) {
    if (!isAdmin) return false;
    if (userId === currentUser.id && patch.is_active === false) {
      setError("You cannot disable your own active account.");
      return false;
    }
    return mutateUser(`/users/${userId}`, "PATCH", patch, "User updated.");
  }

  function openCreateDialog() {
    if (!isAdmin || mutating) return;
    setError(null);
    setMessage(null);
    setAccountForm({ user: null, username: "", displayName: "", role: "ANALYST", password: "" });
  }

  function openEditDialog(user: AuthUser) {
    if (!isAdmin || mutating) return;
    setError(null);
    setMessage(null);
    setAccountForm({
      user,
      username: user.username,
      displayName: user.display_name ?? "",
      role: user.role,
      password: "",
    });
  }

  function openPasswordDialog(user: AuthUser) {
    if (!currentUser || (!isAdmin && user.id !== currentUser.id)) return;
    setError(null);
    setMessage(null);
    setPasswordTarget(user);
  }

  function updateForm(changes: Partial<AccountForm>) {
    setAccountForm((current) => (current ? { ...current, ...changes } : current));
  }

  /** Only the fields that changed, so that an edit never overwrites the others. */
  function accountChanges(form: AccountForm): Partial<AuthUser> {
    const changes: Partial<AuthUser> = {};
    if (!form.user) return changes;
    const displayName = form.displayName.trim();
    if (displayName !== (form.user.display_name ?? "")) changes.display_name = displayName;
    if (form.role !== form.user.role) changes.role = form.role;
    return changes;
  }

  async function submitAccountForm(event: FormEvent) {
    event.preventDefault();
    if (!accountForm || !isAdmin || !canSubmitForm) return;

    const saved = accountForm.user
      ? await updateUser(accountForm.user.id, accountChanges(accountForm))
      : await mutateUser(
          "/users",
          "POST",
          {
            username: accountForm.username,
            display_name: accountForm.displayName || null,
            role: accountForm.role,
            password: accountForm.password,
            is_active: true,
          },
          "User created."
        );

    if (saved) setAccountForm(null);
  }

  function toggleUserActive(user: AuthUser) {
    if (!isAdmin || mutating || (user.id === currentUser.id && user.is_active)) return;
    setError(null);
    setConfirmation({ operation: "status", user });
  }

  async function confirmOperation() {
    if (!confirmation || !isAdmin) return;
    const { user, operation } = confirmation;
    if (user.id === currentUser.id) return;
    const success =
      operation === "delete"
        ? await mutateUser(`/users/${user.id}`, "DELETE", undefined, "User deleted.")
        : await updateUser(user.id, { is_active: !user.is_active });
    if (success) setConfirmation(null);
  }

  async function resetPassword(newPassword: string) {
    if (
      !passwordTarget ||
      !currentUser ||
      (!isAdmin && passwordTarget.id !== currentUser.id) ||
      newPassword.length < 8
    )
      return;
    if (
      await mutateUser(
        `/users/${passwordTarget.id}/password`,
        "POST",
        { password: newPassword },
        "Password updated.",
      )
    ) {
      setPasswordTarget(null);
    }
  }

  const canSubmitForm = accountForm
    ? accountForm.user
      ? Object.keys(accountChanges(accountForm)).length > 0
      : accountForm.username.trim() !== "" && accountForm.password.length >= 8
    : false;
  const dialogOpen = accountForm !== null || confirmation !== null || passwordTarget !== null;
  const confirmationTitle =
    confirmation?.operation === "delete"
      ? "Delete user"
      : confirmation?.user.is_active
        ? "Disable user"
        : "Enable user";

  return (
    <AppShell>
      <EnterprisePageHeader
        title={isAdmin || !currentUser ? "Users" : "Your account"}
        description={
          isAdmin
            ? "Who can sign in to the SOC, and with which role."
            : "Your role and your password. An administrator can change everything else."
        }
        secondaryActions={
          <EnterpriseIconButton
            icon={<RefreshCw aria-hidden="true" className={cx("h-4 w-4", refreshing && "animate-spin")} />}
            label="Refresh users"
            onClick={() => void loadUsers()}
            disabled={refreshing || mutating}
          />
        }
        primaryAction={
          isAdmin ? (
            <EnterpriseButton
              onClick={openCreateDialog}
              tone="primary"
              size="xs"
              disabled={mutating || refreshing}
              icon={<UserPlus aria-hidden="true" className="h-3.5 w-3.5" />}
            >
              New user
            </EnterpriseButton>
          ) : undefined
        }
      />

      <div className="space-y-4">
        {error && !dialogOpen && (
          <EnterpriseErrorState
            title="Account request failed"
            message={error}
            onRetry={!mutating ? loadUsers : undefined}
          />
        )}
        {message && (
          <div
            role="status"
            className={cx(
              "rounded-lg border p-3 text-sm",
              SOC_TONE_CLASSES.success.panel,
              SOC_TONE_CLASSES.success.text
            )}
          >
            {message}
          </div>
        )}

        <EnterpriseSection className="overflow-hidden !p-0">
          {loading || (refreshing && users.length === 0) ? (
            <EnterpriseSkeleton label="Loading users" rows={4} className="p-5" />
          ) : users.length === 0 ? (
            <EnterpriseEmptyState title="No users to show" className="py-14" />
          ) : (
            <div className="relative overflow-x-auto">
              <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[860px]")}>
                <colgroup>
                  <col />
                  <col className="w-[9rem]" />
                  <col className="w-[9rem]" />
                  <col className="w-[12rem]" />
                  <col className="w-[13rem]" />
                </colgroup>
                <thead className={SOC_TABLE_CLASSES.head}>
                  <tr>
                    <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "pl-5")}>User</th>
                    <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Role</th>
                    <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Status</th>
                    <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Last sign-in</th>
                    <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "pr-5 text-right")}>
                      <span className="sr-only">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody className={SOC_TABLE_CLASSES.body}>
                  {users.map((user) => {
                    const own = user.id === currentUser?.id;
                    const canReset = Boolean(currentUser && (isAdmin || own));

                    return (
                      <tr key={user.id} className={SOC_TABLE_CLASSES.row}>
                        <td className={cx(SOC_TABLE_CLASSES.cell, "pl-5")}>
                          <span className="break-all font-medium text-slate-100">
                            {user.display_name || user.username}
                          </span>
                          {own && <span className="ml-2 text-xs text-slate-500">(you)</span>}
                          {user.display_name && (
                            <span className={SOC_TABLE_CLASSES.secondary}>{user.username}</span>
                          )}
                        </td>
                        <td className={SOC_TABLE_CLASSES.cell}>{roleLabel(user.role)}</td>
                        <td className={SOC_TABLE_CLASSES.cell}>
                          <span className={cx("inline-flex items-center gap-2", !user.is_active && "text-slate-500")}>
                            <span
                              aria-hidden="true"
                              className={cx(
                                "h-2 w-2 rounded-full",
                                user.is_active ? SOC_TONE_CLASSES.success.dot : "bg-slate-600"
                              )}
                            />
                            {user.is_active ? "Active" : "Disabled"}
                          </span>
                        </td>
                        <td className={SOC_TABLE_CLASSES.cell}>
                          {user.last_login_at ? relativeTime(user.last_login_at) : "Never"}
                          {user.last_login_at && (
                            <span className={SOC_TABLE_CLASSES.secondary}>{formatDateTime(user.last_login_at)}</span>
                          )}
                        </td>
                        <td className={cx(SOC_TABLE_CLASSES.cell, "pr-5")}>
                          <div className="flex justify-end gap-1">
                            {isAdmin ? (
                              <>
                                <EnterpriseIconButton
                                  icon={<Pencil aria-hidden="true" className="h-4 w-4" />}
                                  label={`Edit ${user.username}`}
                                  title={`Edit ${user.username}`}
                                  tooltip=""
                                  tone="ghost"
                                  disabled={mutating}
                                  onClick={() => openEditDialog(user)}
                                />
                                <EnterpriseIconButton
                                  icon={<KeyRound aria-hidden="true" className="h-4 w-4" />}
                                  label={`Reset password for ${user.username}`}
                                  title={`Reset password for ${user.username}`}
                                  tooltip=""
                                  tone="ghost"
                                  disabled={!canReset || mutating}
                                  onClick={() => openPasswordDialog(user)}
                                />
                                <EnterpriseIconButton
                                  icon={<Power aria-hidden="true" className="h-4 w-4" />}
                                  label={own ? "You cannot disable your own account" : `${user.is_active ? "Disable" : "Enable"} ${user.username}`}
                                  title={own ? "You cannot disable your own account" : `${user.is_active ? "Disable" : "Enable"} ${user.username}`}
                                  tooltip=""
                                  tone="ghost"
                                  disabled={mutating || own}
                                  onClick={() => toggleUserActive(user)}
                                />
                                <EnterpriseIconButton
                                  icon={<Trash2 aria-hidden="true" className="h-4 w-4" />}
                                  label={own ? "You cannot delete your own account" : `Delete ${user.username}`}
                                  title={own ? "You cannot delete your own account" : `Delete ${user.username}`}
                                  tooltip=""
                                  tone="ghost"
                                  disabled={mutating || own}
                                  onClick={() => {
                                    if (own) return;
                                    setError(null);
                                    setConfirmation({ operation: "delete", user });
                                  }}
                                />
                              </>
                            ) : (
                              <EnterpriseButton
                                size="xs"
                                disabled={!canReset || mutating}
                                icon={<KeyRound aria-hidden="true" className="h-3.5 w-3.5" />}
                                onClick={() => openPasswordDialog(user)}
                              >
                                Change password
                              </EnterpriseButton>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </EnterpriseSection>

        {isAdmin && (
          <dl className="grid gap-3 text-sm sm:grid-cols-3">
            {ROLES.map((value) => (
              <div key={value}>
                <dt className="font-medium text-slate-300">{roleLabel(value)}</dt>
                <dd className="mt-0.5 leading-5 text-slate-500">{ROLE_DESCRIPTIONS[value]}</dd>
              </div>
            ))}
          </dl>
        )}
      </div>

      <EnterpriseModal
        open={accountForm !== null}
        title={accountForm?.user ? `Edit ${accountForm.user.username}` : "New user"}
        onClose={() => setAccountForm(null)}
        closeDisabled={mutating}
      >
        {accountForm && (
          <form onSubmit={submitAccountForm} aria-describedby={error ? "user-form-error" : undefined}>
            <fieldset disabled={mutating} className="space-y-4 py-1">
              {!accountForm.user && (
                <EnterpriseField label="Username">
                  <input
                    value={accountForm.username}
                    onChange={(event) => updateForm({ username: event.target.value })}
                    required
                    autoFocus
                    autoComplete="off"
                    className={ENTERPRISE_FIELD_CLASS}
                  />
                </EnterpriseField>
              )}
              <EnterpriseField label="Display name">
                <input
                  value={accountForm.displayName}
                  onChange={(event) => updateForm({ displayName: event.target.value })}
                  autoComplete="off"
                  className={ENTERPRISE_FIELD_CLASS}
                />
              </EnterpriseField>
              <EnterpriseField label="Role" hint={ROLE_DESCRIPTIONS[accountForm.role]}>
                <select
                  value={accountForm.role}
                  onChange={(event) => updateForm({ role: event.target.value })}
                  className={ENTERPRISE_FIELD_CLASS}
                >
                  {ROLES.map((value) => (
                    <option key={value} value={value}>
                      {roleLabel(value)}
                    </option>
                  ))}
                </select>
              </EnterpriseField>
              {!accountForm.user && (
                <EnterpriseField label="Password" hint="At least 8 characters.">
                  <input
                    type="password"
                    value={accountForm.password}
                    onChange={(event) => updateForm({ password: event.target.value })}
                    required
                    minLength={8}
                    autoComplete="new-password"
                    className={ENTERPRISE_FIELD_CLASS}
                  />
                </EnterpriseField>
              )}
              {error && (
                <div id="user-form-error">
                  <EnterpriseErrorState title="The account was not saved" message={error} />
                </div>
              )}
              <div className="flex justify-end gap-2 pt-1">
                <EnterpriseButton onClick={() => setAccountForm(null)} disabled={mutating}>
                  Cancel
                </EnterpriseButton>
                <EnterpriseButton type="submit" tone="primary" disabled={mutating || !canSubmitForm}>
                  {mutating ? "Saving..." : accountForm.user ? "Save" : "Create user"}
                </EnterpriseButton>
              </div>
            </fieldset>
          </form>
        )}
      </EnterpriseModal>

      <EnterpriseConfirmationDialog
        open={Boolean(confirmation)}
        title={confirmation ? `${confirmationTitle} ${confirmation.user.username}?` : confirmationTitle}
        description={
          confirmation?.operation === "delete"
            ? "This cannot be undone."
            : confirmation?.user.is_active
              ? "The user can no longer sign in until you enable the account again."
              : "The user can sign in again with the existing password."
        }
        confirmLabel={confirmationTitle}
        confirmTone={
          confirmation?.operation === "delete"
            ? "danger"
            : confirmation?.user.is_active
              ? "warning"
              : "primary"
        }
        busy={mutating}
        onCancel={() => setConfirmation(null)}
        onConfirm={confirmOperation}
      >
        {error && <EnterpriseErrorState title="Account operation failed" message={error} />}
      </EnterpriseConfirmationDialog>
      <UserPasswordDialog
        user={passwordTarget}
        busy={mutating}
        error={error}
        onCancel={() => setPasswordTarget(null)}
        onSubmit={resetPassword}
      />
    </AppShell>
  );
}
