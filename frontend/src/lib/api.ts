import { authFetch } from "@/lib/auth";

/** An API failure whose message is the `detail` the backend sent, when there is one. */
export class ApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function apiError(response: Response) {
  const body = (await response.json().catch(() => null)) as { detail?: unknown } | null;
  const detail = body?.detail;
  let message = `API error ${response.status}`;

  if (typeof detail === "string" && detail) {
    message = detail;
  } else if (Array.isArray(detail)) {
    // FastAPI validation errors: [{loc, msg, type}, ...]
    const messages = detail
      .map((item) =>
        item && typeof item === "object" && "msg" in item ? String((item as { msg: unknown }).msg) : ""
      )
      .filter(Boolean);
    if (messages.length > 0) message = messages.join("; ");
  } else if (detail && typeof detail === "object") {
    const { message: text } = detail as { message?: unknown };
    if (typeof text === "string" && text) message = text;
  }

  return new ApiError(message, response.status);
}

export async function getJson<T>(path: string): Promise<T> {
  const response = await authFetch(path);
  if (!response.ok) throw await apiError(response);
  return (await response.json()) as T;
}

/** POST, PUT, PATCH or DELETE with an optional JSON body. A 204 answer resolves to null. */
export async function sendJson<T>(
  path: string,
  method: "POST" | "PUT" | "PATCH" | "DELETE",
  body?: unknown
): Promise<T | null> {
  const response = await authFetch(path, {
    method,
    headers: body === undefined ? undefined : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });

  if (!response.ok) throw await apiError(response);
  if (response.status === 204) return null;

  return (await response.json().catch(() => null)) as T | null;
}

export function errorMessage(error: unknown, fallback = "Unknown error") {
  return error instanceof Error ? error.message : fallback;
}
