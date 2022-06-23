import { describe, expect, it } from "vitest";

import {
  ApiError,
  createLedgerClient,
  defaultApiBase,
  type FetchLike,
  type LedgerClientOptions,
} from "./api";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function clientWith(
  fetchImpl: FetchLike,
  options: Omit<LedgerClientOptions, "fetchImpl"> = {},
) {
  return createLedgerClient({ baseUrl: "http://ledger.test", fetchImpl, ...options });
}

describe("defaultApiBase", () => {
  it("never ends with a slash", () => {
    const base = defaultApiBase();
    expect(base.startsWith("http")).toBe(true);
    expect(base.endsWith("/")).toBe(false);
  });
});

describe("listCeremonies", () => {
  it("requests a page and returns typed records", async () => {
    let requested = "";
    const fetchImpl: FetchLike = async (url) => {
      requested = url;
      return jsonResponse({
        items: [
          {
            id: "abc",
            group: "demo-256",
            threshold: 2,
            total: 3,
            secretLength: 4,
            commitments: ["1", "2"],
            digest: "d".repeat(64),
            createdAt: "2022-06-01T00:00:00.000Z",
          },
        ],
        total: 1,
        limit: 5,
        offset: 10,
      });
    };
    const page = await clientWith(fetchImpl).listCeremonies(5, 10);
    expect(requested).toBe("http://ledger.test/api/ceremonies?limit=5&offset=10");
    expect(page.total).toBe(1);
    expect(page.items[0]?.id).toBe("abc");
    expect(page.items[0]?.commitments).toEqual(["1", "2"]);
  });
});

describe("registerCeremony", () => {
  it("posts metadata and returns the stored record", async () => {
    let body: unknown = null;
    const fetchImpl: FetchLike = async (_url, init) => {
      body = init?.body === undefined ? null : JSON.parse(String(init.body));
      return jsonResponse(
        {
          id: "c1",
          group: "demo-256",
          threshold: 2,
          total: 3,
          secretLength: 4,
          commitments: ["1", "2"],
          digest: "a".repeat(64),
          createdAt: "2022-06-01T00:00:00.000Z",
        },
        201,
      );
    };
    const record = await clientWith(fetchImpl).registerCeremony({
      group: "demo-256",
      threshold: 2,
      total: 3,
      secretLength: 4,
      commitments: ["1", "2"],
    });
    expect(record.id).toBe("c1");
    expect(body).toEqual({
      group: "demo-256",
      threshold: 2,
      total: 3,
      secretLength: 4,
      commitments: ["1", "2"],
    });
  });
});

describe("error handling", () => {
  it("maps structured API errors to ApiError", async () => {
    const fetchImpl: FetchLike = async () =>
      jsonResponse(
        { error: { code: "invalid_payload", message: "bad commitments", details: {} } },
        400,
      );
    try {
      await clientWith(fetchImpl).verifyAudit();
      throw new Error("expected failure");
    } catch (error) {
      expect(error).toBeInstanceOf(ApiError);
      if (error instanceof ApiError) {
        expect(error.code).toBe("invalid_payload");
        expect(error.status).toBe(400);
        expect(error.message).toBe("bad commitments");
      }
    }
  });

  it("maps network failures and timeouts", async () => {
    const offline: FetchLike = async () => {
      throw new TypeError("fetch failed");
    };
    await expect(clientWith(offline).health()).rejects.toMatchObject({ code: "network_error" });

    const hanging: FetchLike = (_url, init) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          reject(new DOMException("aborted", "AbortError"));
        });
      });
    await expect(clientWith(hanging, { timeoutMs: 5 }).health()).rejects.toMatchObject({
      code: "timeout",
    });
  });

  it("rejects non-JSON responses", async () => {
    const fetchImpl: FetchLike = async () => new Response("<html>oops</html>", { status: 502 });
    await expect(clientWith(fetchImpl).health()).rejects.toMatchObject({ code: "invalid_response" });
  });

  it("falls back to a generic code when the envelope is missing", async () => {
    const fetchImpl: FetchLike = async () => new Response("", { status: 500 });
    await expect(clientWith(fetchImpl).verifyAudit()).rejects.toMatchObject({
      code: "http_500",
      status: 500,
    });
  });
});
