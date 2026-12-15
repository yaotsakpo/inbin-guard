import { createHash } from "node:crypto";

/**
 * Canonical JSON for JSON values (RFC 8785): object keys sorted by UTF-16 code units, no
 * whitespace, numbers and strings serialized as ECMAScript JSON.stringify does. Undefined object
 * members are dropped and undefined array items become null, as JSON.stringify would. Throws a
 * TypeError on a value JSON cannot carry (BigInt, function, symbol, non-finite number) and on a cycle.
 */
export function canonicalize(v: unknown, path: Set<object> = new Set()): string {
  if (v === null || typeof v === "boolean" || typeof v === "string") return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new TypeError("cannot canonicalize a non-finite number");
    return JSON.stringify(v);
  }
  if (typeof v === "object") {
    if (path.has(v)) throw new TypeError("cannot canonicalize a cycle");
    path.add(v);
    let out: string;
    if (Array.isArray(v)) {
      out = `[${v.map((x) => canonicalize(x === undefined ? null : x, path)).join(",")}]`;
    } else {
      const o = v as Record<string, unknown>;
      const keys = Object.keys(o)
        .filter((k) => o[k] !== undefined)
        .sort();
      out = `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(o[k], path)}`).join(",")}}`;
    }
    path.delete(v);
    return out;
  }
  throw new TypeError(`cannot canonicalize a ${typeof v}`);
}

export function sha256Hex(s: string): string {
  return createHash("sha256").update(s, "utf8").digest("hex");
}
