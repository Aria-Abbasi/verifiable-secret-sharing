/**
 * Pure presentation helpers shared by the playground components.
 * Everything here is deterministic and unit tested without a DOM.
 */

import { VssError } from "vss-sdk";

export function truncateMiddle(value: string, head = 14, tail = 10): string {
  if (value.length <= head + tail + 3) {
    return value;
  }
  return value.slice(0, head) + "..." + value.slice(-tail);
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return bytes + " B";
  }
  const kilobytes = bytes / 1024;
  if (kilobytes < 1024) {
    return kilobytes.toFixed(1) + " KiB";
  }
  return (kilobytes / 1024).toFixed(2) + " MiB";
}

export function shortChecksum(checksum: string, length = 12): string {
  return checksum.slice(0, length);
}

export interface DecodedSecret {
  readonly text: string;
  readonly validUtf8: boolean;
  readonly hex: string;
}

export function toHex(bytes: Uint8Array): string {
  let output = "";
  for (const byte of bytes) {
    output += byte.toString(16).padStart(2, "0");
  }
  return output;
}

export function decodeSecret(bytes: Uint8Array): DecodedSecret {
  const hex = toHex(bytes);
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return { text, validUtf8: true, hex };
  } catch {
    return { text: "", validUtf8: false, hex };
  }
}

export function encodeSecretText(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

export function describeError(error: unknown): string {
  if (error instanceof VssError) {
    const details = Object.keys(error.details).length > 0 ? " (" + JSON.stringify(error.details) + ")" : "";
    return error.code + ": " + error.message + details;
  }
  if (error instanceof Error) {
    return error.message;
  }
  return String(error);
}

export function formatPercent(part: number, whole: number): string {
  if (whole <= 0) {
    return "0%";
  }
  return Math.round((part / whole) * 100) + "%";
}
