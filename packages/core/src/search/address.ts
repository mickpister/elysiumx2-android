export type AddressKind = "home" | "navigate" | "search";

export interface ClassifiedAddress {
  kind: AddressKind;
  url: string;
  query: string;
}

const DOMAIN = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?::\d{1,5})?(?:[/?#].*)?$/i;
const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?::\d{1,5})?(?:[/?#].*)?$/;
const LOCAL = /^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?(?:[/?#].*)?$/i;

export function classifyAddress(raw: string): ClassifiedAddress {
  const input = raw.trim();
  if (!input) return { kind: "home", url: "elysium://newtab", query: "" };
  const lower = input.toLowerCase();
  if (lower.startsWith("elysium:")) return { kind: "navigate", url: "elysium:" + input.slice(8), query: "" };
  if (lower.startsWith("https://")) return { kind: "navigate", url: "https://" + input.slice(8), query: "" };
  if (lower.startsWith("http://")) return { kind: "navigate", url: "http://" + input.slice(7), query: "" };
  if (lower.startsWith("file:")) return { kind: "navigate", url: "file:" + input.slice(5), query: "" };
  if (LOCAL.test(input)) return { kind: "navigate", url: "http://" + input, query: "" };
  if (!input.includes(" ") && (DOMAIN.test(input) || IPV4.test(input))) {
    return { kind: "navigate", url: "https://" + input, query: "" };
  }
  return { kind: "search", url: "elysium://search?q=" + encodeURIComponent(input), query: input };
}
