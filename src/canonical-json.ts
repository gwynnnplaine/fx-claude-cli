/**
 * JSON text that two equal values always share, whatever their key order.
 *
 * Pure.
 */

/**
 * JSON text with sorted keys, for comparison and hashing only. With `decodeEscapes`,
 * literal `\uXXXX` sequences in strings are decoded first, as the CLI's
 * record of a message decodes them; control, lone-surrogate and backslash
 * escapes stay literal.
 */
export const canonicalJson = (value: unknown, decodeEscapes = false): string => {
  if (typeof value === "string" && decodeEscapes)
    return JSON.stringify(
      value.replace(
        /\\(?:\\|u([dD][89aAbB][0-9a-fA-F]{2})\\u([dD][c-fC-F][0-9a-fA-F]{2})|u([0-9a-fA-F]{4}))/g,
        (match, high: string | undefined, low: string, hex: string | undefined) => {
          if (high !== undefined)
            return String.fromCharCode(Number.parseInt(high, 16), Number.parseInt(low, 16));
          if (hex === undefined) return match;
          const unit = Number.parseInt(hex, 16);
          const isLiteral =
            unit <= 0x1f || (unit >= 0x7f && unit <= 0x9f) || (unit >= 0xd800 && unit <= 0xdfff);
          return isLiteral ? match : String.fromCharCode(unit);
        },
      ),
    );
  if (Array.isArray(value))
    return `[${value.map((child) => canonicalJson(child, decodeEscapes)).join(",")}]`;
  if (typeof value === "object" && value !== null)
    return `{${Object.entries(value)
      .filter(([, child]) => child !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([key, child]) => `${JSON.stringify(key)}:${canonicalJson(child, decodeEscapes)}`)
      .join(",")}}`;
  return JSON.stringify(value) ?? "null";
};
