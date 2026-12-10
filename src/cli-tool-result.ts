/**
 * The client's tool results on the CLI's wire: how a result reaches the model, and
 * whether it reaches it whole.
 *
 * A result gets to the model one of two ways. A warm process blocked on the
 * in-band `tools/call` is answered with `mcpToolResultOf`, and the CLI
 * renders that into the request itself. A fresh process gets the conversation as
 * an import, and `cliToolResult` writes the block the CLI would have sent. The
 * two must give the same bytes, or the next import misses the prompt cache
 * from that result on, so both live here with the CLI's rules. Checked on
 * the wire, with the relay dump, against claude 2.1.332:
 *
 * - An error is one string: its texts joined by a newline and trimmed, images
 *   left out, `CLI_EMPTY_TOOL_ERROR_TEXT` when nothing is left, and keys in
 *   the order `type, content, is_error, tool_use_id`.
 * - A result with no content is `(<tool> completed with no output)`.
 * - Any other result is its blocks, unchanged.
 *
 * The CLI also shortens what it is handed, which an import does not do:
 *
 * - an error longer than `CLI_MAX_TOOL_ERROR_CHARS` keeps its first and last
 *   5,000 characters around `... [N characters truncated] ...`;
 * - a result without images whose text is longer than
 *   `MCP_MAX_RESULT_SIZE_CHARS` (the most a tool's `_meta` may allow; 50,000
 *   without it) is written to `~/.claude/projects` and replaced by a preview
 *   and that file's path, which the model has no tool to read;
 * - past `MAX_MCP_OUTPUT_TOKENS` (lifted at launch, `src/claude-cli.ts`) it
 *   is replaced the same way.
 *
 * The client owns its tool output: its tools truncate their own and the API
 * would get what they return. A result the CLI would shorten, or one with an
 * image by URL (an MCP result carries images inline only), is therefore never
 * handed to a held call (`cliTakesToolResultWhole`); the episode imports the
 * conversation into a fresh process instead, and the import sends it whole.
 *
 * Pure, so the import (`conversation`), the handoff decision and the held
 * call (`episode`) share it and it is unit tested.
 */

import type { CliUserContentBlock } from "./cli-protocol.ts";
import type { McpToolResult } from "./mcp-inband.ts";
import type { ImageBlock, TextBlock, ToolResultBlock } from "./messages.ts";

type CliToolResultBlock = Extract<CliUserContentBlock, { type: "tool_result" }>;

/**
 * The longest result text the CLI hands the model as it is, in UTF-16 code
 * units: the most `_meta["anthropic/maxResultSizeChars"]` may ask for. Every
 * client tool asks for it (`mcpToolDefinitions`).
 */
export const MCP_MAX_RESULT_SIZE_CHARS = 500_000;

/** The longest error the CLI hands the model as it is: 10,000 plus 1,024 of slack. */
export const CLI_MAX_TOOL_ERROR_CHARS = 11_024;

/** What the CLI sends for an error with no text. */
export const CLI_EMPTY_TOOL_ERROR_TEXT = "Command failed with no output";

/** What the CLI sends for a result with no content. */
export const cliEmptyToolResultText = (claudeName: string): string =>
  `(${claudeName} completed with no output)`;

/** A result's blocks, a string read as one text block, with empty text left out. */
const resultBlocks = (result: ToolResultBlock): ReadonlyArray<TextBlock | ImageBlock> => {
  const content = result.content ?? [];
  const blocks: ReadonlyArray<TextBlock | ImageBlock> =
    typeof content === "string" ? [{ type: "text", text: content }] : content;
  return blocks.filter((block) => block.type !== "text" || block.text.length > 0);
};

const texts = (result: ToolResultBlock): ReadonlyArray<string> =>
  resultBlocks(result).flatMap((block) => (block.type === "text" ? [block.text] : []));

/** An error's text as the CLI renders it: joined by newlines and trimmed. */
const errorText = (result: ToolResultBlock): string => texts(result).join("\n").trim();

/**
 * True when the CLI hands this result to the model as it is, false when it
 * would shorten it or swap it for a file, or when an MCP result cannot carry
 * it. Only results it takes whole are answered on a held call.
 */
export const cliTakesToolResultWhole = (result: ToolResultBlock): boolean => {
  if (result.is_error === true) return errorText(result).length <= CLI_MAX_TOOL_ERROR_CHARS;
  const blocks = resultBlocks(result);
  if (blocks.some((block) => block.type === "image" && block.source.type === "url")) return false;
  if (blocks.some((block) => block.type === "image")) return true;
  const length = texts(result).reduce((sum, text) => sum + text.length, 0);
  return length <= MCP_MAX_RESULT_SIZE_CHARS;
};

const mcpContentBlock = (
  block: TextBlock | ImageBlock,
): ReadonlyArray<McpToolResult["content"][number]> => {
  if (block.type === "text") return [{ type: "text", text: block.text }];
  if (block.source.type === "url") return [];
  return [{ type: "image", data: block.source.data, mimeType: block.source.media_type }];
};

/**
 * The client's complete tool result, errors and images included, as the
 * answer to a held `tools/call`. Empty text is left out, as the import
 * leaves it out; with nothing left, one empty text block makes the CLI send
 * its "no output" text. Only a result `cliTakesToolResultWhole` accepts is
 * handed over this way.
 */
export const mcpToolResultOf = (result: ToolResultBlock): McpToolResult => {
  const content = resultBlocks(result).flatMap(mcpContentBlock);
  return {
    content: content.length > 0 ? content : [{ type: "text", text: "" }],
    isError: result.is_error === true,
  };
};

/**
 * The `tool_result` block the CLI sends the model for this result after a
 * held call answered with `mcpToolResultOf`, for an import to send the same
 * bytes. For a result `cliTakesToolResultWhole` refuses it is the whole
 * result, which only an import can deliver.
 *
 * @param claudeName - The tool's name as the model called it, for the "no output" text.
 */
export function cliToolResult(result: ToolResultBlock, claudeName: string): CliToolResultBlock {
  if (result.is_error === true) {
    const text = errorText(result);
    return {
      type: "tool_result",
      content: text.length > 0 ? text : CLI_EMPTY_TOOL_ERROR_TEXT,
      is_error: true,
      tool_use_id: result.tool_use_id,
    };
  }
  const content = resultBlocks(result);
  return {
    tool_use_id: result.tool_use_id,
    type: "tool_result",
    content: content.length > 0 ? content : cliEmptyToolResultText(claudeName),
  };
}
