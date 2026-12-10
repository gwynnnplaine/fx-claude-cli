// What Claude Code does with a client's tool results, as seen on the wire
// with the relay dump (claude 2.1.332). A history import must send what the
// warm process sent, or the prompt cache is missed from that result on; and
// a result the CLI would shorten must reach the model through an import.
import { describe, expect, it } from "vite-plus/test";
import {
  CLI_EMPTY_TOOL_ERROR_TEXT,
  CLI_MAX_TOOL_ERROR_CHARS,
  MCP_MAX_RESULT_SIZE_CHARS,
  cliTakesToolResultWhole,
  cliToolResult,
  mcpToolResultOf,
} from "../src/cli-tool-result";
import type { ImageBlock, TextBlock, ToolResultBlock } from "../src/messages";

const image: ImageBlock = {
  type: "image",
  source: { type: "base64", media_type: "image/png", data: "QUJD" },
};
const urlImage: ImageBlock = {
  type: "image",
  source: { type: "url", url: "https://example.com/a.png" },
};
const text = (value: string): TextBlock => ({ type: "text", text: value });

const result = (content: ToolResultBlock["content"]): ToolResultBlock => ({
  type: "tool_result",
  tool_use_id: "toolu_01a",
  content,
});
const error = (content: ToolResultBlock["content"]): ToolResultBlock => ({
  ...result(content),
  is_error: true,
});

describe("cliToolResult", () => {
  it("sends an error as one string, its texts joined by a newline", () => {
    const block = cliToolResult(
      error([text("first block"), text(""), text("second block")]),
      "read",
    );
    expect(block).toEqual({
      type: "tool_result",
      content: "first block\nsecond block",
      is_error: true,
      tool_use_id: "toolu_01a",
    });
    expect(Object.keys(block)).toEqual(["type", "content", "is_error", "tool_use_id"]);
  });

  it("trims an error's text, as the CLI does", () => {
    expect(cliToolResult(error([text("\n  failed\n\n")]), "read").content).toBe("failed");
    expect(cliToolResult(error("  failed "), "read").content).toBe("failed");
  });

  it("leaves an error's images out, as the CLI does", () => {
    expect(cliToolResult(error([text("see image"), image]), "read").content).toBe("see image");
  });

  it("sends an error with no text as the CLI's failure text", () => {
    for (const content of [[], [text("")], [text(" \n")], [image], undefined])
      expect(cliToolResult(error(content), "read").content).toBe(CLI_EMPTY_TOOL_ERROR_TEXT);
  });

  it("sends an empty result as the CLI's no-output text, with the tool's Claude name", () => {
    expect(cliToolResult(result([]), "mcp__custom-tools__read").content).toBe(
      "(mcp__custom-tools__read completed with no output)",
    );
  });

  it("keeps any other result's blocks, a string as one text block, in the CLI's key order", () => {
    const block = cliToolResult(result([text("a"), image, text("")]), "read");
    expect(block).toEqual({
      tool_use_id: "toolu_01a",
      type: "tool_result",
      content: [text("a"), image],
    });
    expect(Object.keys(block)).toEqual(["tool_use_id", "type", "content"]);
    expect(cliToolResult(result("a"), "read").content).toEqual([text("a")]);
  });
});

describe("mcpToolResultOf", () => {
  it("leaves empty text out, as the import does", () => {
    expect(mcpToolResultOf(error([text(""), text("a"), image]))).toEqual({
      content: [text("a"), { type: "image", data: "QUJD", mimeType: "image/png" }],
      isError: true,
    });
  });

  it("sends one empty text block for a result with nothing in it", () => {
    for (const content of [[], [text("")], "", undefined])
      expect(mcpToolResultOf(result(content)).content).toEqual([text("")]);
  });
});

describe("cliTakesToolResultWhole", () => {
  it("takes a result up to the size an MCP tool may ask for", () => {
    expect(cliTakesToolResultWhole(result([text("x".repeat(MCP_MAX_RESULT_SIZE_CHARS))]))).toBe(
      true,
    );
  });

  it("refuses a longer result, counting every text block", () => {
    const half = "x".repeat(MCP_MAX_RESULT_SIZE_CHARS / 2);
    expect(cliTakesToolResultWhole(result([text(half), text(`${half}y`)]))).toBe(false);
  });

  it("takes any result with an inline image, which the CLI never writes to a file", () => {
    expect(
      cliTakesToolResultWhole(result([text("x".repeat(MCP_MAX_RESULT_SIZE_CHARS + 1)), image])),
    ).toBe(true);
  });

  it("refuses an image by URL, which an MCP result cannot carry", () => {
    expect(cliTakesToolResultWhole(result([urlImage]))).toBe(false);
  });

  it("refuses an error the CLI would cut in the middle, measured after trimming", () => {
    const longest = "x".repeat(CLI_MAX_TOOL_ERROR_CHARS);
    expect(cliTakesToolResultWhole(error([text(`\n${longest}\n`)]))).toBe(true);
    expect(cliTakesToolResultWhole(error([text(`${longest}x`)]))).toBe(false);
    const half = "x".repeat(CLI_MAX_TOOL_ERROR_CHARS / 2);
    expect(cliTakesToolResultWhole(error([text(half), text(half)]))).toBe(false);
  });
});
