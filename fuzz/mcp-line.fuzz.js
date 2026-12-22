// SPDX-License-Identifier: Apache-2.0
// Copyright (c) blamejs contributors
"use strict";
/**
 * Fuzz target: pki.mcp.serve, the Model Context Protocol server, fed hostile stdin.
 *
 * libFuzzer / jazzer.js harness. The fuzz bytes are written to an in-process server's input
 * stream followed by a newline, so they arrive as one or more message lines; every line is
 * attacker-controlled JSON-RPC that reaches the framing, the strict JSON reader, the envelope
 * and era checks, the dispatcher, and every built-in tool with its material decoder and
 * private-key refusal.
 *
 * Contract: the session settles, and every line the server writes is one JSON-RPC 2.0 message
 * (a response with `result` or `error`, or a notification with `method`) with no raw CR. A tool
 * may only succeed or fail with a `PkiError`: the server turns any other throw into an
 * `mcp/internal-error` result and one log line, and that log line is a finding. Any throw, a line
 * that is not JSON, an internal error, or a session that does not settle is a finding: rethrow so
 * jazzer records the reproducer.
 */

var stream = require("stream");
var pki = require("..");

module.exports.fuzz = async function (data) {
  var input = new stream.PassThrough();
  var output = new stream.PassThrough();
  var text = "";
  var internal = null;
  output.on("data", function (c) { text += c.toString("utf8"); });
  // The two log lines the server writes for a throw that is not a PkiError. Other log lines can
  // quote input, so only these prefixes count.
  var session = pki.mcp.serve({ input: input, output: output, log: function (line) {
    var toolFailed = line.indexOf("tool ") === 0 && line.indexOf(" failed with an internal error: ") !== -1;
    if (internal === null && (toolFailed || line.indexOf("the JSON reader failed: ") === 0)) internal = line;
  } });
  input.end(Buffer.concat([Buffer.from(data), Buffer.from("\n")]));
  await session.closed;
  if (internal !== null) throw new Error("mcp-line: a throw that is not a PkiError: " + internal);
  if (text.length === 0) return;
  if (text.charAt(text.length - 1) !== "\n") throw new Error("mcp-line: output does not end at a line boundary");
  var lines = text.slice(0, -1).split("\n");
  for (var i = 0; i < lines.length; i++) {
    if (lines[i].indexOf("\r") !== -1) throw new Error("mcp-line: an output line carries a raw CR");
    var m = JSON.parse(lines[i]);
    if (m === null || typeof m !== "object" || m.jsonrpc !== "2.0") throw new Error("mcp-line: an output line is not JSON-RPC 2.0");
    var isResponse = Object.prototype.hasOwnProperty.call(m, "result") || Object.prototype.hasOwnProperty.call(m, "error");
    if (!isResponse && typeof m.method !== "string") throw new Error("mcp-line: an output line is neither a response nor a notification");
  }
};
