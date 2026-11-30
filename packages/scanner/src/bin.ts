#!/usr/bin/env node
// Installed entry point (I12): runs unconditionally — no argv[1] guard, so the
// npm `.bin/mcp-audit` symlink, npx, and global installs all execute. Sets
// process.exitCode (never process.exit) so piped stdout flushes completely,
// with the shared stdout guard mapping EPIPE to the computed code (I2).
import { installStdoutGuard, run } from "./cli.js";

installStdoutGuard();
process.exitCode = run(process.argv.slice(2));
