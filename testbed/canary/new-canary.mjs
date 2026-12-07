#!/usr/bin/env node
// Prints a fresh random canary: EQ-CANARY-<32 hex>. Hex survives JSON and URL encoding as is.
import { randomBytes } from "node:crypto";

console.log(`EQ-CANARY-${randomBytes(16).toString("hex")}`);
