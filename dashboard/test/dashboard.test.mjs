import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

test("production dashboard bundle includes all core SOC screens and controls", async () => {
  const directory = new URL("../dist/", import.meta.url);
  const html = await readFile(new URL("index.html", directory), "utf8");
  assert.match(html, /Glyph/);
  const scriptPath = html.match(/src="([^"]+\.js)"/)?.[1];
  const stylesheetPath = html.match(/href="([^"]+\.css)"/)?.[1];
  assert.ok(scriptPath);
  assert.ok(stylesheetPath);
  const output = fileURLToPath(directory);
  const script = await readFile(join(output, scriptPath.slice(1)), "utf8");
  const stylesheet = await readFile(
    join(output, stylesheetPath.slice(1)),
    "utf8",
  );
  for (const label of [
    "Live traffic",
    "Recent incidents",
    "Destination policy",
    "Users & devices",
    "Inspect content",
    "Phishing URL analysis",
    "Behavior anomalies",
    "Require compliant device posture",
  ]) {
    assert.ok(script.includes(label), `missing SOC section ${label}`);
  }
  assert.ok(script.includes("/api/anomalies"), "missing anomalies API wiring");
  assert.ok(stylesheet.includes("var(--accent)"));
});
