import assert from "node:assert/strict";
import { launch } from "cloakbrowser";
import { startTestServer } from "../test/helpers/test-server.js";
import type { InstantClientAsyncResult } from "../src/types.js";

// Keep the detector in the page's ordinary script context.
const html = `<!doctype html><script src="/dist/browser.global.js"></script>
<script>
BotSignal.detectInstantClientAsync(window).then(result => {
  document.documentElement.dataset.result = JSON.stringify(result);
});
</script>`;

const server = await startTestServer();
try {
  for (const headless of [true, false]) {
    const browser = await launch({ headless });
    try {
      const page = await browser.newPage();
      await page.route("**/cloak-test", (route) => route.fulfill({ contentType: "text/html", body: html }));
      for (const host of ["127.0.0.1", "localhost"]) {
        await page.goto(server.baseUrl.replace("127.0.0.1", host) + "/cloak-test");
        const raw = await page.locator("html[data-result]").getAttribute("data-result");
        const result: InstantClientAsyncResult = JSON.parse(raw!);
        console.log({ chromium: browser.version(), headless, host, score: result.suspicionScore, automation: result.automation });
        assert.equal(result.isLegitClient, false);
        assert.equal(result.automation.isAutomated, true);
      }
    } finally {
      await browser.close();
    }
  }
} finally {
  await server.close();
}
