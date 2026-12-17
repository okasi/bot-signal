import { VERSION } from "./browser.js";
import { $ } from "./ui.js";
import { runInstant } from "./instant.js";
import { runIdentify } from "./device.js";
import "./behavioral.js";
import "./server.js";
import "./protect.js";

$("footer-ua").textContent = "bot-signal " + VERSION + " · " + navigator.userAgent;

// small delay so the radar sweep reads as a scan
setTimeout(() => {
  runInstant("", true);
  runIdentify("load");
}, 650);
