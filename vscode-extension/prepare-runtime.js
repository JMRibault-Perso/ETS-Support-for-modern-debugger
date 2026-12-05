"use strict";

const fs = require("node:fs");
const path = require("node:path");

const extension = __dirname;
const bridge = path.dirname(extension);
const runtime = path.join(extension, "runtime");
const files = [
    "EtsConfigHost.exe",
    "ets_dap.py",
    "ets_debug.py"
];

fs.rmSync(runtime, { recursive: true, force: true });
fs.mkdirSync(runtime, { recursive: true });
for (const name of files) {
    const source = path.join(bridge, name);
    if (!fs.statSync(source).isFile()) {
        throw new Error(`Build the ETS bridge before packaging; missing ${source}`);
    }
    fs.copyFileSync(source, path.join(runtime, name));
}
