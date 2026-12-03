"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vscode = require("vscode");

exports.run = async function () {
    if (process.env.ETS_RTSYS_BUILD_TEST !== "YES") {
        throw new Error("RTSYS build test requires ETS_RTSYS_BUILD_TEST=YES; it may change local build outputs");
    }
    const bridge = path.resolve(__dirname, "..", "..");
    assert.equal(vscode.workspace.workspaceFile?.fsPath.toLowerCase(),
        path.join(bridge, "RTSYS.code-workspace").toLowerCase(), "Open the RTSYS workspace for this test");
    const tasks = await vscode.tasks.fetchTasks();
    const task = tasks.find(item => item.name === "RTSYS: Build debug image (no deploy)");
    assert.ok(task, "RTSYS build task not found");
    let subscription;
    let timer;
    try {
        const finished = new Promise((resolve, reject) => {
            timer = setTimeout(() => reject(new Error("Timed out waiting for the RTSYS build task")), 120000);
            subscription = vscode.tasks.onDidEndTaskProcess(event => {
                if (event.execution.task.name === task.name) {
                    resolve(event.exitCode);
                }
            });
        });
        await vscode.tasks.executeTask(task);
        assert.equal(await finished, 0, "RTSYS build task failed");
        if (process.env.ETS_TEST_SUCCESS_MARKER) {
            fs.writeFileSync(process.env.ETS_TEST_SUCCESS_MARKER, "pass\n");
        }
    } finally {
        clearTimeout(timer);
        subscription?.dispose();
    }
};
