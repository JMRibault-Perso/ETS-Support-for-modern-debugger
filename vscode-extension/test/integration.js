"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vscode = require("vscode");

exports.run = async function () {
    let active;
    let stopResolver;
    let supportsInvalidatedEvent = false;
    let refreshResolver;
    let invalidated = false;
    const tracker = vscode.debug.registerDebugAdapterTrackerFactory("ets", {
        createDebugAdapterTracker() {
            return { onWillReceiveMessage(message) {
                if (message.command === "initialize") {
                    supportsInvalidatedEvent = message.arguments?.supportsInvalidatedEvent === true;
                }
                if (invalidated && message.command === "stackTrace" && refreshResolver) {
                    const resolve = refreshResolver;
                    refreshResolver = undefined;
                    resolve();
                }
            }, onDidSendMessage(message) {
                if (message.type === "event" && message.event === "invalidated") {
                    invalidated = true;
                }
                if (message.type === "event" && message.event === "stopped" && stopResolver) {
                    const resolve = stopResolver;
                    stopResolver = undefined;
                    resolve(message.body);
                }
            } };
        }
    });
    const nextStop = () => new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
            stopResolver = undefined;
            reject(new Error("Timed out waiting for a stopped event"));
        }, 20000);
        stopResolver = event => {
            clearTimeout(timer);
            resolve(event);
        };
    });
    try {
        const initialStop = nextStop();
        const started = await vscode.debug.startDebugging(undefined, {
            type: "ets",
            request: process.env.ETS_TEST_NO_DOWNLOAD_LAUNCH === "YES" ? "launch" : "attach",
            ...(process.env.ETS_TEST_NO_DOWNLOAD_LAUNCH === "YES" ? {
                download: false, image: "C:\\2KLA\\RT\\Rtsys\\rtsys.exe"
            } : {}),
            name: "ETS hardware-free integration test",
            mode: "boundedDebug",
            bridgeDirectory: path.join(__dirname, "fake-bridge"),
            enableMemoryWrites: true,
            memoryWriteRanges: [{ start: "0x480000", end: "0x480004" }]
        });
        assert.equal(started, true, "VS Code did not start the adapter");
        active = vscode.debug.activeDebugSession;
        assert.ok(active, "No active debug session");
        assert.equal((await initialStop).reason, "pause");
        const threads = await active.customRequest("threads");
        assert.equal(threads.threads[0].id, 6);
        const stack = await active.customRequest("stackTrace", { threadId: 6 });
        assert.equal(stack.stackFrames[0].line, 409);
        assert.ok(stack.stackFrames[0].source.path.toLowerCase().endsWith("\\sram.cpp"));
        const source = stack.stackFrames[0].source;
        const breakpoints = await active.customRequest("setBreakpoints", {
            source, breakpoints: [{ line: 409 }, { line: 410 }]
        });
        assert.equal(breakpoints.breakpoints[0].verified, true);
        assert.equal(breakpoints.breakpoints[1].verified, true);
        let stopped = nextStop();
        await active.customRequest("continue", { threadId: 6 });
        assert.equal((await stopped).reason, "breakpoint");
        stopped = nextStop();
        await active.customRequest("stepIn", { threadId: 6, granularity: "line" });
        assert.equal((await stopped).reason, "breakpoint");
        const stepped = await active.customRequest("stackTrace", { threadId: 6 });
        assert.equal(stepped.stackFrames[0].line, 410);
        const updated = await active.customRequest("threads");
        assert.equal(updated.threads[0].id, 6);
        assert.equal(supportsInvalidatedEvent, true, "VS Code did not advertise invalidation support");
        const refreshed = new Promise((resolve, reject) => {
            const timer = setTimeout(() => reject(new Error("VS Code did not refresh the stack after a write")), 20000);
            refreshResolver = () => { clearTimeout(timer); resolve(); };
        });
        await active.customRequest("writeMemory", { memoryReference: "0x480000", data: "AQ==" });
        await refreshed;
        assert.equal(invalidated, true);
        await vscode.debug.stopDebugging(active);
        active = undefined;
        const previousArrayFrame = process.env.ETS_FAKE_ARRAY_FRAME;
        process.env.ETS_FAKE_ARRAY_FRAME = "1";
        try {
            const arrayStop = nextStop();
            assert.equal(await vscode.debug.startDebugging(undefined, {
                type: "ets", request: "attach", name: "ETS aggregate watch test",
                mode: "boundedDebug", bridgeDirectory: path.join(__dirname, "fake-bridge")
            }), true);
            active = vscode.debug.activeDebugSession;
            assert.ok(active);
            await arrayStop;
            const frames = await active.customRequest("stackTrace", { threadId: 6 });
            const watch = await active.customRequest("evaluate", {
                expression: "hHandles", frameId: frames.stackFrames[0].id, context: "watch"
            });
            assert.equal(watch.indexedVariables, 3);
            const elements = await active.customRequest("variables", {
                variablesReference: watch.variablesReference
            });
            assert.equal(elements.variables[1].value, "0x00000200");
        } finally {
            if (previousArrayFrame === undefined) delete process.env.ETS_FAKE_ARRAY_FRAME;
            else process.env.ETS_FAKE_ARRAY_FRAME = previousArrayFrame;
        }
        console.log("PASS: VS Code DAP integration with simulated ETS backend");
        if (process.env.ETS_TEST_SUCCESS_MARKER) {
            fs.writeFileSync(process.env.ETS_TEST_SUCCESS_MARKER, "pass\n");
        }
    } finally {
        if (active) {
            await vscode.debug.stopDebugging(active);
        }
        tracker.dispose();
    }
};
