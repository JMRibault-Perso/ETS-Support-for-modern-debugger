"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vscode = require("vscode");

exports.run = async function () {
    if (process.env.ETS_LIVE_DEBUG_TEST !== "YES") {
        throw new Error("Live ETS test requires ETS_LIVE_DEBUG_TEST=YES and an authorized stopped COM4 target");
    }
    const bridge = path.resolve(__dirname, "..", "..");
    const journal = path.join(bridge, "EtsPendingBreakpoint.bin");
    assert.equal(vscode.workspace.workspaceFile?.fsPath.toLowerCase(),
        path.join(bridge, "RTSYS.code-workspace").toLowerCase(), "Open the RTSYS workspace for this test");
    const workspace = JSON.parse(fs.readFileSync(vscode.workspace.workspaceFile.fsPath, "utf8"));
    const configuration = workspace.launch.configurations.find(
        item => item.name === "ETS: Bounded debug RTSYS (COM4)");
    assert.ok(configuration, "The bounded RTSYS workspace configuration is missing");
    if (process.env.ETS_LIVE_VARIABLE_TEST === "YES") {
        assert.equal(process.env.ETS_LIVE_SOURCE_TEST, "YES",
            "The live variable test requires the live source test");
        configuration.enableMemoryWrites = true;
    }
    assert.equal(fs.existsSync(journal), false, "Pending breakpoint recovery blocks the live test");
    let active;
    let stopResolver;
    let localModified = false;
    const tracker = vscode.debug.registerDebugAdapterTrackerFactory("ets", {
        createDebugAdapterTracker() {
            return { onDidSendMessage(message) {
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
            reject(new Error("Timed out waiting for an ETS stop; target state is unconfirmed"));
        }, 30000);
        stopResolver = event => {
            clearTimeout(timer);
            resolve(event);
        };
    });
    try {
        const initialStop = nextStop();
        const started = await vscode.debug.startDebugging(undefined, configuration);
        assert.equal(started, true, "VS Code did not start the adapter");
        active = vscode.debug.activeDebugSession;
        assert.ok(active, "No active debug session");
        const initial = await initialStop;
        const sites = ["0x00362295", "0x002C1DD6"];
        const read = async address => (await active.customRequest("readMemory", {
            memoryReference: address, count: 64
        })).data;
        const original = await Promise.all(sites.map(read));
        const configured = await active.customRequest("setInstructionBreakpoints", {
            breakpoints: sites.map(instructionReference => ({ instructionReference }))
        });
        assert.ok(configured.breakpoints.every(bp => bp.verified), "A test site was rejected");
        const stop = nextStop();
        await active.customRequest("continue", { threadId: initial.threadId });
        const hit = await stop;
        assert.equal(hit.reason, "breakpoint");
        assert.match(hit.description, /0x00362295/i);
        assert.deepEqual(await Promise.all(sites.map(read)), original, "Breakpoint sites were not restored");
        assert.equal(fs.existsSync(journal), false, "Breakpoint journal remains after stop");
        await active.customRequest("setInstructionBreakpoints", { breakpoints: [] });
        const stepStop = nextStop();
        await active.customRequest("next", { threadId: hit.threadId, granularity: "instruction" });
        const step = await stepStop;
        assert.equal(step.reason, "step");
        const stack = await active.customRequest("stackTrace", { threadId: step.threadId });
        assert.equal(stack.stackFrames[0].instructionPointerReference, "0x00362296");
        const scopes = await active.customRequest("scopes", { frameId: stack.stackFrames[0].id });
        const registers = scopes.scopes.find(scope => scope.name === "Registers");
        const variables = await active.customRequest("variables", {
            variablesReference: registers.variablesReference
        });
        const flags = variables.variables.find(variable => variable.name === "EFLAGS");
        assert.equal(parseInt(flags.value, 16) & 0x100, 0, "Trap flag remains set");
        assert.equal(fs.existsSync(journal), false, "Breakpoint journal remains after step");
        if (process.env.ETS_LIVE_SOURCE_TEST === "YES") {
            const source = { path: "C:\\2KLA\\GUI\\Guisys\\Sram.cpp" };
            const sourceSite = "0x002C1DD6";
            const sourceBytes = await read(sourceSite);
            const result = await active.customRequest("setBreakpoints", {
                source, breakpoints: [{ line: 153 }]
            });
            assert.equal(result.breakpoints[0].verified, true);
            let sourceStop = step;
            for (let attempt = 0; attempt < 6; attempt++) {
                const pending = nextStop();
                await active.customRequest("continue", { threadId: sourceStop.threadId });
                sourceStop = await pending;
                if (sourceStop.reason === "breakpoint") break;
                assert.equal(sourceStop.reason, "pause", "Unexpected stop while waiting for source breakpoint");
                assert.match(sourceStop.description, /watchdog/i);
            }
            assert.equal(sourceStop.reason, "breakpoint", "Source breakpoint was not hit in the bounded test");
            assert.match(sourceStop.description, /0x002C1DD6/i);
            assert.equal(await read(sourceSite), sourceBytes, "Source breakpoint site was not restored");
            assert.equal(fs.existsSync(journal), false, "Source breakpoint journal remains");
            const before = await active.customRequest("stackTrace", { threadId: sourceStop.threadId });
            assert.equal(before.stackFrames[0].line, 153);
            const pending = nextStop();
            await active.customRequest("stepIn", { threadId: sourceStop.threadId, granularity: "line" });
            const stepped = await pending;
            assert.equal(stepped.reason, "step");
            const after = await active.customRequest("stackTrace", { threadId: stepped.threadId });
            assert.equal(after.stackFrames[0].line, 156);
            const local = await active.customRequest("evaluate", {
                frameId: after.stackFrames[0].id, expression: "&hHandles[1]"
            });
            assert.match(local.result, /^0x[0-9A-F]{8}$/);
            const afterScopes = await active.customRequest("scopes", { frameId: after.stackFrames[0].id });
            const afterRegisters = afterScopes.scopes.find(scope => scope.name === "Registers");
            const afterVariables = await active.customRequest("variables", {
                variablesReference: afterRegisters.variablesReference
            });
            const afterFlags = afterVariables.variables.find(variable => variable.name === "EFLAGS");
            assert.equal(parseInt(afterFlags.value, 16) & 0x100, 0, "Trap flag remains set after source step");
            assert.equal(fs.existsSync(journal), false, "Journal remains after source step");
            console.log("PASS: VS Code live ETS source breakpoint, source step and local address");
            if (process.env.ETS_LIVE_VARIABLE_TEST === "YES") {
                const frameLocals = async () => {
                    const trace = await active.customRequest("stackTrace", { threadId: stepped.threadId });
                    assert.equal(trace.stackFrames[0].line, 156);
                    const frameScopes = await active.customRequest("scopes", { frameId: trace.stackFrames[0].id });
                    const scope = frameScopes.scopes.find(item => item.name.startsWith("Locals"));
                    const locals = await active.customRequest("variables", { variablesReference: scope.variablesReference });
                    const index = locals.variables.find(item => item.name === "i");
                    assert.ok(index, "Expected local i is unavailable");
                    return { reference: scope.variablesReference, value: index.value };
                };
                let locals = await frameLocals();
                assert.equal(locals.value, "2", "Unexpected i value; refusing write");
                localModified = true;
                await active.customRequest("setVariable", {
                    variablesReference: locals.reference, name: "i", value: "1"
                });
                locals = await frameLocals();
                assert.equal(locals.value, "1", "Changed i was not observed; do not resume");
                await active.customRequest("setVariable", {
                    variablesReference: locals.reference, name: "i", value: "2"
                });
                locals = await frameLocals();
                assert.equal(locals.value, "2", "Original i was not observed; do not resume");
                localModified = false;
                console.log("PASS: VS Code live ETS scalar local changed and restored without execution");
            }
        }
        console.log("PASS: VS Code live ETS two-breakpoint and instruction step-over integration");
        if (process.env.ETS_TEST_SUCCESS_MARKER) {
            fs.writeFileSync(process.env.ETS_TEST_SUCCESS_MARKER, "pass\n");
        }
    } finally {
        if (localModified) {
            console.error("WARNING: local i may remain modified; inspect the stopped target before resuming.");
        }
        if (active) {
            await vscode.debug.stopDebugging(active);
        }
        tracker.dispose();
    }
};
