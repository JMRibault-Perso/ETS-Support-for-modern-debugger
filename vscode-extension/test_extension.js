"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const Module = require("node:module");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

function activateExtension(confirmation) {
    let provider;
    let factory;
    const errors = [];
    const information = [];
    const warnings = [];
    const commands = {};
    let extension;
    class Executable {
        constructor(command, args, options) {
            Object.assign(this, { command, args, options });
        }
    }
    const vscode = {
        DebugAdapterExecutable: Executable,
    Uri: {
        file: value => ({ fsPath: value }),
        joinPath: (base, name) => ({ fsPath: path.join(base.fsPath, name) })
    },
    RelativePattern: class RelativePattern {
        constructor(base, pattern) { Object.assign(this, { base, pattern }); }
    },
    ConfigurationTarget: { Global: 1 },
    workspace: {
        getConfiguration() {
            return {
                get(name, fallback) {
                    if (name === "vendorDirectory") return "C:\\Tools\\ETS\\bin";
                    if (name === "pythonPath") return "python";
                    return fallback;
                },
                async update() {}
            };
        }
    },
    env: { async openExternal() {} },
        window: {
        showOpenDialog: async () => undefined,
        showQuickPick: async () => undefined,
            showErrorMessage: message => errors.push(message),
            showInformationMessage: message => information.push(message),
            showWarningMessage: (...arguments_) => {
                warnings.push(arguments_);
                return Promise.resolve(confirmation);
            }
        },
        debug: {
            registerDebugConfigurationProvider(type, registered) {
                assert.equal(type, "ets");
                provider = registered;
                return { dispose() {} };
            },
            registerDebugAdapterDescriptorFactory(type, registered) {
                assert.equal(type, "ets");
                factory = registered;
                return { dispose() {} };
            }
        },
        commands: {
            registerCommand(name, handler) {
                commands[name] = handler;
                return { dispose() {} };
            }
        }
    };
    const original = Module._load;
    try {
        Module._load = function (name, ...args) {
            return name === "vscode" ? vscode : original.call(this, name, ...args);
        };
        delete require.cache[require.resolve("./extension")];
        const context = {
            subscriptions: [], extensionPath: __dirname,
            extensionUri: { fsPath: __dirname }
        };
        extension = require("./extension");
        extension.activate(context);
        assert.equal(context.subscriptions.length, 6);
    } finally {
        Module._load = original;
    }
    return { provider, factory, errors, information, warnings, commands, vscode, extension };
}

function validConfig() {
    return {
        type: "ets", request: "attach", name: "test", mode: "inspectStopped",
        bridgeDirectory: path.join(__dirname, "test", "fake-bridge"),
        image: __filename, port: "COM4"
    };
}

function configured(config) {
    return {
        ...config,
        vendorDirectory: "C:\\Tools\\ETS\\bin",
        python: "python",
        stateDirectory: path.join(__dirname, ".state")
    };
}

test("manifest activates for debugging and offers explicit editable attach snippets", () => {
    const manifest = require("./package.json");
    assert.ok(manifest.activationEvents.includes("onDebug"));
    const debuggerContribution = manifest.contributes.debuggers.find(item => item.type === "ets");
    assert.deepEqual(debuggerContribution.configurationAttributes.attach.required,
        ["mode", "image"]);
    const properties = debuggerContribution.configurationAttributes.attach.properties;
    assert.equal(properties.enableMemoryWrites.default, false);
    assert.deepEqual(properties.memoryWriteRanges.default, []);
    assert.deepEqual(properties.port.enum,
        ["COM1", "COM2", "COM3", "COM4", "LPT1", "LPT2", "LPT3"]);
    assert.match(properties.port.description, /compatible vendor I\/O driver.*offline-probed.*unverified/);
    assert.deepEqual(debuggerContribution.configurationSnippets.filter(item => item.body.request === "attach")
        .map(item => item.body.mode),
        ["inspectStopped", "boundedDebug"]);
    for (const { body } of debuggerContribution.configurationSnippets) {
        assert.ok(["attach", "launch"].includes(body.request));
        assert.match(body.image, /EDIT_ME/);
        assert.equal(body.sourceFileMap["C:\\EDIT_ME\\symbol-source"], "^\"\\${workspaceFolder}\"");
    }
});

test("recognizes ETS makefiles without relying on an application name", () => {
    const { extension: { isEtsMakefileText } } = activateExtension();
    assert.equal(isEtsMakefileText(
        "LINK = $(RT_ROOT_DIR)\\tnt\\bin\\386link\n" +
        "INCLUDE=$(RT_ROOT_DIR)\\ets\\include\n" +
        "DEBUG=/D_DOS"), true);
    assert.equal(isEtsMakefileText("all: application.exe\n\tcopy application.exe output"), false);
});

test("offers configurations without starting a session or writing a workspace", async () => {
    const { provider, information } = activateExtension();
    const configs = await provider.provideDebugConfigurations({ name: "source" });
    assert.deepEqual(configs.map(config => config.mode), ["inspectStopped", "boundedDebug", "boundedDebug"]);
    assert.ok(configs.every(config => config.type === "ets"));
    assert.equal(configs[2].request, "launch");
    assert.equal(configs[2].download, false);
    assert.equal(configs[2].vendorBackend, true);
    assert.equal(configs[0].sourceFileMap["C:\\EDIT_ME\\symbol-source"], "${workspaceFolder}");
    assert.match((await provider.provideDebugConfigurations(undefined))[0]
        .sourceFileMap["C:\\EDIT_ME\\symbol-source"], /EDIT_ME/);
    assert.equal(provider.resolveDebugConfiguration(undefined, {}), undefined);
    assert.match(information[0], /Create an ETS launch configuration/);
    assert.equal(provider.resolveDebugConfigurationWithSubstitutedVariables(undefined, configs[0]), undefined);
});

test("validates attach inputs before creating an adapter", () => {
    const { provider, factory, errors } = activateExtension();
    const config = validConfig();
    assert.deepEqual(provider.resolveDebugConfiguration(undefined, config), configured(config));
    assert.deepEqual(provider.resolveDebugConfigurationWithSubstitutedVariables(undefined, config),
        configured(config));
    const descriptor = factory.createDebugAdapterDescriptor({ configuration: { ...config, python: "py" } });
    assert.equal(descriptor.command, "py");
    assert.deepEqual(descriptor.args, [path.join(config.bridgeDirectory, "ets_dap.py")]);
    assert.equal(descriptor.options.cwd, path.join(__dirname, ".state"));
    assert.deepEqual(descriptor.options.env, {
        ETS_STATE_DIRECTORY: path.join(__dirname, ".state")
    });
    assert.equal(factory.createDebugAdapterDescriptor({ configuration: {
        ...config, mode: "boundedDebug", continueUntilPause: true
    } }).command, "python");
    const lptConfig = { ...config, port: "LPT2" };
    assert.deepEqual(provider.resolveDebugConfigurationWithSubstitutedVariables(undefined, lptConfig),
        configured(lptConfig));
    assert.equal(factory.createDebugAdapterDescriptor({ configuration: lptConfig }).command, "python");
    const { image, port, ...legacyConfig } = config;
    assert.equal(provider.resolveDebugConfigurationWithSubstitutedVariables(undefined, legacyConfig), undefined);
    assert.match(errors.at(-1), /image/);
    assert.throws(() => factory.createDebugAdapterDescriptor({ configuration: legacyConfig }), /image/);

    for (const [changes, expected] of [
        [{ request: "launch" }, /explicit download/],
        [{ downloadVerification: "transport" }, /downloadVerification/],
        [{ stopOnEntry: true }, /stopOnEntry/],
        [{ enableSetNextStatement: true }, /enableSetNextStatement/],
        [{ mode: undefined }, /explicit.*attach mode/],
        [{ continueUntilPause: true }, /continueUntilPause/],
        [{ mode: "boundedDebug", continueUntilPause: "yes" }, /continueUntilPause/],
        [{ bridgeDirectory: "relative" }, /bridgeDirectory.*absolute/],
        [{ image: "" }, /image.*absolute/],
        [{ image: "relative.exe" }, /image.*absolute/],
        [{ port: "COM9" }, /port must/],
        [{ port: "LPT4" }, /port must/],
        [{ sourceFileMap: { "C:\\EDIT_ME\\symbol-source": "somewhere" } }, /sourceFileMap/],
        [{ image: path.join(__dirname, "missing-image.exe") }, /ENOENT/],
        [{ bridgeDirectory: __dirname }, /ENOENT/]
    ]) {
        const invalid = { ...config, ...changes };
        assert.equal(provider.resolveDebugConfigurationWithSubstitutedVariables(undefined, invalid), undefined);
        assert.match(errors.at(-1), expected);
        assert.throws(() => factory.createDebugAdapterDescriptor({ configuration: invalid }), expected);
    }
});

test("reports recovery records before starting attach or prompting for download", () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "ets-launch-test-"));
    const adapter = path.join(directory, "ets_dap.py");
    fs.writeFileSync(adapter, "");
    try {
        for (const name of ["EtsPendingDownload.bin", "EtsPendingDownloadProbe.bin", "EtsPendingBreakpoint.bin"]) {
            const record = path.join(directory, name);
            fs.writeFileSync(record, "retain");
            try {
                for (const changes of [{}, { request: "launch", mode: "boundedDebug", download: true }]) {
                    const config = { ...validConfig(), bridgeDirectory: directory, ...changes };
                    const { provider, factory, errors, warnings } = activateExtension();
                    assert.equal(provider.resolveDebugConfigurationWithSubstitutedVariables(undefined, config), undefined);
                    assert.match(errors[0], /recovery record.*Preserve/);
                    assert.ok(errors[0].includes(name));
                    assert.equal(warnings.length, 0);
                    assert.throws(() => factory.createDebugAdapterDescriptor({ configuration: config }), /recovery record/);
                    assert.equal(fs.readFileSync(record, "utf8"), "retain");
                }
            } finally {
                fs.unlinkSync(record);
            }
        }
    } finally {
        fs.unlinkSync(adapter);
        fs.rmdirSync(directory);
    }
});

test("cursor commands use the selected source line and only jump after confirmation", async () => {
    const { commands, vscode, warnings } = activateExtension("Set next statement");
    const calls = [];
    vscode.window.activeTextEditor = {
        document: { uri: { scheme: "file", fsPath: "C:\\src\\test.cpp" } },
        selection: { active: { line: 10 } }
    };
    vscode.debug.activeDebugSession = {
        type: "ets",
        async customRequest(command, args) {
            calls.push([command, args]);
            if (command === "gotoTargets") return { targets: [{ id: 12 }] };
            if (command === "threads") return { threads: [{ id: 7 }] };
            return {};
        }
    };
    await commands["ets.runToCursor"]();
    assert.deepEqual(calls[0], ["ets/runToCursor", { source: { path: "C:\\src\\test.cpp" }, line: 11 }]);
    await commands["ets.setNextStatement"]();
    assert.deepEqual(calls.map(call => call[0]), ["ets/runToCursor", "gotoTargets", "threads", "goto"]);
    assert.deepEqual(calls[3][1], { threadId: 7, targetId: 12 });
    assert.match(warnings[0][1].detail, /skipped, not executed/);
});

test("cursor command errors are surfaced and cancellation never changes EIP", async () => {
    const { commands, vscode, errors } = activateExtension(undefined);
    vscode.window.activeTextEditor = {
        document: { uri: { scheme: "file", fsPath: "C:\\src\\test.cpp" } },
        selection: { active: { line: 10 } }
    };
    const calls = [];
    vscode.debug.activeDebugSession = {
        type: "ets",
        async customRequest(command) {
            calls.push(command);
            if (command === "gotoTargets") return { targets: [{ id: 12 }] };
            throw new Error("Target is running; pause first");
        }
    };
    await commands["ets.setNextStatement"]();
    assert.deepEqual(calls, ["gotoTargets"]);
    await assert.rejects(commands["ets.runToCursor"](), /pause first/);
    assert.match(errors[0], /pause first/);
});

test("download launch is explicitly confirmed and no-download launch never prompts", async () => {
    const config = { ...validConfig(), request: "launch", mode: "boundedDebug", download: true };
    for (const choice of [undefined, "Reset and download"]) {
        const { provider, factory, warnings } = activateExtension(choice);
        assert.throws(() => factory.createDebugAdapterDescriptor({ configuration: config }), /confirmation/);
        const resolved = await provider.resolveDebugConfigurationWithSubstitutedVariables(undefined, config);
        assert.equal(warnings.length, 1);
        assert.equal(warnings[0][1].modal, true);
        if (choice) {
            assert.equal(resolved.confirmDownload, true);
            assert.equal(factory.createDebugAdapterDescriptor({ configuration: resolved }).command, "python");
        } else {
            assert.equal(resolved, undefined);
        }
    }
    const { provider, warnings, errors } = activateExtension();
    const noDownload = { ...config, download: false };
    assert.deepEqual(provider.resolveDebugConfigurationWithSubstitutedVariables(undefined, noDownload),
        configured(noDownload));
    assert.equal(warnings.length, 0);
    const fast = { ...config, downloadVerification: "transport" };
    const confirmed = activateExtension("Reset and download");
    await confirmed.provider.resolveDebugConfigurationWithSubstitutedVariables(undefined, fast);
    assert.match(confirmed.warnings[0][1].detail, /cannot detect silent corruption/);
    for (const changes of [{ port: "LPT1" }, { mode: "inspectStopped" }, { image: undefined }]) {
        assert.equal(provider.resolveDebugConfigurationWithSubstitutedVariables(undefined,
            { ...config, ...changes }), undefined);
    }
    assert.match(errors.at(-1), /image/);
});

test("vendor backend launch is accepted and retains the vendor recovery record", () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "ets-vendor-"));
    try {
        fs.writeFileSync(path.join(directory, "ets_dap.py"), "");
        fs.writeFileSync(path.join(directory, "EtsPendingDownload.bin"), "retain");
        const { provider, errors } = activateExtension();
        const config = { ...validConfig(), bridgeDirectory: directory, request: "launch",
            mode: "boundedDebug", download: false, vendorBackend: true };
        assert.deepEqual(provider.resolveDebugConfigurationWithSubstitutedVariables(undefined, config),
            configured(config));
        assert.equal(fs.readFileSync(path.join(directory, "EtsPendingDownload.bin"), "utf8"), "retain");
        assert.equal(provider.resolveDebugConfigurationWithSubstitutedVariables(undefined,
            { ...config, port: "LPT1" }), undefined);
        assert.match(errors.at(-1), /vendorBackend/);
    } finally {
        fs.rmSync(directory, { recursive: true });
    }
});

test("reports expected filesystem errors and propagates unexpected failures", () => {
    const { provider, errors } = activateExtension();
    const original = fs.statSync;
    const originalLstat = fs.lstatSync;
    try {
        fs.statSync = () => { throw Object.assign(new Error("denied"), { code: "EACCES", path: "bridge" }); };
        assert.equal(provider.resolveDebugConfigurationWithSubstitutedVariables(undefined, validConfig()), undefined);
        assert.match(errors.at(-1), /bridge.*EACCES/);
        const unexpected = new Error("unexpected");
        fs.statSync = () => { throw unexpected; };
        assert.throws(() => provider.resolveDebugConfigurationWithSubstitutedVariables(undefined, validConfig()),
            error => error === unexpected);
        fs.statSync = original;
        fs.lstatSync = () => { throw Object.assign(new Error("denied"), { code: "EACCES" }); };
        assert.equal(provider.resolveDebugConfigurationWithSubstitutedVariables(undefined, validConfig()), undefined);
        assert.match(errors.at(-1), /Cannot check recovery record.*EACCES/);
    } finally {
        fs.statSync = original;
        fs.lstatSync = originalLstat;
    }
});
