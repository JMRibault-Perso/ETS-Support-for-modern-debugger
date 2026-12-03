"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const Module = require("node:module");
const path = require("node:path");
const test = require("node:test");

function activateExtension() {
    let provider;
    let factory;
    const errors = [];
    const information = [];
    class Executable {
        constructor(command, args, options) {
            Object.assign(this, { command, args, options });
        }
    }
    const vscode = {
        DebugAdapterExecutable: Executable,
        window: {
            showErrorMessage: message => errors.push(message),
            showInformationMessage: message => information.push(message)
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
        }
    };
    const original = Module._load;
    try {
        Module._load = function (name, ...args) {
            return name === "vscode" ? vscode : original.call(this, name, ...args);
        };
        delete require.cache[require.resolve("./extension")];
        const context = { subscriptions: [] };
        require("./extension").activate(context);
        assert.equal(context.subscriptions.length, 2);
    } finally {
        Module._load = original;
    }
    return { provider, factory, errors, information };
}

function validConfig() {
    return {
        type: "ets", request: "attach", name: "test", mode: "inspectStopped",
        bridgeDirectory: path.join(__dirname, "test", "fake-bridge"),
        image: __filename, port: "COM4"
    };
}

test("manifest activates for debugging and offers explicit editable attach snippets", () => {
    const manifest = require("./package.json");
    assert.ok(manifest.activationEvents.includes("onDebug"));
    const debuggerContribution = manifest.contributes.debuggers.find(item => item.type === "ets");
    assert.deepEqual(debuggerContribution.configurationAttributes.attach.required,
        ["mode", "bridgeDirectory"]);
    const properties = debuggerContribution.configurationAttributes.attach.properties;
    assert.equal(properties.enableMemoryWrites.default, false);
    assert.deepEqual(properties.memoryWriteRanges.default, []);
    assert.deepEqual(properties.port.enum,
        ["COM1", "COM2", "COM3", "COM4", "LPT1", "LPT2", "LPT3"]);
    assert.match(properties.port.description, /compatible vendor I\/O driver.*offline-probed.*unverified/);
    assert.deepEqual(debuggerContribution.configurationSnippets.map(item => item.body.mode),
        ["inspectStopped", "boundedDebug"]);
    for (const { body } of debuggerContribution.configurationSnippets) {
        assert.equal(body.request, "attach");
        assert.match(body.bridgeDirectory, /EDIT_ME/);
        assert.match(body.image, /EDIT_ME/);
        assert.equal(body.sourceFileMap["C:\\EDIT_ME\\symbol-source"], "^\"\\${workspaceFolder}\"");
    }
});

test("offers both configurations without starting a session or writing a workspace", () => {
    const { provider, information } = activateExtension();
    const configs = provider.provideDebugConfigurations({ name: "source" });
    assert.deepEqual(configs.map(config => config.mode), ["inspectStopped", "boundedDebug"]);
    assert.ok(configs.every(config => config.type === "ets" && config.request === "attach"));
    assert.equal(configs[0].sourceFileMap["C:\\EDIT_ME\\symbol-source"], "${workspaceFolder}");
    assert.match(provider.provideDebugConfigurations(undefined)[0]
        .sourceFileMap["C:\\EDIT_ME\\symbol-source"], /EDIT_ME/);
    assert.equal(provider.resolveDebugConfiguration(undefined, {}), undefined);
    assert.match(information[0], /Create an ETS launch configuration/);
    assert.equal(provider.resolveDebugConfigurationWithSubstitutedVariables(undefined, configs[0]), undefined);
});

test("validates attach inputs before creating an adapter", () => {
    const { provider, factory, errors } = activateExtension();
    const config = validConfig();
    assert.equal(provider.resolveDebugConfiguration(undefined, config), config);
    assert.equal(provider.resolveDebugConfigurationWithSubstitutedVariables(undefined, config), config);
    const descriptor = factory.createDebugAdapterDescriptor({ configuration: { ...config, python: "py" } });
    assert.equal(descriptor.command, "py");
    assert.deepEqual(descriptor.args, [path.join(config.bridgeDirectory, "ets_dap.py")]);
    assert.equal(descriptor.options.cwd, config.bridgeDirectory);
    assert.equal(factory.createDebugAdapterDescriptor({ configuration: {
        ...config, mode: "boundedDebug"
    } }).command, "python");
    const lptConfig = { ...config, port: "LPT2" };
    assert.equal(provider.resolveDebugConfigurationWithSubstitutedVariables(undefined, lptConfig), lptConfig);
    assert.equal(factory.createDebugAdapterDescriptor({ configuration: lptConfig }).command, "python");
    const { image, port, ...legacyConfig } = config;
    assert.equal(provider.resolveDebugConfigurationWithSubstitutedVariables(undefined, legacyConfig), legacyConfig);
    assert.equal(factory.createDebugAdapterDescriptor({ configuration: legacyConfig }).command, "python");

    for (const [changes, expected] of [
        [{ request: "launch" }, /explicit.*attach mode/],
        [{ mode: undefined }, /explicit.*attach mode/],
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

test("reports expected filesystem errors and propagates unexpected failures", () => {
    const { provider, errors } = activateExtension();
    const original = fs.statSync;
    try {
        fs.statSync = () => { throw Object.assign(new Error("denied"), { code: "EACCES", path: "bridge" }); };
        assert.equal(provider.resolveDebugConfigurationWithSubstitutedVariables(undefined, validConfig()), undefined);
        assert.match(errors.at(-1), /bridge.*EACCES/);
        const unexpected = new Error("unexpected");
        fs.statSync = () => { throw unexpected; };
        assert.throws(() => provider.resolveDebugConfigurationWithSubstitutedVariables(undefined, validConfig()),
            error => error === unexpected);
    } finally {
        fs.statSync = original;
    }
});
