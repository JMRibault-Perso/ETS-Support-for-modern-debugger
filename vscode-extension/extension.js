"use strict";

const path = require("path");
const fs = require("fs");
const vscode = require("vscode");

function initialConfigurations(folder) {
    const localSource = folder ? "${workspaceFolder}" : "C:\\EDIT_ME\\local-source";
    const configurations = [
        ["ETS: Inspect stopped target", "inspectStopped"],
        ["ETS: Bounded debug (runs target)", "boundedDebug"]
    ].map(([name, mode]) => ({
        type: "ets",
        request: "attach",
        name,
        mode,
        bridgeDirectory: "C:\\EDIT_ME\\ets-debug-bridge",
        image: "C:\\EDIT_ME\\your-symbol-image.exe",
        port: "COM4",
        sourceFileMap: { "C:\\EDIT_ME\\symbol-source": localSource }
    }));
    configurations.push({
        ...configurations[1], request: "launch", name: "ETS: Download image and debug",
        download: true
    });
    return configurations;
}

function validateConfiguration(config) {
    if (!["attach", "launch"].includes(config.request) ||
        !["inspectStopped", "boundedDebug"].includes(config.mode)) {
        return "Choose explicit stopped-target inspection or bounded debug attach mode.";
    }
    if (config.request === "launch") {
        if (typeof config.download !== "boolean") {
            return "Launch requires an explicit download: true or false.";
        }
        if (config.download && (config.mode !== "boundedDebug" ||
            (config.port !== undefined && !/^COM[1-4]$/.test(config.port)))) {
            return "Download requires boundedDebug and COM1–COM4; LPT download is not verified.";
        }
        if (config.vendorBackend !== undefined &&
            (typeof config.vendorBackend !== "boolean" ||
             (config.vendorBackend &&
              (config.mode !== "boundedDebug" ||
               (config.port !== undefined && !/^COM[1-4]$/.test(config.port)))))) {
            return "vendorBackend requires boundedDebug and COM1–COM4.";
        }
    } else if (config.download !== undefined || config.confirmDownload !== undefined) {
        return "Attach never downloads; use an explicit launch configuration.";
    }
    if (config.request !== "launch" && config.vendorBackend !== undefined) {
        return "vendorBackend requires a launch configuration.";
    }
    if (config.downloadVerification !== undefined &&
        (!config.download || !["full", "transport"].includes(config.downloadVerification))) {
        return "downloadVerification requires download:true and must be full or transport.";
    }
    if (config.vendorBackend && config.downloadVerification !== undefined) {
        return "vendorBackend uses the vendor loader and cannot specify downloadVerification.";
    }
    if (config.emptyStartup !== undefined &&
        (typeof config.emptyStartup !== "boolean" ||
         (config.emptyStartup && config.mode !== "boundedDebug"))) {
        return "emptyStartup must be boolean and requires boundedDebug mode when enabled.";
    }
    if (config.continueUntilPause !== undefined &&
        (typeof config.continueUntilPause !== "boolean" ||
         (config.continueUntilPause && config.mode !== "boundedDebug"))) {
        return "continueUntilPause must be boolean and requires boundedDebug mode when enabled.";
    }
    if (config.stopOnEntry !== undefined &&
        (typeof config.stopOnEntry !== "boolean" || config.request !== "launch")) {
        return "stopOnEntry must be boolean and requires a launch configuration.";
    }
    if (config.enableSetNextStatement !== undefined &&
        (typeof config.enableSetNextStatement !== "boolean" ||
         (config.enableSetNextStatement && config.mode !== "boundedDebug"))) {
        return "enableSetNextStatement must be boolean and requires boundedDebug mode when enabled.";
    }
    const paths = [["bridgeDirectory", "directory containing ets_dap.py"]];
    if (config.image !== undefined || config.request === "launch") {
        paths.push(["image", "local NB11-symbol executable"]);
    }
    for (const [key, description] of paths) {
        const value = config[key];
        if (typeof value !== "string" || !path.isAbsolute(value) || /EDIT_ME/i.test(value)) {
            return `${key} must be an explicit absolute path to the ${description}.`;
        }
    }
    if (config.port !== undefined &&
        !["COM1", "COM2", "COM3", "COM4", "LPT1", "LPT2", "LPT3"].includes(config.port)) {
        return "port must be a supported ETS debugger port (COM1–COM4 or LPT1–LPT3).";
    }
    if (config.sourceFileMap !== undefined) {
        if (!config.sourceFileMap || typeof config.sourceFileMap !== "object" ||
            Array.isArray(config.sourceFileMap) ||
            Object.entries(config.sourceFileMap).some(([source, local]) =>
                typeof local !== "string" || /EDIT_ME/i.test(source) || /EDIT_ME/i.test(local))) {
            return "Edit or remove the example sourceFileMap before attaching.";
        }
    }
    try {
        if (!fs.statSync(path.join(config.bridgeDirectory, "ets_dap.py")).isFile() ||
            (config.image !== undefined && !fs.statSync(config.image).isFile())) {
            return "bridgeDirectory must contain ets_dap.py and image must be an existing file.";
        }
    } catch (error) {
        if (["ENOENT", "ENOTDIR", "EACCES", "EPERM", "ELOOP", "ENAMETOOLONG"].includes(error.code)) {
            return `Cannot access ${error.path || "bridge or image"} (${error.code}); check paths and permissions.`;
        }
        throw error;
    }
    for (const name of ["EtsPendingDownload.bin", "EtsPendingDownloadProbe.bin", "EtsPendingBreakpoint.bin"]) {
        if (config.vendorBackend && name === "EtsPendingDownload.bin") continue;
        const record = path.join(config.bridgeDirectory, name);
        try {
            fs.lstatSync(record);
            return `Cannot start: recovery record ${record} exists. Preserve it and any associated ` +
                "snapshot; follow the interrupted-operation recovery instructions before retrying.";
        } catch (error) {
            if (error.code === "ENOENT") continue;
            if (["ENOTDIR", "EACCES", "EPERM", "ELOOP", "ENAMETOOLONG"].includes(error.code)) {
                return `Cannot check recovery record ${record} (${error.code}); check paths and permissions.`;
            }
            throw error;
        }
    }
}

function activate(context) {
    const provider = {
        provideDebugConfigurations(folder) {
            return initialConfigurations(folder);
        },
        resolveDebugConfiguration(_folder, config) {
            if (!config.type && !config.request && !config.name) {
                vscode.window.showInformationMessage(
                    "Create an ETS launch configuration from Run and Debug, then edit its paths and port before attaching."
                );
                return undefined;
            }
            return config;
        },
        resolveDebugConfigurationWithSubstitutedVariables(_folder, config) {
            const error = validateConfiguration(config);
            if (error) {
                vscode.window.showErrorMessage(`ETS: ${error}`);
                return undefined;
            }
            if (config.request === "launch" && config.download) {
                return vscode.window.showWarningMessage(
                    `Reset the ETS application on ${config.port || "COM4"} and download ${config.image}?`,
                    { modal: true, detail: "This replaces target memory and discards the running application. " +
                        "A configured preLaunchTask runs first; the adapter then reads fresh image/symbol data. " +
                        (config.downloadVerification === "transport" ?
                            "Transport-only mode skips bulk RAM readbacks and cannot detect silent corruption." :
                            "Full read-back verification may take several minutes.") +
                        " Failures are not retried." },
                    "Reset and download"
                ).then(choice => choice === "Reset and download" ?
                    { ...config, confirmDownload: true } : undefined);
            }
            return config;
        }
    };
    const factory = {
        createDebugAdapterDescriptor(session) {
            const config = session.configuration;
            const error = validateConfiguration(config);
            if (error) {
                throw new Error(error);
            }
            if (config.request === "launch" && config.download && config.confirmDownload !== true) {
                throw new Error("Download confirmation is required before starting the adapter.");
            }
            return new vscode.DebugAdapterExecutable(
                config.python || "python",
                [path.join(config.bridgeDirectory, "ets_dap.py")],
                { cwd: config.bridgeDirectory }
            );
        }
    };
    context.subscriptions.push(vscode.debug.registerDebugConfigurationProvider("ets", provider));
    context.subscriptions.push(vscode.debug.registerDebugAdapterDescriptorFactory("ets", factory));
    context.subscriptions.push(vscode.commands.registerCommand("ets.readScreen", async () => {
        const session = vscode.debug.activeDebugSession;
        if (!session || session.type !== "ets") {
            throw new Error("Start an ETS debugging session first.");
        }
        try {
            const { text } = await session.customRequest("ets/screen", {});
            vscode.debug.activeDebugConsole.appendLine(text);
        } catch (error) {
            vscode.window.showErrorMessage(`ETS: ${error.message}`);
            throw error;
        }
    }));
    for (const [command, jump] of [["ets.runToCursor", false], ["ets.setNextStatement", true]]) {
        context.subscriptions.push(vscode.commands.registerCommand(command, async () => {
            const session = vscode.debug.activeDebugSession;
            const editor = vscode.window.activeTextEditor;
            if (!session || session.type !== "ets" || !editor || editor.document.uri.scheme !== "file") {
                throw new Error("Select a source line in an active ETS debugging session first.");
            }
            const arguments_ = {
                source: { path: editor.document.uri.fsPath }, line: editor.selection.active.line + 1
            };
            try {
                if (!jump) {
                    return await session.customRequest("ets/runToCursor", arguments_);
                }
                const { targets } = await session.customRequest("gotoTargets", arguments_);
                if (!targets || targets.length !== 1) {
                    throw new Error("The selected line has no unique validated Set Next Statement target.");
                }
                const choice = await vscode.window.showWarningMessage(
                    `Set the next statement to line ${arguments_.line}?`,
                    { modal: true, detail: "Intervening code is skipped, not executed. This can change application behavior. " +
                        "Only validated straight-line locations in the current function/frame are allowed." },
                    "Set next statement"
                );
                if (choice !== "Set next statement") {
                    return;
                }
                const { threads } = await session.customRequest("threads");
                if (!threads || threads.length !== 1) {
                    throw new Error("A unique stopped event thread is required.");
                }
                return await session.customRequest("goto", { threadId: threads[0].id, targetId: targets[0].id });
            } catch (error) {
                vscode.window.showErrorMessage(`ETS: ${error.message}`);
                throw error;
            }
        }));
    }
}

exports.activate = activate;
