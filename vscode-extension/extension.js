"use strict";

const path = require("path");
const fs = require("fs");
const vscode = require("vscode");

function initialConfigurations(folder) {
    const localSource = folder ? "${workspaceFolder}" : "C:\\EDIT_ME\\local-source";
    return [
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
}

function validateConfiguration(config) {
    if (config.request !== "attach" ||
        !["inspectStopped", "boundedDebug"].includes(config.mode)) {
        return "Choose explicit stopped-target inspection or bounded debug attach mode.";
    }
    const paths = [["bridgeDirectory", "directory containing ets_dap.py"]];
    if (config.image !== undefined) {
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
            return new vscode.DebugAdapterExecutable(
                config.python || "python",
                [path.join(config.bridgeDirectory, "ets_dap.py")],
                { cwd: config.bridgeDirectory }
            );
        }
    };
    context.subscriptions.push(vscode.debug.registerDebugConfigurationProvider("ets", provider));
    context.subscriptions.push(vscode.debug.registerDebugAdapterDescriptorFactory("ets", factory));
}

exports.activate = activate;
