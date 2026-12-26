/*
group: library
*/
// Version 4 distinguishes a queued retry from a completed manual unload.
// Return without completing on an older bridge to open native diagnostics.
(function () {
    if (typeof cleanup === "undefined" || cleanup.version !== 4)
        return;

    if (!cleanup.registry) {
        var question = cleanup.hasFileOwners
            ? "Use Blocking applications to check current file owners. Can you close the listed applications safely?"
            : "No handle owner was identified. Is the file or folder open in an application or terminal?";
        var answer = wizard.showForm(question, ["Yes", "No or not sure"]);
        if (answer === 0) {
            wizard.finish("Save your work. Close the application or change the terminal's working directory, then retry cleanup from the sandbox menu.");
        } else {
            wizard.finish("Do not force-close unknown processes. Check for open folders and background applications. Retry cleanup later to obtain a new handle report.");
        }
        return;
    }

    var select = !cleanup.fixed;
    var hadOwners = false;
    for (;;) {
        if (select) {
            if (!wizard.selectBox("Which sandbox was affected by the registry error?"))
                return;
            select = false;
            hadOwners = false;
        }
        var hive = wizard.queryHive();
        var advice;
        if (hive.differentPath && hive.canRetry)
            advice = "Check the mounted and expected paths before requesting another unload attempt.";
        else if (hive.unavailable || hive.differentPath)
            advice = "The sandbox or its paths do not match. Check the original report before attempting cleanup.";
        else if (hive.busy)
            advice = "A registry operation was in progress at the last check.";
        else if (hive.stopped && hive.canRetry)
            advice = hive.hasRegistryOwners
                ? "Automatic unloading stopped. Check Blocking applications and save your work before requesting closure or retrying the unload."
                : "Automatic unloading stopped. You can retry unloading this tracked hive once or refresh its status.";
        else if (hive.hasRegistryOwners)
            advice = "Use Blocking applications to check current owners and request normal window closure. Would you like to check again?";
        else if (hive.active)
            advice = "Save your work and close programs running in the sandbox before checking again.";
        else if (hive.untracked && hive.restricted)
            advice = "Check KeyRootPath. The registry root must be directly under HKEY_USERS and include both %USER% and %SANDBOX%.";
        else if (hive.untracked && hive.probeBusy)
            advice = "Check for running sandbox processes or a pending registry operation, then refresh.";
        else if (hive.untracked && hive.canUnload)
            advice = "This hive is mounted but not tracked. No registry handles were identified. An administrator can request a normal unload after verifying the sandbox and file.";
        else if (hive.untracked || hive.stopped)
            advice = hadOwners
                ? "The previous registry handles are no longer reported, but the hive is still mounted."
                : "The hive is still mounted and no registry handle owner was identified. Manual file deletion is not safe.";
        else if (hive.tracked)
            advice = "The driver was tracking this hive at the last check. See the current recovery status below.";
        else
            advice = "No current mount could be confirmed. This does not prove that the hive was unloaded.";

        hadOwners = hive.hasRegistryOwners;
        var choices = ["Refresh registry information"];
        if (!cleanup.fixed)
            choices.push("Choose another sandbox");
        var action = wizard.showForm(advice, choices);
        // These replies only come from the native confirmation flow.
        if (action === -4 || action === -5) {
            action = wizard.showForm(action === -4
                ? "The registry hive was unloaded. Refresh to check the current state before retrying cleanup."
                : "Unload not confirmed. Refresh to check for open handles or a changed sandbox. Administrator privileges and compatible components are required.", choices);
        }
        while (action === -2 || action === -3) {
            action = wizard.showForm(action === -2
                ? (hive.differentPath ? "Retry requested for the previously tracked hive. Refresh to check the current state."
                    : "Retry requested. The service processes it asynchronously. See the current recovery status below.")
                : "Retry not confirmed. Refresh to check the sandbox state. The service requires a signed or elevated manager and compatible components.", choices);
        }
        if (action !== 0 && action !== 1)
            return;
        select = action === 1;
    }
})();
