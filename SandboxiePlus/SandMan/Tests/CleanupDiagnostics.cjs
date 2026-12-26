// Run with node Tests/CleanupDiagnostics.cjs from SandMan.
const assert = require("node:assert/strict");
const vm = require("node:vm");
const source = require("node:fs").readFileSync(require.resolve("../Troubleshooting/sbie/CleanupDiagnostics.js"), "utf8");

function run(cleanup, replies, states = []) {
    const steps = [];
    const wizard = {
        selectBox() { steps.push("select"); return true; },
        queryHive() { steps.push("query"); assert.ok(states.length); return states.shift(); },
        showForm(text, choices) {
            steps.push(text);
            const reply = replies.shift();
            if (typeof reply === "number") return reply;
            const index = choices.indexOf(reply);
            assert.notEqual(index, -1);
            return index;
        },
        finish(text) { steps.push(text); }
    };
    vm.runInNewContext(source, {cleanup: {version: 4, ...cleanup}, wizard}, {timeout: 1000});
    assert.equal(replies.length + states.length, 0);
    return steps;
}

assert.deepEqual(run({version: 1}, []), []);
assert.deepEqual(run({version: 2}, []), []);
assert.deepEqual(run({version: 3}, []), []);
const files = run({hasFileOwners: true}, ["Yes"]);
assert.match(files[0], /Blocking applications/);
assert.match(files[1], /working directory/);
assert.match(run({}, ["No or not sure"])[1], /Do not force-close/);
const fixed = {registry: true, fixed: true};
// The native Close button stops the worker without completing another script form.
const finish = -1;
const refresh = "Refresh registry information";
const blocked = run(fixed, [refresh, refresh, finish], [
    {untracked: true, restricted: true}, {untracked: true, probeBusy: true},
    {untracked: true, canUnload: true}
]);
assert.match(blocked[1], /KeyRootPath/);
assert.match(blocked[3], /sandbox processes/);
assert.match(blocked[5], /administrator/i);
for (const [result, outcome] of [[-4, /was unloaded/], [-5, /not confirmed/]]) {
    const stale = run(fixed, [result, finish], [{untracked: true, canUnload: true}]);
    assert.match(stale[1], /administrator/i);
    assert.match(stale[2], outcome);
    assert.equal(stale.length, 3);
}
for (const [result, outcome] of [[-2, /requested/], [-3, /not confirmed/]]) {
    const retry = run(fixed, [result, refresh, finish], [{stopped: true, canRetry: true}, {busy: true}]);
    assert.match(retry[1], /retry/i);
    assert.match(retry[2], outcome);
    assert.equal(retry[3], "query");
    assert.match(retry[4], /in progress/);
    assert.equal(retry.length, 5);
}
const hive = run(fixed, [refresh, finish], [
    {untracked: true, hasRegistryOwners: true}, {untracked: true}
]);
assert.equal(hive[0], "query");
assert.match(hive[1], /Blocking applications/);
assert.equal(hive[2], "query");
assert.match(hive[3], /no longer reported, but the hive is still mounted/);
assert.equal(hive.length, 4);
const message = run({registry: true}, ["Choose another sandbox", finish], [{busy: true}, {}]);
assert.deepEqual(message.filter(s => s === "select" || s === "query"), ["select", "query", "select", "query"]);
assert.match(message[2], /in progress/);
assert.match(message[5], /does not prove/);
for (const [key, expected] of Object.entries({
    active: /programs running/, tracked: /tracking this hive/, stopped: /still mounted/,
    unavailable: /do not match/, differentPath: /do not match/
})) assert.match(run(fixed, [finish], [{[key]: true}])[1], expected);

assert.deepEqual(run({version: 5}, []), []);
const collision = run(fixed, [-2, finish], [{differentPath: true, canRetry: true}]);
assert.match(collision[1], /mounted and expected paths/);
assert.match(collision[2], /previously tracked hive/);
assert.doesNotMatch(collision[2], /was unloaded/);
const owners = run(fixed, [finish], [{untracked: true, hasRegistryOwners: true, canUnload: false}]);
assert.match(owners[1], /Blocking applications/);
assert.doesNotMatch(owners[1], /administrator can request/);
assert.match(run(fixed, [finish], [{}])[1], /does not prove/);
