import assert from "node:assert/strict";
import { setImmediate } from "node:timers/promises";
import test from "node:test";
import { loadSource } from "./frontend_helpers.mjs";

test("a scope-only SleepManager waits for cleanup, resumes, and unregisters", async () => {
  let blockers = 0;
  let sleepRequests = 0;
  const requestBlockers = [];
  let suspend;
  let resume;
  const manager = {
    RegisterForNotifyRequestSuspend(callback) {
      suspend = callback;
      return { unregister() { suspend = undefined; } };
    },
    RegisterForNotifyResumeFromSuspend(callback) {
      resume = callback;
      return { unregister() { resume = undefined; } };
    }
  };
  const store = {
    BlockSuspendAction() { blockers++; return () => { blockers--; }; },
    RequestSleep() { requestBlockers.push(blockers); sleepRequests++; }
  };
  const { registerForSuspendNotifications } = loadSource("src/steam-utils/registerForSuspendNotifications.ts", {
    "@decky/ui": {
      findModuleExport: () => undefined,
      findVar: (filter) => [null, {}, manager].find(filter)
    },
    "./getSuspendResumeStore": loadSource("src/steam-utils/getSuspendResumeStore.ts", {}, { window: { SuspendResumeStore: store } }),
    "../lib/logger": { logger: { toast: assert.fail, critical: assert.fail } }
  });
  let finishSuspend;
  let finishResume;
  let suspensions = 0;
  let resumptions = 0;
  const unregister = registerForSuspendNotifications(
    () => { suspensions++; return new Promise((resolve) => { finishSuspend = resolve; }); },
    () => { resumptions++; return new Promise((resolve) => { finishResume = resolve; }); }
  );
  assert.equal(blockers, 1);
  suspend();
  suspend();
  assert.equal(suspensions, 1);
  assert.equal(sleepRequests, 0);
  finishSuspend();
  await setImmediate();
  assert.equal(sleepRequests, 1);
  assert.equal(blockers, 0);

  resume();
  resume();
  assert.equal(resumptions, 1);
  assert.equal(blockers, 1);
  suspend();
  assert.equal(suspensions, 1);
  finishResume();
  await setImmediate();
  assert.equal(sleepRequests, 2);
  suspend();
  assert.equal(suspensions, 2);
  finishSuspend();
  await setImmediate();
  assert.equal(sleepRequests, 3);
  assert.deepEqual(requestBlockers, [0, 1, 0]);
  resume();
  finishResume();
  await setImmediate();
  unregister();
  assert.equal(blockers, 0);
  assert.equal(suspend, undefined);
  assert.equal(resume, undefined);
});
