# SPDX-License-Identifier: MIT
"""Execute managed lock authorization paths against isolated fixtures."""
import ctypes
from ctypes.util import find_library
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "managed-lock"
SPEC = importlib.util.spec_from_file_location("screen_lock_build", SOURCE / "build.py")
native = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(native)
NODE = shutil.which("node")
BASELINE = os.environ.get("PHONE_LOCK_BASELINE")
PAM = find_library("pam")


@unittest.skipUnless(PAM, "libpam is required to exercise the packaged PAM stacks")
class PamStackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pam = ctypes.CDLL(PAM)
        if not hasattr(cls.pam, "pam_start_confdir"):
            raise unittest.SkipTest("libpam does not support an isolated configuration directory")
        cls.pam.pam_start_confdir.argtypes = (
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_void_p),
        )
        cls.pam.pam_authenticate.argtypes = (ctypes.c_void_p, ctypes.c_int)
        cls.pam.pam_end.argtypes = (ctypes.c_void_p, ctypes.c_int)

    def authenticate(self, directory, service):
        # The test modules never need a credential conversation.
        conversation_callback = ctypes.CFUNCTYPE(
            ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        )
        callback = conversation_callback(lambda *_: 19)  # PAM_CONV_ERR
        conversation = (ctypes.c_void_p * 2)(ctypes.cast(callback, ctypes.c_void_p), None)
        handle = ctypes.c_void_p()
        status = self.pam.pam_start_confdir(
            service.encode(), b"lock-test", conversation, os.fsencode(directory), ctypes.byref(handle),
        )
        self.assertEqual(status, 0)
        try:
            status = self.pam.pam_authenticate(handle, 0)
            return status
        finally:
            self.pam.pam_end(handle, status)

    def test_both_gates_run_even_after_the_original_stack_reports_immediate_success(self):
        for name in ("password", "fingerprint"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                service = f"omarchy-lock-{name}"
                helper = root / "policy-check.py"
                trace = root / "checks"
                deny_at = root / "deny-at"
                helper.write_text(
                    "from pathlib import Path\n"
                    f"trace = Path({str(trace)!r})\n"
                    "with trace.open('a') as out:\n"
                    "    out.write('checked\\n')\n"
                    f"deny_at = int(Path({str(deny_at)!r}).read_text())\n"
                    "raise SystemExit(len(trace.read_text().splitlines()) == deny_at)\n"
                )
                wrapper = native.pam_wrapper(name).decode()
                (root / service).write_text(
                    wrapper.replace("/usr/local/libexec/omarch-phone-screen-time", str(helper)),
                )
                (root / f"omarch-phone-screen-{name}-base").write_text(
                    "auth [success=done default=die] pam_permit.so\n"
                    "auth requisite pam_deny.so\n"
                )
                for denied_gate, expected_checks in ((0, 2), (1, 1), (2, 2)):
                    with self.subTest(denied_gate=denied_gate):
                        trace.write_text("")
                        deny_at.write_text(str(denied_gate))
                        status = self.authenticate(root, service)
                        self.assertEqual(status == 0, denied_gate == 0)
                        self.assertEqual(trace.read_text().splitlines(), ["checked"] * expected_checks)


def function(source, name):
    header = re.search(r"  function " + re.escape(name) + r"\(([^\n)]*)\) \{", source)
    if not header:
        raise AssertionError("Missing native function: " + name)
    start, depth, quote, escaped, comment = header.end(), 1, None, False, None
    index = start
    while index < len(source):
        char, following = source[index], source[index + 1:index + 2]
        if comment == "line":
            if char == "\n": comment = None
        elif comment == "block":
            if char == "*" and following == "/": comment = None; index += 1
        elif quote:
            if escaped: escaped = False
            elif char == "\\": escaped = True
            elif char == quote: quote = None
        elif char in "\"'`": quote = char
        elif char == "/" and following == "/": comment = "line"; index += 1
        elif char == "/" and following == "*": comment = "block"; index += 1
        elif char == "{": depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return "function " + name + "(" + header[1] + ") {" + source[start:index] + "}"
        index += 1
    raise AssertionError("Unterminated native function: " + name)


def javascript(program):
    guard = (SOURCE / "ScreenTimeGuard.qml").read_text()
    payload = {"decision": (SOURCE / "ScreenTimeDecision.js").read_text(),
               "guard": "\n".join(function(guard, name) for name in
                   ("readerLine", "readerExited", "allowedNow", "invalidate", "refresh", "requestUnlock", "complete", "timeout", "clocksContinuous", "tick"))}
    harness = r'''
const vm = require('node:vm'), fs = require('node:fs'), assert = require('node:assert/strict');
const data = JSON.parse(fs.readFileSync(0, 'utf8'));
function fixture(device='test-phone') {
  const clock = { now: Date.parse('2026-11-16T06:29:59.100Z') };
  const decision = {}; vm.runInNewContext(data.decision, decision);
  const events = { denied: [], invalidations: 0, unlocks: [], killed: [] }, later = [];
  const ctx = { readerStarted: true, requestNumber: 0, configured: false, blocked: true, message: '', policySha256: '', revision: 0,
    evaluatedAt: 0, validUntil: 0, refreshAfter: 0, nextRefresh: 0, generation: 0, pendingUnlock: -1, checkingGeneration: -1,
    checkingUnlock: -1, startedAt: 0, lastTick: clock.now, checkOutstanding: false, rerun: false,
    clockSample: null,
    bootUptime: {loaded:true, reload(){}, text(){return '100.00 150.00\n'}},
    suspendCount: {loaded:true, reload(){}, text(){return '0\n'}},
    Decision: decision, Date: {now: () => clock.now},
    enrollment: {loaded: true, reload(){}, text(){return JSON.stringify({version:1,device})}},
    Qt: {callLater: callback => later.push(callback)},
    readerStartup: { running:false, restart(){this.running=true}, stop(){this.running=false} },
    watchdog: { restart() {}, stop() {} },
    policyCheck: {running: true, writes: [], write(v) { this.writes.push(v) }, signal(value) { events.killed.push(value); this.running = false }},
    credentialsInvalidated() { events.invalidations += 1 },
    decisionApplied(value) { events.denied.push(value) },
    unlockAllowed(token) { events.unlocks.push(token) } };
  ctx.root = ctx; vm.runInNewContext(data.guard, ctx);
  function response(blocked=false, hash='a'.repeat(64)) {
    return JSON.stringify({configured:true,blocked,device,revision:1,
      reason:blocked?'blocked_window':'outside_blocked_window',policySha256:hash,
      evaluatedAt:new Date(clock.now).toISOString(),
      validUntil:new Date(Math.floor(clock.now/1000)*1000+1000).toISOString(),
      refreshAfter:new Date(Math.floor(clock.now/1000)*1000+60000).toISOString()});
  }
  function finish(text=response(), code=0) {if(code===0)ctx.readerLine(ctx.requestNumber+"\t"+text);else ctx.readerExited()}
  function drain() { for (let budget=0;later.length && budget<10;budget++) later.shift()(); assert(later.length===0) }
  return {ctx,clock,events,later,response,finish,drain,decision};
}
''' + program + "\nconsole.log(JSON.stringify({passed:true}));\n"
    result = subprocess.run([NODE, "-e", harness], input=json.dumps(payload), text=True,
                            capture_output=True, timeout=15)
    if result.returncode:
        raise AssertionError(result.stderr)
    return json.loads(result.stdout)


@unittest.skipUnless(NODE, "Node is required to execute native QML JavaScript paths")
class NativeDecisionTests(unittest.TestCase):
    def test_idle_reader_exit_and_out_of_sequence_result_fail_closed(self):
        javascript(r'''
const f=fixture();f.ctx.refresh();assert.deepEqual(f.ctx.policyCheck.writes,['1\n']);f.finish();
assert(f.ctx.allowedNow());f.ctx.readerExited();assert(f.ctx.blocked);assert(!f.ctx.configured);
f.ctx.refresh();assert(!f.ctx.checkOutstanding);assert(!f.ctx.allowedNow());
f.ctx.requestUnlock(55);assert.equal(f.ctx.pendingUnlock,-1);
f.ctx.readerLine('ready');assert(f.ctx.checkOutstanding);assert.equal(f.ctx.requestNumber,2);
assert(!f.ctx.allowedNow());assert.deepEqual(f.events.unlocks,[]);
assert(f.ctx.readerStarted);assert.deepEqual(f.ctx.policyCheck.writes,['1\n','2\n']);
f.ctx.readerLine('1\t'+f.response());assert(f.ctx.blocked);assert.deepEqual(f.events.killed,[9]);
''')

    def test_truncated_or_unsolicited_input_cannot_authorize(self):
        javascript(r'''
for(const message of ['wrong','42\t{}','1\t{}','1\t']) {
 const f=fixture();f.ctx.refresh();f.ctx.readerLine(message);assert(f.ctx.blocked);
 assert(!f.ctx.allowedNow());assert.deepEqual(f.events.unlocks,[]);
}
const f=fixture();f.ctx.refresh();f.finish();f.ctx.readerLine('1\t'+f.response());
assert(f.ctx.blocked);assert(!f.ctx.configured);
''')

    def test_only_current_well_formed_decision_allows_authentication(self):
        javascript(r'''
const f=fixture();f.ctx.refresh();f.finish();assert(f.ctx.allowedNow());
const valid=JSON.parse(f.response());
for(const change of [{configured:false},{blocked:'false'},{device:'other'},{revision:true},
 {policySha256:'bad'},{validUntil:'forever'},{reason:'other'},
 {evaluatedAt:'2026-11-16T06:29:58.000Z'},{validUntil:'2026-11-16T06:30:01Z'},
 {refreshAfter:null},{refreshAfter:'2026-11-16T06:29:59Z'},{refreshAfter:'2026-11-16T06:31:00Z'}]) {
 assert.equal(f.decision.parse(JSON.stringify({...valid,...change}),0,f.clock.now,f.clock.now,'test-phone'),null);
}
assert.equal(f.decision.parse(f.response(),1,f.clock.now,f.clock.now,'test-phone'),null);
assert.equal(f.decision.parse('{',0,f.clock.now,f.clock.now,'test-phone'),null);
f.clock.now=Date.parse('2026-11-16T06:30:00Z');assert(!f.ctx.allowedNow());
''')

    def test_enrollment_is_required_and_bound_to_the_reader_device(self):
        javascript(r'''
for(const device of ['test-phone','another-managed-phone']) {
  const f=fixture(device);f.ctx.refresh();f.finish();assert(f.ctx.allowedNow(),device);
}
for(const enrollment of [null, 'malformed', '{}', '{"version":2,"device":"test-phone"}',
  '{"version":1,"device":"other-phone"}', '{"version":1,"device":"../test-phone"}']) {
  const f=fixture();f.ctx.enrollment.loaded=enrollment!==null;
  f.ctx.enrollment.text=()=>enrollment || '';
  f.ctx.refresh();f.finish();assert(f.ctx.blocked);assert(!f.ctx.allowedNow());
}
''')

    def test_unlock_needs_new_check_after_credentials_not_periodic_reply(self):
        javascript(r'''
const f=fixture();f.ctx.refresh();f.finish();
f.ctx.refresh();const old=f.response();f.ctx.requestUnlock(41);
f.finish(old);assert.deepEqual(f.events.unlocks,[]);f.drain();
f.clock.now+=10;f.finish();assert.deepEqual(f.events.unlocks,[41]);
''')

    def test_cutoff_crossing_and_late_allow_reply_never_unlock(self):
        javascript(r'''
const f=fixture();f.ctx.refresh();f.finish();f.ctx.requestUnlock(42);const late=f.response();
f.clock.now=Date.parse('2026-11-16T06:30:00Z');f.finish(late);
assert.deepEqual(f.events.unlocks,[]);f.drain();f.finish(f.response(true));
assert(f.ctx.blocked);assert(f.events.invalidations>0);assert.deepEqual(f.events.unlocks,[]);
''')

    def test_malformed_expired_reply_fails_closed_instead_of_retrying_as_valid(self):
        javascript(r'''
const f=fixture();f.ctx.refresh();f.finish();f.ctx.requestUnlock(42);
const bad=JSON.parse(f.response());bad.policySha256='invalid';
f.clock.now=Date.parse(bad.validUntil);f.finish(JSON.stringify(bad));
assert(f.ctx.blocked);assert(!f.ctx.configured);assert.equal(f.ctx.pendingUnlock,-1);
assert.deepEqual(f.events.unlocks,[]);
''')

    def test_changed_policy_invalidates_credentials_even_when_new_policy_allows(self):
        javascript(r'''
const f=fixture();f.ctx.refresh();f.finish();f.ctx.requestUnlock(43);
f.finish(f.response(false,'b'.repeat(64)));assert.deepEqual(f.events.unlocks,[]);
assert.equal(f.events.invalidations,1);assert.equal(f.ctx.pendingUnlock,-1);
f.ctx.requestUnlock(44);f.finish(f.response(false,'b'.repeat(64)));
assert.deepEqual(f.events.unlocks,[44]);
''')

    def test_invalidation_discards_old_process_success(self):
        javascript(r'''
const f=fixture();f.ctx.refresh();f.finish();f.ctx.requestUnlock(45);const old=f.response();
f.ctx.invalidate('Checking');f.finish(old);assert(f.ctx.blocked);
assert.deepEqual(f.events.unlocks,[]);f.drain();f.finish();
assert.deepEqual(f.events.unlocks,[]);
''')

    def test_shared_policy_edits_invalidate_an_outstanding_unlock(self):
        guard = (SOURCE / "ScreenTimeGuard.qml").read_text()
        match = re.search(r'path: "/etc/omamobile/parent-ui-policy.json"\s+watchChanges: true\s+'
                          r'printErrors: false\s+onFileChanged: \{ ([^}\n]+) \}', guard)
        self.assertIsNotNone(match)
        javascript("""
const f=fixture(); f.ctx.refresh(); f.finish(); f.ctx.requestUnlock(45);
const root=f.ctx, reload=()=>{}, old=f.response();
""" + match[1] + """
f.finish(old); assert(f.ctx.blocked); assert.deepEqual(f.events.unlocks,[]);
f.drain(); f.finish(f.response(true,'b'.repeat(64))); assert(f.ctx.blocked);
""")

    def test_error_timeout_suspend_and_clock_rollback_fail_closed(self):
        javascript(r'''
for (const scenario of ['error','timeout','resume','rollback']) {
 const f=fixture();f.ctx.refresh();f.finish();f.ctx.requestUnlock(46);
 if(scenario==='error')f.finish('{}');
 if(scenario==='timeout')f.ctx.timeout();
 if(scenario==='resume'){f.clock.now+=60000;f.ctx.tick()}
 if(scenario==='rollback'){f.clock.now-=1000;f.ctx.tick()}
 assert(f.ctx.blocked,scenario);assert(!f.ctx.configured,scenario);
 assert.equal(f.ctx.pendingUnlock,-1);assert.deepEqual(f.events.unlocks,[]);
 if(scenario==='timeout')assert.deepEqual(f.events.killed,[9]);
}
''')

    def test_delayed_frame_requires_continuous_kernel_clocks_and_valid_schedule(self):
        javascript(r'''
for (const scenario of ['busy','resume','clock-jump','missing','malformed','deadline','pending']) {
 const f=fixture(); f.ctx.clocksContinuous(); f.ctx.refresh(); f.finish();
 if (scenario==='pending') f.ctx.requestUnlock(47);
 f.clock.now+=3000;
 f.ctx.bootUptime.text=()=>scenario==='clock-jump'?'100.00 160.00':'103.00 160.00';
 if(scenario==='resume')f.ctx.suspendCount.text=()=>'1';
 if(scenario==='missing')f.ctx.suspendCount.loaded=false;
 if(scenario==='malformed')f.ctx.bootUptime.text=()=>'';
 if(scenario==='deadline')f.ctx.refreshAfter=f.clock.now;
 f.ctx.tick();
 assert.equal(f.ctx.blocked,scenario!=='busy',scenario);
 assert.deepEqual(f.events.unlocks,[]);
 if(scenario==='busy')assert(!f.ctx.allowedNow());
}
''')

    def test_final_signal_handler_cannot_reuse_expired_or_invalidated_permission(self):
        javascript(r'''
for (const scenario of ['expire','invalidate']) {
 const f=fixture();f.ctx.refresh();f.finish();f.ctx.requestUnlock(47);
 f.ctx.decisionApplied=function(){
   if(scenario==='expire')f.clock.now=Math.floor(f.clock.now/1000)*1000+1000;
   else {f.ctx.generation+=1;f.ctx.configured=false}
 };
 f.finish();assert.deepEqual(f.events.unlocks,[]);
}
''')

    def test_idle_waits_for_refresh_deadline_without_extending_unlock_permission(self):
        javascript(r'''
const f=fixture();f.ctx.refresh();f.finish();const deadline=f.ctx.refreshAfter;
while(f.clock.now+500<deadline) {
 f.clock.now+=500;f.ctx.tick();assert(!f.ctx.checkOutstanding);assert(!f.ctx.blocked);
}
assert(!f.ctx.allowedNow(),'background lease must not authorize unlocking');
f.clock.now=deadline;f.ctx.tick();assert(f.ctx.checkOutstanding);
f.finish(f.response(true));assert(f.ctx.blocked);
''')

    def test_near_transition_uses_earlier_deadline_and_wake_checks_immediately(self):
        javascript(r'''
const f=fixture();f.ctx.refresh();let reply=JSON.parse(f.response());
reply.refreshAfter=reply.validUntil;f.finish(JSON.stringify(reply));
f.clock.now+=500;f.ctx.tick();assert(!f.ctx.checkOutstanding);
f.clock.now=Date.parse(reply.refreshAfter);f.ctx.tick();assert(f.ctx.checkOutstanding);
f.finish(f.response(true));const deadline=f.ctx.nextRefresh;
f.clock.now+=10;f.ctx.refresh();assert(f.ctx.checkOutstanding);assert(f.clock.now<deadline);
''')

    def test_failed_helper_retries_are_bounded_without_polling_twice_per_second(self):
        javascript(r'''
const f=fixture();f.ctx.refresh();f.finish('{}');assert(f.ctx.blocked);
const retry=f.ctx.nextRefresh;
while(f.clock.now+500<retry){f.clock.now+=500;f.ctx.tick();assert(!f.ctx.checkOutstanding)}
f.clock.now=retry;f.ctx.tick();assert(f.ctx.checkOutstanding);
''')


class BaselineSelectionTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("PHONE_LOCK_406_BASELINE"), "Set PHONE_LOCK_406_BASELINE to the old stock lock")
    def test_rejects_stock_4_0_6(self):
        with self.assertRaisesRegex(ValueError, r"Unqualified lock baseline: expected the Omarchy 4\.5\.0"):
            native.build(os.environ["PHONE_LOCK_406_BASELINE"])


@unittest.skipUnless(BASELINE, "Set PHONE_LOCK_BASELINE to the captured Omarchy 4.5.0 shell")
class NativeOverlayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.originals, cls.files = native.build(BASELINE)
        cls.service = cls.files[native.TARGET + "Service.qml"].decode()
        cls.view = cls.files[native.TARGET + "LockView.qml"].decode()

    def test_build_is_exact_and_rejects_unknown_or_prepatched_baseline(self):
        self.assertEqual((self.originals, self.files), native.build(BASELINE))
        self.assertEqual(len(self.files), 4)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name, data in self.originals.items():
                if data is not None: (root / Path(name).name).write_bytes(data)
            (root / "Service.qml").write_text(self.service)
            with self.assertRaisesRegex(ValueError, "Unqualified"):
                native.build(root)

    @unittest.skipUnless(NODE, "Node is required")
    def test_shared_unlock_only_releases_matching_fresh_authenticated_request(self):
        program = "\n".join(function(self.service, name) for name in
                              ("finishUnlock", "completeScreenTimeUnlock"))
        harness = r'''
const vm=require('node:vm'),assert=require('node:assert/strict');
const source=JSON.parse(require('node:fs').readFileSync(0,'utf8'));
for(const mode of ['valid','stale','wrong-token','already-unlocked']) {
 let releases=0,requested=[];
 const ctx={lockRequested:mode!=='already-unlocked',screenUnlockSerial:0,
  currentlyLocked(){return this.lockRequested},screenTimeGuard:{allowedNow:()=>mode!=='stale',requestUnlock:t=>requested.push(t)},
  sessionLockStabilizeTimer:{stop(){}},pendingSessionLockTimer:{stop(){}},idleBlankTimer:{stop(){}},
  resetAuthenticationState(){},runWake(){},logEvent(){},sessionLock:{set locked(value){if(value===false)releases++}}};
 ctx.root=ctx;vm.runInNewContext(source,ctx);ctx.finishUnlock();assert.equal(releases,0);
 ctx.completeScreenTimeUnlock(mode==='wrong-token'?0:1);
 assert.equal(releases,mode==='valid'?1:0,mode);
}
'''
        run = subprocess.run([NODE, "-e", harness], input=json.dumps(program), text=True,
                             capture_output=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stderr)

    def test_startup_missing_pam_and_emergency_preserved(self):
        self.assertNotIn('lock-denied: missing-pam', self.service)
        self.assertIn('ensureManagedStartupLock()', self.service)
        self.assertIn('screenTimeGuard.requestUnlock(screenUnlockSerial)', self.service)
        self.assertIn('inputEnabled: root.lockRequested && screenTimeGuard.configured', self.service)
        self.assertIn('objectName: "lockEmergencyCall"', self.view)
        self.assertIn('"omamobile.call", "emergency"', self.view)
        self.assertIn('objectName: "parentScreenTimeBanner"', self.view)

    @unittest.skipUnless(NODE, "Node is required")
    def test_tightening_clears_credentials_and_aborts_both_authentication_methods(self):
        program = function(self.service, "resetAuthenticationState")
        harness = r'''
const vm=require('node:vm'),assert=require('node:assert/strict');
let aborted=[];
const ctx={screenUnlockSerial:10,screenQueuedPassword:'secret',enteredPassword:'secret',pendingPassword:'secret',
 failureMessage:'old',failedAttempts:1,authenticatingPassword:true,fingerprintAuthenticating:true,fingerprintProbeStreak:2,
 fingerprintRecheckTimer:{stop(){}},fingerprintRetryTimer:{stop(){}},
 fingerprintReachTimer:{stop(){}},fingerprintResumeTimer:{stop(){}},
 passwordPam:{active:true,abort(){aborted.push('password')}},fingerprintPam:{active:true,abort(){aborted.push('fingerprint')}}};
vm.runInNewContext(JSON.parse(require('node:fs').readFileSync(0,'utf8')),ctx);
ctx.resetAuthenticationState();assert.equal(ctx.screenUnlockSerial,11);
for(const field of ['screenQueuedPassword','enteredPassword','pendingPassword'])assert.equal(ctx[field],'');
assert(!ctx.authenticatingPassword&&!ctx.fingerprintAuthenticating);
assert.deepEqual(aborted,['password','fingerprint']);
'''
        run = subprocess.run([NODE, "-e", harness], input=json.dumps(program), text=True,
                             capture_output=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stderr)

    @unittest.skipUnless(NODE, "Node is required")
    def test_startup_requests_lock_once_even_before_pam_is_loaded(self):
        program = function(self.service, "ensureManagedStartupLock")
        harness = r'''
const vm=require('node:vm'),assert=require('node:assert/strict');
let locks=0;
const ctx={screenStartupPending:true,passwordPamConfigured:false,currentlyLocked:()=>false,beginLock(){locks++}};
vm.runInNewContext(JSON.parse(require('node:fs').readFileSync(0,'utf8')),ctx);
ctx.ensureManagedStartupLock();ctx.ensureManagedStartupLock();assert.equal(locks,1);assert(!ctx.screenStartupPending);
'''
        run = subprocess.run([NODE, "-e", harness], input=json.dumps(program), text=True,
                             capture_output=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stderr)

    @unittest.skipUnless(NODE, "Node is required")
    def test_fingerprint_retry_refreshes_expired_auth_lease_without_waiting_for_background_poll(self):
        program = function(self.service, "startFingerprint")
        harness = r'''
const vm=require('node:vm'),assert=require('node:assert/strict');
const source=JSON.parse(require('node:fs').readFileSync(0,'utf8'));
for(const mode of ['fresh','expired','active','blocked']) {
 let checks=0,starts=0;
 const ctx={lockRequested:true,sessionLock:{secure:true},fingerprintConfigured:true,fingerprintAuthenticating:false,
 fingerprintPaused:false,fingerprintReachTimer:{restart(){}},
 fingerprintPam:{active:mode==='active',start(){starts++;return true}},
 screenTimeGuard:{blocked:mode==='blocked',configured:true,allowedNow:()=>mode==='fresh',refresh(){checks++}}};
 vm.runInNewContext(source,ctx);ctx.startFingerprint();
 assert.equal(starts,mode==='fresh'?1:0);assert.equal(checks,mode==='expired'?1:0);
}
'''
        run = subprocess.run([NODE, "-e", harness], input=json.dumps(program), text=True,
                             capture_output=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stderr)

    @unittest.skipUnless(NODE, "Node is required")
    def test_typing_does_not_launch_concurrent_policy_helpers(self):
        program = function(self.service, "runWake")
        harness = r'''
const vm=require('node:vm'),assert=require('node:assert/strict');
let checks=0, blanks=0;
const ctx={displayDark:false,lockRequested:true,wakeProcess:{running:false},
 screenTimeGuard:{refresh(){checks++}},armBlankTimer(){blanks++},resumeFingerprint(){},nudgeFingerprint(){}};
vm.runInNewContext(JSON.parse(require('node:fs').readFileSync(0,'utf8')),ctx);
ctx.runWake();ctx.runWake();assert.equal(checks,0);assert.equal(blanks,2);
ctx.displayDark=true;ctx.runWake();assert.equal(checks,1);assert.equal(blanks,3);assert.equal(ctx.displayDark,false);
'''
        run = subprocess.run([NODE, "-e", harness], input=json.dumps(program), text=True,
                             capture_output=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stderr)

    @unittest.skipUnless(NODE, "Node is required")
    def test_focus_restoration_respects_policy_and_current_visible_view(self):
        program = function(self.view, "restoreCredentialFocus")
        harness = r'''
const vm=require('node:vm'),assert=require('node:assert/strict');
const source=JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const cases = [
  [{},true], [{displayDark:true},false], [{inputEnabled:false},false],
  [{authenticatingPassword:true},false], [{keyboardInputMode:'pin'},false],
  [{glance:{showing:false}},false],[{glance:{showing:false},pinVisible:true},true]
];
for(const [test, restored] of cases) {
 let calls=0;
 const ctx={inputEnabled:true,displayDark:false,authenticatingPassword:false,
  keyboardInputMode:'unavailable',glance:{showing:true},pinVisible:false,
  forcePasswordFocus(){calls++}, ...test};
 vm.runInNewContext(source,ctx);ctx.restoreCredentialFocus();
 assert.equal(calls,restored?1:0);
}
'''
        run = subprocess.run([NODE, "-e", harness], input=json.dumps(program), text=True,
                             capture_output=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stderr)


if __name__ == "__main__":
    unittest.main()
