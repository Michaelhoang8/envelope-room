# Validation record

## Actual local execution

The retained Windows run used Python 3.13.17, Rust 1.100.1 and Go 1.27.4. [Test output](../evidence/tests/result.json) records 20 Python tests, eight preserved legacy Node tests, one preserved legacy HTTP test and syntax checks. It hashes the exact sources to which those checks apply. The host run is separate from the hosted Linux/Windows workflow.

The Python suite includes every selected vector in both native directions; altered tags/AAD/order/context inputs; strict duplicate/unknown/null/hex/length parsing in both actual executables; zero-length exporters; fresh-context replay acceptance; owned normal process completion with the parent pipe still open; actual bounded child timeout/cancellation cleanup; concurrent idempotent admission; cancel-versus-publication; attempt recovery; immutable report/events; strict actual HTTP; and independent verifier mutations. The timeout fixture deliberately launches a slow Python child through the same ownership path. It does not claim that normal HPKE work exceeded its deadline.

[Qualification](../evidence/qualification/qualification.json) contains eight clean source-vector studies and eight authored delivery/context exercises. Every study executes both senders and both cross-language receivers. Complete compressed receipts are retained beside their independent proofs. An additional recovered study brings the total to 17 complete receipts.

| Process drill | Observed boundary |
| --- | --- |
| Kill before commit | Actual native computations finished; the CLI worker paused before publication. The supervisor killed it while the database still had no report. A fresh worker completed attempt 2 with one terminal completed event. |
| Cancel before commit | The same gate was reached, cancellation was committed and the worker exited without a report. |
| Owner pipe loss | Closing the private pipe terminated the owned worker with exit 71. Cancellation remained terminal after restart. |

These are real process-loss experiments against temporary workspaces. They do not test power loss, disk controller caches or hostile filesystem changes. Timings include process startup and are diagnostics, not a Rust-versus-Go performance benchmark.

## Independent checks

[verify_study.py](../scripts/verify_study.py) independently reconstructs each complete expected call from the unchanged source vector and the declared exercise. It checks all ciphertexts and exporters, success/failed-open values, delivery/source indices, observed counters, exact serialized inputs and hashes. It verifies the explicit erratum normalization and source inventory. The eight mutation classes deliberately rehash tampered native calls, so checksum agreement alone cannot pass them.

## Browser and hosted scope

The hosted-only [browser script](../scripts/verify_browser.py) creates a native study, inspects rejection and retry, switches sender/receiver direction, checks setup/source views, downloads and independently verifies the actual JSON, then checks mobile layout/fonts and the preserved legacy page. Its video is an automated workflow recording, not a recording of historical development work.

## Reproduce

```sh
python scripts/build.py
python scripts/validate.py
python scripts/qualify.py --output evidence/qualification
```

## The mail page

`letters/hpke.js` is a third version of the same standard, in JavaScript, for the page. `node --test tests/hpke.test.mjs` runs it against all 514 official messages for the two ways of locking it uses, checks the curve against RFC 7748, and flips every byte of a sealed letter to see that none of them open.
