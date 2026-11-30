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

[Vector/source review](../evidence/vector-source-review.json) separately parsed the original source and primary errata/licence references. [Lifecycle review](../evidence/lifecycle-review.json) records a separate source inspection and isolated temporary probes. Its findings about UTF-8 scalar validation and frozen-specification publication were corrected. That review does not claim to have executed the full native suite or browser.

## Browser and hosted scope

The hosted-only [browser script](../scripts/verify_browser.py) creates a native study, inspects rejection and retry, switches sender/receiver direction, checks setup/source views, downloads and independently verifies the actual JSON, then checks mobile layout/fonts and the preserved legacy page. Its video is an automated workflow recording, not a recording of historical development work.

The coordinating reviewer performed the actual local CUA walkthrough and saved [ten JPEGs](screenshots/manifest.json). The new AuthPSK/ChaCha20 study `377f4b9ebbdd4076b1d60c39e782b530` rejected an altered tag at delivery 4, accepted the original retry at delivery 5, and exposed the correct 29-byte plaintext. The native browser download independently verifies 514 ciphertext values, 516 receiver attempts and 12 exporter values; a separate read-only query matched its entire stored report, request, state and three events.

The mobile correction removes artificial gaps between the 258 narrow ticks and reserves room for the selected outline. Actual CUA verified all ticks have positive width within the strip, Home/End reach both endpoints, First rejection returns to delivery 4, and document client/scroll widths both equal 375 pixels at the requested 390 × 844 viewport. Desktop and mobile console warning/error logs were empty. The legacy sample was actually sealed from 57 bytes to a 117-byte envelope using a public fixture passphrase. [Browser session](../evidence/browser-session.json) records the exact scope. The saved JPEG dimensions are read from their bytes, not assumed from requested capture dimensions.

The native method is unchanged by the mobile-only CSS correction. Earlier desktop captures remain accurate, with their exact stylesheet archived for attribution. Hosted execution is still pending until publication; no green CI or video recording is claimed in advance.

## Reproduce

```sh
python scripts/build.py
python scripts/validate.py
python scripts/qualify.py --output evidence/qualification
python scripts/finalize_evidence.py
```

The final inventory is deliberately generated after documentation/media are finished. It checks all retained native receipts again, test-source hashes, exact font bytes and local documentation links. The inventory itself is excluded from its own hash list. Source and evidence hashes are integrity/reproducibility checks, not signatures from a trusted execution authority.
