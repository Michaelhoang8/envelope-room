# Executed hosted qualification

[GitHub Actions run 46335680991](https://github.com/Michaelhoang8/envelope-room/actions/runs/46335680991) completed successfully for all three jobs: Linux native qualification, Windows native qualification and actual Chromium workflow. The source commit was `f3870b9bd64327f1df2837936d9616375221b0f1`. [Retained run/job/artifact metadata](../evidence/ci/46335680991/run.json) includes the exact GitHub artifact IDs and archive digests. The separate [legacy run 46335681087](https://github.com/Michaelhoang8/envelope-room/actions/runs/46335681087) also passed its three jobs; its artifacts are not added to this collection.

## Original evidence

All **88 extracted files** from the three artifacts are retained without byte changes, including both native qualification folders, original browser PNGs, study download, SQLite workspace, log and WebM. [Manifest](../evidence/ci/46335680991/manifest.json) records each file's length, SHA256 and artifact association. The original ZIP digests were verified by the parent downloader; this retention pass independently compared every copied file with the downloaded extraction.

Each OS supplies 16 complete native studies plus one recovered study. The [independent recheck](../evidence/ci/46335680991/independent-recheck.json) executes the existing no-application-import verifier against all **34 native receipts and the browser study**. It checks original vector values, delivery schedules, request/response records, source/method inventory and receipt binding. This is evidence reconciliation, not another native execution or a cryptographic audit.

The browser [result](../evidence/ci/46335680991/real-browser-workflow/result.json) records actual creation, rejection/retry inspection, direction change, erratum setup bytes, native download verification, execution/source views, mobile and dark legacy. The public test vectors contain deliberately public key material; no real personal secrets are demonstrated.

## Recording

[MP4 viewing copy](../evidence/ci/46335680991/hosted-workflow.mp4) · [Original hosted WebM](../evidence/ci/46335680991/real-browser-workflow/recording/58d37db0d67b9b6efe78123d71bff7f5.webm) · [Conversion and ffprobe evidence](../evidence/ci/46335680991/recording.json)

Both files contain **88 frames, 800 × 554 pixels, 3.52 seconds**, with identical presentation timestamps and successful full decoding. The MP4 uses H.264, CRF 18 and `yuv420p`; no frame or duration edits were made. The original recording is short because the automated interactions execute quickly. It is not historical development footage, a slowed demonstration, or an assertion of production security. H.264 is a lossy viewing derivative; pixel equality is not claimed.

## Original hosted screenshots

These images are separate from the ten parent CUA screenshots in the README. They are unchanged files from the actual hosted browser job.

![Hosted rejected delivery](../evidence/ci/46335680991/real-browser-workflow/rejected.png)

![Hosted recovered message](../evidence/ci/46335680991/real-browser-workflow/recovered-message.png)

![Hosted mobile workflow](../evidence/ci/46335680991/real-browser-workflow/mobile.png)
